package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"codearts2api/internal/accounts"
	"codearts2api/internal/protocol"
	"codearts2api/internal/translator"
)

// handleListModels 实现 OpenAI 兼容的 GET /v1/models。
func (s *Server) handleListModels(w http.ResponseWriter, _ *http.Request) {
	items := s.router.ListOpenAIModels()
	now := time.Now().Unix()
	data := make([]map[string]any, 0, len(items))
	for _, m := range items {
		owner := protocol.Coalesce(m.Channel, "codearts2api")
		data = append(data, map[string]any{
			"id":       m.ID,
			"object":   "model",
			"created":  now,
			"owned_by": owner,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   data,
	})
}

// handleChatCompletions 实现 OpenAI 兼容的 POST /v1/chat/completions（流式与非流式）。
func (s *Server) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "读取请求体失败: "+err.Error())
		return
	}
	var meta struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	if err := json.Unmarshal(rawBody, &meta); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "请求体不是合法 JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(meta.Model) == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "缺少必需字段 model")
		return
	}

	stickyKey := deriveStickySessionKey(meta.Model, rawBody, rawBody)

	if meta.Stream {
		resp, release, err := s.executeChatStreamWithFailover(r.Context(), meta.Model, rawBody, stickyKey)
		if err != nil {
			writeOpenAIUpstreamError(w, err)
			return
		}
		defer func() {
			_ = resp.Body.Close()
			if release != nil {
				release()
			}
		}()
		s.streamOpenAIPassthrough(w, resp.Body)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	hb := startJSONHeartbeat(w)
	payload, err := s.executeChatFoldedWithFailover(r.Context(), meta.Model, rawBody, stickyKey)
	hb.Stop()
	if err != nil {
		writeOpenAIUpstreamError(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = hb.Write(payload)
}

// handleResponses 实现 OpenAI 兼容的 POST /v1/responses。
func (s *Server) handleResponses(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "读取请求体失败: "+err.Error())
		return
	}
	chatBody, model, stream, err := translator.ResponsesToOpenAIRequest(rawBody)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	if model == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "缺少必需字段 model")
		return
	}
	stickyKey := deriveStickySessionKey(model, rawBody, chatBody)

	if stream {
		resp, release, err := s.executeChatStreamWithFailover(r.Context(), model, chatBody, stickyKey)
		if err != nil {
			writeOpenAIUpstreamError(w, err)
			return
		}
		defer func() {
			_ = resp.Body.Close()
			if release != nil {
				release()
			}
		}()
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)

		flusher, _ := w.(http.Flusher)
		conv := translator.NewResponsesStreamConverter(model)
		scanSSEData(resp.Body, func(data []byte) bool {
			for _, frame := range conv.ProcessSSEData(data) {
				if _, err := w.Write(frame); err != nil {
					return false
				}
			}
			if flusher != nil {
				flusher.Flush()
			}
			return true
		})
		for _, frame := range conv.Finish() {
			_, _ = w.Write(frame)
		}
		if flusher != nil {
			flusher.Flush()
		}
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	hb := startJSONHeartbeat(w)
	payload, err := s.executeChatFoldedWithFailover(r.Context(), model, chatBody, stickyKey)
	hb.Stop()
	if err != nil {
		writeOpenAIUpstreamError(w, err)
		return
	}
	converted, err := translator.OpenAIToResponsesResponse(payload, model)
	if err != nil {
		if s.logger != nil {
			s.logger.Error("Gateway", "Responses 协议响应转换失败 (model=%s): %v", model, err)
		}
		writeOpenAIError(w, http.StatusBadGateway, "server_error", "转换 Responses 响应失败: "+err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = hb.Write(converted)
}

func (s *Server) streamOpenAIPassthrough(w http.ResponseWriter, body io.Reader) {
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReaderSize(body, 32*1024)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if _, wErr := w.Write(line); wErr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

// executeChatFoldedWithFailover 以流式拉取上游并折叠回标准 OpenAI JSON（满足 CodeArts 仅计量流式响应的特性）。
func (s *Server) executeChatFoldedWithFailover(ctx context.Context, requestedModel string, chatBody []byte, stickyKey string) ([]byte, error) {
	resp, release, err := s.executeChatStreamWithFailover(ctx, requestedModel, chatBody, stickyKey)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
		if release != nil {
			release()
		}
	}()
	// 如果上游直接返回了 application/json（例如 OfficeAce 某些情况），直接透传
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	}
	payload, chunks, err := aggregateChatCompletionStream(resp.Body, requestedModel)
	if err != nil {
		if s.logger != nil {
			s.logger.Error("Gateway", "非流式 SSE 响应聚合失败 (model=%s): %v", requestedModel, err)
		}
		return nil, &protocol.UpstreamError{
			HTTPStatus: http.StatusBadGateway,
			Kind:       protocol.ErrorKindTransient,
			Message:    err.Error(),
		}
	}
	if s.logger != nil {
		s.logger.Debug("Gateway", "非流式 SSE 响应聚合完成 (model=%s, chunks=%d, bytes=%d)", requestedModel, chunks, len(payload))
	}
	return payload, nil
}

func (s *Server) hasFallbackCandidate(targets []accounts.RouteTarget, exclude map[string]bool) bool {
	for _, t := range targets {
		if s.pool.HasEligibleAccount(t.Channel, exclude) {
			return true
		}
	}
	return false
}

// executeChatStreamWithFailover 带并发槽位控制、会话粘性与自动切号故障转移的上游流式请求。
func (s *Server) executeChatStreamWithFailover(ctx context.Context, requestedModel string, chatBody []byte, stickyKey string) (*http.Response, func(), error) {
	targets, err := s.resolveRouteTargets(requestedModel)
	if err != nil {
		return nil, nil, err
	}

	retryCfg := s.cfgMgr.Get().Retry
	maxAttempts := max(1, retryCfg.MaxRetries+1)
	triedAccounts := make(map[string]bool)
	var lastErr error
	var prevAccountLabel string

	for attempt := 0; attempt < maxAttempts; attempt++ {
		stickyID, hasSticky := s.pool.StickyAccountID(stickyKey, triedAccounts)
		acc, target, release, ok := s.pickNextAccount(targets, stickyKey, triedAccounts)
		if !ok {
			if lastErr != nil {
				if s.logger != nil {
					s.logger.Error("Gateway", "模型 %s 所有可用候选账号均失败（共尝试 %d 次）: %v", requestedModel, len(triedAccounts), lastErr)
				}
				return nil, nil, lastErr
			}
			if s.logger != nil {
				s.logger.Warn("Gateway", "模型 %s 暂无可用空闲账号（可能并发槽位已满或无就绪账号）", requestedModel)
			}
			return nil, nil, &protocol.UpstreamError{
				HTTPStatus: http.StatusServiceUnavailable,
				Kind:       protocol.ErrorKindTransient,
				Message:    fmt.Sprintf("模型 %s 暂无可用空闲账号（可能并发槽位已满或无就绪账号）", requestedModel),
			}
		}
		triedAccounts[acc.ID] = true

		if s.logger != nil {
			if attempt > 0 && prevAccountLabel != "" {
				s.logger.Warn("Gateway", "触发账号切号改绑：[%s] -> [%s] (%s, model=%s)",
					prevAccountLabel, acc.Cred.DisplayLabel(), target.Channel.DisplayName(), target.UpstreamModel)
			}
			s.logger.Debug("Gateway", "路由选中账号 [%s] (%s, model=%s, stickyHit=%v, attempt=%d/%d)",
				acc.Cred.DisplayLabel(), target.Channel.DisplayName(), target.UpstreamModel,
				hasSticky && stickyID == acc.ID, attempt+1, maxAttempts)
		}
		prevAccountLabel = acc.Cred.DisplayLabel()

		// 发请求前若凭据临近到期（< 2 分钟），加锁防重自动续期
		cred := acc.Cred.ToOAuthCredential()
		if exp, okExp := cred.ExpiryTime(); okExp && time.Until(exp) <= 2*time.Minute && strings.TrimSpace(cred.RefreshToken) != "" {
			if renewed, rErr := s.scheduler.RefreshAccountTokenIfStale(ctx, acc.ID, cred.AccessKeyID); rErr == nil {
				cred = renewed
			}
		}

		client := s.httpFac.Client(0) // 流式长连接不设总超时
		staleAK := cred.AccessKeyID
		renewFn := func(rctx context.Context) (protocol.OAuthCredential, error) {
			return s.scheduler.RefreshAccountTokenIfStale(rctx, acc.ID, staleAK)
		}
		hasFallback := attempt+1 < maxAttempts && s.hasFallbackCandidate(targets, triedAccounts)
		chatOpts := protocol.ChatOptions{
			HasFallback:  hasFallback,
			Logger:       s.logger,
			AccountLabel: acc.Cred.DisplayLabel(),
		}

		var resp *http.Response
		var errCall error
		if target.Channel == protocol.ChannelOfficeAce {
			resp, errCall = protocol.NewOfficeAceClient(client, cred, chatOpts).Chat(ctx, target.UpstreamModel, chatBody, true, renewFn, chatOpts)
		} else {
			resp, errCall = protocol.NewCodeArtsClient(client, cred, acc.ProtoState, chatOpts).Chat(ctx, target.UpstreamModel, chatBody, renewFn, chatOpts)
		}

		if errCall == nil {
			s.pool.ReportSuccess(acc.ID)
			return resp, release, nil
		}

		// 调用失败立即释放并发槽位
		release()
		lastErr = errCall

		var uerr *protocol.UpstreamError
		if errors.As(errCall, &uerr) {
			s.pool.ReportError(acc.ID, uerr)
			if s.logger != nil {
				if uerr.HTTPStatus >= 500 || (uerr.Kind == protocol.ErrorKindSessionDead && uerr.SignInDead) {
					s.logger.Error("Gateway", "账号 [%s] (%s) 调用 %s 失败 [%s HTTP %d code=%s]: %s",
						acc.Cred.DisplayLabel(), target.Channel.DisplayName(), target.UpstreamModel, uerr.Kind, uerr.HTTPStatus, uerr.Code, uerr.Message)
				} else {
					s.logger.Warn("Gateway", "账号 [%s] (%s) 调用 %s 失败 [%s HTTP %d code=%s]: %s",
						acc.Cred.DisplayLabel(), target.Channel.DisplayName(), target.UpstreamModel, uerr.Kind, uerr.HTTPStatus, uerr.Code, uerr.Message)
				}
			}
			if !uerr.ShouldFailover() {
				return nil, nil, uerr
			}
			if attempt+1 < maxAttempts {
				if uerr.Kind == protocol.ErrorKindTransient {
					if !sleepWithContext(ctx, calcBackoff(attempt, retryCfg, uerr.RetryAfter)) {
						return nil, nil, ctx.Err()
					}
				}
				continue
			}
		} else if s.logger != nil {
			s.logger.Error("Gateway", "账号 [%s] (%s) 调用 %s 发生异常: %v",
				acc.Cred.DisplayLabel(), target.Channel.DisplayName(), target.UpstreamModel, errCall)
		}
		if s.logger != nil {
			s.logger.Error("Gateway", "模型 %s 重试次数耗尽，最终失败: %v", requestedModel, lastErr)
		}
		return nil, nil, lastErr
	}
	return nil, nil, lastErr
}

func (s *Server) resolveRouteTargets(requestedModel string) ([]accounts.RouteTarget, error) {
	targets, err := s.router.ResolveTargets(requestedModel)
	if err != nil {
		status := http.StatusBadRequest
		kind := protocol.ErrorKindClient
		if errors.Is(err, accounts.ErrNoActiveAccount) {
			status = http.StatusServiceUnavailable
			kind = protocol.ErrorKindTransient
		}
		return nil, &protocol.UpstreamError{HTTPStatus: status, Kind: kind, Message: err.Error()}
	}
	return targets, nil
}

func (s *Server) pickNextAccount(targets []accounts.RouteTarget, stickyKey string, exclude map[string]bool) (*accounts.Account, accounts.RouteTarget, func(), bool) {
	if stickyKey != "" && len(targets) > 1 {
		if stickyCh, ok := s.pool.StickyAccountChannel(stickyKey, exclude); ok {
			for _, target := range targets {
				if target.Channel == stickyCh {
					if acc, release, acquired := s.pool.AcquireSlot(target.Channel, stickyKey, exclude); acquired {
						return acc, target, release, true
					}
				}
			}
		}
	}
	for _, target := range targets {
		if acc, release, ok := s.pool.AcquireSlot(target.Channel, stickyKey, exclude); ok {
			return acc, target, release, true
		}
	}
	return nil, accounts.RouteTarget{}, nil, false
}

func scanSSEData(body io.Reader, onData func([]byte) bool) {
	reader := bufio.NewReaderSize(body, 64*1024)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if bytes.HasPrefix(trimmed, []byte("data:")) {
				payload := bytes.TrimSpace(trimmed[5:])
				if len(payload) > 0 {
					if !onData(payload) {
						return
					}
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func writeOpenAIError(w http.ResponseWriter, status int, errType, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"message": message,
			"type":    errType,
		},
	})
}

func writeOpenAIUpstreamError(w http.ResponseWriter, err error) {
	var uerr *protocol.UpstreamError
	if errors.As(err, &uerr) {
		status := uerr.HTTPStatus
		if status <= 0 {
			status = http.StatusBadGateway
		}
		writeOpenAIError(w, status, string(uerr.Kind), uerr.Message)
		return
	}
	writeOpenAIError(w, http.StatusBadGateway, "upstream_error", err.Error())
}
