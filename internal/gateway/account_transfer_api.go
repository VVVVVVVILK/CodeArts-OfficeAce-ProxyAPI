package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"codearts2api/internal/accounts"
	"codearts2api/internal/protocol"
)

const (
	importBalanceRefreshLimit       = 50
	importBalanceRefreshConcurrency = 3
)

func (s *Server) handleAdminExportAccounts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求参数解析失败: " + err.Error()})
			return
		}
	}
	bundle, err := s.pool.ExportAccounts(body.IDs)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if s.logger != nil {
		s.logger.Info("Admin", "已导出 %d 个账号凭证备份包", bundle.Count)
	}
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "序列化导出内容失败: " + err.Error()})
		return
	}
	fileName := fmt.Sprintf("codeace-accounts-%s.json", time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(data, '\n'))
}

func (s *Server) handleAdminImportAccounts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Raw        string `json:"raw"`
		Channel    string `json:"channel"`
		OnConflict string `json:"on_conflict"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求参数解析失败: " + err.Error()})
		return
	}
	if strings.TrimSpace(body.Raw) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请粘贴或上传批量凭证内容"})
		return
	}
	conflict, err := accounts.NormalizeImportConflict(body.OnConflict)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	opts := accounts.ImportOptions{OnConflict: conflict}
	if v := strings.TrimSpace(body.Channel); v != "" {
		opts.Channel = protocol.ParseChannel(v)
	}

	summary, err := s.pool.ImportAccounts([]byte(body.Raw), opts)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "解析导入内容失败: " + err.Error()})
		return
	}
	if s.logger != nil {
		s.logger.Info("Admin", "导入账号完成：新增 %d / 覆盖 %d / 跳过 %d / 失败 %d",
			summary.Added, summary.Updated, summary.Skipped, summary.Failed)
	}
	if len(summary.ImportedIDs) > 0 {
		s.refreshImportedAccountsAsync(summary.ImportedIDs)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message": fmt.Sprintf("导入完成：新增 %d、覆盖 %d、跳过 %d、失败 %d",
			summary.Added, summary.Updated, summary.Skipped, summary.Failed),
		"summary": summary,
	})
}

func (s *Server) refreshImportedAccountsAsync(ids []string) {
	if s.scheduler == nil {
		return
	}
	if len(ids) > importBalanceRefreshLimit {
		ids = ids[:importBalanceRefreshLimit]
	}
	go func(ids []string) {
		sem := make(chan struct{}, importBalanceRefreshConcurrency)
		var wg sync.WaitGroup
		for _, id := range ids {
			wg.Add(1)
			sem <- struct{}{}
			go func(id string) {
				defer wg.Done()
				defer func() { <-sem }()
				ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
				defer cancel()
				_, _ = s.scheduler.RefreshAccountBalanceWithTrigger(ctx, id, "import")
			}(id)
		}
		wg.Wait()
		if s.router != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = s.router.RefreshAllModels(ctx)
		}
	}(ids)
}
