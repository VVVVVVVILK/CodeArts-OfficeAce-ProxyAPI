package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const nonStreamHeartbeatInterval = 15 * time.Second

type jsonHeartbeat struct {
	w       http.ResponseWriter
	flusher http.Flusher
	mu      sync.Mutex
	done    chan struct{}
	once    sync.Once
}

func startJSONHeartbeat(w http.ResponseWriter) *jsonHeartbeat {
	hb := &jsonHeartbeat{w: w, done: make(chan struct{})}
	hb.flusher, _ = w.(http.Flusher)
	if hb.flusher == nil {
		return hb
	}
	go func() {
		ticker := time.NewTicker(nonStreamHeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-hb.done:
				return
			case <-ticker.C:
				hb.mu.Lock()
				_, err := hb.w.Write([]byte(" "))
				if err == nil {
					hb.flusher.Flush()
				}
				hb.mu.Unlock()
				if err != nil {
					return
				}
			}
		}
	}()
	return hb
}

func (hb *jsonHeartbeat) Stop() {
	hb.once.Do(func() { close(hb.done) })
}

func (hb *jsonHeartbeat) Write(p []byte) (int, error) {
	hb.mu.Lock()
	defer hb.mu.Unlock()
	return hb.w.Write(p)
}

type sseChunk struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Created int64  `json:"created"`
	Choices []struct {
		Index        int    `json:"index"`
		FinishReason string `json:"finish_reason"`
		Delta        struct {
			Role             string `json:"role"`
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content"`
			Reasoning        string `json:"reasoning"`
			ToolCalls        []struct {
				Index    int    `json:"index"`
				ID       string `json:"id"`
				Type     string `json:"type"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
	} `json:"choices"`
	Usage map[string]any `json:"usage"`
}

// aggregateChatCompletionStream 将上游 SSE 流折叠为标准 OpenAI chat.completion JSON（支持 reasoning_content 与 tool_calls）。
func aggregateChatCompletionStream(body io.Reader, requestedModel string) ([]byte, int, error) {
	var (
		chunks     int
		id         string
		model      string
		created    int64
		contents   = map[int]*bytes.Buffer{}
		reasonings = map[int]*bytes.Buffer{}
		reasons    = map[int]string{}
		tools      = map[int][]map[string]any{}
		openByIdx  = map[int]map[int]map[string]any{}
		usage      map[string]any
	)
	scanSSEData(body, func(data []byte) bool {
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[DONE]")) {
			return true
		}
		var chunk sseChunk
		if err := json.Unmarshal(trimmed, &chunk); err != nil {
			return true
		}
		chunks++
		if id == "" {
			id = chunk.ID
		}
		if model == "" {
			model = chunk.Model
		}
		if created == 0 {
			created = chunk.Created
		}
		for _, ch := range chunk.Choices {
			if _, ok := contents[ch.Index]; !ok {
				contents[ch.Index] = &bytes.Buffer{}
				reasonings[ch.Index] = &bytes.Buffer{}
				openByIdx[ch.Index] = map[int]map[string]any{}
			}
			contents[ch.Index].WriteString(ch.Delta.Content)
			if ch.Delta.ReasoningContent != "" {
				reasonings[ch.Index].WriteString(ch.Delta.ReasoningContent)
			} else if ch.Delta.Reasoning != "" {
				reasonings[ch.Index].WriteString(ch.Delta.Reasoning)
			}
			if ch.FinishReason != "" {
				reasons[ch.Index] = ch.FinishReason
			}
			for _, tc := range ch.Delta.ToolCalls {
				slot := openByIdx[ch.Index][tc.Index]
				if slot == nil || (tc.ID != "" && slot["id"] != nil && slot["id"] != tc.ID) {
					slot = map[string]any{
						"id":       tc.ID,
						"type":     "function",
						"function": map[string]any{"name": "", "arguments": ""},
					}
					tools[ch.Index] = append(tools[ch.Index], slot)
					openByIdx[ch.Index][tc.Index] = slot
				}
				if tc.ID != "" {
					slot["id"] = tc.ID
				}
				if tc.Type != "" {
					slot["type"] = tc.Type
				}
				fn := slot["function"].(map[string]any)
				if tc.Function.Name != "" {
					fn["name"] = fn["name"].(string) + tc.Function.Name
				}
				if tc.Function.Arguments != "" {
					fn["arguments"] = fn["arguments"].(string) + tc.Function.Arguments
				}
			}
		}
		if chunk.Usage != nil {
			usage = chunk.Usage
		}
		return true
	})

	if chunks == 0 {
		return nil, 0, fmt.Errorf("上游流式响应为空，未收到任何有效数据帧")
	}
	if id == "" {
		id = "chatcmpl-folded"
	}
	if model == "" {
		model = requestedModel
	}
	if created == 0 {
		created = time.Now().Unix()
	}

	maxIdx := -1
	for idx := range contents {
		if idx > maxIdx {
			maxIdx = idx
		}
	}
	choices := make([]map[string]any, 0, maxIdx+1)
	for idx := 0; idx <= maxIdx; idx++ {
		content := ""
		if buf, ok := contents[idx]; ok {
			content = buf.String()
		}
		msg := map[string]any{"role": "assistant", "content": content}
		if rbuf, ok := reasonings[idx]; ok && rbuf.Len() > 0 {
			msg["reasoning_content"] = rbuf.String()
		}
		if tc, ok := tools[idx]; ok && len(tc) > 0 {
			msg["tool_calls"] = tc
		}
		reason := reasons[idx]
		if reason == "" {
			if len(tools[idx]) > 0 {
				reason = "tool_calls"
			} else {
				reason = "stop"
			}
		}
		choices = append(choices, map[string]any{
			"index":         idx,
			"message":       msg,
			"finish_reason": reason,
		})
	}
	out := map[string]any{
		"id":      id,
		"object":  "chat.completion",
		"created": created,
		"model":   model,
		"choices": choices,
	}
	if usage != nil {
		out["usage"] = usage
	}
	encoded, err := json.Marshal(out)
	return encoded, chunks, err
}
