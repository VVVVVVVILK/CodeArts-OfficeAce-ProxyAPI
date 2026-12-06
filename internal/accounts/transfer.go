package accounts

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"codearts2api/internal/protocol"
)

// ExportBundle 是导出的账号 JSON 备份包格式。
type ExportBundle struct {
	Format     string       `json:"format"`
	ExportedAt string       `json:"exported_at"`
	Count      int          `json:"count"`
	Accounts   []Credential `json:"accounts"`
}

// ImportConflictPolicy 表示遇到同渠道同身份账号时的冲突处理策略。
type ImportConflictPolicy string

const (
	ConflictSkip      ImportConflictPolicy = "skip"
	ConflictOverwrite ImportConflictPolicy = "overwrite"
)

// NormalizeImportConflict 校验并标准化冲突策略。
func NormalizeImportConflict(raw string) (ImportConflictPolicy, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "skip":
		return ConflictSkip, nil
	case "overwrite", "replace":
		return ConflictOverwrite, nil
	default:
		return "", fmt.Errorf("不支持的冲突策略: %s（仅支持 skip 或 overwrite）", raw)
	}
}

// ImportOptions 控制账号导入行为。
type ImportOptions struct {
	Channel    protocol.Channel
	OnConflict ImportConflictPolicy
}

// ImportItemResult 描述账号导入中单条记录的处理结果。
type ImportItemResult struct {
	Index   int    `json:"index"`
	Status  string `json:"status"` // added | updated | skipped | failed
	ID      string `json:"id,omitempty"`
	Label   string `json:"label,omitempty"`
	Channel string `json:"channel,omitempty"`
	Message string `json:"message,omitempty"`
}

// ImportSummary 汇总账号导入结果。
type ImportSummary struct {
	Total       int                `json:"total"`
	Added       int                `json:"added"`
	Updated     int                `json:"updated"`
	Skipped     int                `json:"skipped"`
	Failed      int                `json:"failed"`
	ImportedIDs []string           `json:"imported_ids"`
	Results     []ImportItemResult `json:"results"`
}

// ExportAccounts 导出全部或指定 ID 列表的账号凭证。
func (p *Pool) ExportAccounts(ids []string) (*ExportBundle, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var selected []*Account
	if len(ids) == 0 {
		for _, id := range p.order {
			if acc, ok := p.items[id]; ok {
				selected = append(selected, acc)
			}
		}
	} else {
		seen := make(map[string]bool)
		for _, rawID := range ids {
			id := strings.TrimSpace(rawID)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			if acc, ok := p.items[id]; ok {
				selected = append(selected, acc)
			}
		}
	}
	if len(selected) == 0 {
		return nil, errors.New("没有可导出的账号")
	}

	creds := make([]Credential, 0, len(selected))
	for _, acc := range selected {
		creds = append(creds, acc.Cred)
	}
	return &ExportBundle{
		Format:     "codearts2api-accounts-v1",
		ExportedAt: time.Now().Format("2006-01-02 15:04:05"),
		Count:      len(creds),
		Accounts:   creds,
	}, nil
}

// ImportAccounts 导入账号（支持导出备份包 JSON、JSON 数组、单条 JSON 或 NDJSON）。
func (p *Pool) ImportAccounts(raw []byte, opts ImportOptions) (*ImportSummary, error) {
	items, err := splitImportPayload(raw)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, errors.New("未解析到任何有效账号记录")
	}

	summary := &ImportSummary{
		Total:       len(items),
		ImportedIDs: make([]string, 0, len(items)),
		Results:     make([]ImportItemResult, 0, len(items)),
	}

	existingIdentities := make(map[string]string) // channel|stableID -> accountID
	p.mu.RLock()
	for id, acc := range p.items {
		existingIdentities[string(acc.Cred.Channel)+"|"+acc.Cred.StableIdentity()] = id
	}
	p.mu.RUnlock()

	for i, itemBytes := range items {
		cred, err := ParseCredentialJSON(itemBytes, opts.Channel)
		if err != nil {
			summary.Failed++
			summary.Results = append(summary.Results, ImportItemResult{
				Index:   i + 1,
				Status:  "failed",
				Message: err.Error(),
			})
			continue
		}
		if opts.Channel != "" {
			cred.Channel = protocol.ParseChannel(string(opts.Channel))
		}

		key := string(cred.Channel) + "|" + cred.StableIdentity()
		existingID, existed := existingIdentities[key]
		if existed && opts.OnConflict == ConflictSkip {
			summary.Skipped++
			summary.Results = append(summary.Results, ImportItemResult{
				Index:   i + 1,
				Status:  "skipped",
				ID:      existingID,
				Label:   cred.DisplayLabel(),
				Channel: string(cred.Channel),
				Message: "同身份账号已存在，已跳过",
			})
			continue
		}

		view, err := p.SaveCredential(cred)
		if err != nil {
			summary.Failed++
			summary.Results = append(summary.Results, ImportItemResult{
				Index:   i + 1,
				Status:  "failed",
				Label:   cred.DisplayLabel(),
				Channel: string(cred.Channel),
				Message: "保存失败: " + err.Error(),
			})
			continue
		}
		existingIdentities[key] = view.ID
		summary.ImportedIDs = append(summary.ImportedIDs, view.ID)
		if existed {
			summary.Updated++
			summary.Results = append(summary.Results, ImportItemResult{
				Index:   i + 1,
				Status:  "updated",
				ID:      view.ID,
				Label:   view.Label,
				Channel: string(view.Channel),
				Message: "已覆盖更新",
			})
		} else {
			summary.Added++
			summary.Results = append(summary.Results, ImportItemResult{
				Index:   i + 1,
				Status:  "added",
				ID:      view.ID,
				Label:   view.Label,
				Channel: string(view.Channel),
				Message: "已新增入池",
			})
		}
	}
	return summary, nil
}

func splitImportPayload(raw []byte) ([][]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("导入内容为空")
	}

	// 1. JSON 数组
	if trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, fmt.Errorf("JSON 数组格式错误: %w", err)
		}
		out := make([][]byte, 0, len(arr))
		for _, item := range arr {
			if len(bytes.TrimSpace(item)) > 0 {
				out = append(out, item)
			}
		}
		return out, nil
	}

	// 2. 单个 JSON 对象（可能是 ExportBundle `{accounts:[...]}` 或单条凭证）
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err == nil {
		if rawAccs, ok := obj["accounts"]; ok {
			var arr []json.RawMessage
			if err := json.Unmarshal(rawAccs, &arr); err == nil {
				out := make([][]byte, 0, len(arr))
				for _, item := range arr {
					if len(bytes.TrimSpace(item)) > 0 {
						out = append(out, item)
					}
				}
				return out, nil
			}
		}
		return [][]byte{trimmed}, nil
	}

	// 3. NDJSON（逐行 JSON）
	var out [][]byte
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || bytes.HasPrefix(line, []byte("#")) || bytes.HasPrefix(line, []byte("//")) {
			continue
		}
		cp := make([]byte, len(line))
		copy(cp, line)
		out = append(out, cp)
	}
	if len(out) == 0 {
		return nil, errors.New("无法解析 JSON 或 NDJSON 内容")
	}
	return out, nil
}
