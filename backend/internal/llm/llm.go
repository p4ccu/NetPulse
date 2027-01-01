// Package llm 提供 OpenAI 兼容 Chat Completions 的「AI 深度分析」能力。
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"netpulse/internal/config"
	"netpulse/internal/model"
)

// Analyze 将结构化诊断 JSON 发给 LLM，生成更细致的排查建议
func Analyze(ctx context.Context, cfg config.LLMConfig, rep *model.DiagnosticReport) (string, error) {
	if !cfg.Enabled {
		return "", fmt.Errorf("未启用 AI 分析（请在设置页开启并填写 Base URL / API Key / 模型）")
	}
	if strings.TrimSpace(cfg.BaseURL) == "" || strings.TrimSpace(cfg.Model) == "" {
		return "", fmt.Errorf("AI 分析配置不完整")
	}
	endpoint := strings.TrimRight(cfg.BaseURL, "/")
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		endpoint += "/chat/completions"
	}
	payload, err := json.Marshal(buildPromptReport(rep))
	if err != nil {
		return "", err
	}
	reqBody := map[string]any{
		"model": cfg.Model,
		"messages": []map[string]string{
			{"role": "system", "content": "你是一名资深网络运维工程师，精通 OpenClash/Mihomo、Linux 网络与家用软路由排障。" +
				"请基于给定的结构化诊断证据，用中文给出通俗、可执行的排查与修复建议。只引用已提供的证据，不要臆造数据；如证据不足请明确说明。" +
				"输出结构：1) 结论复核 2) 关键证据解读 3) 分步修复建议 4) 需要补充采集的信息。"},
			{"role": "user", "content": "以下是 NetPulse 自动诊断生成的结构化报告，请做深度解读：\n" + string(payload)},
		},
		"temperature": 0.2,
	}
	b, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(cfg.APIKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.APIKey))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("调用 LLM 失败: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("LLM 返回 HTTP %d: %s", resp.StatusCode, truncate(string(respBody), 300))
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", fmt.Errorf("解析 LLM 响应失败: %w", err)
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return "", fmt.Errorf("LLM 错误: %s", parsed.Error.Message)
	}
	if len(parsed.Choices) == 0 || strings.TrimSpace(parsed.Choices[0].Message.Content) == "" {
		return "", fmt.Errorf("LLM 未返回有效内容")
	}
	return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
}

func buildPromptReport(rep *model.DiagnosticReport) map[string]any {
	stages := make([]model.StageResult, 0, len(rep.Stages))
	for _, s := range rep.Stages {
		c := s
		if len(c.Raw) > 1500 {
			c.Raw = c.Raw[:1500] + "…（已截断）"
		}
		c.Data = prune(c.Data)
		stages = append(stages, c)
	}
	out := map[string]any{
		"targetName": rep.TargetName,
		"targetUrl":  rep.TargetURL,
		"domain":     rep.Domain,
		"targetIp":   rep.TargetIP,
		"trigger":    rep.Trigger,
		"mode":       rep.Mode,
		"conclusion": rep.Conclusion,
		"stages":     stages,
	}
	if rep.ProbeSummary != nil {
		out["probe"] = rep.ProbeSummary
	}
	return out
}

// prune 移除体积大的原始字段，避免超出上下文
func prune(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range t {
			switch k {
			case "rawLines", "timeline", "warnings", "warningsRelated":
				continue
			case "chains":
				out[k] = "[nft 链原文已省略]"
			default:
				out[k] = prune(val)
			}
		}
		return out
	case []any:
		if len(t) > 12 {
			t = t[:12]
		}
		out := make([]any, 0, len(t))
		for _, item := range t {
			out = append(out, prune(item))
		}
		return out
	default:
		return v
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
