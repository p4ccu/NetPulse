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

// systemPrompt 明确写入运行环境事实，避免大模型误判 Fake-IP 混合模式下的证据
const systemPrompt = `你是一名资深网络运维工程师，精通 OpenClash/Mihomo、Linux 网络与家用软路由排障。
请基于给定的结构化诊断证据，用中文给出通俗、可执行的排查与修复建议。只引用已提供的证据，不要臆造数据；如证据不足请明确说明。
必须遵守以下环境事实，避免误判：
1. 本环境为 OpenClash Fake-IP 混合模式（fake-ip-mix）：UDP 流量走 utun 进入 Mihomo，TCP 流量经 nftables redirect 到 :7892。Bypass BT TCP 规则带有「ip daddr != 198.18.0.0/15」条件，因此走域名的 Tracker 会因 Fake-IP 解析为 198.18.x.x 而正常进入 Mihomo，这是预期行为，不代表绕过规则失效。
2. Fake-IP 模式下 tcp_ms 是局域网到旁路由本地端口的握手耗时，tls_ms 包含了「旁路由拨号海外节点 + 目标站建连 + TLS 握手」全过程；对海外代理目标，tls_ms < 1500ms 且 HTTP 200 属于正常冷启动，不能判为异常拥塞。
3. Stage 3 的 topTalkers.upload/download 是 /connections 中该 IP 全部连接的累计字节（长连接历史累计，可能是数百 MB），不能当作当前瞬时上行/下行压力；实时压力以 uploadRateBps/downloadRateBps（整体）与 topTalkers[].upRateBps/downRateBps（Top IP，字节/秒）为准。
4. Stage 3 日志已分类去重：businessTimeoutSamples 是去重后的业务超时样本（属于有效业务证据）；noiseSamples 是 BT Tracker / connection refused 等噪音摘要（含重复次数），后者属于外部对端不可达的噪音，不代表本地拥塞或连接跟踪打满，禁止据此判定 BT/P2P 拥塞。
5. 若结论模型为 BT_TRACKER_NOISE，只需建议清理失效 Tracker，不要建议调整 conntrack 或防火墙。
输出结构：1) 结论复核 2) 关键证据解读 3) 分步修复建议 4) 需要补充采集的信息。`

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
			{"role": "system", "content": systemPrompt},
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
		"targetName":    rep.TargetName,
		"targetUrl":     rep.TargetURL,
		"domain":        rep.Domain,
		"targetIp":      rep.TargetIP,
		"trigger":       rep.Trigger,
		"mode":          rep.Mode,
		"conclusion":    rep.Conclusion,
		"stages":        stages,
		"analysisHints": buildAnalysisHints(rep),
	}
	if rep.ProbeSummary != nil {
		out["probe"] = rep.ProbeSummary
	}
	return out
}

// buildAnalysisHints 将运行环境事实与分类统计结论注入结构化 JSON，防止 LLM 误判
func buildAnalysisHints(rep *model.DiagnosticReport) []string {
	hints := []string{
		"环境：OpenClash Fake-IP 混合模式（fake-ip-mix），UDP 走 utun、TCP 走 redirect :7892；Bypass BT TCP 规则含 ip daddr != 198.18.0.0/15，域名型 Tracker 经 Fake-IP 进入 Mihomo 属正常，不是绕过规则失效。",
		"Stage3 的 topTalkers.upload/download 为连接累计字节；当前压力请看 uploadRateBps/downloadRateBps 与 topTalkers[].upRateBps/downRateBps（字节/秒）。",
		"Fake-IP 下 tls_ms 包含旁路由拨号海外节点+建连+TLS 握手；海外目标 tls_ms < 1500ms 且 200 OK 属正常冷启动。",
		"Stage3 日志已分类去重：businessTimeoutSamples 为有效业务证据；noiseSamples 为 BT Tracker / connection refused 噪音摘要（含重复次数），不得作为本地拥塞/连接跟踪打满的依据。",
		"BT Tracker 超时常见目标端口：1337/6969/2710/2095/6881-6889，或域名含 tracker/torrent/announce。",
	}
	if s1 := stageDataMap(rep, 1); s1 != nil {
		if v, ok := s1["fakeIpActive"].(bool); ok && v {
			hints = append(hints, "Stage1 检测到 Fake-IP 已生效（系统 DNS 返回 198.18.0.0/15）：TCP 目标 IP 为 Fake-IP，tcp_ms 仅是局域网到旁路由本地端口耗时。")
		}
		if v, ok := s1["publicOk"].(bool); ok && !v {
			hints = append(hints, "Stage1 公共 DoH 直连基准解析异常（可能 443 出口受限），DNS 对照结论请谨慎下结论。")
		}
	}
	if s3 := stageDataMap(rep, 3); s3 != nil {
		hints = append(hints, fmt.Sprintf(
			"Stage3 日志分类：业务超时 %d 条、BT Tracker 超时 %d 条、connection refused %d 条；Top10 单 IP 高端口最高 %d（%s）。",
			intOf(s3["businessTimeoutCount"]), intOf(s3["btTrackerTimeoutCount"]), intOf(s3["connectionRefusedCount"]),
			intOf(s3["topHighPortCount"]), strOf(s3["topHighPortIp"])))
	}
	if s5 := stageDataMap(rep, 5); s5 != nil {
		if pct, ok := floatOf(s5["conntrackUsagePct"]); ok && pct > 0 {
			hints = append(hints, fmt.Sprintf("Stage5 conntrack 使用率 %.1f%%。", pct))
		}
	}
	return hints
}

// stageDataMap 将某阶段 Data 统一转换为 map（运行期指针 / DB 反序列化的 map 均可）
func stageDataMap(rep *model.DiagnosticReport, index int) map[string]any {
	for _, s := range rep.Stages {
		if s.Index != index || s.Data == nil {
			continue
		}
		if m, ok := s.Data.(map[string]any); ok {
			return m
		}
		b, err := json.Marshal(s.Data)
		if err != nil {
			return nil
		}
		var m map[string]any
		if json.Unmarshal(b, &m) != nil {
			return nil
		}
		return m
	}
	return nil
}

func intOf(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	default:
		return 0
	}
}

func floatOf(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	default:
		return 0, false
	}
}

func strOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// prune 移除体积大的原始字段，避免超出上下文；同时保留 AI 诊断所需的关键上下文：
//   - matchedConnections[].chains（出口节点与策略组链）与 rule 必须保留；
//   - tcpdump.timeline 保留关键时序（握手/ClientHello/服务端首末回包/RST/FIN）。
func prune(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range t {
			switch k {
			case "rawLines", "warnings", "warningsRelated":
				continue
			case "chains":
				// matchedConnections[].chains 是出口节点链（[]any），必须保留；
				// SSH 阶段的 chains 是 nft 链原文（map/string），省略以控制体积
				if _, isList := val.([]any); isList {
					out[k] = prune(val)
				} else {
					out[k] = "[nft 链原文已省略]"
				}
			case "timeline":
				out[k] = trimTimeline(val)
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

// trimTimeline 精简 tcpdump 时序：过长时保留开头握手阶段与结尾 RST/FIN 关键事件
func trimTimeline(v any) any {
	list, ok := v.([]any)
	if !ok {
		return v
	}
	if len(list) <= 24 {
		return list
	}
	out := make([]any, 0, 26)
	out = append(out, list[:14]...)
	out = append(out, "…（中间事件省略）")
	out = append(out, list[len(list)-10:]...)
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
