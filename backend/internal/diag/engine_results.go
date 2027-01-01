package diag

import (
	"fmt"
	"strings"
	"time"

	"netpulse/internal/model"
)

func dnsStageResult(d *DNSStageData, dur time.Duration) model.StageResult {
	status := "ok"
	if d.AnyTimeout || !d.SystemOK || d.SystemSlow || d.FakeIPNotEffective || d.HasULA {
		status = "warning"
	}
	if !d.SystemOK && !d.PublicOK {
		status = "failed"
	}
	return model.StageResult{
		Index: 1, Name: "DNS 交叉比对", Status: status, Summary: d.Summary,
		DurationMS: dur.Milliseconds(), Data: d,
	}
}

func pingStageResult(p *PingStageData, dur time.Duration) model.StageResult {
	status := "ok"
	if !p.LANOK {
		status = "failed"
	} else if len(p.Results) == 0 {
		status = "skipped"
	}
	return model.StageResult{
		Index: 2, Name: "局域网链路基线（Ping 主/旁路由）", Status: status, Summary: p.Summary,
		DurationMS: dur.Milliseconds(), Data: p,
	}
}

func clashStageResult(c *ClashStageData, dur time.Duration) model.StageResult {
	status := "ok"
	switch {
	case !c.Enabled:
		status = "skipped"
	case c.Error != "":
		status = "failed"
	// 仅真实业务问题触发 warning：高并发高端口超阈值 / 直连组误选 / 业务超时（已剔除 BT Tracker 与 refused 噪音）
	case c.HighPortSuspicious || len(c.MisconfiguredGroups) > 0 || c.BusinessTimeoutCount >= 3:
		status = "warning"
	}
	var raw strings.Builder
	if len(c.BusinessTimeoutSamples) > 0 {
		raw.WriteString("## 业务超时样本（去重后前 10 条）\n")
		for _, s := range c.BusinessTimeoutSamples {
			if s.Count > 1 {
				raw.WriteString(fmt.Sprintf("(×%d) ", s.Count))
			}
			raw.WriteString(s.Payload + "\n")
		}
	}
	if len(c.NoiseSamples) > 0 {
		raw.WriteString("## BT Tracker / connection refused 噪音摘要（前 5 条，含重复次数）\n")
		for _, s := range c.NoiseSamples {
			label := s.Kind
			if s.IsBTTracker {
				label = "bt-tracker " + label
			}
			target := orNone(s.Host)
			if s.Port > 0 {
				target = fmt.Sprintf("%s:%d", target, s.Port)
			}
			raw.WriteString(fmt.Sprintf("×%d [%s] %s | %s\n", s.Count, label, target, truncateMsg(s.Payload, 160)))
		}
	}
	if len(c.WarningsRelated) > 0 {
		raw.WriteString("## 与当前目标相关的 warning（最多 20 条）\n")
		for _, w := range c.WarningsRelated {
			raw.WriteString(fmt.Sprintf("[%s] %s\n", w.Type, w.Payload))
		}
	}
	return model.StageResult{
		Index: 3, Name: "OpenClash 状态与并发风暴快照", Status: status, Summary: c.Summary,
		DurationMS: dur.Milliseconds(), Data: c, Raw: strings.TrimSpace(raw.String()), Error: c.Error,
	}
}

func tcpdumpStageResult(t *TcpdumpAnalysis, dur time.Duration) model.StageResult {
	status := "ok"
	switch {
	case t == nil:
		return model.StageResult{Index: 4, Name: "短时定向抓包（tcpdump）", Status: "skipped", Summary: "未执行抓包"}
	case !t.Available && t.PermissionDenied:
		status = "skipped"
	case !t.Available:
		status = "skipped"
	case t.SynCount > 1 && !t.SynAckSeen:
		status = "warning"
	case t.SynAckSeen && t.HandshakeComplete && t.ClientHelloSeen && t.ServerDataPackets == 0:
		status = "warning"
	case t.RstSeen && !t.RstAfterResponse:
		// 仅握手阶段或响应未完成前出现的 RST 才告警；探测成功后正常拆链的 RST 不告警
		status = "warning"
	case t.PacketCount == 0:
		status = "warning"
	}
	rawLines := t.RawLines
	if len(rawLines) > 80 {
		rawLines = rawLines[len(rawLines)-80:]
	}
	return model.StageResult{
		Index: 4, Name: "短时定向抓包（tcpdump）", Status: status, Summary: t.Pattern,
		DurationMS: dur.Milliseconds(), Data: t, Raw: strings.Join(rawLines, "\n"),
	}
}

func sshStageResult(s *SSHCheckResult, dur time.Duration) model.StageResult {
	status := "ok"
	switch {
	case s == nil || !s.Enabled:
		status = "skipped"
	case !s.OK || s.Error != "":
		status = "failed"
	case s.RulesMissing || s.ConntrackUsagePct >= 85:
		status = "warning"
	}
	summary := ""
	switch {
	case s == nil:
		summary = "SSH 探针未启用"
	case !s.Enabled:
		summary = "SSH 探针未启用"
	case !s.OK:
		summary = "SSH 检查失败：" + orNone(s.Error)
	default:
		summary = fmt.Sprintf("conntrack %d/%d（%.1f%%）；%s", s.ConntrackCount, s.ConntrackMax, s.ConntrackUsagePct,
			keywordsSummary(s))
	}
	var raw strings.Builder
	for name, content := range s.Chains {
		raw.WriteString("### nft chain inet fw4 " + name + "\n")
		raw.WriteString(content)
		raw.WriteString("\n")
	}
	return model.StageResult{
		Index: 5, Name: "软路由 SSH 状态检查", Status: status, Summary: summary,
		DurationMS: dur.Milliseconds(), Data: s, Raw: strings.TrimSpace(raw.String()), Error: s.Error,
	}
}

func keywordsSummary(s *SSHCheckResult) string {
	if len(s.ExpectKeywords) == 0 {
		return "未配置预期关键字"
	}
	if len(s.MissingKeywords) == 0 {
		return fmt.Sprintf("绕过规则关键字均已命中(%s)", strings.Join(s.FoundKeywords, ", "))
	}
	return fmt.Sprintf("缺少关键字规则(%s)", strings.Join(s.MissingKeywords, ", "))
}
