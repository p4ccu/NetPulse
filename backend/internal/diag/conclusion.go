package diag

import (
	"fmt"
	"math"
	"strings"

	"netpulse/internal/model"
)

type verdict struct {
	model     string
	title     string
	rootCause string
	severity  string
	score     float64
	evidence  []string
	recs      []string
}

func makeVerdict(m, title, rootCause, severity string, v modelVerdict) verdict {
	return verdict{model: m, title: title, rootCause: rootCause, severity: severity, score: v.score, evidence: v.evidence, recs: v.recs}
}

// Judge 确定性规则引擎：根据 1~5 阶段证据输出根因分类、置信度、核心证据链与修复建议
func Judge(ev *Evidence) model.Conclusion {
	vetoReason := btCongestionVetoReason(ev)
	verdicts := []verdict{
		makeVerdict("LAN_UPSTREAM", "上游宽带或局域网物理层异常", "局域网链路丢包或上游宽带整体质量下降，与代理/分流无关", "critical", judgeLAN(ev)),
		makeVerdict("DNS_HIJACK", "DNS 劫持 / IPv6 ULA 抢占 / Fake-IP 未生效", "DNS 解析链路异常（系统 DNS 超时 / IPv6 ULA 抢占 / Fake-IP 未生效）", "warning", judgeDNS(ev)),
		makeVerdict("BT_CONGESTION", "BT/P2P 并发拥塞或主路由限流", "局域网内 BT/P2P 高端口并发连接打满连接跟踪/NAT 会话，导致 Mihomo 拨号超时或丢包", "warning", judgeBT(ev)),
		makeVerdict("BYPASS_RULE_MISSING", "OpenClash 自定义绕过规则丢失", "fw4 防火墙重载后自定义绕过规则（如 Bypass BT）缺失，BT 高端口流量回流进 OpenClash", "warning", judgeBypass(ev)),
		makeVerdict("ASYM_ROUTING", "单臂旁路由非对称路由丢包", "旁路由单臂部署下出现非对称路由：TCP 握手完成但 ClientHello 后回包丢失或被重置", "critical", judgeAsym(ev)),
		makeVerdict("PROXY_OR_RULE", "代理节点或分流规则故障", "海外站点命中的代理节点不可用或分流规则选择错误（如直连策略组被误选为代理）", "warning", judgeProxy(ev)),
		makeVerdict("BT_TRACKER_NOISE", "仅检测到 BT Tracker 噪音（非本地拥塞）", "OpenClash 日志中的超时/拒绝集中在失效的 BT Tracker 等外部对端，本地链路与连接跟踪均正常，属于外部噪音", "info", judgeBTTrackerNoise(ev, vetoReason)),
	}

	// 交叉否决：Stage5 conntrack < 60% + Stage2 局域网 0% 丢包 + 重试探测成功 → 排除 BT 拥塞 / conntrack 打满结论
	if vetoReason != "" {
		for i := range verdicts {
			if verdicts[i].model == "BT_CONGESTION" {
				verdicts[i].score = 0
			}
		}
	}

	// SSH 已确认绕过规则丢失时，提升该模型权重并保证其优先于并发的 BT 拥塞模型（前者为根因）
	if ev.SSH != nil && ev.SSH.OK && ev.SSH.RulesMissing {
		bypassIdx, btIdx := -1, -1
		for i := range verdicts {
			switch verdicts[i].model {
			case "BYPASS_RULE_MISSING":
				bypassIdx = i
			case "BT_CONGESTION":
				btIdx = i
			}
		}
		if bypassIdx >= 0 {
			verdicts[bypassIdx].score += 50
			if btIdx >= 0 && verdicts[btIdx].score > 0 && verdicts[bypassIdx].score <= verdicts[btIdx].score {
				verdicts[bypassIdx].score = verdicts[btIdx].score + 20
			}
		}
	}

	best := verdict{model: "UNKNOWN", title: "未匹配到明确的故障模型", rootCause: "证据不足或故障未复现，建议结合报告明细人工判断", severity: "info"}
	for _, v := range verdicts {
		if v.score > best.score {
			best = v
		}
	}
	confidence := 0.3
	if best.score >= 20 {
		confidence = math.Min(0.95, 0.4+best.score/180.0)
		confidence = math.Round(confidence*100) / 100
	} else {
		best = verdict{
			model:     "UNKNOWN",
			title:     "未匹配到明确的故障模型",
			rootCause: "证据不足或故障未复现，建议结合报告明细人工判断",
			severity:  "info",
			evidence:  genericEvidence(ev),
			recs:      genericRecommendations(),
		}
	}

	if len(best.evidence) == 0 {
		best.evidence = genericEvidence(ev)
	}
	if len(best.recs) == 0 {
		best.recs = genericRecommendations()
	}
	return model.Conclusion{
		FaultModel:      best.model,
		Title:           best.title,
		RootCause:       best.rootCause,
		Severity:        best.severity,
		Confidence:      confidence,
		Summary:         buildSummary(best, confidence),
		Evidence:        best.evidence,
		Recommendations: best.recs,
	}
}

func buildSummary(v verdict, confidence float64) string {
	head := fmt.Sprintf("根因判定：%s（置信度 %.0f%%）", v.rootCause, confidence*100)
	if len(v.evidence) == 0 {
		return head
	}
	n := len(v.evidence)
	if n > 3 {
		n = 3
	}
	return head + "。核心证据：" + strings.Join(v.evidence[:n], "；")
}

func genericEvidence(ev *Evidence) []string {
	out := []string{}
	if p := ev.Probe; p != nil {
		out = append(out, fmt.Sprintf("拨测结果：成功=%v，总耗时 %.0fms，错误类型=%s", p.Success, p.TotalMS, orNone(p.ErrorType)))
	}
	if ev.DNS != nil {
		out = append(out, "DNS："+ev.DNS.Summary)
	}
	if ev.Ping != nil {
		out = append(out, "局域网："+ev.Ping.Summary)
	}
	if ev.Clash != nil {
		out = append(out, "OpenClash："+ev.Clash.Summary)
	}
	if ev.Tcpdump != nil {
		out = append(out, "tcpdump："+ev.Tcpdump.Pattern)
	}
	if ev.SSH != nil && ev.SSH.Enabled {
		if ev.SSH.OK {
			out = append(out, fmt.Sprintf("SSH：conntrack 使用率 %.1f%%，缺失关键字 %s", ev.SSH.ConntrackUsagePct, orNone(strings.Join(ev.SSH.MissingKeywords, ", "))))
		} else {
			out = append(out, "SSH："+ev.SSH.Error)
		}
	}
	if len(out) == 0 {
		out = append(out, "各阶段未采集到有效证据")
	}
	return out
}

func genericRecommendations() []string {
	return []string{
		"在 Web 概览页观察该目标的近 20 次状态色块，确认故障是偶发还是持续",
		"检查 OpenClash 的当前节点延迟与策略组选择，必要时切换节点后复测",
		"若反复出现，请同时开启设置页的软路由 SSH 探针以获取防火墙与连接跟踪证据",
	}
}
