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
	// HEALTHY 健康终态：拨测成功且未超阈值，且除 BT Tracker 噪音外无任何达阈值的故障模型
	if healthy := healthyConclusion(ev, verdicts); healthy != nil {
		return *healthy
	}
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
			recs:      genericRecommendations(ev),
		}
	}

	if len(best.evidence) == 0 {
		best.evidence = genericEvidence(ev)
	}
	if len(best.recs) == 0 {
		best.recs = genericRecommendations(ev)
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

// sshProbeEnabled 判断 SSH 探针是否已启用/已有输出（动态建议时避免已开启仍提示开启）
func sshProbeEnabled(ev *Evidence) bool {
	return ev != nil && ev.SSH != nil && (ev.SSH.Enabled || ev.SSH.OK)
}

// healthyConclusion 拨测成功、未超区域阈值、且除 BT Tracker 噪音外无达阈值故障模型时，
// 输出 HEALTHY（链路健康，置信度 95%）终态，替代原先的 UNKNOWN。
func healthyConclusion(ev *Evidence, verdicts []verdict) *model.Conclusion {
	p := ev.Probe
	if p == nil || !p.Success || p.HTTPStatus <= 0 {
		return nil
	}
	warn := float64(ev.WarnMS)
	if warn <= 0 {
		if ev.Region == model.RegionOverseas {
			warn = 3000
		} else {
			warn = 1000
		}
	}
	if p.TotalMS > warn {
		return nil
	}
	for _, v := range verdicts {
		if v.model == "BT_TRACKER_NOISE" {
			continue
		}
		if v.score >= 20 {
			return nil
		}
	}
	evidence := []string{
		fmt.Sprintf("拨测成功（HTTP %d），总耗时 %.0fms 未超过阈值 %.0fms", p.HTTPStatus, p.TotalMS, warn),
	}
	if p.IsFakeIP {
		evidence = append(evidence, fmt.Sprintf("Fake-IP 生效（%s），DNS %.0fms / TCP %.0fms / TLS %.0fms / TTFB %.0fms 均在正常范围",
			orNone(p.RemoteIP), p.DNSMS, p.TCPMS, p.TLSMS, p.TTFBMS))
	} else if p.RemoteIP != "" {
		evidence = append(evidence, fmt.Sprintf("目标 IP %s，DNS %.0fms / TCP %.0fms / TLS %.0fms", p.RemoteIP, p.DNSMS, p.TCPMS, p.TLSMS))
	}
	if ev.DNS != nil && ev.DNS.Summary != "" {
		evidence = append(evidence, "DNS："+ev.DNS.Summary)
	}
	if ev.Ping != nil && len(ev.Ping.Results) > 0 && ev.Ping.Summary != "" {
		evidence = append(evidence, "局域网："+ev.Ping.Summary)
	}
	if ev.Tcpdump != nil && ev.Tcpdump.Available && ev.Tcpdump.Pattern != "" {
		evidence = append(evidence, "抓包："+ev.Tcpdump.Pattern)
	}
	if ev.SSH != nil && ev.SSH.Enabled && ev.SSH.OK {
		evidence = append(evidence, fmt.Sprintf("SSH 探针：conntrack 使用率 %.1f%%；%s", ev.SSH.ConntrackUsagePct, keywordsSummary(ev.SSH)))
	}
	recs := []string{"当前链路健康，无需修复；建议保持现有配置并持续观察趋势图与状态色块"}
	// 允许少量 BT Tracker 噪音：附注中顺带提示清理，不改变 HEALTHY 结论
	if c := ev.Clash; c != nil && c.OK && (c.BTTrackerTimeoutCount > 0 || c.ConnectionRefusedCount > 0) {
		evidence = append(evidence, fmt.Sprintf("附注：OpenClash 日志存在 BT Tracker 噪音（Tracker 超时 %d 条 / connection refused %d 条），属外部对端不可达，非本地拥塞",
			c.BTTrackerTimeoutCount, c.ConnectionRefusedCount))
		recs = append(recs, "可在 BT 客户端清理失效 Tracker 以减少无效超时日志（不影响当前连通性）")
	}
	if sshProbeEnabled(ev) {
		recs = append(recs, "SSH 探针已启用，可展开 Stage 5 查看 conntrack 与 fw4 链证据")
	}
	return &model.Conclusion{
		FaultModel:      "HEALTHY",
		Title:           "链路健康",
		RootCause:       "拨测成功且各诊断阶段无实质异常，当前网络链路健康",
		Severity:        "ok",
		Confidence:      0.95,
		Summary:         fmt.Sprintf("根因判定：拨测成功、各诊断阶段正常（置信度 95%%）。核心证据：%s", strings.Join(limitStrings(evidence, 3), "；")),
		Evidence:        evidence,
		Recommendations: recs,
	}
}

func genericRecommendations(ev *Evidence) []string {
	recs := []string{
		"在 Web 概览页观察该目标的近 20 次状态色块，确认故障是偶发还是持续",
		"检查 OpenClash 的当前节点延迟与策略组选择，必要时切换节点后复测",
	}
	if sshProbeEnabled(ev) {
		recs = append(recs, "SSH 探针已启用：展开 Stage 5 查看 conntrack 使用率与 fw4 链检查结果，据此补充判断")
	} else {
		recs = append(recs, "若反复出现，可在设置页开启软路由 SSH 探针（只读）以获取 conntrack 与防火墙链证据")
	}
	return recs
}
