package diag

import (
	"fmt"
	"strings"

	"netpulse/internal/clash"
)

// judgeBypass 自定义绕过规则丢失（fw4 链缺少预期规则且高端口流量回流 OpenClash）
func judgeBypass(ev *Evidence) modelVerdict {
	m := &modelVerdict{}
	if s := ev.SSH; s != nil && s.Enabled && s.OK && s.RulesMissing {
		m.add(55, fmt.Sprintf("SSH 检查 nft fw4 链中缺少预期关键字规则：%s（已找到：%s）",
			strings.Join(s.MissingKeywords, ", "), orNone(strings.Join(s.FoundKeywords, ", "))))
	}
	if c := ev.Clash; c != nil && c.OK && c.HighPortSuspicious {
		m.add(35, fmt.Sprintf("高端口连接回流进 OpenClash：源 IP %s 高端口连接 %d 条（阈值 %d）",
			c.TopSuspiciousIP, c.TopSuspiciousHighPort, ev.Thresholds.P2PHighPortThreshold))
	}
	if m.score > 0 {
		recs := []string{}
		if ev.SSH != nil && ev.SSH.OK {
			for _, chain := range []string{"openclash", "openclash_mangle"} {
				if content, ok := ev.SSH.Chains[chain]; ok && strings.TrimSpace(content) != "" {
					recs = append(recs, fmt.Sprintf("重新写入 nft 链 inet fw4 %s 的 Bypass 规则（当前链长度 %d 字符）", chain, len(content)))
				}
			}
		}
		recs = append(recs,
			"在 OpenClash「覆写设置 / 开发者选项」中固定自定义防火墙规则，避免防火墙重载（fw4 reload）后丢失",
			"重启 OpenClash 后立即执行 `nft list chain inet fw4 openclash` 复核 Bypass 规则是否存在",
			"确认自定义绕过的 IP/网段/端口与 BT 客户端一致")
		m.recs = append(m.recs, recs...)
	}
	return *m
}

// judgeAsym 单臂旁路由非对称路由丢包
func judgeAsym(ev *Evidence) modelVerdict {
	m := &modelVerdict{}
	if td := ev.Tcpdump; td != nil && td.Available {
		if td.HandshakeComplete && td.ClientHelloSeen && td.ServerDataPackets == 0 {
			m.add(55, "tcpdump：TCP 三次握手完成，已发送 ClientHello，但服务端无任何回包")
		}
		if td.SynCount > 0 && !td.SynAckSeen && lanPingOK(ev) {
			m.add(35, "tcpdump：发出 SYN 未收到 SYN-ACK，但局域网网关 Ping 正常，疑似旁路由回包路径不对称")
		}
		// 仅「异常 RST」（握手阶段或响应未完成前出现，RstAfterResponse=false）才计为非对称丢包证据；
		// 探测成功后出现在最后一条服务端回包之后的 RST 属于正常拆链，不得误判
		if td.RstSeen && !td.RstAfterResponse && (td.ClientHelloSeen || td.HandshakeComplete) {
			m.add(20, "tcpdump：握手/响应未完成前出现异常 RST（连接被重置）")
		}
	}
	if p := ev.Probe; p != nil && (p.ErrorType == "TLS_EOF" || p.ErrorType == "TLS_HANDSHAKE_TIMEOUT") {
		m.add(15, fmt.Sprintf("重试拨测在 TLS 阶段失败（%s）", p.ErrorType))
	}
	if m.score > 0 {
		m.recs = append(m.recs,
			"单臂旁路由部署下，客户端默认网关与 DNS 必须都指向旁路由，避免回包绕过旁路由",
			"在主路由为旁路由网段添加静态路由，或将相关设备的网关/DNS 统一指向旁路由，减少回包路径不对称",
			"检查旁路由防火墙 mangle 表的 MSS/TS 修正与 SYN 代理规则是否生效",
			"临时把测试机网关改为旁路由后复测，确认是否为回包路径问题")
	}
	return *m
}

// judgeProxy 代理节点或分流规则故障
func judgeProxy(ev *Evidence) modelVerdict {
	m := &modelVerdict{}
	overseas := ev.Region == "overseas"
	if ev.Region == "" && ev.Probe != nil {
		overseas = ev.Probe.Region == "overseas"
	}
	if overseas && ev.DomesticHealthy && !ev.OverseasHealthy {
		m.add(45, fmt.Sprintf("仅海外目标异常（国内 %d 个目标全部正常），指向代理链路或分流规则问题", ev.DomesticTotal))
	}
	if c := ev.Clash; c != nil && c.OK {
		if len(c.MisconfiguredGroups) > 0 {
			m.add(30, fmt.Sprintf("直连策略组被误选为代理节点：%s", strings.Join(c.MisconfiguredGroups, ", ")))
		}
		for _, g := range c.Groups {
			if g.Name == "" || g.Now == "" || clash.IsDirectName(g.Now) {
				continue
			}
			isMainGroup := strings.EqualFold(g.Name, "Proxies") || strings.EqualFold(g.Name, "Proxy") ||
				strings.Contains(g.Name, "节点选择") || strings.Contains(g.Name, "Final")
			if isMainGroup && g.Delay == 0 {
				m.add(25, fmt.Sprintf("策略组「%s」当前节点「%s」延迟探测失败（0ms），节点可能不可用", g.Name, g.Now))
				break
			}
		}
		if len(c.MatchedConnections) > 0 {
			for _, mc := range c.MatchedConnections {
				if len(mc.Chains) > 0 && !clash.IsDirectName(mc.Chains[0]) && onesidedProxy(mc.Chains) {
					m.add(15, fmt.Sprintf("OpenClash 连接命中规则 %s(%s)，出口链：%s", mc.Rule, mc.RulePayload, strings.Join(mc.Chains, " → ")))
					break
				}
			}
		}
	}
	if p := ev.Probe; p != nil && !p.Success && overseas {
		switch p.ErrorType {
		case "TLS_EOF", "TLS_HANDSHAKE_TIMEOUT", "TTFB_TIMEOUT", "HTTP_ERROR":
			m.add(15, fmt.Sprintf("海外拨测失败类型为 %s，符合代理节点超时/被重置特征", p.ErrorType))
		}
	}
	if m.score > 0 {
		m.recs = append(m.recs,
			"在「OpenClash 透视」页确认主要策略组当前节点的延迟，切换为可用节点后复测海外站点",
			"检查「直连 / Direct」策略组是否被误选为代理节点，恢复为 DIRECT",
			"使用「域名分流查询」确认目标域名命中的规则与出口链是否符合预期",
			"如仅个别海外站点异常，检查对应规则组（如 Google/YouTube）的节点延迟与负载")
	}
	return *m
}

// lanPingOK 局域网 Ping 是否正常（无数据时按正常处理）
func lanPingOK(ev *Evidence) bool {
	if ev.Ping == nil {
		return true
	}
	for _, r := range ev.Ping.Results {
		if r.Sent > 0 && r.LossPct >= 40 {
			return false
		}
	}
	return true
}

func onesidedProxy(chains []string) bool {
	return len(chains) > 0 && chains[0] != ""
}

// lanZeroLoss 阶段 2 局域网 Ping 是否全部 0% 丢包（无数据时不视为满足，避免无证据否决）
func lanZeroLoss(ev *Evidence) bool {
	if ev.Ping == nil || len(ev.Ping.Results) == 0 {
		return false
	}
	for _, r := range ev.Ping.Results {
		if r.Sent <= 0 || r.LossPct > 0 {
			return false
		}
	}
	return true
}

// retryProbeOK 重试探测是否成功（优先取阶段 4 并发的 retryProbe，其次当前拨测结果）
func retryProbeOK(ev *Evidence) bool {
	if ev.Tcpdump != nil && ev.Tcpdump.RetryProbe != nil {
		return ev.Tcpdump.RetryProbe.Success
	}
	if ev.Probe != nil {
		return ev.Probe.Success
	}
	return false
}

// btCongestionVetoReason 交叉否决：Stage5 conntrack < 60% + Stage2 局域网 0% 丢包 + 重试探测成功
// 同时成立时禁止输出「打满连接跟踪 / NAT 会话」类 BT 拥塞结论，返回否决说明。
func btCongestionVetoReason(ev *Evidence) string {
	s := ev.SSH
	if s == nil || !s.Enabled || !s.OK || s.ConntrackMax <= 0 {
		return ""
	}
	if s.ConntrackUsagePct >= 60 {
		return ""
	}
	if !lanZeroLoss(ev) || !retryProbeOK(ev) {
		return ""
	}
	return fmt.Sprintf("交叉否决 BT 拥塞结论：Stage5 conntrack 使用率仅 %.1f%%（<60%%）、Stage2 局域网 0%% 丢包、重试探测成功，排除连接跟踪/NAT 会话打满",
		s.ConntrackUsagePct)
}

// judgeBTTrackerNoise 仅在日志中出现大量 BT Tracker / connection refused 噪音时给出 info 级提示
func judgeBTTrackerNoise(ev *Evidence, vetoReason string) modelVerdict {
	m := &modelVerdict{}
	c := ev.Clash
	if c == nil || !c.OK {
		return *m
	}
	noise := c.BTTrackerTimeoutCount + c.ConnectionRefusedCount
	if noise < 3 {
		return *m
	}
	m.add(20, fmt.Sprintf("近 %d 秒 OpenClash 日志含 BT Tracker 超时 %d 条、connection refused %d 条（失效公网 Tracker 等对端不可达，属于噪音，不代表本地拥塞）",
		ev.Thresholds.WarningLookbackSec, c.BTTrackerTimeoutCount, c.ConnectionRefusedCount))
	if s := ev.SSH; s != nil && s.Enabled && s.OK && s.ConntrackMax > 0 && s.ConntrackUsagePct < 60 {
		m.add(10, fmt.Sprintf("SSH 检查 conntrack 使用率仅 %.1f%%（未打满连接跟踪）", s.ConntrackUsagePct))
	}
	if lanZeroLoss(ev) {
		m.add(5, "局域网 Ping 0% 丢包（物理链路正常）")
	}
	if retryProbeOK(ev) {
		m.add(4, "重试探测成功（当前目标业务可用）")
	}
	if c.TopHighPortCount > 0 && !c.HighPortSuspicious {
		m.add(0, fmt.Sprintf("Top10 单 IP 高端口连接最高 %d（%s），未达告警阈值 %d",
			c.TopHighPortCount, orNone(c.TopHighPortIP), ev.Thresholds.P2PHighPortThreshold))
	}
	if vetoReason != "" {
		m.add(0, vetoReason)
	}
	m.recs = append(m.recs,
		"在 BT 客户端中移除失效的 Tracker 地址（当前噪音集中在 1337/6969 等 Tracker 端口或含 tracker/torrent 的域名），可显著减少无效超时日志",
		"如已不再需要 BT 下载，暂停任务后确认 OpenClash 日志恢复安静",
		"BT Tracker 超时/拒绝属于公网对端不可达，无需调整 conntrack 参数或防火墙规则")
	return *m
}
