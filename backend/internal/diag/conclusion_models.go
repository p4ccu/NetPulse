package diag

import (
	"fmt"
	"strings"
)

// modelVerdict 单个故障模型的打分结果
type modelVerdict struct {
	score    float64
	evidence []string
	recs     []string
}

func (m *modelVerdict) add(score float64, evidence string, recs ...string) {
	m.score += score
	if evidence != "" {
		m.evidence = append(m.evidence, evidence)
	}
	m.recs = append(m.recs, recs...)
}

func roleLabel(role string) string {
	switch role {
	case "main":
		return "主路由"
	case "bypass":
		return "旁路由"
	default:
		return role
	}
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "无"
	}
	return s
}

// judgeLAN 上游宽带 / 局域网物理层异常
func judgeLAN(ev *Evidence) modelVerdict {
	m := &modelVerdict{}
	if ev.Ping != nil {
		for _, r := range ev.Ping.Results {
			if r.Sent > 0 && r.LossPct >= 20 {
				m.add(55, fmt.Sprintf("Ping %s（%s）丢包 %.0f%%（收到 %d/%d）", roleLabel(r.Role), r.IP, r.LossPct, r.Received, r.Sent))
			} else if r.Sent > 0 && r.AvgMS > 150 {
				m.add(20, fmt.Sprintf("Ping %s（%s）平均延迟 %.0fms 偏高", roleLabel(r.Role), r.IP, r.AvgMS))
			}
		}
	}
	if ev.DNS != nil && !ev.DNS.SystemOK && !ev.DNS.PublicOK {
		m.add(35, "系统 DNS 与公共 DNS 均解析失败，疑似上游宽带中断或出口不可达")
	}
	if ev.DomesticTotal > 0 && ev.OverseasTotal > 0 && !ev.DomesticHealthy && !ev.OverseasHealthy {
		m.add(35, fmt.Sprintf("国内 %d 个与海外 %d 个目标同时异常，属于全局性故障", ev.DomesticTotal, ev.OverseasTotal))
	}
	if m.score > 0 {
		m.recs = append(m.recs,
			"检查光猫/主路由 WAN 口状态与网线连接，重启光猫或主路由后复测",
			"登录主路由查看 WAN 口丢包、CPU 与内存占用，确认是否存在限速/流控",
			"直连光猫单独拨测，若仍丢包请联系运营商排查线路")
	}
	return *m
}

// judgeDNS DNS 劫持 / IPv6 ULA 抢占 / Fake-IP 未生效 / 上游 DoH 慢
func judgeDNS(ev *Evidence) modelVerdict {
	m := &modelVerdict{}
	d := ev.DNS
	if d == nil {
		return *m
	}
	systemFail := false
	sysMaxRTT := 0.0
	for _, r := range d.Results {
		if r.Label != "system" {
			continue
		}
		if r.Timeout || (r.Error != "" && !r.Resolved) {
			systemFail = true
		}
		if r.RTTMS > sysMaxRTT {
			sysMaxRTT = r.RTTMS
		}
	}
	if systemFail && d.PublicOK {
		m.add(60, "系统 DNS 解析超时/失败，但阿里/腾讯公共 DoH 直连基准解析正常，问题集中在本地 DNS 链路")
	}
	if d.SystemSlow {
		m.add(35, fmt.Sprintf("系统 DNS 解析最高耗时 %.0fms，明显慢于公共 DoH 直连基准（阈值 %dms），疑似上游 DoH 或旁路由 DNS 缓存慢", sysMaxRTT, ev.Thresholds.DNSSlowMS))
	}
	// 仅存在 IPv6 ULA 不足以判定 DNS 故障：需同时出现 DNS 症状（超时/慢/Fake-IP 未生效/解析失败）
	if (d.HasULA || ev.IPv6ULADetected) && (systemFail || d.SystemSlow || d.FakeIPNotEffective || !d.SystemOK) {
		m.add(25, "检测到 IPv6 ULA（fd00::/8）地址或 ULA DNS，IPv6 DNS 可能抢占 IPv4 旁路由 DNS")
	}
	if d.FakeIPNotEffective {
		m.add(30, "旁路由 DNS 返回 Fake-IP，但系统实际解析到真实 IP：Fake-IP 未生效，分流流量可能绕过 OpenClash")
	}
	if p := ev.Probe; p != nil && (p.ErrorType == "DNS_TIMEOUT" || p.DNSMS > float64(ev.Thresholds.DNSSlowMS)) {
		m.add(25, fmt.Sprintf("拨测阶段 DNS 耗时 %.0fms（错误类型 %s）", p.DNSMS, orNone(p.ErrorType)))
	}
	if m.score > 0 {
		m.recs = append(m.recs,
			"检查主路由 DHCP 下发的 DNS 是否为旁路由地址，并关闭 IPv6 DNS 下发（或关闭 RA 的 RDNSS 项）",
			"在旁路由确认 OpenClash DNS 监听端口（如 7874/53）与上游 DoH 可达性",
			"需要 Fake-IP 时确保客户端仅使用旁路由 DNS；可在本机 /etc/resolv.conf 只保留旁路由 DNS 复测",
			"如上游 DoH 缓慢，可在 OpenClash 中改用代理组 DoH 或切换更快的上游 DNS")
	}
	return *m
}

// judgeBT BT/P2P 并发拥塞或主路由限流
// 判定口径（迭代修复后）：
//   - connectionRefusedCount（对端 RST）与 btTrackerTimeoutCount（失效公网 Tracker 超时）属于噪音，
//     只作为 info 级提示（见 BT_TRACKER_NOISE），禁止参与本地拥塞 / conntrack 打满判定
//   - Fake-IP 模式下 tls_ms 包含「旁路由拨号海外节点 + 目标站建连 + TLS 握手」全过程，
//     海外目标 tls_ms < 1500ms 且 2xx 视为正常冷启动，不判为异常拥塞
func judgeBT(ev *Evidence) modelVerdict {
	m := &modelVerdict{}
	if p := ev.Probe; p != nil {
		overseas := p.Region == "overseas" || ev.Region == "overseas"
		// Fake-IP 下海外代理目标的正常冷启动（tls_ms < 1500ms 且成功）不计入拥塞判定
		fakeIPCaldStartNormal := overseas && p.Success && p.TLSMS > 0 && p.TLSMS < 1500
		if !fakeIPCaldStartNormal {
			warn := float64(ev.WarnMS)
			if warn <= 0 {
				warn = 1000
			}
			timeoutLike := !p.Success && (p.ErrorType == "TCP_TIMEOUT" || p.ErrorType == "TLS_HANDSHAKE_TIMEOUT" ||
				p.ErrorType == "TTFB_TIMEOUT" || p.ErrorType == "TLS_EOF" || p.ErrorType == "UNKNOWN")
			switch {
			case p.TCPMS > 0 && p.TCPMS < 50 && (p.TotalMS >= 4500 || timeoutLike):
				m.add(45, fmt.Sprintf("拨测 TCP 建连仅 %.0fms（Fake-IP 下为局域网到旁路由本地端口耗时），但总耗时 %.0fms / 错误类型 %s（符合 Mihomo 拨号排队超时特征）",
					p.TCPMS, p.TotalMS, orNone(p.ErrorType)))
			case p.TCPMS > 0 && p.TCPMS < 50 && p.TotalMS > warn:
				// 仅「略微超出阈值」属于弱信号（15 分，单独不足以达 20 分阈值判定 BT_CONGESTION）
				m.add(15, fmt.Sprintf("拨测 TCP 建连 %.0fms 正常，但总耗时 %.0fms 超过阈值 %.0fms（Fake-IP 下 tls_ms 含旁路由拨号+远端建连全过程）",
					p.TCPMS, p.TotalMS, warn))
			}
		}
	}
	if td := ev.Tcpdump; td != nil && td.Available {
		// 仅符合 TCP RTO 退避特征的间隔（≥500ms，典型 1s/3s）才可作为丢包重传证据；
		// 毫秒级快速 SYN 重发（如本地重试/多连接）不构成拥塞依据
		if hasRTOInterval(td.SynRetransmitIntervalsMS) || (td.SynCount > 1 && !td.SynAckSeen) {
			m.add(35, fmt.Sprintf("tcpdump 捕获到 SYN 重传（间隔 %s ms，符合 TCP RTO 退避特征），是否收到 SYN-ACK=%v",
				joinFloats(td.SynRetransmitIntervalsMS), td.SynAckSeen))
		}
	}
	if c := ev.Clash; c != nil && c.OK {
		if c.HighPortSuspicious {
			ipText := c.TopSuspiciousIP
			if ipText == "" && len(c.SuspiciousHighPortIPs) > 0 {
				ipText = c.SuspiciousHighPortIPs[0]
			}
			m.add(40, fmt.Sprintf("OpenClash 中源 IP %s 存在 %d 条非 80/443 高端口连接（阈值 %d），疑似 BT/P2P 并发风暴",
				orNone(ipText), c.TopSuspiciousHighPort, ev.Thresholds.P2PHighPortThreshold))
		}
		if c.TotalConnections >= ev.Thresholds.TotalConnThreshold {
			m.add(20, fmt.Sprintf("OpenClash 当前总连接数 %d，超过阈值 %d", c.TotalConnections, ev.Thresholds.TotalConnThreshold))
		}
		if c.BusinessTimeoutCount >= 3 {
			m.add(20, fmt.Sprintf("最近 %d 秒 OpenClash 出现 %d 条业务 i/o timeout（已剔除 BT Tracker 噪音）",
				ev.Thresholds.WarningLookbackSec, c.BusinessTimeoutCount))
		}
		// 注意：ConnectionRefusedCount 与 BTTrackerTimeoutCount 不参与本地拥塞判定（仅 info 级提示）
	}
	if m.score >= 20 {
		m.recs = append(m.recs,
			"在 OpenClash「连接」页定位高并发源 IP，暂停该设备的 BT/P2P 下载任务后立即复测",
			"为 BT 客户端设置全局连接数上限与限速，避免打满连接跟踪表",
			"确认 BT 流量走直连（绕过 OpenClash），必要时在 fw4 中恢复 Bypass 规则",
			"如确有必要，适当提高主路由/旁路由的 nf_conntrack_max（修改后需重启生效）；切勿在透明代理网关上启用会绕过 nftables 重定向的加速功能")
	}
	return *m
}
