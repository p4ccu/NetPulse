package diag

import (
	"fmt"
	"strings"

	"netpulse/internal/config"
	"netpulse/internal/netutil"
)

func classifyDNS(d *DNSStageData, cfg *config.Settings) {
	slowThreshold := float64(cfg.Thresholds.DNSSlowMS)
	var sysMaxRTT, pubMaxRTT float64
	pubSeen, pubOK := false, true
	sysSeenFake, bypassFake, bypassResolved, bypassConfigured := false, false, false, false
	for _, r := range d.Results {
		switch r.Label {
		case "system":
			if r.Timeout {
				d.AnyTimeout = true
			}
			if r.Resolved {
				d.SystemOK = true
			}
			if r.RTTMS > sysMaxRTT {
				sysMaxRTT = r.RTTMS
			}
			if r.FakeIP {
				sysSeenFake = true
				d.FakeIPActive = true
			}
			if r.ULA || netutil.IsULA(r.Server) {
				d.HasULA = true
			}
		case "bypass":
			if r.Timeout {
				d.AnyTimeout = true
			}
			if r.Server != "" {
				bypassConfigured = true
			}
			if r.FakeIP {
				bypassFake = true
				d.FakeIPActive = true
			}
			if r.Resolved {
				bypassResolved = true
			}
			if r.ULA {
				d.HasULA = true
			}
		case "alidns", "dnspod":
			pubSeen = true
			if !r.Resolved {
				pubOK = false
			}
			if r.RTTMS > pubMaxRTT {
				pubMaxRTT = r.RTTMS
			}
		}
	}
	d.PublicOK = pubSeen && pubOK
	if sysMaxRTT > slowThreshold && pubSeen && pubMaxRTT < 150 {
		d.SystemSlow = true
	}
	if bypassFake && !sysSeenFake && d.SystemOK {
		d.FakeIPNotEffective = true
	}

	parts := []string{}
	if d.SystemOK {
		parts = append(parts, fmt.Sprintf("系统 DNS 解析正常（最高 %.0fms）", sysMaxRTT))
	} else {
		parts = append(parts, "系统 DNS 解析失败或超时")
	}
	switch {
	case bypassFake:
		parts = append(parts, "旁路由 DNS 返回 Fake-IP")
	case bypassResolved:
		parts = append(parts, "旁路由 DNS 返回真实 IP")
	case !bypassConfigured:
		parts = append(parts, "旁路由 DNS 未配置")
	default:
		parts = append(parts, "旁路由 DNS 不可用")
	}
	if d.PublicOK {
		parts = append(parts, fmt.Sprintf("公共 DNS 正常（最高 %.0fms）", pubMaxRTT))
	} else {
		parts = append(parts, "公共 DNS 解析异常")
	}
	if d.SystemSlow {
		parts = append(parts, "系统 DNS 明显慢于公共 DNS")
	}
	if d.FakeIPNotEffective {
		parts = append(parts, "旁路由返回 Fake-IP 但系统 DNS 未使用 Fake-IP（Fake-IP 未生效）")
	}
	if d.HasULA {
		parts = append(parts, "检测到 IPv6 ULA（fd00::/8）相关解析")
	}
	d.Summary = strings.Join(parts, "；")
}
