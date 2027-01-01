package diag

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"netpulse/internal/config"
	"netpulse/internal/netinfo"
	"netpulse/internal/netutil"
)

// 公共 DNS（公网地址，非内网），用于交叉比对
var publicDNSServers = []struct{ label, server string }{
	{"alidns", "223.5.5.5"},
	{"dnspod", "119.29.29.29"},
}

const dnsQueryTimeout = 4 * time.Second

type dnsTarget struct{ label, server string }

// bypassDNSAddr 计算旁路由 DNS 地址（host:port）
func bypassDNSAddr(cfg *config.Settings) string {
	if s := strings.TrimSpace(cfg.Local.BypassDNS); s != "" {
		if _, _, err := net.SplitHostPort(s); err == nil {
			return s
		}
		return net.JoinHostPort(s, "53")
	}
	if ip := strings.TrimSpace(cfg.Local.BypassRouterIP); ip != "" {
		return net.JoinHostPort(ip, "53")
	}
	return ""
}

// runDNSStage 阶段 1：并行查询系统 DNS / 旁路由 DNS / 阿里 / 腾讯 DNS 并交叉比对
func runDNSStage(ctx context.Context, domain string, cfg *config.Settings) *DNSStageData {
	data := &DNSStageData{
		Domain:           domain,
		Results:          []DNSProbeResult{},
		SystemDNSServers: netinfo.SystemDNS(),
	}
	targets := []dnsTarget{}
	for i, s := range data.SystemDNSServers {
		if i >= 2 {
			break
		}
		targets = append(targets, dnsTarget{"system", s})
	}
	targets = append(targets, dnsTarget{"bypass", bypassDNSAddr(cfg)})
	for _, p := range publicDNSServers {
		targets = append(targets, dnsTarget{p.label, p.server})
	}

	results := make([]DNSProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, t dnsTarget) {
			defer wg.Done()
			results[idx] = queryA(ctx, t.label, t.server, domain)
		}(i, t)
	}
	wg.Wait()
	data.Results = append(data.Results, results...)
	classifyDNS(data, cfg)
	return data
}

func queryA(ctx context.Context, label, server, domain string) DNSProbeResult {
	res := DNSProbeResult{Label: label, Server: server, Answers: []string{}}
	if server == "" {
		res.Error = "未配置旁路由 DNS"
		res.RCode = "SKIPPED"
		return res
	}
	addr := server
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	msg.RecursionDesired = true

	cctx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
	defer cancel()
	c := &dns.Client{Net: "udp", Timeout: dnsQueryTimeout}
	start := time.Now()
	r, _, err := c.ExchangeContext(cctx, msg, addr)
	res.RTTMS = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	if err != nil {
		res.Error = truncateMsg(err.Error(), 160)
		lower := strings.ToLower(res.Error)
		res.Timeout = strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline") || errors.Is(err, context.DeadlineExceeded)
		res.RCode = "ERROR"
		return res
	}
	res.RCode = dns.RcodeToString[r.Rcode]
	for _, ans := range r.Answer {
		if a, ok := ans.(*dns.A); ok && a.A != nil {
			ip := a.A.String()
			res.Answers = append(res.Answers, ip)
			if netutil.IsFakeIP(ip) {
				res.FakeIP = true
			}
			if netutil.IsULA(ip) {
				res.ULA = true
			}
		}
	}
	res.Resolved = len(res.Answers) > 0
	return res
}

func truncateMsg(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
