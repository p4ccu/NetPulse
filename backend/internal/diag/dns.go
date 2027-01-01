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

const dnsQueryTimeout = 4 * time.Second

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

// runDNSStage 阶段 1：交叉比对
//   - system / bypass：标准 UDP/53，用于验证本机 DNS 解析与 Fake-IP 生效状态
//   - alidns / dnspod：改走 DoH（HTTPS/443 直连），避免被旁路由透明劫持 UDP/53 后
//     全部返回 Fake-IP 而失去外部基准意义
func runDNSStage(ctx context.Context, domain string, cfg *config.Settings) *DNSStageData {
	data := &DNSStageData{
		Domain:           domain,
		Results:          []DNSProbeResult{},
		SystemDNSServers: netinfo.SystemDNS(),
	}

	jobs := []func() DNSProbeResult{}
	for i, s := range data.SystemDNSServers {
		if i >= 2 {
			break
		}
		server := s
		jobs = append(jobs, func() DNSProbeResult { return queryA(ctx, "system", server, domain) })
	}
	bypass := bypassDNSAddr(cfg)
	jobs = append(jobs, func() DNSProbeResult { return queryA(ctx, "bypass", bypass, domain) })
	for _, t := range publicDoHTargets {
		target := t
		jobs = append(jobs, func() DNSProbeResult { return queryDoH(ctx, target, domain) })
	}

	results := make([]DNSProbeResult, len(jobs))
	var wg sync.WaitGroup
	for i := range jobs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = jobs[idx]()
		}(i)
	}
	wg.Wait()
	data.Results = append(data.Results, results...)
	classifyDNS(data, cfg)
	return data
}

// queryA 标准 UDP/53 查询（system 与 bypass 探针使用）
func queryA(ctx context.Context, label, server, domain string) DNSProbeResult {
	res := DNSProbeResult{Label: label, Server: server, Answers: []string{}}
	if server == "" {
		res.Error = "未配置旁路由 DNS"
		res.RCode = "SKIPPED"
		return res
	}
	res.Method = "udp"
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
	fillAnswers(&res, r)
	res.Resolved = len(res.Answers) > 0
	return res
}

// fillAnswers 从 dns.Msg 中提取 A 记录并标记 Fake-IP / ULA
func fillAnswers(res *DNSProbeResult, r *dns.Msg) {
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
}

func truncateMsg(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
