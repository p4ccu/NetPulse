package clash

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"netpulse/internal/netutil"
)

// LookupResult 域名分流在线查询结果
type LookupResult struct {
	Domain             string              `json:"domain"`
	IPs                []string            `json:"ips"`
	FakeIP             bool                `json:"fakeIp"`
	DNSMode            string              `json:"dnsMode"`
	DNSFrom            string              `json:"dnsFrom"`
	RulesTotal         int                 `json:"rulesTotal"`
	Rule               *MatchedRule        `json:"rule,omitempty"`
	Chain              []string            `json:"chain"`
	FinalNode          string              `json:"finalNode"`
	FinalDelay         int                 `json:"finalDelay"`
	MatchedConnections []MatchedConnection `json:"matchedConnections"`
	Note               string              `json:"note,omitempty"`
}

// LocalResolve 使用系统解析器解析域名（仅 IPv4 优先）
func LocalResolve(ctx context.Context, domain string) []string {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(cctx, domain)
	if err != nil {
		return nil
	}
	out := []string{}
	for _, ip := range ips {
		if v4 := ip.IP.To4(); v4 != nil {
			out = append(out, v4.String())
		}
	}
	if len(out) == 0 {
		for _, ip := range ips {
			out = append(out, ip.IP.String())
		}
	}
	return out
}

// Lookup 查询域名解析结果、命中规则、出口节点与当前关联连接
func (m *Manager) Lookup(ctx context.Context, rawDomain string) (*LookupResult, error) {
	domain := netutil.NormalizeDomain(rawDomain)
	if domain == "" {
		return nil, fmt.Errorf("请输入有效域名")
	}
	res := &LookupResult{Domain: domain, IPs: []string{}, Chain: []string{}, MatchedConnections: []MatchedConnection{}}
	cfg := m.settings()
	if !cfg.OpenClash.Enabled || cfg.OpenClash.BaseURL == "" {
		res.IPs = LocalResolve(ctx, domain)
		res.DNSFrom = "system-resolver"
		res.Note = "OpenClash 未启用，仅展示本机系统解析结果"
		return res, nil
	}
	c := NewClient(cfg.OpenClash.BaseURL, cfg.OpenClash.Secret)
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	ips, err := c.DNSQuery(cctx, domain, "A")
	if err != nil || len(ips) == 0 {
		ips = LocalResolve(ctx, domain)
		res.DNSFrom = "system-resolver"
		if err != nil {
			res.Note = "Mihomo DNS 查询失败（" + err.Error() + "），已回退系统解析"
		}
	} else {
		res.DNSFrom = "openclash-dns"
	}
	res.IPs = ips
	for _, ip := range ips {
		if netutil.IsFakeIP(ip) {
			res.FakeIP = true
			break
		}
	}

	proxies, _ := c.Proxies(cctx)
	rules, rulesErr := c.Rules(cctx)
	if rulesErr == nil {
		res.RulesTotal = len(rules)
		res.Rule = MatchRules(rules, domain, ips)
	}
	if len(proxies) > 0 {
		switch {
		case res.Rule != nil:
			res.Chain, res.FinalNode, res.FinalDelay = ResolveChain(proxies, res.Rule.Proxy)
		default:
			res.Chain, res.FinalNode, res.FinalDelay = ResolveChain(proxies, "GLOBAL")
		}
	}

	if conns, err := c.Connections(cctx); err == nil {
		ipSet := map[string]bool{}
		for _, ip := range ips {
			ipSet[ip] = true
		}
		for _, conn := range conns.Connections {
			host := strings.ToLower(conn.Metadata.Host)
			if host == "" {
				host = strings.ToLower(conn.Metadata.SniffHost)
			}
			hit := host == domain || (host != "" && strings.HasSuffix(host, "."+domain))
			if !hit && ipSet[conn.Metadata.DestinationIP] {
				hit = true
			}
			if !hit {
				continue
			}
			if res.DNSMode == "" {
				res.DNSMode = conn.Metadata.DNSMode
			}
			res.MatchedConnections = append(res.MatchedConnections, MatchedConnection{
				SourceIP:        conn.Metadata.SourceIP,
				Host:            host,
				DestinationIP:   conn.Metadata.DestinationIP,
				DestinationPort: conn.Metadata.DestinationPort,
				Rule:            conn.Rule,
				RulePayload:     conn.RulePayload,
				Chains:          conn.Chains,
				Upload:          conn.Upload,
				Download:        conn.Download,
			})
			if len(res.MatchedConnections) >= 10 {
				break
			}
		}
	}
	if res.Rule == nil && rulesErr == nil {
		res.Note = "未匹配到任何分流规则（可能依赖 GEOIP/GEOSITE，需由内核判定）"
	}
	return res, nil
}

// MatchConnections 从连接列表中筛出与目标域名/IP 相关的连接
func MatchConnections(conns []Connection, domain string, ips []string) []MatchedConnection {
	dom := netutil.NormalizeDomain(domain)
	ipSet := map[string]bool{}
	for _, ip := range ips {
		ipSet[ip] = true
	}
	out := []MatchedConnection{}
	for _, conn := range conns {
		host := strings.ToLower(conn.Metadata.Host)
		if host == "" {
			host = strings.ToLower(conn.Metadata.SniffHost)
		}
		hit := dom != "" && (host == dom || strings.HasSuffix(host, "."+dom))
		if !hit && ipSet[conn.Metadata.DestinationIP] {
			hit = true
		}
		if hit {
			out = append(out, MatchedConnection{
				SourceIP:        conn.Metadata.SourceIP,
				Host:            host,
				DestinationIP:   conn.Metadata.DestinationIP,
				DestinationPort: conn.Metadata.DestinationPort,
				Rule:            conn.Rule,
				RulePayload:     conn.RulePayload,
				Chains:          conn.Chains,
				Upload:          conn.Upload,
				Download:        conn.Download,
			})
		}
		if len(out) >= 20 {
			break
		}
	}
	return out
}
