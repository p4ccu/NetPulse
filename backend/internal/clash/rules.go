package clash

import (
	"net/netip"
	"regexp"
	"strings"

	"netpulse/internal/netutil"
)

// MatchedRule 命中的分流规则
type MatchedRule struct {
	Index   int    `json:"index"`
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

// MatchRules 在 Mihomo 规则列表中按顺序匹配域名/IP（无法离线判定的规则类型会被跳过）
func MatchRules(rules []Rule, domain string, ips []string) *MatchedRule {
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	for i, r := range rules {
		typ := strings.ToUpper(strings.TrimSpace(r.Type))
		payload := strings.TrimSpace(r.Payload)
		if typ == "MATCH" {
			return &MatchedRule{Index: i + 1, Type: r.Type, Payload: r.Payload, Proxy: r.Proxy}
		}
		if matchRule(typ, payload, dom, ips) {
			return &MatchedRule{Index: i + 1, Type: r.Type, Payload: r.Payload, Proxy: r.Proxy}
		}
	}
	return nil
}

func matchRule(typ, payload, domain string, ips []string) bool {
	switch typ {
	case "DOMAIN":
		return domain == strings.ToLower(payload)
	case "DOMAIN-SUFFIX":
		suf := strings.ToLower(strings.TrimPrefix(payload, "."))
		return domain == suf || strings.HasSuffix(domain, "."+suf)
	case "DOMAIN-KEYWORD":
		return strings.Contains(domain, strings.ToLower(payload))
	case "DOMAIN-WILDCARD":
		return wildcardMatch(payload, domain)
	case "DOMAIN-REGEX":
		re, err := regexp.Compile("(?i)" + payload)
		return err == nil && re.MatchString(domain)
	case "IP-CIDR", "IP-CIDR6":
		prefix, err := netip.ParsePrefix(payload)
		if err != nil {
			return false
		}
		for _, ip := range ips {
			if addr, err := netip.ParseAddr(netutil.StripZone(ip)); err == nil && prefix.Contains(addr.Unmap()) {
				return true
			}
		}
		return false
	case "GEOIP", "GEOSITE", "RULE-SET", "AND", "OR", "NOT", "PROCESS-NAME", "NETWORK", "SRC-IP-CIDR", "DST-PORT", "SRC-PORT", "IN-TYPE", "IN-USER", "IN-NAME":
		// 需要 Clash 内核上下文，离线无法判定，跳过
		return false
	default:
		return false
	}
}

func wildcardMatch(pattern, s string) bool {
	p := strings.ToLower(pattern)
	var sb strings.Builder
	sb.WriteString("^")
	for _, ch := range p {
		switch ch {
		case '*':
			sb.WriteString(".*")
		case '?':
			sb.WriteString(".")
		default:
			sb.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	sb.WriteString("$")
	re, err := regexp.Compile(sb.String())
	return err == nil && re.MatchString(s)
}

// ResolveChain 沿策略组 now 指针解析出完整代理链与最终节点、延迟
func ResolveChain(proxies map[string]ProxyInfo, start string) (chain []string, finalNode string, delay int) {
	cur := strings.TrimSpace(start)
	if cur == "" {
		return nil, "", 0
	}
	for i := 0; i < 10; i++ {
		if cur == "" {
			break
		}
		p, ok := proxies[cur]
		if !ok {
			if len(chain) == 0 {
				chain = append(chain, cur)
			}
			if finalNode == "" {
				finalNode = cur
			}
			return chain, finalNode, delay
		}
		chain = append(chain, cur)
		if len(p.All) == 0 || p.Now == "" {
			finalNode = cur
			delay = p.LatestDelay()
			return chain, finalNode, delay
		}
		cur = p.Now
	}
	if finalNode == "" && len(chain) > 0 {
		finalNode = chain[len(chain)-1]
		if p, ok := proxies[finalNode]; ok {
			delay = p.LatestDelay()
		}
	}
	return chain, finalNode, delay
}
