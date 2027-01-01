package clash

import "testing"

func TestMatchRules(t *testing.T) {
	rules := []Rule{
		{Type: "DOMAIN-SUFFIX", Payload: "google.com", Proxy: "Proxies"},
		{Type: "DOMAIN", Payload: "www.jd.com", Proxy: "🎯Direct"},
		{Type: "DOMAIN-KEYWORD", Payload: "bilibili", Proxy: "Proxies"},
		{Type: "IP-CIDR", Payload: "1.2.3.0/24", Proxy: "Direct"},
		{Type: "GEOIP", Payload: "CN", Proxy: "DIRECT"},
		{Type: "MATCH", Payload: "", Proxy: "✈️Final"},
	}
	cases := []struct {
		name   string
		domain string
		ips    []string
		want   string
	}{
		{"domain-suffix 命中", "www.google.com", nil, "Proxies"},
		{"domain 精确命中（大小写不敏感）", "WWW.JD.COM", nil, "🎯Direct"},
		{"domain-keyword 命中", "api.bilibili.com", nil, "Proxies"},
		{"ip-cidr 命中", "example.org", []string{"1.2.3.4"}, "Direct"},
		{"无匹配落到 MATCH", "unknown.example", []string{"9.9.9.9"}, "✈️Final"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := MatchRules(rules, tc.domain, tc.ips)
			if m == nil {
				t.Fatalf("期望命中规则")
			}
			if m.Proxy != tc.want {
				t.Errorf("proxy = %q, want %q (rule %+v)", m.Proxy, tc.want, m)
			}
		})
	}

	noFallback := []Rule{{Type: "DOMAIN", Payload: "a.com", Proxy: "DIRECT"}}
	if m := MatchRules(noFallback, "b.com", nil); m != nil {
		t.Errorf("不应命中: %+v", m)
	}
	if m := MatchRules(nil, "b.com", nil); m != nil {
		t.Errorf("空规则应返回 nil")
	}
}

func TestResolveChain(t *testing.T) {
	proxies := map[string]ProxyInfo{
		"Proxies":  {Name: "Proxies", Type: "Select", Now: "🇭🇰 香港 01", All: []string{"🇭🇰 香港 01", "DIRECT"}},
		"Sub":      {Name: "Sub", Type: "URLTest", Now: "🇭🇰 香港 01", All: []string{"🇭🇰 香港 01"}},
		"🇭🇰 香港 01": {Name: "🇭🇰 香港 01", Type: "Shadowsocks", History: []HistoryItem{{Time: "t", Delay: 120}}},
		"DIRECT":   {Name: "DIRECT", Type: "Direct"},
	}
	chain, finalNode, delay := ResolveChain(proxies, "Proxies")
	if len(chain) != 2 || chain[0] != "Proxies" || chain[1] != "🇭🇰 香港 01" {
		t.Errorf("链解析错误: %v", chain)
	}
	if finalNode != "🇭🇰 香港 01" || delay != 120 {
		t.Errorf("最终节点/延迟错误: %q %d", finalNode, delay)
	}

	proxies["Proxies"] = ProxyInfo{Name: "Proxies", Type: "Select", Now: "Sub", All: []string{"Sub"}}
	chain, finalNode, _ = ResolveChain(proxies, "Proxies")
	if len(chain) != 3 || finalNode != "🇭🇰 香港 01" {
		t.Errorf("嵌套链解析错误: %v final=%s", chain, finalNode)
	}

	chain, finalNode, delay = ResolveChain(proxies, "DIRECT")
	if len(chain) != 1 || finalNode != "DIRECT" || delay != 0 {
		t.Errorf("DIRECT 链解析错误: %v %q %d", chain, finalNode, delay)
	}
	if chain, _, _ := ResolveChain(proxies, ""); chain != nil {
		t.Errorf("空起点应返回 nil: %v", chain)
	}
}

func TestAggregateConnections(t *testing.T) {
	conns := []Connection{
		{Metadata: ConnMetadata{SourceIP: "192.168.0.50", DestinationPort: "443", Host: "www.jd.com"}},
		{Metadata: ConnMetadata{SourceIP: "192.168.0.50", DestinationPort: "80", Host: "www.163.com"}},
		{Metadata: ConnMetadata{SourceIP: "192.168.0.50", DestinationPort: "6881", Host: "tracker.example", SniffHost: "bt.example"}},
		{Metadata: ConnMetadata{SourceIP: "192.168.0.50", DestinationPort: "6882"}},
		{Metadata: ConnMetadata{SourceIP: "192.168.0.50", DestinationPort: "6883"}},
		{Metadata: ConnMetadata{SourceIP: "192.168.0.20", DestinationPort: "443", Host: "github.com"}},
		{Metadata: ConnMetadata{SourceIP: "192.168.0.20", DestinationPort: "53"}},
	}
	top, total, web, highPort := AggregateConnections(conns)
	if total != 7 || web != 3 || highPort != 3 {
		t.Fatalf("聚合统计错误: total=%d web=%d high=%d", total, web, highPort)
	}
	if top[0].IP != "192.168.0.50" || top[0].HighPort != 3 || top[0].Total != 5 {
		t.Errorf("Top 源 IP 聚合错误: %+v", top[0])
	}
	if len(top[0].Hosts) != 3 {
		t.Errorf("示例主机应保留 3 个（含 tracker）: %v", top[0].Hosts)
	}
}

func TestBuildGroupsAndMisconfigured(t *testing.T) {
	proxies := map[string]ProxyInfo{
		"Proxies": {Name: "Proxies", Type: "Select", Now: "HK", All: []string{"HK", "DIRECT"}},
		"🎯Direct": {Name: "🎯Direct", Type: "Select", Now: "HK", All: []string{"DIRECT", "HK"}},
		"✈️Final": {Name: "✈️Final", Type: "Select", Now: "DIRECT", All: []string{"DIRECT", "Proxies"}},
		"HK":      {Name: "HK", Type: "Shadowsocks", History: []HistoryItem{{Delay: 88}}},
		"DIRECT":  {Name: "DIRECT", Type: "Direct"},
	}
	groups, suspicious := BuildGroups(proxies)
	if len(groups) != 3 {
		t.Fatalf("应识别 3 个策略组, 实际 %d", len(groups))
	}
	if len(suspicious) != 1 || suspicious[0] != "🎯Direct" {
		t.Errorf("直连组误选检测错误: %v", suspicious)
	}
	if groups[0].Name != "Proxies" {
		t.Errorf("策略组排序应将 Proxies 置顶: %+v", groups)
	}
	if groups[0].Delay != 88 {
		t.Errorf("策略组延迟应取当前节点延迟: %+v", groups[0])
	}
	if !IsDirectName("DIRECT") || !IsDirectName("🎯 直连") || IsDirectName("HK 01") {
		t.Errorf("IsDirectName 判定错误")
	}
}

func TestRingBuffer(t *testing.T) {
	r := NewRing(3)
	for i := 0; i < 5; i++ {
		r.Add(LogEntry{TS: int64(1000 + i), Type: "warning", Payload: "msg"})
	}
	list := r.List()
	if len(list) != 3 || list[0].TS != 1002 || list[2].TS != 1004 {
		t.Errorf("环形缓冲区覆盖逻辑错误: %+v", list)
	}
	since := r.Since(1003)
	if len(since) != 2 || since[0].TS != 1003 {
		t.Errorf("Since 过滤错误: %+v", since)
	}
	if r.Size() != 3 {
		t.Errorf("Size 错误: %d", r.Size())
	}
	if NewRing(0).cap != 200 {
		t.Errorf("默认容量应为 200")
	}
}
