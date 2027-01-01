package clash

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"netpulse/internal/config"
)

func TestLookupWithMockMihomo(t *testing.T) {
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	var gotAuth string
	withAuth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			h(w, r)
		}
	}
	mux.HandleFunc("/version", withAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, VersionResp{Version: "v1.19.0", Meta: true})
	}))
	mux.HandleFunc("/configs", withAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, ConfigsResp{Mode: "rule", MixedPort: 7890})
	}))
	mux.HandleFunc("/proxies", withAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]ProxyInfo{
			"Proxies": {Name: "Proxies", Type: "Select", Now: "HK", All: []string{"HK", "DIRECT"}},
			"HK":      {Name: "HK", Type: "Shadowsocks", History: []HistoryItem{{Delay: 66}}},
			"DIRECT":  {Name: "DIRECT", Type: "Direct"},
		})
	}))
	mux.HandleFunc("/rules", withAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, RulesResp{Rules: []Rule{
			{Type: "DOMAIN-SUFFIX", Payload: "google.com", Proxy: "Proxies"},
			{Type: "MATCH", Payload: "", Proxy: "DIRECT"},
		}})
	}))
	mux.HandleFunc("/connections", withAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, ConnectionsResp{
			DownloadTotal: 2048, UploadTotal: 1024,
			Connections: []Connection{
				{Metadata: ConnMetadata{SourceIP: "192.168.0.8", Host: "www.google.com", DestinationIP: "198.18.0.5", DestinationPort: "443"}, Upload: 100, Download: 200, Rule: "DomainSuffix", RulePayload: "google.com", Chains: []string{"Proxies", "HK"}},
				{Metadata: ConnMetadata{SourceIP: "192.168.0.9", DestinationIP: "1.2.3.4", DestinationPort: "6881"}},
			},
		})
	}))
	mux.HandleFunc("/dns/query", withAuth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"Status": 0,
			"Answer": []map[string]any{{"name": "www.google.com", "type": 1, "TTL": 1, "data": "198.18.0.5"}},
		})
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mgr := NewManager(func() *config.Settings {
		s := config.Defaults()
		s.OpenClash.Enabled = true
		s.OpenClash.BaseURL = srv.URL
		s.OpenClash.Secret = "test-secret"
		return s
	}, nil)

	v, err := mgr.Test(context.Background(), srv.URL, "test-secret")
	if err != nil || v.Version != "v1.19.0" {
		t.Fatalf("Test 失败: %v %+v", err, v)
	}

	snap := mgr.Refresh(context.Background())
	if !snap.OK || snap.Mode != "rule" || snap.TotalConnections != 2 || snap.HighPortConnections != 1 {
		t.Fatalf("快照异常: %+v", snap)
	}
	if len(snap.Groups) != 1 || snap.Groups[0].Name != "Proxies" {
		t.Errorf("策略组异常: %+v", snap.Groups)
	}
	if snap.TopTalkers[0].IP != "192.168.0.9" {
		t.Errorf("TopTalkers 应按高端口优先排序: %+v", snap.TopTalkers)
	}

	res, err := mgr.Lookup(context.Background(), "https://www.google.com/search")
	if err != nil {
		t.Fatalf("Lookup 失败: %v", err)
	}
	if !res.FakeIP || len(res.IPs) == 0 || res.IPs[0] != "198.18.0.5" {
		t.Errorf("Fake-IP 解析错误: %+v", res)
	}
	if res.Rule == nil || res.Rule.Proxy != "Proxies" || res.Rule.Index != 1 {
		t.Errorf("规则匹配错误: %+v", res.Rule)
	}
	if res.FinalNode != "HK" || res.FinalDelay != 66 {
		t.Errorf("出口节点错误: final=%q delay=%d", res.FinalNode, res.FinalDelay)
	}
	if len(res.MatchedConnections) != 1 || res.MatchedConnections[0].SourceIP != "192.168.0.8" {
		t.Errorf("匹配连接错误: %+v", res.MatchedConnections)
	}
	if gotAuth != "Bearer test-secret" {
		t.Errorf("未携带 Bearer Token: %q", gotAuth)
	}
	if _, err := mgr.Lookup(context.Background(), "  "); err == nil || !strings.Contains(err.Error(), "域名") {
		t.Errorf("空域名应报错: %v", err)
	}
}

func TestRefreshUnreachableAndDisabled(t *testing.T) {
	disabled := NewManager(func() *config.Settings { return config.Defaults() }, nil)
	snap := disabled.Refresh(context.Background())
	if snap.Enabled || snap.OK {
		t.Errorf("未配置时应为禁用状态: %+v", snap)
	}

	enabled := NewManager(func() *config.Settings {
		s := config.Defaults()
		s.OpenClash.Enabled = true
		s.OpenClash.BaseURL = "http://127.0.0.1:1"
		return s
	}, nil)
	snap = enabled.Refresh(context.Background())
	if !snap.Enabled || snap.OK || snap.Error == "" {
		t.Errorf("不可达地址应返回错误: %+v", snap)
	}
}
