package diag

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"netpulse/internal/config"
)

// 公共 DoH 目标必须走 HTTPS/443，且不能依赖 UDP/53
func TestPublicDoHTargetsUseHTTPS(t *testing.T) {
	if len(publicDoHTargets) != 2 {
		t.Fatalf("应有 2 个公共 DoH 基准，实际 %d", len(publicDoHTargets))
	}
	labels := map[string]bool{}
	for _, tg := range publicDoHTargets {
		labels[tg.label] = true
		if len(tg.wireURLs) == 0 {
			t.Errorf("%s 缺少 DoH wireformat 端点", tg.label)
		}
		for _, u := range tg.wireURLs {
			if !strings.HasPrefix(u, "https://") {
				t.Errorf("%s 端点必须使用 HTTPS: %s", tg.label, u)
			}
			if strings.Contains(u, ":53/") || strings.HasSuffix(u, ":53") {
				t.Errorf("%s 端点不得使用 53 端口: %s", tg.label, u)
			}
		}
		if tg.jsonURL != "" && !strings.HasPrefix(tg.jsonURL, "https://") {
			t.Errorf("%s JSON 端点必须使用 HTTPS: %s", tg.label, tg.jsonURL)
		}
	}
	if !labels["alidns"] || !labels["dnspod"] {
		t.Errorf("公共 DoH 应包含 alidns 与 dnspod: %v", labels)
	}
}

// RFC 8484 wireformat：POST application/dns-message
func TestQueryDoHWireformat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/dns-query" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			http.Error(w, "bad content type", http.StatusUnsupportedMediaType)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var q dns.Msg
		if err := q.Unpack(body); err != nil || len(q.Question) == 0 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(&q)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("142.250.72.14"),
		})
		out, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	defer srv.Close()

	res := queryDoH(context.Background(), dohTarget{label: "alidns", wireURLs: []string{srv.URL + "/dns-query"}}, "www.google.com")
	if !res.Resolved || len(res.Answers) != 1 || res.Answers[0] != "142.250.72.14" {
		t.Fatalf("DoH wireformat 解析失败: %+v", res)
	}
	if res.Method != "doh" || !strings.Contains(res.Note, "DoH 直连基准") {
		t.Errorf("DoH 结果应标注方法与基准说明: %+v", res)
	}
	if res.FakeIP {
		t.Errorf("真实 IP 不应标记 FakeIP")
	}
}

// wireformat 失败时回退 JSON API
func TestQueryDoHJSONFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dns-query":
			http.Error(w, "wireformat blocked", http.StatusInternalServerError)
		case "/resolve":
			if r.URL.Query().Get("name") != "www.google.com" || r.URL.Query().Get("type") != "A" {
				http.Error(w, "bad query", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/dns-json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Status": 0,
				"Answer": []map[string]any{{"name": "www.google.com", "type": 1, "TTL": 60, "data": "142.250.72.15"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tg := dohTarget{label: "dnspod", wireURLs: []string{srv.URL + "/dns-query"}, jsonURL: srv.URL + "/resolve"}
	res := queryDoH(context.Background(), tg, "www.google.com")
	if !res.Resolved || len(res.Answers) != 1 || res.Answers[0] != "142.250.72.15" {
		t.Fatalf("DoH JSON 回退失败: %+v", res)
	}
	if res.Server != srv.URL+"/resolve" {
		t.Errorf("应记录实际使用的 JSON 端点: %s", res.Server)
	}
	if res.RCode != "NOERROR" || !strings.Contains(res.Note, "DoH") {
		t.Errorf("JSON 回退元数据错误: %+v", res)
	}
}

func TestQueryDoHFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer srv.Close()
	tg := dohTarget{label: "alidns", wireURLs: []string{srv.URL + "/dns-query"}, jsonURL: srv.URL + "/resolve"}
	res := queryDoH(context.Background(), tg, "www.google.com")
	if res.Resolved {
		t.Fatalf("全部端点失败不应解析成功: %+v", res)
	}
	if res.RCode != "ERROR" || !strings.Contains(res.Error, "DoH 查询失败") {
		t.Errorf("失败结果应带明确错误: %+v", res)
	}

	// 无任何端点 → SKIPPED
	skipped := queryDoH(context.Background(), dohTarget{label: "alidns"}, "www.google.com")
	if skipped.RCode != "SKIPPED" {
		t.Errorf("空端点应标记 SKIPPED: %+v", skipped)
	}
}

// DNS 分类：系统 DNS 返回 Fake-IP、DoH 基准返回真实 IP → 应展示真实 IP 且不误报 Fake-IP 未生效
func TestClassifyDNSWithDoHBaseline(t *testing.T) {
	cfg := config.Defaults()
	d := &DNSStageData{
		Domain: "www.google.com",
		Results: []DNSProbeResult{
			{Label: "system", Server: "192.168.0.2", Method: "udp", RTTMS: 2, Resolved: true, Answers: []string{"198.18.0.9"}, FakeIP: true},
			{Label: "bypass", Server: "192.168.0.2:53", Method: "udp", RTTMS: 2, Resolved: true, Answers: []string{"198.18.0.9"}, FakeIP: true},
			{Label: "alidns", Server: "https://223.5.5.5/dns-query", Method: "doh", RTTMS: 180, Resolved: true, Answers: []string{"142.250.72.14"}},
			{Label: "dnspod", Server: "https://doh.pub/dns-query", Method: "doh", RTTMS: 200, Resolved: true, Answers: []string{"142.250.72.14"}},
		},
	}
	classifyDNS(d, cfg)
	if !d.SystemOK || !d.PublicOK || !d.FakeIPActive || d.FakeIPNotEffective {
		t.Fatalf("分类标志错误: %+v", d)
	}
	if !strings.Contains(d.Summary, "公共 DoH 直连基准解析正常") {
		t.Errorf("摘要应说明公共 DoH 直连基准: %s", d.Summary)
	}
	if !strings.Contains(d.Summary, "142.250.72.14") {
		t.Errorf("摘要应展示 DoH 基准真实解析 IP: %s", d.Summary)
	}
	if strings.Contains(d.Summary, "Fake-IP 未生效") {
		t.Errorf("不应误报 Fake-IP 未生效: %s", d.Summary)
	}
}

// 系统 DNS 明显慢于 DoH 基准时才判 SystemSlow（DoH 含 TLS 开销，不能沿用 150ms 绝对阈值）
func TestClassifyDNSSystemSlowVsDoH(t *testing.T) {
	cfg := config.Defaults()
	d := &DNSStageData{
		Domain: "www.jd.com",
		Results: []DNSProbeResult{
			{Label: "system", Server: "192.168.0.2", Method: "udp", RTTMS: 900, Resolved: true, Answers: []string{"198.18.0.5"}, FakeIP: true},
			{Label: "alidns", Server: "https://223.5.5.5/dns-query", Method: "doh", RTTMS: 160, Resolved: true, Answers: []string{"122.192.6.1"}},
			{Label: "dnspod", Server: "https://doh.pub/dns-query", Method: "doh", RTTMS: 170, Resolved: true, Answers: []string{"122.192.6.1"}},
		},
	}
	classifyDNS(d, cfg)
	if !d.SystemSlow {
		t.Errorf("系统 900ms vs DoH 160ms 应判 SystemSlow")
	}

	d2 := &DNSStageData{
		Domain: "www.jd.com",
		Results: []DNSProbeResult{
			{Label: "system", Server: "192.168.0.2", Method: "udp", RTTMS: 60, Resolved: true, Answers: []string{"198.18.0.5"}, FakeIP: true},
			{Label: "alidns", Server: "https://223.5.5.5/dns-query", Method: "doh", RTTMS: 240, Resolved: true, Answers: []string{"122.192.6.1"}},
		},
	}
	classifyDNS(d2, cfg)
	if d2.SystemSlow {
		t.Errorf("DoH 含 TLS 开销（240ms 慢于系统 60ms）不应判系统慢")
	}
}
