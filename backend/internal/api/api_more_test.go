package api

import (
	"net/http"
	"testing"
)

func TestFunctionalNetworkAndPingValidation(t *testing.T) {
	r, _ := newTestAPI(t)
	w := doJSON(t, r, http.MethodGet, "/api/network", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("network 状态码 %d", w.Code)
	}
	resp := decode[networkResponse](t, w)
	if resp.Info.Hostname == "" {
		t.Errorf("应返回主机名")
	}
	if resp.Pings == nil {
		t.Errorf("pings 应为空数组")
	}

	w = doJSON(t, r, http.MethodPost, "/api/network/ping", map[string]string{"ip": "not-an-ip"})
	if w.Code != http.StatusBadRequest {
		t.Errorf("非法 IP 应返回 400: %d", w.Code)
	}
	w = doJSON(t, r, http.MethodPost, "/api/network/ping", map[string]string{"ip": ""})
	if w.Code != http.StatusBadRequest {
		t.Errorf("空 IP 应返回 400: %d", w.Code)
	}
}

func TestFunctionalClashEndpoints(t *testing.T) {
	r, _ := newTestAPI(t)

	w := doJSON(t, r, http.MethodGet, "/api/clash/status", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("clash status 状态码 %d", w.Code)
	}
	snap := decode[map[string]any](t, w)
	if snap["enabled"] != false || snap["ok"] != false {
		t.Errorf("默认应禁用: %v", snap)
	}

	w = doJSON(t, r, http.MethodGet, "/api/clash/logs", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("clash logs 状态码 %d", w.Code)
	}
	logs := decode[struct {
		Logs []any `json:"logs"`
	}](t, w)
	if logs.Logs == nil {
		t.Errorf("logs 应为空数组而非 null")
	}

	// 空域名应 400
	w = doJSON(t, r, http.MethodPost, "/api/clash/lookup", map[string]string{})
	if w.Code != http.StatusBadRequest {
		t.Errorf("空域名应返回 400: %d", w.Code)
	}

	// OpenClash 未启用时仍可返回本机解析结果 + 提示
	w = doJSON(t, r, http.MethodPost, "/api/clash/lookup", map[string]string{"domain": "https://localhost/path"})
	if w.Code != http.StatusOK {
		t.Fatalf("lookup 状态码 %d: %s", w.Code, w.Body.String())
	}
	res := decode[map[string]any](t, w)
	if res["domain"] != "localhost" {
		t.Errorf("域名未规范化: %v", res["domain"])
	}
	if res["note"] == "" {
		t.Errorf("未启用 OpenClash 应给出提示 note")
	}
}

func TestFunctionalDiagnosticsEndpoints(t *testing.T) {
	r, _ := newTestAPI(t)

	w := doJSON(t, r, http.MethodGet, "/api/diagnostics", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("报告列表状态码 %d", w.Code)
	}
	list := decode[struct {
		Reports []any `json:"reports"`
	}](t, w)
	if list.Reports == nil || len(list.Reports) != 0 {
		t.Errorf("初始报告列表应为空数组: %v", list.Reports)
	}

	if w := doJSON(t, r, http.MethodGet, "/api/diagnostics/999", nil); w.Code != http.StatusNotFound {
		t.Errorf("不存在的报告应返回 404: %d", w.Code)
	}
	if w := doJSON(t, r, http.MethodGet, "/api/diagnostics/abc", nil); w.Code != http.StatusBadRequest {
		t.Errorf("非法 ID 应返回 400: %d", w.Code)
	}
	if w := doJSON(t, r, http.MethodPost, "/api/diagnostics/999/ai", nil); w.Code != http.StatusNotFound {
		t.Errorf("AI 分析不存在报告应返回 404: %d", w.Code)
	}
	if w := doJSON(t, r, http.MethodPost, "/api/diagnostics/abc/ai", nil); w.Code != http.StatusBadRequest {
		t.Errorf("AI 分析非法 ID 应返回 400: %d", w.Code)
	}

	// 目标不存在应 400
	w = doJSON(t, r, http.MethodPost, "/api/diagnostics/run", map[string]string{"mode": "target", "targetId": "missing"})
	if w.Code != http.StatusBadRequest {
		t.Errorf("不存在的目标应返回 400: %d", w.Code)
	}
	// 域名模式缺域名应 400
	w = doJSON(t, r, http.MethodPost, "/api/diagnostics/run", map[string]string{"mode": "domain", "domain": "  "})
	if w.Code != http.StatusBadRequest {
		t.Errorf("空域名诊断应返回 400: %d", w.Code)
	}
	// 非法请求体应 400
	w = doJSON(t, r, http.MethodPost, "/api/diagnostics/run", "not-a-struct")
	if w.Code != http.StatusBadRequest {
		t.Errorf("非法请求体应返回 400: %d", w.Code)
	}
}

func TestFunctionalHistoryRanges(t *testing.T) {
	r, _ := newTestAPI(t)
	cases := map[string]int{"1h": 60, "6h": 300, "24h": 900, "7d": 3600}
	for rng, wantBucket := range cases {
		w := doJSON(t, r, http.MethodGet, "/api/history?range="+rng, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("history %s 状态码 %d", rng, w.Code)
		}
		resp := decode[historyResponse](t, w)
		if resp.Range != rng || resp.BucketSec != wantBucket {
			t.Errorf("range=%s 聚合桶错误: %+v", rng, resp)
		}
		if len(resp.Series) != 12 {
			t.Errorf("range=%s 应返回 12 条序列: %d", rng, len(resp.Series))
		}
		if resp.To <= resp.From {
			t.Errorf("时间范围错误: from=%d to=%d", resp.From, resp.To)
		}
	}
	// 单目标过滤
	w := doJSON(t, r, http.MethodGet, "/api/history?range=1h&target=jd", nil)
	resp := decode[historyResponse](t, w)
	if len(resp.Series) != 1 || resp.Series[0].TargetID != "jd" {
		t.Errorf("目标过滤失败: %+v", resp.Series)
	}
}

func TestFunctionalStaticAndSPA(t *testing.T) {
	r, _ := newTestAPI(t)

	w := doJSON(t, r, http.MethodGet, "/", nil)
	if w.Code != http.StatusOK || !contains(w.Header().Get("Content-Type"), "text/html") {
		t.Errorf("首页应返回 HTML: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	if !contains(w.Body.String(), "<!doctype html>") {
		t.Errorf("首页内容异常: %s", w.Body.String()[:minInt(120, len(w.Body.String()))])
	}

	// SPA 路由回退
	w = doJSON(t, r, http.MethodGet, "/diagnostics/123", nil)
	if w.Code != http.StatusOK || !contains(w.Body.String(), "<!doctype html>") {
		t.Errorf("SPA 路由应回退到 index.html: %d", w.Code)
	}

	// 未知 API 返回 JSON 404
	w = doJSON(t, r, http.MethodGet, "/api/not-exists", nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("未知 API 应返回 404: %d", w.Code)
	}
	if body := decode[map[string]string](t, w); body["error"] == "" {
		t.Errorf("404 应返回 JSON error")
	}
}

func TestFunctionalWebSocketUpgrade(t *testing.T) {
	r, _ := newTestAPI(t)
	// 非 WebSocket 请求应被拒绝（不 panic）
	w := doJSON(t, r, http.MethodGet, "/api/ws", nil)
	if w.Code == http.StatusOK {
		t.Errorf("非升级请求不应返回 200: %d", w.Code)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
