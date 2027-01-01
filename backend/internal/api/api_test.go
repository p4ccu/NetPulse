package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"netpulse/internal/clash"
	"netpulse/internal/config"
	"netpulse/internal/diag"
	"netpulse/internal/hub"
	"netpulse/internal/netinfo"
	"netpulse/internal/notify"
	"netpulse/internal/prober"
	"netpulse/internal/store"
)

func newTestAPI(t *testing.T) (*gin.Engine, *config.Manager) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "api-test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	mgr := config.NewManager(st)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	set := mgr.Get
	ins := netinfo.New()
	h := hub.New()
	cm := clash.NewManager(set, log)
	pr := prober.New(st, set, log)
	nt := notify.New(set, log)
	eng := diag.New(st, set, cm, ins, pr, h, nt, log)
	r := NewRouter(Deps{
		Store: st, Settings: mgr, Inspector: ins, Clash: cm, Engine: eng,
		Prober: pr, Hub: h, Version: "test-1.0.0", Log: log,
	})
	return r, mgr
}

func doJSON(t *testing.T, r http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("解析响应失败: %v (%s)", err, w.Body.String())
	}
	return out
}

func TestFunctionalHealth(t *testing.T) {
	r, _ := newTestAPI(t)

	w := doJSON(t, r, http.MethodGet, "/healthz", nil)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "ok" {
		t.Errorf("/healthz 异常: %d %q", w.Code, w.Body.String())
	}

	w = doJSON(t, r, http.MethodGet, "/api/health", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("/api/health 状态码 %d", w.Code)
	}
	body := decode[map[string]any](t, w)
	if body["status"] != "ok" || body["version"] != "test-1.0.0" {
		t.Errorf("/api/health 响应异常: %v", body)
	}
}

func TestFunctionalOverview(t *testing.T) {
	r, _ := newTestAPI(t)
	w := doJSON(t, r, http.MethodGet, "/api/overview", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("overview 状态码 %d: %s", w.Code, w.Body.String())
	}
	ov := decode[overviewResponse](t, w)
	if ov.Version != "test-1.0.0" {
		t.Errorf("版本字段错误: %q", ov.Version)
	}
	if len(ov.Targets) != 12 {
		t.Errorf("默认应有 12 个目标（国内 7 + 海外 5）: %d", len(ov.Targets))
	}
	if ov.Domestic.Total != 7 || ov.Overseas.Total != 5 {
		t.Errorf("国内外目标分组错误: %+v %+v", ov.Domestic, ov.Overseas)
	}
	if len(ov.Targets) > 0 && ov.Targets[0].Target.ID != "bilibili" {
		t.Errorf("国内默认首选应为 bilibili（置顶）: %q", ov.Targets[0].Target.ID)
	}
	if ov.Domestic.Status == "" || ov.Network.Hostname == "" {
		t.Errorf("概览字段缺失: %+v", ov.Network)
	}
	if ov.Clash.Enabled {
		t.Errorf("默认不应启用 OpenClash")
	}
	for _, card := range ov.Targets {
		if card.Recent == nil {
			t.Errorf("recent 应为空数组而非 null: %+v", card.Target.ID)
		}
	}
}

func TestFunctionalSettingsLifecycle(t *testing.T) {
	r, _ := newTestAPI(t)
	w := doJSON(t, r, http.MethodGet, "/api/settings", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("读取设置失败: %d", w.Code)
	}
	settings := decode[config.Settings](t, w)
	settings.Thresholds.DomesticWarnMS = 1500
	settings.Local.BypassRouterIP = "10.0.0.2"

	w = doJSON(t, r, http.MethodPut, "/api/settings", settings)
	if w.Code != http.StatusOK {
		t.Fatalf("保存设置失败: %d %s", w.Code, w.Body.String())
	}
	saved := decode[config.Settings](t, w)
	if saved.Thresholds.DomesticWarnMS != 1500 {
		t.Errorf("阈值未保存: %d", saved.Thresholds.DomesticWarnMS)
	}
	w = doJSON(t, r, http.MethodGet, "/api/settings", nil)
	again := decode[config.Settings](t, w)
	if again.Local.BypassRouterIP != "10.0.0.2" {
		t.Errorf("设置未持久化: %+v", again.Local)
	}

	// 非法 URL 应 400
	bad := again
	bad.Targets[0].URL = "not-a-url"
	w = doJSON(t, r, http.MethodPut, "/api/settings", bad)
	if w.Code != http.StatusBadRequest {
		t.Errorf("非法设置应返回 400: %d", w.Code)
	}
	errBody := decode[map[string]string](t, w)
	if errBody["error"] == "" {
		t.Errorf("400 响应应包含 error 字段")
	}

	// 非法 JSON 应 400
	req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader("{bad json"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("非法 JSON 应返回 400: %d", rec.Code)
	}
}

func TestFunctionalTargetsEndpoints(t *testing.T) {
	r, _ := newTestAPI(t)
	w := doJSON(t, r, http.MethodGet, "/api/targets", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("读取目标失败: %d", w.Code)
	}
	got := decode[struct {
		Targets []struct {
			ID string `json:"id"`
		} `json:"targets"`
	}](t, w)
	if len(got.Targets) != 12 {
		t.Errorf("默认目标数错误: %d", len(got.Targets))
	}

	newTargets := []map[string]any{{
		"id": "custom", "name": "自定义", "url": "https://example.com/", "region": "overseas",
		"enabled": true, "intervalSec": 30, "timeoutMs": 5000, "warnMs": 2000,
	}}
	w = doJSON(t, r, http.MethodPut, "/api/targets", newTargets)
	if w.Code != http.StatusOK {
		t.Fatalf("更新目标失败: %d %s", w.Code, w.Body.String())
	}

	// 空目标列表应 400
	w = doJSON(t, r, http.MethodPut, "/api/targets", []map[string]any{})
	if w.Code != http.StatusBadRequest {
		t.Errorf("空目标列表应返回 400: %d", w.Code)
	}

	// 非法 URL 应 400
	w = doJSON(t, r, http.MethodPut, "/api/targets", []map[string]any{{"id": "x", "name": "x", "url": "ftp://x"}})
	if w.Code != http.StatusBadRequest {
		t.Errorf("非法 URL 应返回 400: %d", w.Code)
	}

	// 表单校验：测试 OpenClash 未填地址应 400
	w = doJSON(t, r, http.MethodPost, "/api/settings/test-openclash", map[string]string{})
	if w.Code != http.StatusBadRequest {
		t.Errorf("未填地址应返回 400: %d", w.Code)
	}
}
