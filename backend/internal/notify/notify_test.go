package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"netpulse/internal/config"
	"netpulse/internal/model"
)

func TestSendDiagnosticDisabledNoop(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
	defer srv.Close()

	n := New(func() *config.Settings {
		s := config.Defaults()
		s.Notify.Enabled = false
		s.Notify.WebhookURL = srv.URL
		return s
	}, nil)
	n.SendDiagnostic(context.Background(), &model.DiagnosticReport{TargetName: "t"})
	if called {
		t.Error("未启用时不应发送通知")
	}
}

func TestSendDiagnosticChannels(t *testing.T) {
	var mu sync.Mutex
	paths := []string{}
	bodies := map[string]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, r.URL.Path)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies[r.URL.Path] = body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := New(func() *config.Settings {
		s := config.Defaults()
		s.Notify.Enabled = true
		s.Notify.WebhookURL = srv.URL + "/hook"
		s.Notify.FeishuURL = srv.URL + "/feishu"
		s.Notify.BarkURL = ""
		return s
	}, nil)
	rep := &model.DiagnosticReport{
		ID: 7, TS: 1000, Trigger: "auto", TargetName: "京东", Domain: "www.jd.com",
		Conclusion: model.Conclusion{
			FaultModel: "BT_CONGESTION", Title: "BT/P2P 并发拥塞", Severity: "warning",
			Confidence: 0.88, RootCause: "BT 打满连接", Recommendations: []string{"限速"}, Evidence: []string{"e"},
		},
	}
	n.SendDiagnostic(context.Background(), rep)
	if len(paths) != 2 {
		t.Fatalf("应发送 2 条通知, 实际 %v", paths)
	}
	hook := bodies["/hook"]
	if hook["event"] != "diagnostic_report" || hook["faultModel"] != "BT_CONGESTION" {
		t.Errorf("通用 Webhook 载荷错误: %+v", hook)
	}
	feishu := bodies["/feishu"]
	if feishu["msg_type"] != "text" {
		t.Errorf("飞书载荷错误: %+v", feishu)
	}
	content, _ := feishu["content"].(map[string]any)
	text, _ := content["text"].(string)
	if text == "" {
		t.Errorf("飞书文本为空")
	}
	// nil 报告不应 panic
	n.SendDiagnostic(context.Background(), nil)
}
