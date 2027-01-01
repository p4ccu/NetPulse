package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"netpulse/internal/config"
	"netpulse/internal/model"
)

func TestAnalyzeDisabled(t *testing.T) {
	cfg := config.Defaults().LLM
	cfg.Enabled = false
	if _, err := Analyze(context.Background(), cfg, &model.DiagnosticReport{}); err == nil || !strings.Contains(err.Error(), "未启用") {
		t.Errorf("未启用应直接报错: %v", err)
	}
}

func TestAnalyzeWithMockServer(t *testing.T) {
	var gotAuth, gotPath, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		buf := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(buf)
		gotBody = string(buf)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": "1) 结论复核 …"}}},
		})
	}))
	defer srv.Close()

	cfg := config.LLMConfig{Enabled: true, BaseURL: srv.URL + "/v1", APIKey: "sk-test", Model: "gpt-test"}
	rep := &model.DiagnosticReport{
		TargetName: "京东", Domain: "www.jd.com",
		Conclusion: model.Conclusion{FaultModel: "BT_CONGESTION", Title: "BT/P2P 拥塞", Confidence: 0.8},
		Stages: []model.StageResult{
			{Index: 4, Name: "短时定向抓包", Status: "warning", Summary: "重传", Data: map[string]any{
				"rawLines": []string{"line1", "line2"}, "chains": "big", "pattern": "SYN 重传",
			}},
		},
	}
	out, err := Analyze(context.Background(), cfg, rep)
	if err != nil {
		t.Fatalf("分析失败: %v", err)
	}
	if out != "1) 结论复核 …" {
		t.Errorf("响应解析错误: %q", out)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("请求路径错误: %s", gotPath)
	}
	if gotAuth != "Bearer sk-test" {
		t.Errorf("未携带 API Key: %q", gotAuth)
	}
	if !strings.Contains(gotBody, "gpt-test") || strings.Contains(gotBody, "rawLines") {
		t.Errorf("请求体应包含模型且剔除原始抓包行: %s", gotBody[:min(len(gotBody), 300)])
	}
}

func TestAnalyzeServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"message":"upstream boom"}}`))
	}))
	defer srv.Close()

	cfg := config.LLMConfig{Enabled: true, BaseURL: srv.URL, Model: "m"}
	if _, err := Analyze(context.Background(), cfg, &model.DiagnosticReport{}); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("服务端错误应透传: %v", err)
	}
}

func TestAnalyzeIncompleteConfig(t *testing.T) {
	cfg := config.LLMConfig{Enabled: true, BaseURL: "", Model: ""}
	if _, err := Analyze(context.Background(), cfg, &model.DiagnosticReport{}); err == nil || !strings.Contains(err.Error(), "不完整") {
		t.Errorf("配置不完整应报错: %v", err)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
