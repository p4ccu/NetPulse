// Package notify 实现 Webhook / Bark / 飞书 告警通知。
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"netpulse/internal/config"
	"netpulse/internal/model"
)

// Notifier 通知发送器
type Notifier struct {
	settings func() *config.Settings
	httpc    *http.Client
	log      *slog.Logger
}

// New 创建通知器
func New(settings func() *config.Settings, log *slog.Logger) *Notifier {
	if log == nil {
		log = slog.Default()
	}
	return &Notifier{settings: settings, httpc: &http.Client{Timeout: 10 * time.Second}, log: log}
}

// SendDiagnostic 将诊断结论推送到已配置的通道
func (n *Notifier) SendDiagnostic(ctx context.Context, rep *model.DiagnosticReport) {
	cfg := n.settings()
	if !cfg.Notify.Enabled || rep == nil {
		return
	}
	title := fmt.Sprintf("[NetPulse] %s · %s", rep.TargetName, rep.Conclusion.Title)
	body := fmt.Sprintf("根因：%s\n置信度：%.0f%%\n建议：%s",
		rep.Conclusion.RootCause, rep.Conclusion.Confidence*100,
		strings.Join(rep.Conclusion.Recommendations, "；"))

	if url := strings.TrimSpace(cfg.Notify.WebhookURL); url != "" {
		n.postJSON(ctx, "webhook", url, map[string]any{
			"event": "diagnostic_report", "reportId": rep.ID, "ts": rep.TS, "trigger": rep.Trigger,
			"targetName": rep.TargetName, "domain": rep.Domain, "faultModel": rep.Conclusion.FaultModel,
			"severity": rep.Conclusion.Severity, "confidence": rep.Conclusion.Confidence,
			"rootCause": rep.Conclusion.RootCause, "recommendations": rep.Conclusion.Recommendations,
			"evidence": rep.Conclusion.Evidence,
		})
	}
	if url := strings.TrimSpace(cfg.Notify.BarkURL); url != "" {
		n.postJSON(ctx, "bark", url, map[string]any{"title": title, "body": body})
	}
	if url := strings.TrimSpace(cfg.Notify.FeishuURL); url != "" {
		n.postJSON(ctx, "feishu", url, map[string]any{
			"msg_type": "text", "content": map[string]string{"text": title + "\n" + body},
		})
	}
}

func (n *Notifier) postJSON(ctx context.Context, channel, url string, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		n.log.Warn("notify: build request failed", "channel", channel, "err", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.httpc.Do(req)
	if err != nil {
		n.log.Warn("notify: send failed", "channel", channel, "err", err)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 400 {
		n.log.Warn("notify: non-2xx response", "channel", channel, "status", resp.StatusCode)
	}
}
