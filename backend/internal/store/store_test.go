package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"netpulse/internal/model"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "store-test.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func mustProbe(t *testing.T, st *Store, targetID string, ts int64, success bool, total float64) {
	t.Helper()
	r := &model.ProbeResult{
		TS: ts, TargetID: targetID, TargetName: targetID, URL: "https://" + targetID, Region: model.RegionDomestic,
		DNSMS: 5, TCPMS: 10, TLSMS: 20, TTFBMS: 30, TotalMS: total, RemoteIP: "198.18.0.1", IsFakeIP: true,
		HTTPStatus: 200, Success: success,
	}
	if !success {
		r.ErrorType = model.ErrTCPTimeout
		r.ErrorMsg = "timeout"
	}
	if err := st.InsertProbe(context.Background(), r); err != nil {
		t.Fatalf("insert probe: %v", err)
	}
	if r.ID == 0 {
		t.Fatal("InsertProbe 未回填 ID")
	}
}

func TestProbeQueries(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	// 目标 A：4 条（含失败），目标 B：2 条
	mustProbe(t, st, "a", 1000, true, 100)
	mustProbe(t, st, "a", 2000, true, 200)
	mustProbe(t, st, "a", 70000, false, 8000)
	mustProbe(t, st, "a", 130000, true, 300)
	mustProbe(t, st, "b", 1000, true, 50)
	mustProbe(t, st, "b", 62000, true, 60)

	latest, err := st.LatestProbes(ctx)
	if err != nil {
		t.Fatalf("latest: %v", err)
	}
	if latest["a"].TotalMS != 300 || latest["b"].TotalMS != 60 {
		t.Errorf("最新结果异常: %+v", latest)
	}

	recent, err := st.RecentProbes(ctx, "a", 2)
	if err != nil {
		t.Fatalf("recent: %v", err)
	}
	if len(recent) != 2 || recent[0].TS != 70000 || recent[1].TS != 130000 {
		t.Errorf("最近结果应为时间正序最后 2 条: %+v", recent)
	}

	series, err := st.Series(ctx, "a", 0, 200000, 60000)
	if err != nil {
		t.Fatalf("series: %v", err)
	}
	if len(series) != 3 {
		t.Fatalf("应有 3 个聚合桶, 实际 %d", len(series))
	}
	if series[0].TS != 0 || series[0].Total != 2 || series[0].Success != 2 {
		t.Errorf("首个聚合桶统计异常: %+v", series[0])
	}
	if series[1].TS != 60000 || series[1].Total != 1 || series[1].Success != 0 || series[1].MaxTotal != 8000 {
		t.Errorf("第二个聚合桶（失败样本）统计异常: %+v", series[1])
	}

	avail, err := st.Availability(ctx, "a", 0)
	if err != nil {
		t.Fatalf("availability: %v", err)
	}
	if avail.Total != 4 || avail.Success != 3 || avail.Percent != 75 {
		t.Errorf("可用率统计异常: %+v", avail)
	}
}

func TestPruneProbesAndPings(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	mustProbe(t, st, "a", 1000, true, 100)
	mustProbe(t, st, "a", 5000, true, 100)
	n, err := st.PruneProbes(ctx, 3000)
	if err != nil {
		t.Fatalf("prune probes: %v", err)
	}
	if n != 1 {
		t.Errorf("应删除 1 条, 实际 %d", n)
	}

	oldPing := &model.GatewayPing{TS: 1000, IP: "10.0.0.1", Role: "main", Sent: 5, Received: 5, OK: true}
	newPing := &model.GatewayPing{TS: 9000, IP: "10.0.0.1", Role: "main", Sent: 5, Received: 4, LossPct: 20, AvgMS: 1.5, JitterMS: 0.5, OK: true}
	for _, p := range []*model.GatewayPing{oldPing, newPing} {
		if err := st.InsertPing(ctx, p); err != nil {
			t.Fatalf("insert ping: %v", err)
		}
	}
	pings, err := st.LatestPings(ctx)
	if err != nil {
		t.Fatalf("latest pings: %v", err)
	}
	if len(pings) != 1 || pings[0].TS != 9000 || pings[0].LossPct != 20 {
		t.Errorf("最新 Ping 异常: %+v", pings)
	}
	if _, err := st.PrunePings(ctx, 5000); err != nil {
		t.Fatalf("prune pings: %v", err)
	}
}

func TestReportLifecycle(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	mk := func(ts int64, title string) *model.DiagnosticReport {
		return &model.DiagnosticReport{
			TS: ts, Trigger: "manual", Mode: "target", TargetName: "京东", Domain: "www.jd.com",
			Conclusion: model.Conclusion{
				FaultModel: "BT_CONGESTION", Title: title, RootCause: "根因", Severity: "warning",
				Confidence: 0.8, Summary: "摘要", Evidence: []string{"e1"}, Recommendations: []string{"r1"},
			},
			Stages: []model.StageResult{{Index: 1, Name: "DNS 交叉比对", Status: "ok", Summary: "s", Data: map[string]any{"k": "v"}}},
		}
	}
	r1, r2 := mk(1000, "报告1"), mk(2000, "报告2")
	if err := st.InsertReport(ctx, r1); err != nil {
		t.Fatalf("insert report: %v", err)
	}
	if err := st.InsertReport(ctx, r2); err != nil {
		t.Fatalf("insert report: %v", err)
	}
	if r1.ID == 0 || r2.ID == 0 {
		t.Fatal("InsertReport 未回填 ID")
	}

	got, err := st.GetReport(ctx, r2.ID)
	if err != nil {
		t.Fatalf("get report: %v", err)
	}
	if got.Conclusion.Title != "报告2" || len(got.Stages) != 1 {
		t.Errorf("报告内容异常: %+v", got)
	}

	if err := st.UpdateReportLLM(ctx, r2.ID, "AI 建议"); err != nil {
		t.Fatalf("update llm: %v", err)
	}
	got, _ = st.GetReport(ctx, r2.ID)
	if got.LLMAnalysis != "AI 建议" {
		t.Errorf("LLM 分析未保存: %q", got.LLMAnalysis)
	}

	list, err := st.ListReports(ctx, 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("list reports: %v len=%d", err, len(list))
	}
	if list[0].Conclusion.Title != "报告2" {
		t.Errorf("列表应按最新在前排序")
	}

	if _, err := st.PruneReports(ctx, 1); err != nil {
		t.Fatalf("prune reports: %v", err)
	}
	if _, err := st.GetReport(ctx, r1.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("应保留最新一份并删除旧报告, err=%v", err)
	}
	if _, err := st.GetReport(ctx, 99999); !errors.Is(err, ErrNotFound) {
		t.Errorf("不存在的报告应返回 ErrNotFound")
	}
}

func TestSettingsKV(t *testing.T) {
	st := newStore(t)
	if v, err := st.GetSetting("missing"); err != nil || v != "" {
		t.Fatalf("缺失 key 应返回空值: %q %v", v, err)
	}
	if err := st.SetSetting("k", "v1"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if err := st.SetSetting("k", "v2"); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if v, _ := st.GetSetting("k"); v != "v2" {
		t.Errorf("KV upsert 失败: %q", v)
	}
}
