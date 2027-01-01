package diag

import (
	"testing"

	"netpulse/internal/clash"
)

func TestParseWarningPayload(t *testing.T) {
	cases := []struct {
		payload string
		host    string
		port    int
		kind    string
	}{
		{
			"[TCP] dial DIRECT (match DomainSuffix/example.com) 192.168.0.10:52522 --> 1337.tracker.example:1337 error: dial tcp 1.2.3.4:1337: i/o timeout",
			"1337.tracker.example", 1337, "timeout",
		},
		{
			"[TCP] dial Proxies (match RuleSet/bt) 192.168.0.10:52523 --> announce.torrent.example:6969 error: dial tcp: connect: connection refused",
			"announce.torrent.example", 6969, "refused",
		},
		{
			"[TCP] dial Proxies (match DomainSuffix/google.com) 192.168.0.10:52524 --> www.google.com:443 error: i/o timeout",
			"www.google.com", 443, "timeout",
		},
		{
			"[UDP] dial DIRECT 192.168.0.10:5353 --> 223.5.5.5:53 timeout",
			"223.5.5.5", 53, "timeout",
		},
		{
			"unparseable warning without target",
			"", 0, "other",
		},
	}
	for _, tc := range cases {
		host, port, kind := parseWarningPayload(tc.payload)
		if host != tc.host || port != tc.port || kind != tc.kind {
			t.Errorf("parseWarningPayload(%q) = (%q,%d,%q), want (%q,%d,%q)", tc.payload, host, port, kind, tc.host, tc.port, tc.kind)
		}
	}
}

func TestIsBTTrackerTarget(t *testing.T) {
	cases := []struct {
		host string
		port int
		want bool
	}{
		{"1.2.3.4", 6969, true},
		{"1.2.3.4", 1337, true},
		{"1.2.3.4", 2710, true},
		{"1.2.3.4", 2095, true},
		{"1.2.3.4", 6881, true},
		{"1.2.3.4", 6889, true},
		{"good.example", 443, false},
		{"tracker.example.com", 443, true},
		{"open.torrent-site.net", 8080, true},
		{"announce.example.org", 8443, true},
		{"www.google.com", 443, false},
	}
	for _, tc := range cases {
		if got := isBTTrackerTarget(tc.host, tc.port); got != tc.want {
			t.Errorf("isBTTrackerTarget(%q,%d) = %v, want %v", tc.host, tc.port, got, tc.want)
		}
	}
}

func TestClassifyClashWarningsDedupAndNoise(t *testing.T) {
	warnings := []clash.LogEntry{}
	// 40 条 BT Tracker 超时（两个 Tracker：15 + 25）
	for i := 0; i < 15; i++ {
		warnings = append(warnings, clash.LogEntry{
			TS: int64(1000 + i), Type: "warning",
			Payload: "[TCP] dial DIRECT 192.168.0.10:52000 --> tracker-a.example:1337 error: i/o timeout",
		})
	}
	for i := 0; i < 25; i++ {
		warnings = append(warnings, clash.LogEntry{
			TS: int64(2000 + i), Type: "warning",
			Payload: "[TCP] dial DIRECT 192.168.0.10:52001 --> bttracker.example:6969 error: i/o timeout",
		})
	}
	// 161 条 connection refused（同一 Tracker 端口 1337）
	for i := 0; i < 161; i++ {
		warnings = append(warnings, clash.LogEntry{
			TS: int64(3000 + i), Type: "warning",
			Payload: "[TCP] dial DIRECT 192.168.0.10:53000 --> tracker-a.example:1337 error: dial tcp: connect: connection refused",
		})
	}
	// 15 条业务超时：www.google.com:443 ×10、api.github.com:443 ×5
	for i := 0; i < 10; i++ {
		warnings = append(warnings, clash.LogEntry{
			TS: int64(4000 + i), Type: "warning",
			Payload: "[TCP] dial Proxies 192.168.0.10:54000 --> www.google.com:443 error: i/o timeout",
		})
	}
	for i := 0; i < 5; i++ {
		warnings = append(warnings, clash.LogEntry{
			TS: int64(5000 + i), Type: "warning",
			Payload: "[TCP] dial Proxies 192.168.0.10:54001 --> api.github.com:443 error: i/o timeout",
		})
	}

	rep := classifyClashWarnings(warnings)
	if rep.businessTimeout != 15 || rep.btTrackerTimeout != 40 || rep.refused != 161 {
		t.Fatalf("日志分类计数错误: business=%d bt=%d refused=%d", rep.businessTimeout, rep.btTrackerTimeout, rep.refused)
	}
	// 业务超时去重后仅 2 条样本，且带重复次数
	if len(rep.businessSamples) != 2 {
		t.Fatalf("业务超时样本应去重为 2 条, 实际 %d: %+v", len(rep.businessSamples), rep.businessSamples)
	}
	if rep.businessSamples[0].Host != "www.google.com" || rep.businessSamples[0].Count != 10 ||
		rep.businessSamples[1].Host != "api.github.com" || rep.businessSamples[1].Count != 5 {
		t.Errorf("业务样本聚合错误: %+v", rep.businessSamples)
	}
	// 噪音摘要最多 5 条，且带重复次数统计；161 条 refused 聚合为 1 条
	if len(rep.noiseSamples) == 0 || len(rep.noiseSamples) > 5 {
		t.Fatalf("噪音样本数量异常: %d", len(rep.noiseSamples))
	}
	foundRefused := false
	foundTrackerTimeout := false
	for _, s := range rep.noiseSamples {
		if s.Kind == "refused" && s.Count == 161 && s.Host == "tracker-a.example" && s.Port == 1337 {
			foundRefused = true
		}
		if s.Kind == "timeout" && s.IsBTTracker && s.Host == "bttracker.example" && s.Port == 6969 && s.Count == 25 {
			foundTrackerTimeout = true
		}
	}
	if !foundRefused {
		t.Errorf("refused 噪音未按目标聚合计数: %+v", rep.noiseSamples)
	}
	if !foundTrackerTimeout {
		t.Errorf("BT Tracker 超时噪音摘要缺失: %+v", rep.noiseSamples)
	}
	// 业务样本不得混入 BT Tracker
	for _, s := range rep.businessSamples {
		if s.IsBTTracker {
			t.Errorf("业务样本混入 BT Tracker: %+v", s)
		}
	}
}

func TestClassifyClashWarningsEmpty(t *testing.T) {
	rep := classifyClashWarnings(nil)
	if rep.businessTimeout != 0 || rep.btTrackerTimeout != 0 || rep.refused != 0 {
		t.Errorf("空日志应全为 0: %+v", rep)
	}
	if rep.businessSamples == nil || rep.noiseSamples == nil {
		t.Errorf("样本切片应为空数组而非 nil")
	}
}
