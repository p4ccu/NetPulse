package diag

import (
	"strings"
	"testing"

	"netpulse/internal/config"
	"netpulse/internal/model"
)

func baseEvidence() *Evidence {
	cfg := config.Defaults()
	return &Evidence{
		Thresholds: cfg.Thresholds, WarnMS: 1000,
		DomesticHealthy: true, OverseasHealthy: true, DomesticTotal: 5, OverseasTotal: 4,
	}
}

func assertVerdict(t *testing.T, c model.Conclusion, wantModel string, minConfidence float64) {
	t.Helper()
	if c.FaultModel != wantModel {
		t.Errorf("FaultModel = %q, want %q（summary: %s）", c.FaultModel, wantModel, c.Summary)
	}
	if c.Confidence < minConfidence {
		t.Errorf("置信度 %.2f 低于下限 %.2f", c.Confidence, minConfidence)
	}
	if len(c.Evidence) == 0 || len(c.Recommendations) == 0 {
		t.Errorf("结论必须包含证据链与修复建议")
	}
	if c.Title == "" || c.RootCause == "" || c.Summary == "" {
		t.Errorf("结论字段不完整: %+v", c)
	}
}

func btEvidence() *Evidence {
	ev := baseEvidence()
	ev.Probe = &model.ProbeResult{Region: model.RegionDomestic, TCPMS: 20, TotalMS: 5000, Success: false, ErrorType: model.ErrTCPTimeout}
	ev.Clash = &ClashStageData{
		Enabled: true, OK: true, HighPortSuspicious: true,
		TopSuspiciousIP: "192.168.0.50", TopSuspiciousHighPort: 150, TotalConnections: 700,
		BusinessTimeoutCount: 5, BTTrackerTimeoutCount: 0, ConnectionRefusedCount: 0,
		SuspiciousHighPortIPs: []string{"192.168.0.50"},
	}
	ev.Tcpdump = &TcpdumpAnalysis{Available: true, SynCount: 3, SynAckSeen: false, SynRetransmitIntervalsMS: []float64{1000, 3000}}
	return ev
}

func TestJudgeBTCongestion(t *testing.T) {
	c := Judge(btEvidence())
	assertVerdict(t, c, "BT_CONGESTION", 0.7)
	joined := strings.Join(c.Evidence, " | ")
	for _, want := range []string{"TCP", "高端口", "SYN 重传", "业务 i/o timeout"} {
		if !strings.Contains(joined, want) {
			t.Errorf("证据链缺少 %q: %s", want, joined)
		}
	}
	// 修复建议中禁止出现会破坏透明代理的错误建议
	for _, r := range c.Recommendations {
		if strings.Contains(r, "Flow Offloading") || strings.Contains(r, "开启硬件 NAT") {
			t.Errorf("修复建议仍包含错误建议: %q", r)
		}
	}
}

func TestJudgeBypassRuleMissingBeatsBT(t *testing.T) {
	ev := btEvidence()
	ev.SSH = &SSHCheckResult{
		Enabled: true, OK: true, RulesMissing: true, ConntrackUsagePct: 70,
		MissingKeywords: []string{"Bypass BT"},
		Chains:          map[string]string{"openclash": "table inet fw4 { chain openclash { ... } }"},
	}
	c := Judge(ev)
	assertVerdict(t, c, "BYPASS_RULE_MISSING", 0.7)
	if !strings.Contains(strings.Join(c.Evidence, " "), "Bypass BT") {
		t.Errorf("应引用缺失关键字证据: %v", c.Evidence)
	}
}

func TestJudgeDNSHijack(t *testing.T) {
	ev := baseEvidence()
	ev.DNS = &DNSStageData{
		Domain: "www.jd.com",
		Results: []DNSProbeResult{
			{Label: "system", Server: "fd00::2", Timeout: true, Error: "i/o timeout"},
			{Label: "system", Server: "192.168.0.2", Timeout: true, Error: "i/o timeout"},
			{Label: "alidns", Server: "223.5.5.5", RTTMS: 15, Resolved: true, Answers: []string{"1.2.3.4"}},
			{Label: "dnspod", Server: "119.29.29.29", RTTMS: 18, Resolved: true, Answers: []string{"1.2.3.4"}},
		},
	}
	classifyDNS(ev.DNS, config.Defaults())
	if ev.DNS.SystemOK || !ev.DNS.PublicOK || !ev.DNS.AnyTimeout || !ev.DNS.HasULA {
		t.Fatalf("DNS 分类错误: %+v", ev.DNS)
	}
	ev.Probe = &model.ProbeResult{Region: model.RegionDomestic, DNSMS: 3000, TotalMS: 5000, Success: false, ErrorType: model.ErrDNSTimeout}
	c := Judge(ev)
	assertVerdict(t, c, "DNS_HIJACK", 0.6)
}

func TestJudgeFakeIPNotEffective(t *testing.T) {
	d := &DNSStageData{
		Domain: "www.google.com",
		Results: []DNSProbeResult{
			{Label: "system", Server: "223.5.5.5", RTTMS: 20, Resolved: true, Answers: []string{"142.250.72.14"}},
			{Label: "bypass", Server: "192.168.0.2:53", RTTMS: 10, Resolved: true, Answers: []string{"198.18.0.9"}, FakeIP: true},
			{Label: "alidns", Server: "223.5.5.5", RTTMS: 15, Resolved: true, Answers: []string{"142.250.72.14"}},
			{Label: "dnspod", Server: "119.29.29.29", RTTMS: 16, Resolved: true, Answers: []string{"142.250.72.14"}},
		},
	}
	classifyDNS(d, config.Defaults())
	if !d.FakeIPActive || !d.FakeIPNotEffective {
		t.Fatalf("应识别 Fake-IP 未生效: %+v", d)
	}
	if !strings.Contains(d.Summary, "Fake-IP 未生效") {
		t.Errorf("摘要未提示: %s", d.Summary)
	}
}
