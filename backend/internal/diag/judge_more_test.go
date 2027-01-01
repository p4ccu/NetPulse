package diag

import (
	"context"
	"testing"
	"time"

	"netpulse/internal/clash"
	"netpulse/internal/config"
	"netpulse/internal/model"
)

func TestJudgeAsymmetricRouting(t *testing.T) {
	ev := baseEvidence()
	ev.Probe = &model.ProbeResult{Region: model.RegionDomestic, TCPMS: 15, TotalMS: 5000, Success: false, ErrorType: model.ErrTLSEOF}
	ev.Ping = &PingStageData{LANOK: true, Results: []PingEntry{{Role: "main", IP: "10.0.0.1", Sent: 5, Received: 5, LossPct: 0, OK: true}}}
	ev.Tcpdump = &TcpdumpAnalysis{
		Available: true, SynCount: 1, SynAckSeen: true, HandshakeComplete: true,
		ClientHelloSeen: true, ServerDataPackets: 0, Pattern: "握手完成但无回包",
	}
	c := Judge(ev)
	assertVerdict(t, c, "ASYM_ROUTING", 0.6)
}

func TestJudgeProxyOrRule(t *testing.T) {
	ev := baseEvidence()
	ev.Region = "overseas"
	ev.OverseasHealthy = false
	ev.Probe = &model.ProbeResult{Region: model.RegionOverseas, Success: false, ErrorType: model.ErrTLSEOF, TCPMS: 80}
	ev.Clash = &ClashStageData{
		Enabled: true, OK: true,
		MisconfiguredGroups: []string{"🎯Direct"},
		Groups:              []clash.GroupStatus{{Name: "Proxies", Now: "HK", Delay: 0}},
	}
	c := Judge(ev)
	assertVerdict(t, c, "PROXY_OR_RULE", 0.6)
}

func TestJudgeLANUpstream(t *testing.T) {
	ev := baseEvidence()
	ev.DomesticHealthy, ev.OverseasHealthy = false, false
	ev.Ping = &PingStageData{
		LANOK:   false,
		Results: []PingEntry{{Role: "main", IP: "10.0.0.1", Sent: 5, Received: 1, LossPct: 80, OK: false, Error: "80% loss"}},
	}
	ev.DNS = &DNSStageData{
		Results: []DNSProbeResult{
			{Label: "system", Timeout: true, Error: "timeout"},
			{Label: "alidns", Resolved: false, Error: "timeout"},
			{Label: "dnspod", Resolved: false, Error: "timeout"},
		},
	}
	classifyDNS(ev.DNS, config.Defaults())
	c := Judge(ev)
	assertVerdict(t, c, "LAN_UPSTREAM", 0.6)
	if c.Severity != "critical" {
		t.Errorf("局域网/上游故障应为 critical: %s", c.Severity)
	}
}

func TestJudgeUnknownFallback(t *testing.T) {
	c := Judge(baseEvidence())
	if c.FaultModel != "UNKNOWN" {
		t.Errorf("无证据时应为 UNKNOWN: %+v", c)
	}
	if c.Confidence != 0.3 {
		t.Errorf("UNKNOWN 置信度应为 0.3: %v", c.Confidence)
	}
	if len(c.Recommendations) == 0 || len(c.Evidence) == 0 {
		t.Errorf("兜底结论仍应给出证据与建议")
	}
}

func TestJudgeULAWithoutDNSSymptomIsNotHijack(t *testing.T) {
	ev := baseEvidence()
	ev.IPv6ULADetected = true
	ev.DNS = &DNSStageData{
		Results: []DNSProbeResult{
			{Label: "system", Server: "192.168.0.2", RTTMS: 10, Resolved: true, Answers: []string{"1.2.3.4"}},
			{Label: "alidns", Server: "223.5.5.5", RTTMS: 12, Resolved: true, Answers: []string{"1.2.3.4"}},
			{Label: "dnspod", Server: "119.29.29.29", RTTMS: 13, Resolved: true, Answers: []string{"1.2.3.4"}},
		},
	}
	classifyDNS(ev.DNS, config.Defaults())
	c := Judge(ev)
	if c.FaultModel == "DNS_HIJACK" {
		t.Errorf("仅有 ULA 且 DNS 解析正常时不应判定 DNS 劫持: %+v", c)
	}
}

func TestEngineAllowCooldown(t *testing.T) {
	e := &Engine{cooldown: map[string]time.Time{}}
	if !e.allow("target:jd", time.Minute) {
		t.Fatal("首次触发应允许")
	}
	if e.allow("target:jd", time.Minute) {
		t.Error("冷却期内不应重复触发")
	}
	if !e.allow("target:163", time.Minute) {
		t.Error("不同 key 应互不影响")
	}
	e.cdMu.Lock()
	e.cooldown["target:jd"] = time.Now().Add(-2 * time.Minute)
	e.cdMu.Unlock()
	if !e.allow("target:jd", time.Minute) {
		t.Error("冷却期结束后应再次允许")
	}
}

func TestBypassDNSAddrAndSkippedQuery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res := queryA(ctx, "bypass", "", "example.com")
	if res.RCode != "SKIPPED" || res.Resolved {
		t.Errorf("未配置旁路由 DNS 应标记 SKIPPED: %+v", res)
	}
	if bypassDNSAddr(&config.Settings{Local: config.LocalConfig{BypassRouterIP: "10.0.0.2"}}) != "10.0.0.2:53" {
		t.Errorf("旁路由 DNS 应由 IP 派生 :53")
	}
	s := &config.Settings{Local: config.LocalConfig{BypassDNS: "10.0.0.2:5353"}}
	if bypassDNSAddr(s) != "10.0.0.2:5353" {
		t.Errorf("显式 host:port 应保留")
	}
}
