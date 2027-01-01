package diag

import (
	"strings"
	"testing"

	"netpulse/internal/model"
)

// healthyEvidence 构造「5 阶段全绿 + 200 OK」场景（含 BT Tracker 噪音与启用中的 SSH 探针）
func healthyEvidence() *Evidence {
	ev := baseEvidence()
	ev.Region = "domestic"
	ev.WarnMS = 1000
	ev.Probe = &model.ProbeResult{
		Region: model.RegionDomestic, Success: true, HTTPStatus: 200, IsFakeIP: true, RemoteIP: "198.18.0.5",
		DNSMS: 2, TCPMS: 12, TLSMS: 180, TTFBMS: 120, TotalMS: 420,
	}
	ev.Ping = &PingStageData{LANOK: true, Summary: "主路由 192.168.0.1：丢包 0%，平均 0.3ms", Results: []PingEntry{
		{Role: "main", IP: "192.168.0.1", Sent: 5, Received: 5, LossPct: 0, AvgMS: 0.3, OK: true},
	}}
	ev.DNS = &DNSStageData{
		Domain: "www.bilibili.com", Summary: "系统 DNS（UDP/53）解析正常；公共 DoH 直连基准解析正常",
		SystemOK: true, PublicOK: true, FakeIPActive: true,
	}
	ev.Clash = &ClashStageData{
		Enabled: true, OK: true, TotalConnections: 167, WebConnections: 142, HighPortConnections: 22, OtherConnections: 3,
		TopHighPortCount: 15, TopHighPortIP: "192.168.0.145",
		BusinessTimeoutCount: 0, BTTrackerTimeoutCount: 40, ConnectionRefusedCount: 161,
	}
	ev.Tcpdump = &TcpdumpAnalysis{
		Available: true, Interface: "br0", PacketCount: 25, SynCount: 1, SynAckSeen: true, HandshakeComplete: true,
		ClientHelloSeen: true, ServerDataPackets: 8, RstSeen: true, RstDirection: "client", RstRelativeMs: 500, RstAfterResponse: true,
		Pattern:    "TCP 三次握手完成；服务端有 8 个数据包回包，TLS 层有响应；连接正常关闭（客户端 RST）",
		RetryProbe: &model.ProbeResult{Success: true, HTTPStatus: 200, TotalMS: 380, TLSMS: 150, TCPMS: 10},
	}
	ev.SSH = &SSHCheckResult{
		Enabled: true, OK: true, ConntrackCount: 1280, ConntrackMax: 10000, ConntrackUsagePct: 12.8,
		FoundKeywords: []string{"Bypass BT"}, Chains: map[string]string{"openclash": "table inet fw4 { chain openclash { ... } }"},
	}
	return ev
}

func TestJudgeHealthyWithTrackerNoise(t *testing.T) {
	c := Judge(healthyEvidence())
	if c.FaultModel != "HEALTHY" {
		t.Fatalf("5 阶段全绿 + 200 OK 应判定 HEALTHY，实际 %q（%s）", c.FaultModel, c.Summary)
	}
	if c.Title != "链路健康" {
		t.Errorf("标题应为 链路健康: %q", c.Title)
	}
	if c.Severity != "ok" {
		t.Errorf("级别应为 ok: %q", c.Severity)
	}
	if c.Confidence != 0.95 {
		t.Errorf("置信度应为 0.95: %v", c.Confidence)
	}
	joinedEv := strings.Join(c.Evidence, " | ")
	for _, want := range []string{"拨测成功（HTTP 200）", "附注：OpenClash 日志存在 BT Tracker 噪音", "conntrack 使用率 12.8%"} {
		if !strings.Contains(joinedEv, want) {
			t.Errorf("HEALTHY 证据缺少 %q: %s", want, joinedEv)
		}
	}
	recs := strings.Join(c.Recommendations, " | ")
	if strings.Contains(recs, "开启软路由 SSH 探针") {
		t.Errorf("SSH 探针已启用时不得再提示开启: %s", recs)
	}
	if !strings.Contains(recs, "SSH 探针已启用") {
		t.Errorf("应提示 SSH 探针已启用: %s", recs)
	}
	if !strings.Contains(recs, "Tracker") {
		t.Errorf("存在 BT Tracker 噪音时应顺带提示清理: %s", recs)
	}
	if strings.Contains(recs, "Flow Offloading") {
		t.Errorf("不应包含已删除错误建议: %s", recs)
	}
	if !strings.Contains(c.Summary, "置信度 95%") {
		t.Errorf("摘要应标注置信度 95%%: %s", c.Summary)
	}
}

func TestJudgeHealthyWithoutNoise(t *testing.T) {
	ev := healthyEvidence()
	ev.Clash.BTTrackerTimeoutCount = 0
	ev.Clash.ConnectionRefusedCount = 0
	c := Judge(ev)
	if c.FaultModel != "HEALTHY" {
		t.Fatalf("应判定 HEALTHY: %q", c.FaultModel)
	}
	if strings.Contains(strings.Join(c.Evidence, " "), "附注") {
		t.Errorf("无噪音时不应出现附注: %v", c.Evidence)
	}
	if strings.Contains(strings.Join(c.Recommendations, " "), "Tracker") {
		t.Errorf("无噪音时不应提示清理 Tracker: %v", c.Recommendations)
	}
}

func TestJudgeNotHealthyWhenSlowOrFailed(t *testing.T) {
	ev := healthyEvidence()
	ev.Probe.TotalMS = 1500 // 超过国内阈值 1000ms
	if c := Judge(ev); c.FaultModel == "HEALTHY" {
		t.Errorf("超过延迟阈值不应判定 HEALTHY: %+v", c)
	}
	ev2 := healthyEvidence()
	ev2.Probe.Success = false
	ev2.Probe.HTTPStatus = 0
	ev2.Probe.ErrorType = model.ErrTTFBTimeout
	if c := Judge(ev2); c.FaultModel == "HEALTHY" {
		t.Errorf("拨测失败不应判定 HEALTHY: %+v", c)
	}
	// 阶段存在实质故障（如高并发高端口）时不得判 HEALTHY
	ev3 := healthyEvidence()
	ev3.Clash.HighPortSuspicious = true
	ev3.Clash.TopSuspiciousIP = "192.168.0.50"
	ev3.Clash.TopSuspiciousHighPort = 150
	ev3.Clash.SuspiciousHighPortIPs = []string{"192.168.0.50"}
	if c := Judge(ev3); c.FaultModel == "HEALTHY" {
		t.Errorf("存在高并发高端口故障时不应判定 HEALTHY: %+v", c)
	}
}

func TestGenericRecommendationsDynamicSSH(t *testing.T) {
	// 无拨测证据 → UNKNOWN 分支；SSH 未启用时保留开启建议
	ev := baseEvidence()
	c := Judge(ev)
	if c.FaultModel != "UNKNOWN" {
		t.Fatalf("空证据应判 UNKNOWN: %q", c.FaultModel)
	}
	if !strings.Contains(strings.Join(c.Recommendations, " "), "开启软路由 SSH 探针") {
		t.Errorf("SSH 未启用时应提示可开启探针: %v", c.Recommendations)
	}

	// SSH 已启用（且有输出）时禁止出现「开启 SSH 探针」建议
	ev2 := baseEvidence()
	ev2.SSH = &SSHCheckResult{Enabled: true, OK: true, Chains: map[string]string{}}
	c2 := Judge(ev2)
	recs := strings.Join(c2.Recommendations, " | ")
	if strings.Contains(recs, "开启软路由 SSH 探针") {
		t.Errorf("SSH 已启用时不得提示开启: %s", recs)
	}
	if !strings.Contains(recs, "SSH 探针已启用") {
		t.Errorf("应提示 SSH 已启用: %s", recs)
	}
}
