package diag

import (
	"strings"
	"testing"

	"netpulse/internal/model"
)

// 回归用例：用户在真实环境的误报场景
// conntrack 12.8% + 161 条 tracker refused + 40 条 tracker timeout + retryProbe 200 OK
// 断言：不得判为 BT_CONGESTION（打满连接跟踪/NAT 会话），应输出 BT_TRACKER_NOISE（info）
func TestJudgeVetoBTCongestionByConntrackLANRetry(t *testing.T) {
	ev := baseEvidence()
	// 触发诊断时的目标拨测：海外目标偏慢（Fake-IP 下 tcp<50ms，总耗时超过海外阈值 3000ms）
	ev.Region = "overseas"
	ev.WarnMS = 3000
	ev.Probe = &model.ProbeResult{
		Region: model.RegionOverseas, Success: true, HTTPStatus: 200,
		TCPMS: 25, TLSMS: 1700, TTFBMS: 1200, TotalMS: 3200, IsFakeIP: true, RemoteIP: "198.18.0.9",
	}
	// Stage 2：局域网 0% 丢包
	ev.Ping = &PingStageData{LANOK: true, Results: []PingEntry{
		{Role: "main", IP: "192.168.0.1", Sent: 5, Received: 5, LossPct: 0, AvgMS: 0.4, OK: true},
		{Role: "bypass", IP: "192.168.0.2", Sent: 5, Received: 5, LossPct: 0, AvgMS: 0.3, OK: true},
	}}
	// Stage 3：167 条连接（无高并发高端口），日志全部来自 BT Tracker 噪音
	ev.Clash = &ClashStageData{
		Enabled: true, OK: true, Version: "v1.19.0", Mode: "rule",
		TotalConnections: 167, WebConnections: 142, HighPortConnections: 22, OtherConnections: 3,
		TopHighPortCount: 15, TopHighPortIP: "192.168.0.145",
		HighPortSuspicious: false, SuspiciousHighPortIPs: []string{},
		BusinessTimeoutCount: 0, BTTrackerTimeoutCount: 40, ConnectionRefusedCount: 161,
		UploadRateBps: 2048, DownloadRateBps: 8192,
	}
	// Stage 4：抓包并发重试探测 200 OK
	ev.Tcpdump = &TcpdumpAnalysis{
		Available: true, Interface: "br0", HandshakeComplete: true, SynAckSeen: true, SynCount: 1,
		ClientHelloSeen: true, ServerDataPackets: 2,
		RetryProbe: &model.ProbeResult{Success: true, HTTPStatus: 200, TotalMS: 780, TLSMS: 650, TCPMS: 12},
	}
	// Stage 5：conntrack 仅 12.8%，绕过规则关键字齐全
	ev.SSH = &SSHCheckResult{
		Enabled: true, OK: true, ConntrackCount: 1280, ConntrackMax: 10000, ConntrackUsagePct: 12.8,
		FoundKeywords: []string{"Bypass BT"}, RulesMissing: false,
	}

	// 先验证构造的用例确实会让 judgeBT 给出正分（否则否决验证无意义）
	if judgeBT(ev).score <= 0 {
		t.Fatalf("用例构造有误：judgeBT 应为正分才能验证否决逻辑，实际 %.0f", judgeBT(ev).score)
	}
	if btCongestionVetoReason(ev) == "" {
		t.Fatalf("应命中交叉否决条件（conntrack<60%% + LAN 0%% 丢包 + retryProbe 成功）")
	}

	c := Judge(ev)
	if c.FaultModel == "BT_CONGESTION" {
		t.Fatalf("回归失败：不应在 conntrack 12.8%% + LAN 0%% 丢包 + retryProbe 成功时判为 BT_CONGESTION")
	}
	if c.FaultModel != "BT_TRACKER_NOISE" {
		t.Errorf("FaultModel = %q, want BT_TRACKER_NOISE", c.FaultModel)
	}
	if c.Severity != "info" {
		t.Errorf("BT_TRACKER_NOISE 应为 info 级别: %q", c.Severity)
	}
	joined := strings.Join(c.Evidence, " | ")
	for _, want := range []string{"交叉否决", "conntrack 使用率仅 12.8%", "BT Tracker 超时 40 条", "connection refused 161 条"} {
		if !strings.Contains(joined, want) {
			t.Errorf("证据链缺少 %q: %s", want, joined)
		}
	}
	if strings.Contains(c.RootCause, "打满连接跟踪") {
		t.Errorf("结论不应包含打满连接跟踪描述: %s", c.RootCause)
	}
	for _, r := range c.Recommendations {
		if strings.Contains(r, "Flow Offloading") || strings.Contains(r, "开启硬件 NAT") {
			t.Errorf("修复建议包含已删除的错误建议: %q", r)
		}
	}
	if !strings.Contains(strings.Join(c.Recommendations, " "), "Tracker") {
		t.Errorf("应给出清理失效 Tracker 的建议: %v", c.Recommendations)
	}
}

// 反向校验：conntrack 真正接近打满时仍应判定 BT_CONGESTION（否决条件不成立）
func TestJudgeBTNotVetoedWhenConntrackHigh(t *testing.T) {
	ev := btEvidence()
	ev.Ping = &PingStageData{LANOK: true, Results: []PingEntry{{Role: "main", IP: "192.168.0.1", Sent: 5, Received: 5, LossPct: 0, OK: true}}}
	ev.SSH = &SSHCheckResult{Enabled: true, OK: true, ConntrackCount: 9000, ConntrackMax: 10000, ConntrackUsagePct: 90}
	ev.Tcpdump.RetryProbe = &model.ProbeResult{Success: true}
	c := Judge(ev)
	if c.FaultModel != "BT_CONGESTION" {
		t.Errorf("conntrack 90%% 时不应否决 BT_CONGESTION: %q", c.FaultModel)
	}
}

// Fake-IP 下海外目标 tls_ms < 1500ms 且 200 OK 属正常冷启动，不得判为异常拥塞
func TestJudgeFakeIPColdStartNotCongestion(t *testing.T) {
	ev := baseEvidence()
	ev.Region = "overseas"
	ev.Probe = &model.ProbeResult{
		Region: model.RegionOverseas, Success: true, HTTPStatus: 200, IsFakeIP: true, RemoteIP: "198.18.0.9",
		TCPMS: 18, TLSMS: 900, TTFBMS: 300, TotalMS: 1300,
	}
	ev.Ping = &PingStageData{LANOK: true, Results: []PingEntry{{Role: "main", IP: "192.168.0.1", Sent: 5, Received: 5, LossPct: 0, OK: true}}}
	c := Judge(ev)
	if c.FaultModel == "BT_CONGESTION" {
		t.Fatalf("海外目标 tls_ms=900ms 且 200 OK 不应判为 BT 拥塞: %+v", c)
	}
}

// 已收到服务端数据后的 RST（正常连接关闭）不应判为 ASYM_ROUTING，抓包阶段也不应告警
func TestJudgeRstWithServerDataNotAsym(t *testing.T) {
	ev := baseEvidence()
	ev.Probe = &model.ProbeResult{Region: model.RegionDomestic, Success: true, HTTPStatus: 200, TCPMS: 15, TLSMS: 650, TTFBMS: 300, TotalMS: 1200}
	td := &TcpdumpAnalysis{
		Available: true, Interface: "br0", PacketCount: 27, SynCount: 1, SynAckSeen: true, HandshakeComplete: true,
		ClientHelloSeen: true, ServerDataPackets: 8, RstSeen: true,
		RstDirection: "client", RstRelativeMs: 500, RstAfterResponse: true,
		Pattern:    "TCP 三次握手完成；服务端有 8 个数据包回包，TLS 层有响应；连接正常关闭（客户端 RST）",
		RetryProbe: &model.ProbeResult{Success: true, HTTPStatus: 200},
	}
	ev.Tcpdump = td
	c := Judge(ev)
	if c.FaultModel == "ASYM_ROUTING" {
		t.Fatalf("已收到服务端数据后的 RST 不应判为 ASYM_ROUTING: %+v", c)
	}
	if st := tcpdumpStageResult(td, 0); st.Status == "warning" {
		t.Errorf("已收到服务端数据后的 RST 不应让抓包阶段告警: %s", st.Summary)
	}
}

// 毫秒级快速 SYN 重发（非 TCP RTO 退避）不应作为 BT 拥塞依据
func TestJudgeFastSynResendNotRTO(t *testing.T) {
	ev := baseEvidence()
	ev.Probe = &model.ProbeResult{Region: model.RegionDomestic, Success: true, HTTPStatus: 200, TCPMS: 15, TLSMS: 650, TotalMS: 900}
	td := &TcpdumpAnalysis{
		Available: true, Interface: "br0", PacketCount: 20, SynCount: 2, SynAckSeen: true, HandshakeComplete: true,
		ClientHelloSeen: true, ServerDataPackets: 16, SynRetransmitIntervalsMS: []float64{54},
		RetryProbe: &model.ProbeResult{Success: true, HTTPStatus: 200},
	}
	ev.Tcpdump = td
	c := Judge(ev)
	if c.FaultModel == "BT_CONGESTION" {
		t.Fatalf("54ms 快速 SYN 重发不属于 RTO，不应判为 BT_CONGESTION: %+v", c)
	}
	if judgeBT(ev).score != 0 {
		t.Errorf("judgeBT 不应因非 RTO 重发产生正分: %.0f", judgeBT(ev).score)
	}
}

// connectionRefusedCount 仅作噪音提示，不参与本地拥塞判定（即便无 SSH 证据）
func TestJudgeRefusedNoiseNotBTWithoutConntrack(t *testing.T) {
	ev := baseEvidence()
	ev.Clash = &ClashStageData{
		Enabled: true, OK: true, TotalConnections: 167, WebConnections: 142, HighPortConnections: 22, OtherConnections: 3,
		TopHighPortCount: 15, TopHighPortIP: "192.168.0.145", BusinessTimeoutCount: 0,
		BTTrackerTimeoutCount: 40, ConnectionRefusedCount: 161,
	}
	c := Judge(ev)
	if c.FaultModel == "BT_CONGESTION" {
		t.Fatalf("无 conntrack 数据时也不应仅凭 refused/tracker 噪音判 BT_CONGESTION: %+v", c)
	}
	if c.Severity != "info" {
		t.Errorf("纯噪音场景应为 info 级别: %q", c.Severity)
	}
}
