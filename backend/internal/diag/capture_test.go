package diag

import (
	"strings"
	"testing"

	"netpulse/internal/model"
)

func TestBuildCaptureFilter(t *testing.T) {
	got := buildCaptureFilter([]string{"1.2.3.4"})
	want := "host 1.2.3.4 and (tcp port 443 or tcp port 80)"
	if got != want {
		t.Errorf("单 IP 过滤表达式错误: %q", got)
	}
	got = buildCaptureFilter([]string{"1.2.3.4", "198.18.0.5"})
	want = "(host 1.2.3.4 or host 198.18.0.5) and (tcp port 443 or tcp port 80)"
	if got != want {
		t.Errorf("双 IP 过滤表达式错误: %q", got)
	}
}

func TestAnalyzeCaptureSynRetransmit(t *testing.T) {
	an := &TcpdumpAnalysis{
		Available: true,
		RawLines: []string{
			"1700000000.000000 IP 192.168.0.10.50000 > 1.2.3.4.443: Flags [S], seq 1, win 64240, options [mss 1460], length 0",
			"1700000001.001000 IP 192.168.0.10.50000 > 1.2.3.4.443: Flags [S], seq 1, win 64240, options [mss 1460], length 0",
			"1700000004.005000 IP 192.168.0.10.50000 > 1.2.3.4.443: Flags [S], seq 1, win 64240, options [mss 1460], length 0",
		},
	}
	analyzeCapture(an, []string{"1.2.3.4"})
	if an.PacketCount != 3 || an.SynCount != 3 || an.SynAckSeen {
		t.Fatalf("SYN 统计错误: %+v", an)
	}
	if len(an.SynRetransmitIntervalsMS) != 2 {
		t.Fatalf("应识别 2 次重传间隔: %v", an.SynRetransmitIntervalsMS)
	}
	if an.SynRetransmitIntervalsMS[0] < 995 || an.SynRetransmitIntervalsMS[0] > 1010 {
		t.Errorf("首次重传间隔应约 1s: %v", an.SynRetransmitIntervalsMS)
	}
	if an.SynRetransmitIntervalsMS[1] < 2995 || an.SynRetransmitIntervalsMS[1] > 3010 {
		t.Errorf("第二次重传间隔应约 3s: %v", an.SynRetransmitIntervalsMS)
	}
	if !strings.Contains(an.Pattern, "未收到 SYN-ACK") {
		t.Errorf("结论描述缺失: %q", an.Pattern)
	}
	if !strings.Contains(an.Pattern, "重传间隔") {
		t.Errorf("应包含重传间隔描述: %q", an.Pattern)
	}
}

func TestAnalyzeCaptureClientHelloNoReply(t *testing.T) {
	an := &TcpdumpAnalysis{
		Available: true,
		RawLines: []string{
			"1700000000.000000 IP 192.168.0.10.50000 > 1.2.3.4.443: Flags [S], seq 1, length 0",
			"1700000000.020000 IP 1.2.3.4.443 > 192.168.0.10.50000: Flags [S.], seq 9, ack 2, length 0",
			"1700000000.021000 IP 192.168.0.10.50000 > 1.2.3.4.443: Flags [.], ack 10, length 0",
			"1700000000.022000 IP 192.168.0.10.50000 > 1.2.3.4.443: Flags [P.], seq 2:519, length 517",
		},
	}
	analyzeCapture(an, []string{"1.2.3.4"})
	if !an.SynAckSeen || !an.HandshakeComplete {
		t.Errorf("握手状态错误: %+v", an)
	}
	if !an.ClientHelloSeen || an.ServerDataPackets != 0 {
		t.Errorf("ClientHello / 回包统计错误: %+v", an)
	}
	if !strings.Contains(an.Pattern, "无任何回包") {
		t.Errorf("应识别 ClientHello 后无回包: %q", an.Pattern)
	}
	if len(an.Timeline) == 0 {
		t.Error("应生成报文时序")
	}
}

func TestAnalyzeCaptureNormalAndReset(t *testing.T) {
	an := &TcpdumpAnalysis{
		Available: true,
		RawLines: []string{
			"1700000000.000000 IP 192.168.0.10.50000 > 1.2.3.4.443: Flags [S], seq 1, length 0",
			"1700000000.020000 IP 1.2.3.4.443 > 192.168.0.10.50000: Flags [S.], seq 9, ack 2, length 0",
			"1700000000.021000 IP 192.168.0.10.50000 > 1.2.3.4.443: Flags [.], ack 10, length 0",
			"1700000000.022000 IP 192.168.0.10.50000 > 1.2.3.4.443: Flags [P.], seq 2:519, length 517",
			"1700000000.090000 IP 1.2.3.4.443 > 192.168.0.10.50000: Flags [P.], seq 10:110, length 100",
			"1700000000.500000 IP 1.2.3.4.443 > 192.168.0.10.50000: Flags [R], seq 110, length 0",
		},
	}
	analyzeCapture(an, []string{"1.2.3.4"})
	if an.ServerDataPackets != 1 {
		t.Errorf("服务端回包数应为 1: %+v", an)
	}
	if !an.RstSeen {
		t.Errorf("应识别 RST: %+v", an)
	}
	if !strings.Contains(an.Pattern, "有响应") || !strings.Contains(an.Pattern, "RST") {
		t.Errorf("结论描述不完整: %q", an.Pattern)
	}
}

func TestAnalyzeCaptureEmpty(t *testing.T) {
	an := &TcpdumpAnalysis{
		Available: true,
		Filter:    "host 1.2.3.4 and (tcp port 443 or tcp port 80)",
		RawLines:  []string{"tcpdump: verbose output suppressed", "listening on any, link-type LINUX_SLL2"},
	}
	analyzeCapture(an, []string{"1.2.3.4"})
	if an.PacketCount != 0 {
		t.Errorf("非报文行不应被解析: %+v", an)
	}
	if !strings.Contains(an.Pattern, "未捕获到目标流量") {
		t.Errorf("空抓包结论错误: %q", an.Pattern)
	}
}

func TestCollectCaptureIPs(t *testing.T) {
	probe := &model.ProbeResult{RemoteIP: "198.18.0.5", IsFakeIP: true}
	dnsData := &DNSStageData{Results: []DNSProbeResult{
		{Label: "system", Answers: []string{"198.18.0.5"}},
		{Label: "alidns", Answers: []string{"142.250.72.14", "142.250.72.15"}},
		{Label: "dnspod", Answers: []string{"142.250.72.15"}},
	}}
	ips := collectCaptureIPs(probe, dnsData)
	if len(ips) != 2 || ips[0] != "198.18.0.5" || ips[1] != "142.250.72.14" {
		t.Errorf("抓包 IP 选择错误: %v", ips)
	}
	if got := collectCaptureIPs(nil, nil); len(got) != 0 {
		t.Errorf("无输入时应返回空: %v", got)
	}
}
