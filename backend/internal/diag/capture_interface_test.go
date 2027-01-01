package diag

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestParseIPRouteGetDev(t *testing.T) {
	cases := []struct {
		out  string
		want string
	}{
		{"1.2.3.4 via 192.168.0.1 dev br0 src 192.168.0.2 uid 0\n    cache\n", "br0"},
		{"142.250.72.14 via 192.168.0.1 dev eth0 src 192.168.0.10 uid 0", "eth0"},
		{"1.2.3.4 dev br-lan src 192.168.1.5 uid 0", "br-lan"},
		{"", ""},
		{"1.2.3.4 via 192.168.0.1 src 192.168.0.2 uid 0", ""},
		{"1.2.3.4 dev br0;rm src 192.168.0.2", ""},
	}
	for _, tc := range cases {
		if got := parseIPRouteGetDev(tc.out); got != tc.want {
			t.Errorf("parseIPRouteGetDev(%q) = %q, want %q", tc.out, got, tc.want)
		}
	}
}

func TestResolveCaptureInterfaceOverride(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// 手工覆盖（合法接口名）优先且不触发 ip 命令
	if iface, auto := resolveCaptureInterface(ctx, nil, "br0"); iface != "br0" || auto {
		t.Errorf("手动覆盖应直接返回 br0: (%q, %v)", iface, auto)
	}
	// 非法接口名（注入尝试）被白名单拦截 → 回退自动解析
	iface, auto := resolveCaptureInterface(ctx, nil, "br0; rm -rf /")
	if iface == "br0; rm -rf /" {
		t.Fatal("非法接口名必须被拒绝")
	}
	if iface != "" || !auto {
		t.Errorf("无有效 IP 时自动解析应返回空串: (%q, %v)", iface, auto)
	}
}

// 真实 tcpdump -nn -tt 带接口前缀样本（-i any 输出样式）：原实现解析为 0，修复后应正确统计
func TestAnalyzeCaptureInterfacePrefixed(t *testing.T) {
	an := &TcpdumpAnalysis{
		Available: true,
		Interface: "br0",
		Filter:    "host 142.250.72.14 and (tcp port 443 or tcp port 80)",
		RawLines: []string{
			"1700000000.000123 br0  Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [S], seq 1, win 64240, options [mss 1460,sackOK,TS val 1 ecr 0,nop,wscale 7], length 0",
			"1700000000.018456 br0  In  IP 142.250.72.14.443 > 192.168.0.10.50000: Flags [S.], seq 9, ack 2, win 65535, options [mss 1460], length 0",
			"1700000000.019123 br0  Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [.], ack 10, win 502, options [nop,nop,TS val 2 ecr 1], length 0",
			"1700000000.020001 br0  Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [P.], seq 2:519, ack 10, win 502, length 517",
			"1700000000.089001 br0  In  IP 142.250.72.14.443 > 192.168.0.10.50000: Flags [P.], seq 10:110, ack 519, win 65535, length 100",
		},
	}
	analyzeCapture(an, []string{"142.250.72.14"})
	if an.PacketCount != 5 {
		t.Fatalf("带接口前缀的报文应全部解析: packetCount=%d（原 bug 为 0）", an.PacketCount)
	}
	if an.SynCount != 1 || !an.SynAckSeen || !an.HandshakeComplete {
		t.Errorf("握手统计错误: syn=%d synAck=%v complete=%v", an.SynCount, an.SynAckSeen, an.HandshakeComplete)
	}
	if !an.ClientHelloSeen || an.ServerDataPackets != 1 {
		t.Errorf("ClientHello/服务端回包统计错误: hello=%v serverData=%d", an.ClientHelloSeen, an.ServerDataPackets)
	}
	if !strings.Contains(an.Pattern, "TCP 三次握手完成") || !strings.Contains(an.Pattern, "有响应") {
		t.Errorf("结论描述错误: %q", an.Pattern)
	}
	if len(an.Timeline) == 0 {
		t.Error("应生成报文时序")
	}
}

// 不同源端口的独立 SYN 不得被当成本连接的超时重传
func TestAnalyzeCaptureDifferentSrcPortNotRetransmit(t *testing.T) {
	an := &TcpdumpAnalysis{
		Available: true,
		RawLines: []string{
			"1700000000.000000 br0 Out IP 192.168.0.10.50001 > 142.250.72.14.443: Flags [S], seq 1, length 0",
			"1700000000.050000 br0 Out IP 192.168.0.10.50002 > 142.250.72.14.443: Flags [S], seq 1, length 0",
		},
	}
	analyzeCapture(an, []string{"142.250.72.14"})
	if an.SynCount != 2 {
		t.Fatalf("两次独立连接 SYN 应计为 synCount=2: %d", an.SynCount)
	}
	if len(an.SynRetransmitIntervalsMS) != 0 {
		t.Errorf("不同源端口不应识别为 SYN 重传: %v", an.SynRetransmitIntervalsMS)
	}
}

// 同一四元组的快速 SYN 重发（54ms）可被记录，但不属于 RTO 退避（judge 端已过滤）
func TestAnalyzeCaptureSameTupleFastResend(t *testing.T) {
	an := &TcpdumpAnalysis{
		Available: true,
		RawLines: []string{
			"1700000000.000000 br0 Out IP 192.168.0.10.50001 > 142.250.72.14.443: Flags [S], seq 1, length 0",
			"1700000000.054000 br0 Out IP 192.168.0.10.50001 > 142.250.72.14.443: Flags [S], seq 1, length 0",
		},
	}
	analyzeCapture(an, []string{"142.250.72.14"})
	if len(an.SynRetransmitIntervalsMS) != 1 || an.SynRetransmitIntervalsMS[0] < 53 || an.SynRetransmitIntervalsMS[0] > 55 {
		t.Fatalf("同四元组重发应记录 54ms 间隔: %v", an.SynRetransmitIntervalsMS)
	}
	if hasRTOInterval(an.SynRetransmitIntervalsMS) {
		t.Errorf("54ms 间隔不属于 RTO 退避: %v", an.SynRetransmitIntervalsMS)
	}
}

// 多接口（-i any 回退）时同一报文在 br0/eth0 重复出现：去重后不应重复计数
func TestAnalyzeCaptureDuplicateAcrossInterfaces(t *testing.T) {
	an := &TcpdumpAnalysis{
		Available: true,
		RawLines: []string{
			"1700000000.000000 br0  Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [S], seq 1, length 0",
			"1700000000.000000 eth0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [S], seq 1, length 0",
			"1700000000.018000 br0  In  IP 142.250.72.14.443 > 192.168.0.10.50000: Flags [S.], seq 9, ack 2, length 0",
			"1700000000.018000 eth0 In  IP 142.250.72.14.443 > 192.168.0.10.50000: Flags [S.], seq 9, ack 2, length 0",
		},
	}
	analyzeCapture(an, []string{"142.250.72.14"})
	if an.PacketCount != 2 {
		t.Errorf("重复报文应去重为 2 个: %d", an.PacketCount)
	}
	if an.SynCount != 1 || !an.SynAckSeen {
		t.Errorf("去重后握手统计错误: syn=%d synAck=%v", an.SynCount, an.SynAckSeen)
	}
}

// Flags 变体（S / S. / . / P. / R / F.）与 IPv6 样本
func TestAnalyzeCaptureFlagsVariantsAndIPv6(t *testing.T) {
	an := &TcpdumpAnalysis{
		Available: true,
		RawLines: []string{
			"1700000000.000000 IP6 2001:db8::10.51234 > 2001:db8::20.443: Flags [S], seq 1, length 0",
			"1700000000.010000 IP6 2001:db8::20.443 > 2001:db8::10.51234: Flags [S.], seq 5, ack 2, length 0",
			"1700000000.011000 IP6 2001:db8::10.51234 > 2001:db8::20.443: Flags [.], ack 6, length 0",
			"1700000000.012000 IP6 2001:db8::10.51234 > 2001:db8::20.443: Flags [P.], seq 2:100, length 98",
			"1700000000.200000 IP6 2001:db8::20.443 > 2001:db8::10.51234: Flags [R], seq 6, length 0",
		},
	}
	analyzeCapture(an, []string{"2001:db8::20"})
	if an.PacketCount != 5 {
		t.Fatalf("IPv6 样本解析错误: %d", an.PacketCount)
	}
	if an.SynCount != 1 || !an.SynAckSeen || !an.HandshakeComplete || !an.ClientHelloSeen {
		t.Errorf("握手/ClientHello 统计错误: %+v", an)
	}
	if !an.RstSeen {
		t.Errorf("应识别 RST")
	}
}
