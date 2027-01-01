package diag

import (
	"strings"
	"testing"

	"netpulse/internal/model"
)

// 仅三次握手的第 1 个客户端纯 ACK 标记「握手完成」，其余纯 ACK（数据确认）不得重复标记；
// 探测成功且出现在最后一条服务端回包之后的客户端 RST 标记为「连接正常关闭（客户端 RST）」。
func TestAnalyzeCaptureAckLabelsAndNormalCloseRst(t *testing.T) {
	an := &TcpdumpAnalysis{
		Available:  true,
		Interface:  "br0",
		RetryProbe: &model.ProbeResult{Success: true, HTTPStatus: 200},
		RawLines: []string{
			"1700000000.000000 br0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [S], seq 1, length 0",
			"1700000000.010000 br0 In  IP 142.250.72.14.443 > 192.168.0.10.50000: Flags [S.], seq 9, ack 2, length 0",
			"1700000000.011000 br0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [.], ack 10, length 0",
			"1700000000.012000 br0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [P.], seq 2:519, length 517",
			"1700000000.080000 br0 In  IP 142.250.72.14.443 > 192.168.0.10.50000: Flags [P.], seq 10:110, length 100",
			"1700000000.081000 br0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [.], ack 110, length 0",
			"1700000000.130000 br0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [.], ack 110, length 0",
			"1700000000.200000 br0 In  IP 142.250.72.14.443 > 192.168.0.10.50000: Flags [P.], seq 110:310, length 200",
			"1700000000.400000 br0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [R], seq 519, length 0",
		},
	}
	analyzeCapture(an, []string{"142.250.72.14"})
	joined := strings.Join(an.Timeline, "\n")
	if n := strings.Count(joined, "客户端 ACK（握手完成）"); n != 1 {
		t.Errorf("「客户端 ACK（握手完成）」应仅出现 1 次，实际 %d 次:\n%s", n, joined)
	}
	if n := strings.Count(joined, "客户端 ACK（数据确认）"); n != 2 {
		t.Errorf("后续纯 ACK 应标记为「客户端 ACK（数据确认）」共 2 次，实际 %d 次:\n%s", n, joined)
	}
	if !strings.Contains(joined, "连接正常关闭（客户端 RST）") {
		t.Errorf("响应完成后客户端 RST 应标为「连接正常关闭（客户端 RST）」:\n%s", joined)
	}
	if strings.Contains(joined, "出现异常 RST") {
		t.Errorf("正常拆链 RST 不应标为异常:\n%s", joined)
	}
	if !an.RstSeen || !an.RstAfterResponse {
		t.Errorf("RstSeen=%v RstAfterResponse=%v，应为 true", an.RstSeen, an.RstAfterResponse)
	}
	if an.RstDirection != "client" {
		t.Errorf("RstDirection 应为 client: %q", an.RstDirection)
	}
	if an.RstRelativeMs != 400 {
		t.Errorf("RstRelativeMs 应约为 400ms: %d", an.RstRelativeMs)
	}
	if !strings.Contains(an.Pattern, "连接正常关闭（客户端 RST）") || strings.Contains(an.Pattern, "出现异常 RST") {
		t.Errorf("Pattern 应标注正常关闭而非异常: %q", an.Pattern)
	}
	if st := tcpdumpStageResult(an, 0); st.Status != "ok" {
		t.Errorf("正常拆链不应让抓包阶段告警: %s", st.Status)
	}
}

// 握手阶段/响应未完成前出现的 RST 仍应标为异常「出现异常 RST（连接被重置）」并告警
func TestAnalyzeCaptureAbnormalRstBeforeResponse(t *testing.T) {
	an := &TcpdumpAnalysis{
		Available:  true,
		Interface:  "br0",
		RetryProbe: &model.ProbeResult{Success: true, HTTPStatus: 200},
		RawLines: []string{
			"1700000000.000000 br0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [S], seq 1, length 0",
			"1700000000.010000 br0 In  IP 142.250.72.14.443 > 192.168.0.10.50000: Flags [S.], seq 9, ack 2, length 0",
			"1700000000.011000 br0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [.], ack 10, length 0",
			"1700000000.012000 br0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [P.], seq 2:519, length 517",
			"1700000000.050000 br0 In  IP 142.250.72.14.443 > 192.168.0.10.50000: Flags [R], seq 10, length 0",
		},
	}
	analyzeCapture(an, []string{"142.250.72.14"})
	if an.RstAfterResponse {
		t.Errorf("无服务端数据回包时不应判为正常拆链")
	}
	if an.RstDirection != "server" {
		t.Errorf("RstDirection 应为 server: %q", an.RstDirection)
	}
	if !strings.Contains(an.Pattern, "出现异常 RST（连接被重置）") {
		t.Errorf("应标注异常 RST: %q", an.Pattern)
	}
	joined := strings.Join(an.Timeline, "\n")
	if !strings.Contains(joined, "出现异常 RST（连接被重置）") || strings.Contains(joined, "连接正常关闭") {
		t.Errorf("时序应标注异常 RST:\n%s", joined)
	}
	if st := tcpdumpStageResult(an, 0); st.Status != "warning" {
		t.Errorf("异常 RST 应让抓包阶段告警: %s", st.Status)
	}
}

// 服务端回包较多时，时序需补一条「最后一条回包」事件
func TestAnalyzeCaptureLastServerDataEvent(t *testing.T) {
	lines := []string{
		"1700000000.000000 br0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [S], seq 1, length 0",
		"1700000000.010000 br0 In  IP 142.250.72.14.443 > 192.168.0.10.50000: Flags [S.], seq 9, ack 2, length 0",
		"1700000000.011000 br0 Out IP 192.168.0.10.50000 > 142.250.72.14.443: Flags [.], ack 10, length 0",
	}
	dataTS := []string{"0.020000", "0.030000", "0.040000", "0.050000", "0.060000"}
	for _, ts := range dataTS {
		lines = append(lines, "170000000"+ts+" br0 In  IP 142.250.72.14.443 > 192.168.0.10.50000: Flags [P.], seq 10:110, ack 519, length 100")
	}
	an := &TcpdumpAnalysis{Available: true, RetryProbe: &model.ProbeResult{Success: true}, RawLines: lines}
	analyzeCapture(an, []string{"142.250.72.14"})
	if an.ServerDataPackets != 5 {
		t.Fatalf("服务端数据包数量应解析为 5: %d", an.ServerDataPackets)
	}
	joined := strings.Join(an.Timeline, "\n")
	if !strings.Contains(joined, "服务端数据（最后一条回包）") {
		t.Errorf("应补充「最后一条回包」时序事件:\n%s", joined)
	}
	// 前 3 条明细 + 1 条最后回包事件
	if n := strings.Count(joined, "服务端数据"); n != 4 {
		t.Errorf("服务端数据事件应为 4 条（前 3 + 最后一条）: %d\n%s", n, joined)
	}
}
