package diag

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type capPacket struct {
	ts               float64
	iface            string
	srcIP, dstIP     string
	srcPort, dstPort int
	flags            string
	length           int
}

// flags 判定辅助：tcpdump 的 TCP Flags 可能是 S / S. / . / P. / R / R. / F. 等组合
func flagSet(flags string, ch byte) bool { return strings.IndexByte(flags, ch) >= 0 }

// isClientSYNPacket 客户端 SYN（SYN 或 SYN-ECN 等，不含 ACK 标志）
func isClientSYNPacket(flags string) bool { return flagSet(flags, 'S') && !flagSet(flags, '.') }

// isSYNACKPacket 服务端 SYN-ACK（S 与 . 同时出现）
func isSYNACKPacket(flags string) bool { return flagSet(flags, 'S') && flagSet(flags, '.') }

// isPureACKPacket 纯 ACK（Flags [.]）
func isPureACKPacket(flags string, length int) bool { return flags == "." && length == 0 }

// isDuplicateCapture 判断是否同一报文被多接口（br0/eth0）重复打印
func isDuplicateCapture(pkts []capPacket, p capPacket) bool {
	for i := len(pkts) - 1; i >= 0 && i >= len(pkts)-8; i-- {
		q := pkts[i]
		if q.srcIP == p.srcIP && q.srcPort == p.srcPort && q.dstIP == p.dstIP && q.dstPort == p.dstPort &&
			q.flags == p.flags && q.length == p.length {
			diff := q.ts - p.ts
			if diff < 0 {
				diff = -diff
			}
			if diff < 0.002 {
				return true
			}
		}
	}
	return false
}

func dirLabel(direction string) string {
	if direction == "server" {
		return "服务端"
	}
	return "客户端"
}

// analyzeCapture 解析 tcpdump -nn -tt 文本输出（兼容带/不带接口前缀），
// 提取握手 / 重传 / ClientHello / 回包 / RST 性质（正常拆链 vs 异常重置）特征。
func analyzeCapture(an *TcpdumpAnalysis, targetIPs []string) {
	targetSet := map[string]bool{}
	for _, ip := range targetIPs {
		targetSet[ip] = true
	}
	pkts := []capPacket{}
	for _, line := range an.RawLines {
		m := capLineRe.FindStringSubmatch(line)
		// 分组：1=时间 2=接口(可选) 3=IP/IP6 4=src 5=dst 6=rest
		if len(m) != 7 {
			continue
		}
		ts, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			continue
		}
		srcIP, srcPort := splitIPPort(m[4])
		dstIP, dstPort := splitIPPort(m[5])
		rest := m[6]
		flags := ""
		if fm := capFlagsRe.FindStringSubmatch(rest); len(fm) == 2 {
			flags = fm[1]
		}
		length := 0
		if lm := capLenRe.FindStringSubmatch(rest); len(lm) == 2 {
			length, _ = strconv.Atoi(lm[1])
		}
		p := capPacket{ts: ts, iface: m[2], srcIP: srcIP, dstIP: dstIP, srcPort: srcPort, dstPort: dstPort, flags: flags, length: length}
		if isDuplicateCapture(pkts, p) {
			continue
		}
		pkts = append(pkts, p)
	}
	an.PacketCount = len(pkts)
	if len(pkts) == 0 {
		iface := an.Interface
		if iface == "" {
			iface = "any"
		}
		an.Pattern = fmt.Sprintf("未捕获到目标流量（接口 %s，过滤条件：%s）", iface, an.Filter)
		return
	}
	sort.Slice(pkts, func(i, j int) bool { return pkts[i].ts < pkts[j].ts })
	t0 := pkts[0].ts
	probeOK := an.RetryProbe != nil && an.RetryProbe.Success

	var synTimes []float64
	lastSynKey := ""
	lastSynTS := 0.0
	handshakeAckDone := false
	ackAfterSynAck := false
	lastServerTS := 0.0
	lastServerRel := 0.0
	lastServerLen := 0
	lastServerFlags := ""
	rstRecorded := false
	rstTS := 0.0
	events := []string{}
	for _, p := range pkts {
		fromTarget := targetSet[p.srcIP]
		toTarget := targetSet[p.dstIP]
		rel := p.ts - t0
		switch {
		case toTarget && !fromTarget: // 客户端 → 服务端
			switch {
			case isClientSYNPacket(p.flags):
				// 仅「同一四元组」的重复 SYN 才计为 TCP 重传
				key := fmt.Sprintf("%s:%d>%s:%d", p.srcIP, p.srcPort, p.dstIP, p.dstPort)
				if key == lastSynKey && len(synTimes) > 0 {
					an.SynRetransmitIntervalsMS = append(an.SynRetransmitIntervalsMS,
						round2((p.ts-lastSynTS)*1000))
				}
				synTimes = append(synTimes, p.ts)
				lastSynKey = key
				lastSynTS = p.ts
				events = append(events, fmt.Sprintf("t+%.3fs 客户端 SYN → %s:%d", rel, p.dstIP, p.dstPort))
			case isPureACKPacket(p.flags, p.length) && an.SynAckSeen:
				if !handshakeAckDone {
					// 仅三次握手的第 1 个客户端纯 ACK 标记为「握手完成」
					handshakeAckDone = true
					ackAfterSynAck = true
					events = append(events, fmt.Sprintf("t+%.3fs 客户端 ACK（握手完成）", rel))
				} else {
					events = append(events, fmt.Sprintf("t+%.3fs 客户端 ACK（数据确认）", rel))
				}
			case p.length > 0:
				if !an.ClientHelloSeen {
					an.ClientHelloSeen = true
					events = append(events, fmt.Sprintf("t+%.3fs 客户端发送数据（TLS ClientHello）%d 字节", rel, p.length))
				} else {
					events = append(events, fmt.Sprintf("t+%.3fs 客户端发送数据 %d 字节", rel, p.length))
				}
			}
			if flagSet(p.flags, 'R') {
				normal := probeOK && an.ServerDataPackets > 0 && p.ts >= lastServerTS
				an.RstSeen = true
				if !rstRecorded {
					rstRecorded = true
					rstTS = p.ts
					an.RstDirection = "client"
				}
				if normal {
					an.RstAfterResponse = true
					events = append(events, fmt.Sprintf("t+%.3fs 连接正常关闭（客户端 RST）", rel))
				} else {
					events = append(events, fmt.Sprintf("t+%.3fs 出现异常 RST（连接被重置）", rel))
				}
			}
			if flagSet(p.flags, 'F') {
				events = append(events, fmt.Sprintf("t+%.3fs 客户端 FIN", rel))
			}
		case fromTarget && !toTarget: // 服务端 → 客户端
			switch {
			case isSYNACKPacket(p.flags):
				an.SynAckSeen = true
				events = append(events, fmt.Sprintf("t+%.3fs 服务端 SYN-ACK", rel))
			case flagSet(p.flags, 'R'):
				normal := probeOK && an.ServerDataPackets > 0 && p.ts >= lastServerTS
				an.RstSeen = true
				if !rstRecorded {
					rstRecorded = true
					rstTS = p.ts
					an.RstDirection = "server"
				}
				if normal {
					an.RstAfterResponse = true
					events = append(events, fmt.Sprintf("t+%.3fs 连接正常关闭（服务端 RST）", rel))
				} else {
					events = append(events, fmt.Sprintf("t+%.3fs 出现异常 RST（连接被重置）", rel))
				}
			case p.length > 0:
				an.ServerDataPackets++
				lastServerTS = p.ts
				lastServerRel = rel
				lastServerLen = p.length
				lastServerFlags = p.flags
				if an.ServerDataPackets <= 3 {
					events = append(events, fmt.Sprintf("t+%.3fs 服务端数据 %d 字节（Flags [%s]）", rel, p.length, p.flags))
				}
			case flagSet(p.flags, 'F'):
				events = append(events, fmt.Sprintf("t+%.3fs 服务端 FIN", rel))
			}
		}
	}
	an.SynCount = len(synTimes)
	an.HandshakeComplete = an.SynAckSeen && ackAfterSynAck
	if an.RstSeen {
		an.RstRelativeMs = int64(round2((rstTS - t0) * 1000))
	}
	// 服务端回包较多时补充「最后一条回包」事件，便于时序还原
	if an.ServerDataPackets > 3 {
		events = append(events, fmt.Sprintf("t+%.3fs 服务端数据（最后一条回包）%d 字节（Flags [%s]）", lastServerRel, lastServerLen, lastServerFlags))
	}

	parts := []string{}
	switch {
	case an.SynCount == 0:
		parts = append(parts, "未捕获到客户端 SYN（流量可能未经过本机网卡，或连接未发起）")
	case !an.SynAckSeen:
		parts = append(parts, fmt.Sprintf("发出 %d 次 SYN 均未收到 SYN-ACK", an.SynCount))
		if len(an.SynRetransmitIntervalsMS) > 0 {
			parts = append(parts, fmt.Sprintf("SYN 重传间隔 %s ms（符合 TCP RTO 丢包重传特征）", joinFloats(an.SynRetransmitIntervalsMS)))
		}
	default:
		if an.HandshakeComplete {
			parts = append(parts, "TCP 三次握手完成")
		} else {
			parts = append(parts, "收到 SYN-ACK 但未完成三次握手")
		}
		switch {
		case an.ClientHelloSeen && an.ServerDataPackets == 0:
			parts = append(parts, "发送 ClientHello 后服务端无任何回包（疑似单臂旁路由非对称路由丢包或 TLS 被中断）")
		case an.ClientHelloSeen && an.ServerDataPackets > 0:
			parts = append(parts, fmt.Sprintf("服务端有 %d 个数据包回包，TLS 层有响应", an.ServerDataPackets))
		case !an.ClientHelloSeen:
			parts = append(parts, "握手完成后未见客户端应用层数据")
		}
	}
	if an.RstSeen {
		if an.RstAfterResponse {
			// 探测成功且 RST 发生在最后一条服务端数据回包之后：正常拆链，不作为异常
			parts = append(parts, fmt.Sprintf("连接正常关闭（%s RST）", dirLabel(an.RstDirection)))
		} else {
			parts = append(parts, "出现异常 RST（连接被重置）")
		}
	}
	if len(an.SynRetransmitIntervalsMS) > 0 && an.SynAckSeen {
		parts = append(parts, fmt.Sprintf("SYN 重传间隔 %s ms", joinFloats(an.SynRetransmitIntervalsMS)))
	}
	an.Pattern = strings.Join(parts, "；")
	if len(events) > 40 {
		// 保留开头握手阶段与结尾 RST/FIN 关键事件
		head := events[:20]
		tail := events[len(events)-16:]
		trimmed := make([]string, 0, 37)
		trimmed = append(trimmed, head...)
		trimmed = append(trimmed, "…（中间事件省略）")
		trimmed = append(trimmed, tail...)
		events = trimmed
	}
	an.Timeline = events
}
