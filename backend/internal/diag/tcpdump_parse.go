package diag

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type capPacket struct {
	ts               float64
	srcIP, dstIP     string
	srcPort, dstPort int
	flags            string
	length           int
}

// analyzeCapture 解析 tcpdump -nn -tt 文本输出，提取握手/重传/ClientHello/回包特征
func analyzeCapture(an *TcpdumpAnalysis, targetIPs []string) {
	targetSet := map[string]bool{}
	for _, ip := range targetIPs {
		targetSet[ip] = true
	}
	pkts := []capPacket{}
	for _, line := range an.RawLines {
		m := capLineRe.FindStringSubmatch(line)
		if len(m) != 5 {
			continue
		}
		ts, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			continue
		}
		srcIP, srcPort := splitIPPort(m[2])
		dstIP, dstPort := splitIPPort(m[3])
		flags := ""
		if fm := capFlagsRe.FindStringSubmatch(m[4]); len(fm) == 2 {
			flags = fm[1]
		}
		length := 0
		if lm := capLenRe.FindStringSubmatch(m[4]); len(lm) == 2 {
			length, _ = strconv.Atoi(lm[1])
		}
		pkts = append(pkts, capPacket{ts: ts, srcIP: srcIP, dstIP: dstIP, srcPort: srcPort, dstPort: dstPort, flags: flags, length: length})
	}
	an.PacketCount = len(pkts)
	if len(pkts) == 0 {
		an.Pattern = "未捕获到目标流量（过滤条件：" + an.Filter + "）"
		return
	}
	sort.Slice(pkts, func(i, j int) bool { return pkts[i].ts < pkts[j].ts })
	t0 := pkts[0].ts

	var synTimes []float64
	lastSynPort := 0
	ackAfterSynAck := false
	events := []string{}

	for _, p := range pkts {
		fromTarget := targetSet[p.srcIP]
		toTarget := targetSet[p.dstIP]
		rel := p.ts - t0
		switch {
		case toTarget && !fromTarget: // 客户端 → 服务端
			switch {
			case p.flags == "S":
				if len(synTimes) > 0 && p.dstPort == lastSynPort {
					an.SynRetransmitIntervalsMS = append(an.SynRetransmitIntervalsMS,
						round2((p.ts-synTimes[len(synTimes)-1])*1000))
				}
				synTimes = append(synTimes, p.ts)
				lastSynPort = p.dstPort
				events = append(events, fmt.Sprintf("t+%.3fs 客户端 SYN → %s:%d", rel, p.dstIP, p.dstPort))
			case p.flags == "." && p.length == 0 && an.SynAckSeen:
				ackAfterSynAck = true
				events = append(events, fmt.Sprintf("t+%.3fs 客户端 ACK（握手完成）", rel))
			case p.length > 0:
				if !an.ClientHelloSeen {
					an.ClientHelloSeen = true
					events = append(events, fmt.Sprintf("t+%.3fs 客户端发送数据（TLS ClientHello）%d 字节", rel, p.length))
				} else {
					events = append(events, fmt.Sprintf("t+%.3fs 客户端发送数据 %d 字节", rel, p.length))
				}
			}
			if strings.Contains(p.flags, "R") {
				an.RstSeen = true
				events = append(events, fmt.Sprintf("t+%.3fs 客户端 RST", rel))
			}
		case fromTarget && !toTarget: // 服务端 → 客户端
			switch {
			case strings.Contains(p.flags, "S") && strings.Contains(p.flags, "."):
				an.SynAckSeen = true
				events = append(events, fmt.Sprintf("t+%.3fs 服务端 SYN-ACK", rel))
			case strings.Contains(p.flags, "R"):
				an.RstSeen = true
				events = append(events, fmt.Sprintf("t+%.3fs 服务端 RST", rel))
			case p.length > 0:
				an.ServerDataPackets++
				if an.ServerDataPackets <= 3 {
					events = append(events, fmt.Sprintf("t+%.3fs 服务端数据 %d 字节（Flags [%s]）", rel, p.length, p.flags))
				}
			case strings.Contains(p.flags, "F"):
				events = append(events, fmt.Sprintf("t+%.3fs 服务端 FIN", rel))
			}
		}
	}
	an.SynCount = len(synTimes)
	an.HandshakeComplete = an.SynAckSeen && ackAfterSynAck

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
		parts = append(parts, "出现 RST（连接被重置）")
	}
	if len(an.SynRetransmitIntervalsMS) > 0 && an.SynAckSeen {
		parts = append(parts, fmt.Sprintf("SYN 重传间隔 %s ms", joinFloats(an.SynRetransmitIntervalsMS)))
	}
	an.Pattern = strings.Join(parts, "；")
	if len(events) > 40 {
		events = events[:40]
	}
	an.Timeline = events
}
