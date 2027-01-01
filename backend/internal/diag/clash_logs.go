package diag

import (
	"regexp"
	"strconv"
	"strings"

	"netpulse/internal/clash"
)

// btTrackerPorts 典型 BT Tracker / DHT 端口（含 6881-6889 常见 BT 端口段）
var btTrackerPorts = map[int]bool{
	6969: true, 1337: true, 2710: true, 2095: true,
	6881: true, 6882: true, 6883: true, 6884: true, 6885: true, 6886: true, 6887: true, 6888: true, 6889: true,
}

var (
	warningTargetRe = regexp.MustCompile(`-->\s+([^\s:]+):(\d{1,5})`)
	warningHostRe   = regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9._-]*):(\d{2,5})\b`)
	btHostKeywordRe = regexp.MustCompile(`(?i)(tracker|torrent|announce)`)
)

// parseWarningPayload 解析单条 mihomo warning 日志的目标 host/port 与错误类型
func parseWarningPayload(payload string) (host string, port int, kind string) {
	low := strings.ToLower(payload)
	switch {
	case strings.Contains(low, "i/o timeout") || strings.Contains(low, "timeout"):
		kind = "timeout"
	case strings.Contains(low, "connection refused"):
		kind = "refused"
	default:
		kind = "other"
	}
	if m := warningTargetRe.FindStringSubmatch(payload); len(m) == 3 {
		host = strings.ToLower(m[1])
		port, _ = strconv.Atoi(m[2])
		return host, port, kind
	}
	// 兼容没有 "-->" 的日志格式：取最后一次出现的 host:port 作为目标
	matches := warningHostRe.FindAllStringSubmatch(payload, -1)
	if len(matches) > 0 {
		last := matches[len(matches)-1]
		host = strings.ToLower(last[1])
		port, _ = strconv.Atoi(last[2])
	}
	return host, port, kind
}

// isBTTrackerTarget 判断目标是否为 BT Tracker 噪音（端口白名单或域名关键字）
func isBTTrackerTarget(host string, port int) bool {
	if btTrackerPorts[port] {
		return true
	}
	return host != "" && btHostKeywordRe.MatchString(host)
}

type clashWarningReport struct {
	businessTimeout  int
	btTrackerTimeout int
	refused          int
	businessSamples  []ClashWarningSample // 去重后前 10 条业务超时
	noiseSamples     []ClashWarningSample // 去重聚合后前 5 条 BT/refused 噪音摘要（带重复次数）
}

// classifyClashWarnings 将 warning 日志按「业务超时 / BT Tracker 超时 / connection refused」分类，
// 并对样本去重聚合，避免单一失效 Tracker 刷屏挤掉有效业务证据。
func classifyClashWarnings(warnings []clash.LogEntry) clashWarningReport {
	rep := clashWarningReport{
		businessSamples: []ClashWarningSample{},
		noiseSamples:    []ClashWarningSample{},
	}
	bizIdx := map[string]int{}
	noiseIdx := map[string]int{}

	for _, w := range warnings {
		host, port, kind := parseWarningPayload(w.Payload)
		bt := isBTTrackerTarget(host, port)
		switch {
		case kind == "refused":
			rep.refused++
		case kind == "timeout" && bt:
			rep.btTrackerTimeout++
		case kind == "timeout":
			rep.businessTimeout++
		}

		if kind == "timeout" && !bt {
			key := host + ":" + strconv.Itoa(port)
			if idx, ok := bizIdx[key]; ok {
				rep.businessSamples[idx].Count++
			} else if len(rep.businessSamples) < 10 {
				bizIdx[key] = len(rep.businessSamples)
				rep.businessSamples = append(rep.businessSamples, ClashWarningSample{
					Payload: truncateMsg(w.Payload, 300), Host: host, Port: port,
					Kind: kind, IsBTTracker: false, Count: 1, TS: w.TS,
				})
			}
			continue
		}

		// 其余归入噪音：BT Tracker 超时、connection refused、其他 warning
		key := host + ":" + strconv.Itoa(port) + "|" + kind
		if idx, ok := noiseIdx[key]; ok {
			rep.noiseSamples[idx].Count++
		} else if len(rep.noiseSamples) < 5 {
			noiseIdx[key] = len(rep.noiseSamples)
			rep.noiseSamples = append(rep.noiseSamples, ClashWarningSample{
				Payload: truncateMsg(w.Payload, 220), Host: host, Port: port,
				Kind: kind, IsBTTracker: bt, Count: 1, TS: w.TS,
			})
		}
	}
	return rep
}
