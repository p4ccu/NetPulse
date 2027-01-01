package diag

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"netpulse/internal/clash"
	"netpulse/internal/config"
	"netpulse/internal/model"
	"netpulse/internal/netutil"
	"netpulse/internal/pinger"
)

// runPing 阶段 2：对主路由与旁路由发起 N 次 ICMP Ping，排除物理链路丢包
func (e *Engine) runPing(ctx context.Context, cfg *config.Settings) *PingStageData {
	data := &PingStageData{Results: []PingEntry{}, LANOK: true}
	mainIP := strings.TrimSpace(cfg.Local.MainRouterIP)
	if mainIP == "" {
		mainIP = e.inspector.DefaultGatewayV4()
	}
	bypassIP := strings.TrimSpace(cfg.Local.BypassRouterIP)
	data.MainRouterIP, data.BypassRouterIP = mainIP, bypassIP

	count := cfg.Local.PingCount
	if count <= 0 {
		count = 5
	}
	type item struct{ role, ip string }
	items := []item{}
	if mainIP != "" {
		items = append(items, item{"main", mainIP})
	}
	if bypassIP != "" {
		items = append(items, item{"bypass", bypassIP})
	}
	results := make([]PingEntry, len(items))
	var wg sync.WaitGroup
	for i, it := range items {
		wg.Add(1)
		go func(i int, it item) {
			defer wg.Done()
			r := pinger.Ping(ctx, it.ip, count, 200*time.Millisecond, 12*time.Second)
			results[i] = PingEntry{
				Role: it.role, IP: it.ip, Sent: r.Sent, Received: r.Received, LossPct: r.LossPct,
				MinMS: r.MinMS, AvgMS: r.AvgMS, MaxMS: r.MaxMS, JitterMS: r.JitterMS, OK: r.OK, Error: r.Error,
			}
		}(i, it)
	}
	wg.Wait()
	data.Results = results
	if len(results) == 0 {
		data.Summary = "未配置主/旁路由 IP 且无法自动识别默认网关，跳过局域网基线检测"
		return data
	}
	parts := []string{}
	for _, r := range results {
		if r.OK && r.LossPct < 20 {
			parts = append(parts, fmt.Sprintf("%s %s：丢包 %.0f%%，平均 %.1fms，抖动 %.1fms",
				roleLabel(r.Role), r.IP, r.LossPct, r.AvgMS, r.JitterMS))
		} else {
			data.LANOK = false
			parts = append(parts, fmt.Sprintf("%s %s：丢包 %.0f%%（异常：%s）",
				roleLabel(r.Role), r.IP, r.LossPct, orNone(r.Error)))
		}
	}
	data.Summary = strings.Join(parts, "；")
	return data
}

// runClashSnapshot 阶段 3：拉取 /connections 快照并分析高端口并发、命中规则与 warning 日志
func (e *Engine) runClashSnapshot(ctx context.Context, cfg *config.Settings, domain, targetIP string) *ClashStageData {
	data := &ClashStageData{
		Enabled:             cfg.OpenClash.Enabled && cfg.OpenClash.BaseURL != "",
		TopTalkers:          []clash.SourceAggregate{},
		MatchedConnections:  []clash.MatchedConnection{},
		Groups:              []clash.GroupStatus{},
		MisconfiguredGroups: []string{},
		WarningsRelated:     []clash.LogEntry{},
	}
	if !data.Enabled {
		data.Summary = "OpenClash 未启用"
		return data
	}
	c := clash.NewClient(cfg.OpenClash.BaseURL, cfg.OpenClash.Secret)
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	v, err := c.Version(cctx)
	if err != nil {
		data.Error = err.Error()
		data.Summary = "无法访问 OpenClash API：" + truncateMsg(err.Error(), 120)
		return data
	}
	data.OK = true
	data.Version = v.Version
	if cfgs, err := c.Configs(cctx); err == nil {
		data.Mode = cfgs.Mode
	}
	if proxies, err := c.Proxies(cctx); err == nil {
		data.Groups, data.MisconfiguredGroups = clash.BuildGroups(proxies)
	}
	if conns, err := c.Connections(cctx); err == nil {
		top, total, web, highPort := clash.AggregateConnections(conns.Connections)
		data.TopTalkers = top
		data.TotalConnections = total
		data.WebConnections = web
		data.HighPortConnections = highPort
		ips := []string{}
		if targetIP != "" {
			ips = append(ips, targetIP)
		}
		data.MatchedConnections = clash.MatchConnections(conns.Connections, domain, ips)
		threshold := cfg.Thresholds.P2PHighPortThreshold
		for _, t := range top {
			if t.HighPort >= threshold && t.HighPort > data.TopSuspiciousHighPort {
				data.TopSuspiciousHighPort = t.HighPort
				data.TopSuspiciousIP = t.IP
			}
		}
		data.HighPortSuspicious = data.TopSuspiciousIP != ""
	}

	// 关联最近 N 秒的 OpenClash warning 日志
	if e.clash != nil {
		since := time.Now().Add(-time.Duration(cfg.Thresholds.WarningLookbackSec) * time.Second)
		warnings := e.clash.RecentWarnings(since)
		data.WarningsTotal = len(warnings)
		for _, w := range warnings {
			low := strings.ToLower(w.Payload)
			if strings.Contains(low, "i/o timeout") {
				data.IOTimeoutCount++
			}
			if strings.Contains(low, "connection refused") {
				data.ConnectionRefusedCount++
			}
			related := strings.Contains(low, "i/o timeout") || strings.Contains(low, "connection refused")
			if domain != "" && strings.Contains(low, strings.ToLower(domain)) {
				related = true
			}
			if targetIP != "" && strings.Contains(w.Payload, targetIP) {
				related = true
			}
			if related && len(data.WarningsRelated) < 20 {
				data.WarningsRelated = append(data.WarningsRelated, w)
			}
		}
	}

	data.Summary = fmt.Sprintf("OpenClash %s 模式 %s：当前 %d 条连接（网页 %d / 高端口 %d）；单 IP 高端口最高 %d（%s）；近 %d 秒 warning %d 条（i/o timeout %d，connection refused %d）",
		v.Version, orNone(data.Mode), data.TotalConnections, data.WebConnections, data.HighPortConnections,
		data.TopSuspiciousHighPort, orNone(data.TopSuspiciousIP),
		cfg.Thresholds.WarningLookbackSec, data.WarningsTotal, data.IOTimeoutCount, data.ConnectionRefusedCount)
	return data
}

// collectCaptureIPs 选择抓包目标 IP（真实 IP 优先，Fake-IP 同时保留）
func collectCaptureIPs(probe *model.ProbeResult, dnsData *DNSStageData) []string {
	ips := []string{}
	add := func(ip string) {
		if netutil.ValidIP(ip) && !containsStr(ips, ip) && len(ips) < 2 {
			ips = append(ips, ip)
		}
	}
	if probe != nil && probe.RemoteIP != "" {
		add(probe.RemoteIP)
	}
	if dnsData != nil {
		for _, r := range dnsData.Results {
			if r.Label != "alidns" && r.Label != "dnspod" {
				continue
			}
			for _, a := range r.Answers {
				if !netutil.IsFakeIP(a) {
					add(a)
				}
			}
		}
	}
	return ips
}
