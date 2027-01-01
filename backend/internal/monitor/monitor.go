// Package monitor 负责局域网网关定时 Ping 与过期数据清理。
package monitor

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"netpulse/internal/config"
	"netpulse/internal/hub"
	"netpulse/internal/model"
	"netpulse/internal/netinfo"
	"netpulse/internal/pinger"
	"netpulse/internal/store"
)

type pingTarget struct {
	role string
	ip   string
}

// Monitor 后台维护任务
type Monitor struct {
	store     *store.Store
	settings  func() *config.Settings
	inspector *netinfo.Inspector
	hub       *hub.Hub
	log       *slog.Logger

	mu   sync.Mutex
	last map[string]time.Time
}

// New 创建监控器
func New(st *store.Store, settings func() *config.Settings, inspector *netinfo.Inspector, h *hub.Hub, log *slog.Logger) *Monitor {
	if log == nil {
		log = slog.Default()
	}
	return &Monitor{store: st, settings: settings, inspector: inspector, hub: h, log: log, last: map[string]time.Time{}}
}

// Run 定时对主路由/旁路由发起 Ping，直到 ctx 取消
func (m *Monitor) Run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.tick(ctx)
		}
	}
}

func (m *Monitor) tick(ctx context.Context) {
	cfg := m.settings()
	interval := time.Duration(cfg.Local.PingIntervalSec) * time.Second
	if interval < 10*time.Second {
		interval = 60 * time.Second
	}
	mainIP := strings.TrimSpace(cfg.Local.MainRouterIP)
	if mainIP == "" && m.inspector != nil {
		mainIP = m.inspector.DefaultGatewayV4()
	}
	targets := []pingTarget{}
	if mainIP != "" {
		targets = append(targets, pingTarget{"main", mainIP})
	}
	if bp := strings.TrimSpace(cfg.Local.BypassRouterIP); bp != "" {
		targets = append(targets, pingTarget{"bypass", bp})
	}
	now := time.Now()
	for _, t := range targets {
		key := t.role + ":" + t.ip
		m.mu.Lock()
		due := now.Sub(m.last[key]) >= interval
		if due {
			m.last[key] = now
		}
		m.mu.Unlock()
		if due {
			count := cfg.Local.PingCount
			go m.pingOnce(ctx, t.role, t.ip, count)
		}
	}
}

func (m *Monitor) pingOnce(ctx context.Context, role, ip string, count int) {
	if count <= 0 {
		count = 5
	}
	r := pinger.Ping(ctx, ip, count, 200*time.Millisecond, 12*time.Second)
	p := &model.GatewayPing{
		TS: time.Now().UnixMilli(), IP: ip, Role: role,
		Sent: r.Sent, Received: r.Received, LossPct: r.LossPct,
		MinMS: r.MinMS, AvgMS: r.AvgMS, MaxMS: r.MaxMS, JitterMS: r.JitterMS,
		OK: r.OK, Error: r.Error,
	}
	if err := m.store.InsertPing(ctx, p); err != nil {
		m.log.Warn("insert ping failed", "ip", ip, "err", err)
	}
	if m.hub != nil {
		m.hub.Broadcast("ping", p)
	}
}

// Cleanup 定期清理过期拨测明细与诊断报告，防止 SQLite 无限膨胀
func (m *Monitor) Cleanup(ctx context.Context) {
	m.cleanupOnce(ctx)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.cleanupOnce(ctx)
		}
	}
}

func (m *Monitor) cleanupOnce(ctx context.Context) {
	cfg := m.settings()
	before := time.Now().Add(-time.Duration(cfg.Storage.ProbeRetentionDays) * 24 * time.Hour).UnixMilli()
	if n, err := m.store.PruneProbes(ctx, before); err == nil && n > 0 {
		m.log.Info("pruned probe results", "rows", n)
	}
	if n, err := m.store.PrunePings(ctx, before); err == nil && n > 0 {
		m.log.Info("pruned gateway pings", "rows", n)
	}
	if n, err := m.store.PruneReports(ctx, cfg.Storage.MaxReports); err == nil && n > 0 {
		m.log.Info("pruned diagnostic reports", "rows", n)
	}
}
