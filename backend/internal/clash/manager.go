package clash

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"netpulse/internal/config"
)

// Manager 负责轮询 OpenClash 状态并订阅 warning 日志
type Manager struct {
	settings func() *config.Settings
	log      *slog.Logger
	ring     *Ring

	mu        sync.RWMutex
	snap      Snapshot
	prevUp    int64
	prevDown  int64
	prevPerIP map[string][2]int64
	prevAt    time.Time
	onUpdate  func(Snapshot)
}

// NewManager 创建管理器
func NewManager(settings func() *config.Settings, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		settings: settings,
		log:      log,
		ring:     NewRing(200),
		snap:     Snapshot{},
	}
}

// SetOnUpdate 注册状态更新回调（用于 WebSocket 推送）
func (m *Manager) SetOnUpdate(fn func(Snapshot)) {
	m.mu.Lock()
	m.onUpdate = fn
	m.mu.Unlock()
}

// Current 返回当前快照副本
func (m *Manager) Current() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.snap
}

// RecentWarnings 返回 since 之后的 warning/error 日志
func (m *Manager) RecentWarnings(since time.Time) []LogEntry {
	return m.ring.Since(since.UnixMilli())
}

// AllWarnings 返回环形缓冲区中的全部日志
func (m *Manager) AllWarnings() []LogEntry { return m.ring.List() }

// Run 启动轮询与日志订阅，直到 ctx 取消
func (m *Manager) Run(ctx context.Context) {
	go m.runLogStream(ctx)
	for {
		m.Refresh(ctx)
		interval := 5 * time.Second
		if cfg := m.settings(); cfg.OpenClash.PollIntervalSec >= 2 {
			interval = time.Duration(cfg.OpenClash.PollIntervalSec) * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// Refresh 拉取一次 OpenClash 状态并更新快照
func (m *Manager) Refresh(ctx context.Context) Snapshot {
	cfg := m.settings()
	snap := Snapshot{
		Enabled:   cfg.OpenClash.Enabled && cfg.OpenClash.BaseURL != "",
		UpdatedAt: time.Now().UnixMilli(),
		Warnings:  lastN(m.ring.List(), 100),
	}
	if !snap.Enabled {
		m.store(snap)
		return snap
	}
	c := NewClient(cfg.OpenClash.BaseURL, cfg.OpenClash.Secret)
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	v, err := c.Version(cctx)
	if err != nil {
		snap.Error = err.Error()
		m.store(snap)
		return snap
	}
	snap.OK = true
	snap.Version = v.Version
	if cfgs, err := c.Configs(cctx); err == nil {
		snap.Mode = cfgs.Mode
		snap.MixedPort = cfgs.MixedPort
	}
	if proxies, err := c.Proxies(cctx); err == nil {
		snap.Groups, snap.MisconfiguredGroups = BuildGroups(proxies)
	}
	if conns, err := c.Connections(cctx); err == nil {
		top, total, web, highPort, other := AggregateConnections(conns.Connections)
		snap.TopTalkers = top
		snap.TotalConnections = total
		snap.WebConnections = web
		snap.HighPortConnections = highPort
		snap.OtherConnections = other
		snap.UploadTotal = conns.UploadTotal
		snap.DownloadTotal = conns.DownloadTotal
		m.mu.Lock()
		now := time.Now()
		if !m.prevAt.IsZero() {
			dt := now.Sub(m.prevAt).Seconds()
			if dt > 0 {
				snap.UploadSpeed = int64(float64(conns.UploadTotal-m.prevUp) / dt)
				snap.DownloadSpeed = int64(float64(conns.DownloadTotal-m.prevDown) / dt)
				if snap.UploadSpeed < 0 {
					snap.UploadSpeed = 0
				}
				if snap.DownloadSpeed < 0 {
					snap.DownloadSpeed = 0
				}
				// 每个 Top IP 的实时速率（差值法，需保留上一次的按 IP 累计快照）
				if m.prevPerIP != nil {
					cur := SumBySourceIP(conns.Connections)
					for i := range snap.TopTalkers {
						av, ok := cur[snap.TopTalkers[i].IP]
						if !ok {
							continue
						}
						bv := m.prevPerIP[snap.TopTalkers[i].IP]
						up := int64(float64(av[0]-bv[0]) / dt)
						down := int64(float64(av[1]-bv[1]) / dt)
						if up < 0 {
							up = 0
						}
						if down < 0 {
							down = 0
						}
						snap.TopTalkers[i].UpRateBps = up
						snap.TopTalkers[i].DownRateBps = down
					}
				}
			}
		}
		m.prevUp, m.prevDown, m.prevAt = conns.UploadTotal, conns.DownloadTotal, now
		m.prevPerIP = SumBySourceIP(conns.Connections)
		m.mu.Unlock()
	}
	m.store(snap)
	return snap
}

func (m *Manager) store(snap Snapshot) {
	m.mu.Lock()
	m.snap = snap
	fn := m.onUpdate
	m.mu.Unlock()
	if fn != nil {
		fn(snap)
	}
}

// Test 用候选凭据测试连通性
func (m *Manager) Test(ctx context.Context, baseURL, secret string) (*VersionResp, error) {
	c := NewClient(baseURL, secret)
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	return c.Version(cctx)
}

func (m *Manager) runLogStream(ctx context.Context) {
	for {
		cfg := m.settings()
		if !cfg.OpenClash.Enabled || cfg.OpenClash.BaseURL == "" {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}
		m.consumeLogs(ctx, cfg.OpenClash.BaseURL, cfg.OpenClash.Secret)
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

// consumeLogs 订阅 Mihomo /logs WebSocket（level=warning），断线由外层循环重连
func (m *Manager) consumeLogs(ctx context.Context, baseURL, secret string) {
	wsBase := baseURL
	switch {
	case strings.HasPrefix(wsBase, "https://"):
		wsBase = "wss://" + strings.TrimPrefix(wsBase, "https://")
	case strings.HasPrefix(wsBase, "http://"):
		wsBase = "ws://" + strings.TrimPrefix(wsBase, "http://")
	default:
		wsBase = "ws://" + wsBase
	}
	u, err := url.Parse(wsBase)
	if err != nil {
		return
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/logs"
	q := u.Query()
	q.Set("level", "warning")
	if secret != "" {
		q.Set("token", secret)
	}
	u.RawQuery = q.Encode()
	hdr := http.Header{}
	if secret != "" {
		hdr.Set("Authorization", "Bearer "+secret)
	}
	dialer := websocket.Dialer{HandshakeTimeout: 8 * time.Second}
	conn, resp, err := dialer.DialContext(ctx, u.String(), hdr)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var evt struct {
			Type    string `json:"type"`
			Payload string `json:"payload"`
		}
		if json.Unmarshal(data, &evt) == nil && evt.Payload != "" {
			m.ring.Add(LogEntry{TS: time.Now().UnixMilli(), Type: evt.Type, Payload: evt.Payload})
		}
	}
}

func lastN(list []LogEntry, n int) []LogEntry {
	if len(list) <= n {
		return list
	}
	return list[len(list)-n:]
}
