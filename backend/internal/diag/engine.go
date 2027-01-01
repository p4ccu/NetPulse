package diag

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"netpulse/internal/clash"
	"netpulse/internal/config"
	"netpulse/internal/hub"
	"netpulse/internal/model"
	"netpulse/internal/netinfo"
	"netpulse/internal/notify"
	"netpulse/internal/prober"
	"netpulse/internal/store"
)

// 触发来源与诊断模式
const (
	TriggerAuto   = "auto"
	TriggerManual = "manual"
	ModeTarget    = "target"
	ModeFull      = "full"
	ModeDomain    = "domain"
)

// Request 诊断请求
type Request struct {
	Mode     string             `json:"mode"`
	TargetID string             `json:"targetId"`
	URL      string             `json:"url"`
	Domain   string             `json:"domain"`
	Trigger  string             `json:"-"`
	Probe    *model.ProbeResult `json:"-"`
}

// Engine 级联根因诊断引擎
type Engine struct {
	store     *store.Store
	settings  func() *config.Settings
	clash     *clash.Manager
	inspector *netinfo.Inspector
	prober    *prober.Prober
	hub       *hub.Hub
	notifier  *notify.Notifier
	log       *slog.Logger

	runMu    sync.Mutex // 串行执行诊断，避免 tcpdump 互相干扰
	cdMu     sync.Mutex
	cooldown map[string]time.Time
}

// New 创建诊断引擎
func New(st *store.Store, settings func() *config.Settings, clashMgr *clash.Manager,
	inspector *netinfo.Inspector, pr *prober.Prober, h *hub.Hub, n *notify.Notifier, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	return &Engine{
		store: st, settings: settings, clash: clashMgr, inspector: inspector,
		prober: pr, hub: h, notifier: n, log: log,
		cooldown: map[string]time.Time{},
	}
}

// allow 冷却判断：冷却期内不重复触发
func (e *Engine) allow(key string, cooldown time.Duration) bool {
	e.cdMu.Lock()
	defer e.cdMu.Unlock()
	now := time.Now()
	if last, ok := e.cooldown[key]; ok && now.Sub(last) < cooldown {
		return false
	}
	e.cooldown[key] = now
	// 清理过期条目，避免 map 无限增长
	if len(e.cooldown) > 200 {
		for k, v := range e.cooldown {
			if now.Sub(v) > 3*cooldown {
				delete(e.cooldown, k)
			}
		}
	}
	return true
}

// HandleAutoProbe 根据拨测结果决定是否自动触发诊断（带冷却时间）
func (e *Engine) HandleAutoProbe(ctx context.Context, res model.ProbeResult, t model.Target) {
	cfg := e.settings()
	if !cfg.Diagnostics.AutoEnabled {
		return
	}
	warn := float64(warnMSFor(t, cfg))
	if res.Success && res.TotalMS <= warn {
		return
	}
	if !e.allow("target:"+t.ID, time.Duration(cfg.Thresholds.CooldownSec)*time.Second) {
		return
	}
	p := res
	req := Request{Mode: ModeTarget, TargetID: t.ID, URL: t.URL, Trigger: TriggerAuto, Probe: &p}
	go func() {
		dctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if _, err := e.Run(dctx, req); err != nil {
			e.log.Warn("auto diagnostic failed", "target", t.ID, "err", err)
		}
	}()
}

// pickWorstTarget 挑选当前最差的目标用于「全面体检」
func (e *Engine) pickWorstTarget(ctx context.Context, cfg *config.Settings) *model.Target {
	latest, _ := e.store.LatestProbes(ctx)
	var best *model.Target
	bestScore := -1.0
	for i := range cfg.Targets {
		t := cfg.Targets[i]
		if !t.Enabled {
			continue
		}
		score := 0.5
		if p, ok := latest[t.ID]; ok {
			warn := float64(warnMSFor(t, cfg))
			if warn <= 0 {
				warn = 1000
			}
			if !p.Success {
				score = 3 + p.TotalMS/warn
			} else {
				score = 1 + p.TotalMS/warn
			}
		}
		if score > bestScore {
			bestScore = score
			tc := t
			best = &tc
		}
	}
	return best
}

// regionalHealth 计算国内/海外综合健康状态（全部启用目标成功且未超阈值即健康）
func (e *Engine) regionalHealth(ctx context.Context, cfg *config.Settings) (domesticHealthy, overseasHealthy bool, domTotal, ovsTotal int) {
	latest, _ := e.store.LatestProbes(ctx)
	domesticHealthy, overseasHealthy = true, true
	for _, t := range cfg.Targets {
		if !t.Enabled {
			continue
		}
		p, ok := latest[t.ID]
		healthy := ok && p.Success && p.TotalMS <= float64(warnMSFor(t, cfg))
		if t.Region == model.RegionOverseas {
			ovsTotal++
			if !healthy {
				overseasHealthy = false
			}
		} else {
			domTotal++
			if !healthy {
				domesticHealthy = false
			}
		}
	}
	return
}

func findTarget(cfg *config.Settings, id, rawURL string) *model.Target {
	for i := range cfg.Targets {
		t := cfg.Targets[i]
		if (id != "" && t.ID == id) || (rawURL != "" && t.URL == rawURL) {
			cp := t
			return &cp
		}
	}
	return nil
}

func warnMSFor(t model.Target, cfg *config.Settings) int {
	if t.WarnMS > 0 {
		return t.WarnMS
	}
	if t.Region == model.RegionOverseas {
		return cfg.Thresholds.OverseasWarnMS
	}
	return cfg.Thresholds.DomesticWarnMS
}
