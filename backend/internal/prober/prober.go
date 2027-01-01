package prober

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"netpulse/internal/config"
	"netpulse/internal/model"
	"netpulse/internal/store"
)

// ResultHandler 每次拨测完成后的回调（落库之后调用）
type ResultHandler func(ctx context.Context, res model.ProbeResult, t model.Target)

// Prober 定时拨测调度器
type Prober struct {
	store    *store.Store
	settings func() *config.Settings
	log      *slog.Logger

	mu      sync.Mutex
	lastRun map[string]time.Time
	sem     chan struct{}
	handler ResultHandler
}

// New 创建调度器
func New(st *store.Store, settings func() *config.Settings, log *slog.Logger) *Prober {
	if log == nil {
		log = slog.Default()
	}
	return &Prober{
		store:    st,
		settings: settings,
		log:      log,
		lastRun:  map[string]time.Time{},
		sem:      make(chan struct{}, 8),
	}
}

// SetHandler 注册结果回调
func (p *Prober) SetHandler(h ResultHandler) {
	p.mu.Lock()
	p.handler = h
	p.mu.Unlock()
}

// Run 启动周期性拨测循环，直到 ctx 取消
func (p *Prober) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.tick(ctx)
		}
	}
}

func (p *Prober) tick(ctx context.Context) {
	cfg := p.settings()
	now := time.Now()
	for _, t := range cfg.Targets {
		if !t.Enabled {
			continue
		}
		p.mu.Lock()
		last := p.lastRun[t.ID]
		due := now.Sub(last) >= time.Duration(t.IntervalSec)*time.Second
		if due {
			p.lastRun[t.ID] = now
		}
		p.mu.Unlock()
		if due {
			go p.runOne(ctx, t)
		}
	}
}

func (p *Prober) runOne(ctx context.Context, t model.Target) {
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		return
	}
	res := p.ProbeTarget(ctx, t)
	if err := p.store.InsertProbe(ctx, &res); err != nil {
		p.log.Warn("insert probe failed", "target", t.ID, "err", err)
	}
	p.mu.Lock()
	h := p.handler
	p.mu.Unlock()
	if h != nil {
		h(ctx, res, t)
	}
}

// ProbeTarget 对单个目标拨测并填充标识字段
func (p *Prober) ProbeTarget(ctx context.Context, t model.Target) model.ProbeResult {
	timeout := time.Duration(t.TimeoutMS) * time.Millisecond
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout+3*time.Second)
	defer cancel()
	res := ProbeURL(cctx, t.URL, timeout)
	res.TargetID = t.ID
	res.TargetName = t.Name
	res.Region = t.Region
	if res.TS == 0 {
		res.TS = time.Now().UnixMilli()
	}
	return res
}
