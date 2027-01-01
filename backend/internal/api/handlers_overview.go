package api

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"netpulse/internal/clash"
	"netpulse/internal/config"
	"netpulse/internal/model"
	"netpulse/internal/netinfo"
)

func (s *Server) health(c *gin.Context) {
	ctx := c.Request.Context()
	dbOK := s.Store.Ping(ctx) == nil
	status, code := "ok", http.StatusOK
	if !dbOK {
		status, code = "degraded", http.StatusServiceUnavailable
	}
	c.JSON(code, gin.H{"status": status, "version": s.Version, "db": dbOK, "time": time.Now().UnixMilli()})
}

type overviewHealth struct {
	Total      int     `json:"total"`
	Healthy    int     `json:"healthy"`
	Failed     int     `json:"failed"`
	AvgTotalMS float64 `json:"avgTotalMs"`
	Status     string  `json:"status"` // ok | warn | critical | unknown
}

type overviewNetwork struct {
	Hostname         string             `json:"hostname"`
	DefaultGatewayV4 string             `json:"defaultGatewayV4"`
	DefaultGatewayV6 string             `json:"defaultGatewayV6"`
	DNS              []string           `json:"dns"`
	ProxyEnv         map[string]string  `json:"proxyEnv"`
	MainRouterIP     string             `json:"mainRouterIp"`
	MainRouterPing   *model.GatewayPing `json:"mainRouterPing,omitempty"`
	BypassRouterIP   string             `json:"bypassRouterIp"`
	BypassRouterPing *model.GatewayPing `json:"bypassRouterPing,omitempty"`
	Warnings         []netinfo.Warning  `json:"warnings"`
	HasIPv6ULA       bool               `json:"hasIpv6Ula"`
}

type targetCard struct {
	Target       model.Target        `json:"target"`
	Latest       *model.ProbeResult  `json:"latest,omitempty"`
	Recent       []model.ProbeResult `json:"recent"`
	Availability float64             `json:"availability"`
	WarnMS       int                 `json:"warnMs"`
	Healthy      bool                `json:"healthy"`
}

type overviewResponse struct {
	GeneratedAt int64           `json:"generatedAt"`
	Version     string          `json:"version"`
	Network     overviewNetwork `json:"network"`
	Domestic    overviewHealth  `json:"domestic"`
	Overseas    overviewHealth  `json:"overseas"`
	Clash       clash.Snapshot  `json:"clash"`
	Targets     []targetCard    `json:"targets"`
}

func (s *Server) overview(c *gin.Context) {
	ctx := c.Request.Context()
	cfg := s.Settings.Get()
	now := time.Now()
	latest, _ := s.Store.LatestProbes(ctx)
	pings, _ := s.Store.LatestPings(ctx)
	info := s.Inspector.Collect(cfg.Local.MainRouterIP, cfg.Local.BypassRouterIP, cfg.Local.BypassDNS)

	resp := overviewResponse{
		GeneratedAt: now.UnixMilli(),
		Version:     s.Version,
		Clash:       s.Clash.Current(),
		Targets:     []targetCard{},
		Network: overviewNetwork{
			Hostname: info.Hostname, DefaultGatewayV4: info.DefaultGatewayV4, DefaultGatewayV6: info.DefaultGatewayV6,
			DNS: info.DNS, ProxyEnv: info.ProxyEnv, Warnings: info.Warnings, HasIPv6ULA: info.HasIPv6ULA,
			MainRouterIP: cfg.Local.MainRouterIP, BypassRouterIP: cfg.Local.BypassRouterIP,
		},
	}
	if resp.Network.MainRouterIP == "" {
		resp.Network.MainRouterIP = info.DefaultGatewayV4
	}
	for i := range pings {
		p := pings[i]
		cp := p
		switch p.Role {
		case "main":
			resp.Network.MainRouterPing = &cp
		case "bypass":
			resp.Network.BypassRouterPing = &cp
		}
	}

	dom, ovs := overviewHealth{}, overviewHealth{}
	var domSum, ovsSum float64
	for _, t := range cfg.Targets {
		if !t.Enabled {
			continue
		}
		warn := warnMSForTarget(t, cfg)
		card := targetCard{Target: t, Recent: []model.ProbeResult{}, WarnMS: warn}
		if p, ok := latest[t.ID]; ok {
			cp := p
			card.Latest = &cp
			card.Healthy = p.Success && p.TotalMS <= float64(warn)
		}
		recent, _ := s.Store.RecentProbes(ctx, t.ID, 20)
		card.Recent = recent
		if avail, err := s.Store.Availability(ctx, t.ID, now.Add(-24*time.Hour).UnixMilli()); err == nil {
			card.Availability = avail.Percent
		}
		resp.Targets = append(resp.Targets, card)

		target, sum := &dom, &domSum
		if t.Region == model.RegionOverseas {
			target, sum = &ovs, &ovsSum
		}
		target.Total++
		if card.Healthy {
			target.Healthy++
			if card.Latest != nil {
				*sum += card.Latest.TotalMS
			}
		} else {
			target.Failed++
		}
	}
	finalizeHealth(&dom, domSum)
	finalizeHealth(&ovs, ovsSum)
	resp.Domestic, resp.Overseas = dom, ovs
	c.JSON(http.StatusOK, resp)
}

func finalizeHealth(h *overviewHealth, sum float64) {
	if h.Total == 0 {
		h.Status = "unknown"
		return
	}
	if h.Healthy > 0 {
		h.AvgTotalMS = roundTo1(sum / float64(h.Healthy))
	}
	switch {
	case h.Failed == 0:
		h.Status = "ok"
	case h.Failed == h.Total:
		h.Status = "critical"
	default:
		h.Status = "warn"
	}
}

func warnMSForTarget(t model.Target, cfg *config.Settings) int {
	if t.WarnMS > 0 {
		return t.WarnMS
	}
	if t.Region == model.RegionOverseas {
		return cfg.Thresholds.OverseasWarnMS
	}
	return cfg.Thresholds.DomesticWarnMS
}

func roundTo1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}
