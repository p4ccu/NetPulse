package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"netpulse/internal/model"
	"netpulse/internal/netinfo"
	"netpulse/internal/netutil"
	"netpulse/internal/pinger"
)

type targetSeries struct {
	TargetID   string              `json:"targetId"`
	TargetName string              `json:"targetName"`
	Region     string              `json:"region"`
	Points     []model.SeriesPoint `json:"points"`
}

type historyResponse struct {
	Range     string         `json:"range"`
	BucketSec int            `json:"bucketSec"`
	From      int64          `json:"from"`
	To        int64          `json:"to"`
	Series    []targetSeries `json:"series"`
}

func (s *Server) history(c *gin.Context) {
	ctx := c.Request.Context()
	rangeParam := c.DefaultQuery("range", "1h")
	targetID := c.Query("target")
	from, to, bucketSec := parseRange(rangeParam, time.Now())
	bucketMS := int64(bucketSec) * 1000

	cfg := s.Settings.Get()
	out := historyResponse{Range: rangeParam, BucketSec: bucketSec, From: from, To: to, Series: []targetSeries{}}
	for _, t := range cfg.Targets {
		if !t.Enabled {
			continue
		}
		if targetID != "" && targetID != "all" && t.ID != targetID {
			continue
		}
		pts, err := s.Store.Series(ctx, t.ID, from, to, bucketMS)
		if err != nil {
			s.Log.Warn("query series failed", "target", t.ID, "err", err)
			continue
		}
		out.Series = append(out.Series, targetSeries{TargetID: t.ID, TargetName: t.Name, Region: t.Region, Points: pts})
	}
	c.JSON(http.StatusOK, out)
}

func parseRange(rangeParam string, now time.Time) (from, to int64, bucketSec int) {
	to = now.UnixMilli()
	switch rangeParam {
	case "6h":
		from, bucketSec = now.Add(-6*time.Hour).UnixMilli(), 300
	case "24h":
		from, bucketSec = now.Add(-24*time.Hour).UnixMilli(), 900
	case "7d":
		from, bucketSec = now.Add(-7*24*time.Hour).UnixMilli(), 3600
	default:
		from, bucketSec = now.Add(-1*time.Hour).UnixMilli(), 60
	}
	return from, to, bucketSec
}

type networkResponse struct {
	Info  netinfo.Info        `json:"info"`
	Pings []model.GatewayPing `json:"pings"`
}

func (s *Server) network(c *gin.Context) {
	ctx := c.Request.Context()
	cfg := s.Settings.Get()
	info := s.Inspector.Collect(cfg.Local.MainRouterIP, cfg.Local.BypassRouterIP, cfg.Local.BypassDNS)
	pings, _ := s.Store.LatestPings(ctx)
	if pings == nil {
		pings = []model.GatewayPing{}
	}
	c.JSON(http.StatusOK, networkResponse{Info: info, Pings: pings})
}

func (s *Server) networkPing(c *gin.Context) {
	var body struct {
		IP string `json:"ip"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求体格式错误"})
		return
	}
	ip := strings.TrimSpace(body.IP)
	if !netutil.ValidIP(ip) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "IP 地址不合法"})
		return
	}
	res := pinger.Ping(c.Request.Context(), ip, 4, 200*time.Millisecond, 10*time.Second)
	c.JSON(http.StatusOK, res)
}
