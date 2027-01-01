// Package api 提供 NetPulse 的 REST 与 WebSocket 接口，并托管内嵌前端。
package api

import (
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"

	"github.com/gin-gonic/gin"

	"netpulse/internal/clash"
	"netpulse/internal/config"
	"netpulse/internal/diag"
	"netpulse/internal/hub"
	"netpulse/internal/netinfo"
	"netpulse/internal/prober"
	"netpulse/internal/store"
	"netpulse/web"
)

// Deps 路由依赖
type Deps struct {
	Store     *store.Store
	Settings  *config.Manager
	Inspector *netinfo.Inspector
	Clash     *clash.Manager
	Engine    *diag.Engine
	Prober    *prober.Prober
	Hub       *hub.Hub
	Version   string
	Log       *slog.Logger
}

// Server 持有依赖的 API 服务
type Server struct {
	Deps
}

// NewRouter 构建 Gin 路由
func NewRouter(d Deps) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	if d.Log == nil {
		d.Log = slog.Default()
	}
	r := gin.New()
	r.Use(gin.Recovery())
	s := &Server{Deps: d}

	r.GET("/healthz", func(c *gin.Context) { c.String(http.StatusOK, "ok\n") })

	api := r.Group("/api")
	{
		api.GET("/health", s.health)
		api.GET("/overview", s.overview)
		api.GET("/history", s.history)
		api.GET("/targets", s.getTargets)
		api.PUT("/targets", s.putTargets)
		api.GET("/settings", s.getSettings)
		api.PUT("/settings", s.putSettings)
		api.POST("/settings/test-openclash", s.testOpenClash)
		api.POST("/settings/test-ssh", s.testSSH)
		api.GET("/network", s.network)
		api.POST("/network/ping", s.networkPing)
		api.GET("/clash/status", s.clashStatus)
		api.GET("/clash/logs", s.clashLogs)
		api.POST("/clash/lookup", s.clashLookup)
		api.GET("/diagnostics", s.listDiagnostics)
		api.POST("/diagnostics/run", s.runDiagnostic)
		api.GET("/diagnostics/:id", s.getDiagnostic)
		api.POST("/diagnostics/:id/ai", s.diagnosticAI)
		api.GET("/ws", s.ws)
	}
	mountStatic(r)
	return r
}

// mountStatic 托管内嵌前端（SPA 回退到 index.html）
func mountStatic(r *gin.Engine) {
	distFS, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return
	}
	fileServer := http.FileServer(http.FS(distFS))
	r.NoRoute(func(c *gin.Context) {
		reqPath := c.Request.URL.Path
		if strings.HasPrefix(reqPath, "/api") || reqPath == "/healthz" {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		clean := strings.TrimPrefix(path.Clean(reqPath), "/")
		if clean != "" && clean != "." {
			if f, err := distFS.Open(clean); err == nil {
				info, statErr := f.Stat()
				_ = f.Close()
				if statErr == nil && !info.IsDir() {
					if strings.HasPrefix(clean, "assets/") {
						c.Header("Cache-Control", "public, max-age=31536000, immutable")
					}
					fileServer.ServeHTTP(c.Writer, c.Request)
					return
				}
			}
		}
		data, err := fs.ReadFile(distFS, "index.html")
		if err != nil {
			c.String(http.StatusNotFound, "frontend not built")
			return
		}
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.Header("Cache-Control", "no-cache")
		c.String(http.StatusOK, string(data))
	})
}
