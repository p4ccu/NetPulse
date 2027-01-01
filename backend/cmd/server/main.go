// NetPulse —— 自托管家庭网络监控与自动诊断工具
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"netpulse/internal/api"
	"netpulse/internal/clash"
	"netpulse/internal/config"
	"netpulse/internal/diag"
	"netpulse/internal/hub"
	"netpulse/internal/model"
	"netpulse/internal/monitor"
	"netpulse/internal/netinfo"
	"netpulse/internal/notify"
	"netpulse/internal/prober"
	"netpulse/internal/store"
)

// version 由构建脚本通过 -ldflags "-X main.version=<X.Y.Z>" 注入
var version = "dev"

func main() {
	if hasArg("--healthcheck") {
		os.Exit(healthcheck())
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	port := envOr("APP_PORT", "10090")
	dataDir := envOr("DATA_DIR", "./data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		log.Error("create data dir failed", "dir", dataDir, "err", err)
		os.Exit(1)
	}
	st, err := store.Open(filepath.Join(dataDir, "netpulse.db"))
	if err != nil {
		log.Error("open database failed", "err", err)
		os.Exit(1)
	}
	defer func() { _ = st.Close() }()

	settingsMgr := config.NewManager(st)
	// 幂等迁移：为已有数据库补齐新增内置预设（微信/抖音/Gemini）并确保 Bilibili 位于国内首位
	if changed, err := settingsMgr.EnsurePresetTargets(); err != nil {
		log.Warn("ensure preset targets failed", "err", err)
	} else if changed {
		log.Info("preset targets migrated", "added", "weixin/douyin/gemini", "bilibiliFirst", true)
	}
	getSettings := settingsMgr.Get
	inspector := netinfo.New()
	h := hub.New()
	notifier := notify.New(getSettings, log)
	clashMgr := clash.NewManager(getSettings, log)
	pr := prober.New(st, getSettings, log)
	engine := diag.New(st, getSettings, clashMgr, inspector, pr, h, notifier, log)

	clashMgr.SetOnUpdate(func(snap clash.Snapshot) { h.Broadcast("clash", snap) })
	pr.SetHandler(func(ctx context.Context, res model.ProbeResult, t model.Target) {
		h.Broadcast("probe", res)
		engine.HandleAutoProbe(ctx, res, t)
	})

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	mon := monitor.New(st, getSettings, inspector, h, log)
	go mon.Run(ctx)
	go mon.Cleanup(ctx)
	go pr.Run(ctx)
	go clashMgr.Run(ctx)

	router := api.NewRouter(api.Deps{
		Store: st, Settings: settingsMgr, Inspector: inspector, Clash: clashMgr,
		Engine: engine, Prober: pr, Hub: h, Version: version, Log: log,
	})
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Info("NetPulse listening", "port", port, "version", version, "dataDir", dataDir)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server error", "err", err)
			cancel()
		}
	}()

	<-ctx.Done()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer shutdownCancel()
	_ = srv.Shutdown(shutdownCtx)
	log.Info("NetPulse stopped")
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func hasArg(want string) bool {
	for _, a := range os.Args[1:] {
		if a == want {
			return true
		}
	}
	return false
}

// healthcheck 供容器 HEALTHCHECK 调用：探测本机 /healthz，成功返回 0
func healthcheck() int {
	port := envOr("APP_PORT", "10090")
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
