package diag

import (
	"context"
	"errors"
	"sync"
	"time"

	"netpulse/internal/model"
	"netpulse/internal/netutil"
	"netpulse/internal/prober"
)

// Run 执行一次完整诊断（阶段 1~5 + 规则判定 + 落库 + 通知），同一时间只允许一个诊断运行
func (e *Engine) Run(ctx context.Context, req Request) (*model.DiagnosticReport, error) {
	e.runMu.Lock()
	defer e.runMu.Unlock()

	cfg := e.settings()
	started := time.Now()
	rep := &model.DiagnosticReport{
		TS:      started.UnixMilli(),
		Trigger: orDefault(req.Trigger, TriggerManual),
		Mode:    orDefault(req.Mode, ModeTarget),
	}

	var target *model.Target
	var probe *model.ProbeResult

	switch rep.Mode {
	case ModeDomain:
		domain := netutil.NormalizeDomain(req.Domain)
		if domain == "" {
			return nil, errors.New("请输入要诊断的域名")
		}
		rep.Domain = domain
		rep.TargetURL = "https://" + domain
		rep.TargetName = "域名 " + domain
		p := prober.ProbeURL(ctx, rep.TargetURL, 8*time.Second)
		probe = &p
	case ModeFull:
		t := e.pickWorstTarget(ctx, cfg)
		target = t
		rep.TargetName = "全面体检"
		if t != nil {
			rep.TargetName = "全面体检 · " + t.Name
			rep.TargetURL = t.URL
			rep.Domain = hostOf(t.URL)
			p := e.prober.ProbeTarget(ctx, *t)
			_ = e.store.InsertProbe(ctx, &p)
			probe = &p
		}
	default:
		t := findTarget(cfg, req.TargetID, req.URL)
		if t == nil {
			return nil, errors.New("未找到指定拨测目标")
		}
		target = t
		rep.TargetName = t.Name
		rep.TargetURL = t.URL
		rep.Domain = hostOf(t.URL)
		if req.Probe != nil && time.Now().UnixMilli()-req.Probe.TS < 90000 {
			p := *req.Probe
			probe = &p
		} else {
			p := e.prober.ProbeTarget(ctx, *t)
			_ = e.store.InsertProbe(ctx, &p)
			probe = &p
		}
	}
	if rep.Domain == "" && rep.TargetURL != "" {
		rep.Domain = hostOf(rep.TargetURL)
	}

	region := ""
	warnMS := cfg.Thresholds.DomesticWarnMS
	if target != nil {
		region = target.Region
		if target.WarnMS > 0 {
			warnMS = target.WarnMS
		} else if region == model.RegionOverseas {
			warnMS = cfg.Thresholds.OverseasWarnMS
		}
	} else if probe != nil && probe.Region != "" {
		region = probe.Region
		if region == model.RegionOverseas {
			warnMS = cfg.Thresholds.OverseasWarnMS
		}
	}
	if probe != nil {
		rep.TargetIP = probe.RemoteIP
		if region == "" {
			region = probe.Region
		}
	}
	rep.ProbeSummary = probe

	stages := make([]model.StageResult, 5)
	var dnsData *DNSStageData
	var pingData *PingStageData
	var clashData *ClashStageData
	var tcpData *TcpdumpAnalysis
	var sshData *SSHCheckResult

	// ---- 阶段 1~3 并行执行 ----
	var wg sync.WaitGroup
	if rep.Domain != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st := time.Now()
			dnsData = runDNSStage(ctx, rep.Domain, cfg)
			stages[0] = dnsStageResult(dnsData, time.Since(st))
		}()
	} else {
		stages[0] = model.StageResult{Index: 1, Name: "DNS 交叉比对", Status: "skipped", Summary: "未指定域名，跳过 DNS 比对"}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		st := time.Now()
		pingData = e.runPing(ctx, cfg)
		stages[1] = pingStageResult(pingData, time.Since(st))
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		st := time.Now()
		clashData = e.runClashSnapshot(ctx, cfg, rep.Domain, rep.TargetIP)
		stages[2] = clashStageResult(clashData, time.Since(st))
	}()
	wg.Wait()

	// ---- 阶段 4：短时定向抓包 ----
	if cfg.Diagnostics.TcpdumpEnabled && rep.TargetURL != "" {
		st := time.Now()
		ips := collectCaptureIPs(probe, dnsData)
		tcpData = runTcpdumpStage(ctx, rep.TargetURL, ips, cfg)
		stages[3] = tcpdumpStageResult(tcpData, time.Since(st))
	} else {
		stages[3] = model.StageResult{Index: 4, Name: "短时定向抓包（tcpdump）", Status: "skipped", Summary: "已在设置中关闭抓包阶段，或无抓包目标"}
	}

	// ---- 阶段 5：可选软路由 SSH 检查 ----
	if cfg.SSH.Enabled {
		st := time.Now()
		sshData = RunSSHCheck(ctx, cfg.SSH)
		stages[4] = sshStageResult(sshData, time.Since(st))
	} else {
		stages[4] = model.StageResult{Index: 5, Name: "软路由 SSH 状态检查", Status: "skipped", Summary: "SSH 探针未启用（可在设置页开启）"}
	}

	// ---- 规则引擎结论 ----
	domesticHealthy, overseasHealthy, domTotal, ovsTotal := e.regionalHealth(ctx, cfg)
	netInfo := e.inspector.Collect(cfg.Local.MainRouterIP, cfg.Local.BypassRouterIP, cfg.Local.BypassDNS)
	ev := &Evidence{
		Probe: probe, Region: region, WarnMS: warnMS,
		DNS: dnsData, Ping: pingData, Clash: clashData, Tcpdump: tcpData, SSH: sshData,
		DomesticHealthy: domesticHealthy, OverseasHealthy: overseasHealthy,
		DomesticTotal: domTotal, OverseasTotal: ovsTotal,
		Thresholds: cfg.Thresholds, IPv6ULADetected: netInfo.HasIPv6ULA,
	}
	rep.Stages = stages
	rep.Conclusion = Judge(ev)
	rep.DurationMS = time.Since(started).Milliseconds()

	if err := e.store.InsertReport(ctx, rep); err != nil {
		e.log.Warn("save diagnostic report failed", "err", err)
	} else {
		_, _ = e.store.PruneReports(ctx, cfg.Storage.MaxReports)
	}
	if e.hub != nil {
		e.hub.Broadcast("diagnostic", map[string]any{
			"id": rep.ID, "ts": rep.TS, "trigger": rep.Trigger, "targetName": rep.TargetName,
			"faultModel": rep.Conclusion.FaultModel, "title": rep.Conclusion.Title,
			"severity": rep.Conclusion.Severity, "confidence": rep.Conclusion.Confidence,
		})
	}
	if rep.Trigger == TriggerAuto && cfg.Notify.Enabled && cfg.Notify.OnAutoDiagnosis && e.notifier != nil {
		nctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		go e.notifier.SendDiagnostic(nctx, rep)
	}
	return rep, nil
}
