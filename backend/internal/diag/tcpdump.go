package diag

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"netpulse/internal/config"
	"netpulse/internal/model"
	"netpulse/internal/netutil"
	"netpulse/internal/prober"
)

var (
	// 兼容以下两种 tcpdump -nn -tt 输出：
	//   1700000000.000000 IP 192.168.0.10.50000 > 1.2.3.4.443: Flags [S], ...            （指定单一接口）
	//   1700000000.000000 br0  Out IP 192.168.0.10.50000 > 1.2.3.4.443: Flags [S], ...   （-i any，带接口与方向前缀）
	capLineRe  = regexp.MustCompile(`^(\d+\.\d+)(?:\s+(\S+)\s+(?:In|Out|B|M|P))?\s+(IP6?)\s+(\S+)\s+>\s+(\S+):\s*(.*)$`)
	capFlagsRe = regexp.MustCompile(`Flags \[([^\]]+)\]`)
	capLenRe   = regexp.MustCompile(`length (\d+)`)

	ifaceNameRe   = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,32}$`)
	routeGetDevRe = regexp.MustCompile(`\bdev\s+(\S+)`)
)

// parseIPRouteGetDev 从 `ip route get <ip>` 输出中提取出站接口名（dev xxx）
func parseIPRouteGetDev(out string) string {
	m := routeGetDevRe.FindStringSubmatch(out)
	if len(m) != 2 {
		return ""
	}
	dev := strings.TrimSpace(m[1])
	if !ifaceNameRe.MatchString(dev) {
		return ""
	}
	return dev
}

// resolveCaptureInterface 解析抓包接口：优先使用设置页手动覆盖（经白名单校验），
// 否则对目标 IP 执行 `ip route get <ip>` 自动提取默认出站物理/网桥接口；
// 解析失败返回空串（调用方回退 -i any）。
func resolveCaptureInterface(ctx context.Context, ips []string, override string) (iface string, auto bool) {
	if o := strings.TrimSpace(override); o != "" && ifaceNameRe.MatchString(o) {
		return o, false
	}
	for _, ip := range ips {
		if !netutil.ValidIP(ip) {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		out, err := exec.CommandContext(cctx, "ip", "route", "get", ip).Output()
		cancel()
		if err != nil {
			continue
		}
		if dev := parseIPRouteGetDev(string(out)); dev != "" {
			return dev, true
		}
	}
	return "", true
}

// buildCaptureFilter 生成 tcpdump BPF 过滤表达式（IP 已校验，避免过滤表达式注入）
func buildCaptureFilter(ips []string) string {
	parts := make([]string, 0, len(ips))
	for _, ip := range ips {
		parts = append(parts, "host "+ip)
	}
	hostExpr := strings.Join(parts, " or ")
	if len(parts) > 1 {
		hostExpr = "(" + hostExpr + ")"
	}
	return hostExpr + " and (tcp port 443 or tcp port 80)"
}

// runTcpdumpStage 阶段 4：短时受控抓包 + 并发重试探测
func runTcpdumpStage(ctx context.Context, targetURL string, ips []string, cfg *config.Settings) *TcpdumpAnalysis {
	start := time.Now()
	an := &TcpdumpAnalysis{
		Available:                true,
		Timeline:                 []string{},
		RawLines:                 []string{},
		SynRetransmitIntervalsMS: []float64{},
	}
	defer func() { an.DurationMS = time.Since(start).Milliseconds() }()

	valid := []string{}
	for _, ip := range ips {
		if netutil.ValidIP(ip) {
			valid = append(valid, ip)
		}
	}
	if len(valid) == 0 {
		an.Available = false
		an.Pattern = "无可用目标 IP，跳过抓包"
		return an
	}
	dur := time.Duration(cfg.Diagnostics.TcpdumpSeconds) * time.Second
	if dur <= 0 {
		dur = 6 * time.Second
	}
	maxPkts := cfg.Diagnostics.TcpdumpMaxPackets
	if maxPkts <= 0 {
		maxPkts = 200
	}
	an.Filter = buildCaptureFilter(valid)

	// 单一出站接口抓包：避免 -i any 在 br0/eth0 上重复打印同一报文，并让解析更干净
	iface, _ := resolveCaptureInterface(ctx, valid, cfg.Diagnostics.TcpdumpInterface)
	if iface == "" {
		iface = "any"
		an.FallbackAny = true
	}
	an.Interface = iface

	cctx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()
	args := []string{"-nn", "-tt", "-l", "-i", iface, "-c", strconv.Itoa(maxPkts), an.Filter}
	cmd := exec.CommandContext(cctx, "tcpdump", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		an.Available = false
		an.Pattern = "创建 tcpdump 管道失败: " + err.Error()
		return an
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		an.Available = false
		if errors.Is(err, exec.ErrNotFound) {
			an.Pattern = "容器内未安装 tcpdump"
		} else {
			an.Pattern = "启动 tcpdump 失败: " + err.Error()
		}
		return an
	}

	lines := make(chan string, maxPkts+32)
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()

	// 抓包期间同步发起一次重试探测（复现故障）
	retryCh := make(chan model.ProbeResult, 1)
	if strings.TrimSpace(targetURL) != "" {
		go func() {
			select {
			case <-time.After(300 * time.Millisecond):
			case <-cctx.Done():
			}
			rctx, rcancel := context.WithTimeout(ctx, 10*time.Second)
			defer rcancel()
			retryCh <- prober.ProbeURL(rctx, targetURL, 8*time.Second)
		}()
	}

	for ln := range lines {
		an.RawLines = append(an.RawLines, ln)
	}
	_ = cmd.Wait()
	select {
	case rp := <-retryCh:
		an.RetryProbe = &rp
	case <-time.After(600 * time.Millisecond):
	}

	lowErr := strings.ToLower(stderr.String())
	if strings.Contains(lowErr, "permission") || strings.Contains(lowErr, "operation not permitted") || strings.Contains(lowErr, "cap_net_raw") {
		an.Available = false
		an.PermissionDenied = true
		an.Pattern = "缺少 NET_RAW 权限，已优雅降级跳过抓包（请在 compose 保留 cap_add: NET_RAW / NET_ADMIN）"
		return an
	}
	analyzeCapture(an, valid)
	return an
}

func splitIPPort(s string) (string, int) {
	i := strings.LastIndex(s, ".")
	if i < 0 {
		return s, 0
	}
	port, _ := strconv.Atoi(s[i+1:])
	return s[:i], port
}

func joinFloats(list []float64) string {
	parts := make([]string, 0, len(list))
	for _, v := range list {
		parts = append(parts, fmt.Sprintf("%.0f", v))
	}
	return strings.Join(parts, " / ")
}
