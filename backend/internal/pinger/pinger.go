// Package pinger 封装 ICMP Ping（参数数组调用系统 ping，避免 shell 注入）。
package pinger

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"netpulse/internal/netutil"
)

// Result Ping 结果
type Result struct {
	Target   string  `json:"target"`
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	LossPct  float64 `json:"lossPct"`
	MinMS    float64 `json:"minMs"`
	AvgMS    float64 `json:"avgMs"`
	MaxMS    float64 `json:"maxMs"`
	JitterMS float64 `json:"jitterMs"`
	OK       bool    `json:"ok"`
	Error    string  `json:"error,omitempty"`
	Raw      string  `json:"raw,omitempty"`
}

var (
	lossRe = regexp.MustCompile(`(\d+(?:\.\d+)?)%\s+packet loss`)
	rttRe  = regexp.MustCompile(`(?:rtt|round-trip)\s+min/avg/max(?:/mdev)?\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))?`)
)

// Ping 对指定 IP 发起 count 次 ICMP 探测；timeout 为整条命令的硬超时
func Ping(ctx context.Context, ip string, count int, interval, timeout time.Duration) Result {
	target := strings.TrimSpace(ip)
	res := Result{Target: target}
	if !netutil.ValidIP(target) {
		res.Error = "invalid ip"
		return res
	}
	if count <= 0 {
		count = 5
	}
	if interval <= 0 {
		interval = 200 * time.Millisecond
	}
	if timeout <= 0 {
		timeout = 12 * time.Second
	}

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := []string{
		"-n", "-q",
		"-c", strconv.Itoa(count),
		"-i", formatSeconds(interval),
		"-W", "1",
		target,
	}
	cmd := exec.CommandContext(cctx, "ping", args...)
	out, err := cmd.CombinedOutput()
	text := string(out)
	res.Raw = strings.TrimSpace(text)
	parseOutput(&res, text)

	if cctx.Err() == context.DeadlineExceeded {
		res.Error = "ping timeout"
		return res
	}
	if res.Sent == 0 {
		if err != nil {
			res.Error = fmt.Sprintf("ping failed: %v (%s)", err, truncateText(text, 120))
		} else {
			res.Error = "no ping output parsed"
		}
	}
	if res.Sent > 0 && res.Received == 0 && res.Error == "" {
		res.Error = "100% packet loss"
	}
	res.OK = res.Sent > 0 && res.Received > 0 && res.LossPct < 100
	return res
}

func truncateText(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func formatSeconds(d time.Duration) string {
	s := d.Seconds()
	if s >= 1 {
		return strconv.FormatFloat(s, 'f', 2, 64)
	}
	return strconv.FormatFloat(s, 'f', 2, 64)
}

func parseOutput(res *Result, text string) {
	if m := lossRe.FindStringSubmatch(text); len(m) == 2 {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			res.LossPct = v
		}
	}
	// 传输统计：5 packets transmitted, 5 received
	txRe := regexp.MustCompile(`(\d+)\s+packets transmitted,\s+(\d+)\s+(?:packets )?received`)
	if m := txRe.FindStringSubmatch(text); len(m) == 3 {
		res.Sent, _ = strconv.Atoi(m[1])
		res.Received, _ = strconv.Atoi(m[2])
	}
	if m := rttRe.FindStringSubmatch(text); len(m) >= 4 {
		res.MinMS = parseFloat(m[1])
		res.AvgMS = parseFloat(m[2])
		res.MaxMS = parseFloat(m[3])
		if len(m) >= 5 && m[4] != "" {
			res.JitterMS = parseFloat(m[4])
		} else {
			res.JitterMS = res.MaxMS - res.MinMS
		}
	}
}

func parseFloat(s string) float64 {
	v, _ := strconv.ParseFloat(s, 64)
	return v
}
