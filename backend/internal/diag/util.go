package diag

import (
	"fmt"
	"math"
	"net/url"
	"strings"
)

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func hostOf(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// limitStrings 截取列表前 n 项
func limitStrings(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	return list[:n]
}

// hasRTOInterval 判断 SYN 重传间隔是否符合 TCP RTO 退避特征（≥500ms，典型 1s / 3s）
func hasRTOInterval(intervals []float64) bool {
	for _, v := range intervals {
		if v >= 500 {
			return true
		}
	}
	return false
}

// formatRate 将字节/秒格式化为可读速率（B/s、KB/s、MB/s）
func formatRate(bps int64) string {
	if bps < 0 {
		bps = 0
	}
	const unit = 1024
	if bps < unit {
		return fmt.Sprintf("%d B/s", bps)
	}
	div, exp := int64(unit), 0
	for n := bps / unit; n >= unit && exp < 3; n /= unit {
		div *= unit
		exp++
	}
	units := []string{"KB/s", "MB/s", "GB/s", "TB/s"}
	return fmt.Sprintf("%.1f %s", float64(bps)/float64(div), units[exp])
}
