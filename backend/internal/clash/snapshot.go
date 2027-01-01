package clash

import (
	"sort"
	"strconv"
	"strings"
	"sync"
)

// GroupStatus 策略组状态
type GroupStatus struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Now      string `json:"now"`
	Delay    int    `json:"delay"`
	IsDirect bool   `json:"isDirect"`
}

// SourceAggregate 按局域网源 IP 聚合的连接统计
// 注意：Upload/Download 为 /connections 中该 IP 全部连接的累计字节（长连接历史累计），
// 瞬时压力请使用 UpRateBps/DownRateBps。
type SourceAggregate struct {
	IP          string   `json:"ip"`
	Total       int      `json:"total"`
	Web         int      `json:"web"`
	HighPort    int      `json:"highPort"`
	Other       int      `json:"other"`
	Upload      int64    `json:"upload"`
	Download    int64    `json:"download"`
	UpRateBps   int64    `json:"upRateBps"`
	DownRateBps int64    `json:"downRateBps"`
	Hosts       []string `json:"hosts,omitempty"`
}

// MatchedConnection 命中目标域名的活动连接
type MatchedConnection struct {
	SourceIP        string   `json:"sourceIp"`
	Host            string   `json:"host"`
	DestinationIP   string   `json:"destinationIp"`
	DestinationPort string   `json:"destinationPort"`
	Rule            string   `json:"rule"`
	RulePayload     string   `json:"rulePayload"`
	Chains          []string `json:"chains"`
	Upload          int64    `json:"upload"`
	Download        int64    `json:"download"`
}

// Snapshot OpenClash 运行状态快照
type Snapshot struct {
	Enabled             bool              `json:"enabled"`
	OK                  bool              `json:"ok"`
	Error               string            `json:"error,omitempty"`
	UpdatedAt           int64             `json:"updatedAt"`
	Version             string            `json:"version"`
	Mode                string            `json:"mode"`
	MixedPort           int               `json:"mixedPort"`
	Groups              []GroupStatus     `json:"groups"`
	MisconfiguredGroups []string          `json:"misconfiguredGroups"`
	TotalConnections    int               `json:"totalConnections"`
	WebConnections      int               `json:"webConnections"`
	HighPortConnections int               `json:"highPortConnections"`
	OtherConnections    int               `json:"otherConnections"`
	UploadTotal         int64             `json:"uploadTotal"`
	DownloadTotal       int64             `json:"downloadTotal"`
	UploadSpeed         int64             `json:"uploadSpeed"`
	DownloadSpeed       int64             `json:"downloadSpeed"`
	TopTalkers          []SourceAggregate `json:"topTalkers"`
	Warnings            []LogEntry        `json:"warnings"`
}

// proxyControlPorts 代理自身控制/入站端口（>=1024 但属于代理控制面，不计入业务高端口）
var proxyControlPorts = map[int]bool{
	7890: true, 7891: true, 7892: true, 7893: true, // Mihomo mixed/socks/redir/tproxy
	9090: true, 9091: true, 9092: true, // External Controller
	7874: true,             // OpenClash DNS
	1080: true, 1081: true, // 常见 socks 端口
}

// IsProxyControlPort 判断端口是否为代理控制/入站端口
func IsProxyControlPort(port int) bool { return proxyControlPorts[port] }

// ConnectionClass 返回单条连接的目标端口分类：web / highPort / other
func ConnectionClass(port int) string {
	switch {
	case port == 80 || port == 443:
		return "web"
	case port >= 1024 && !IsProxyControlPort(port):
		return "highPort"
	default:
		return "other"
	}
}

// AggregateConnections 按源 IP 聚合连接，并将连接数严格拆分为
// web(80/443)、highPort(>=1024 且非代理控制端口)、other(53/NTP/ICMP/低端口/代理控制端口) 三类，
// 保证 total == web + highPort + other。
func AggregateConnections(conns []Connection) (top []SourceAggregate, total, web, highPort, other int) {
	byIP := map[string]*SourceAggregate{}
	hostSeen := map[string]map[string]bool{}
	for _, c := range conns {
		total++
		src := c.Metadata.SourceIP
		if src == "" {
			src = "unknown"
		}
		agg, ok := byIP[src]
		if !ok {
			agg = &SourceAggregate{IP: src}
			byIP[src] = agg
			hostSeen[src] = map[string]bool{}
		}
		agg.Total++
		agg.Upload += c.Upload
		agg.Download += c.Download
		port, _ := strconv.Atoi(c.Metadata.DestinationPort)
		switch ConnectionClass(port) {
		case "web":
			agg.Web++
			web++
		case "highPort":
			agg.HighPort++
			highPort++
		default:
			agg.Other++
			other++
		}
		host := c.Metadata.Host
		if host == "" {
			host = c.Metadata.SniffHost
		}
		if host != "" && len(agg.Hosts) < 3 && !hostSeen[src][host] {
			hostSeen[src][host] = true
			agg.Hosts = append(agg.Hosts, host)
		}
	}
	out := make([]SourceAggregate, 0, len(byIP))
	for _, a := range byIP {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HighPort != out[j].HighPort {
			return out[i].HighPort > out[j].HighPort
		}
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		return out[i].IP < out[j].IP
	})
	if len(out) > 10 {
		out = out[:10]
	}
	return out, total, web, highPort, other
}

// SumBySourceIP 统计每个源 IP 的累计上传/下载字节（用于双采样计算实时速率）
func SumBySourceIP(conns []Connection) map[string][2]int64 {
	out := map[string][2]int64{}
	for _, c := range conns {
		src := c.Metadata.SourceIP
		if src == "" {
			src = "unknown"
		}
		v := out[src]
		v[0] += c.Upload
		v[1] += c.Download
		out[src] = v
	}
	return out
}

// ApplyPerIPRates 用两次采样差值计算每个 Top IP 的实时上下行速率（字节/秒），写入 UpRateBps/DownRateBps
func ApplyPerIPRates(top []SourceAggregate, before, after []Connection, dtSeconds float64) {
	if dtSeconds <= 0 {
		return
	}
	b := SumBySourceIP(before)
	a := SumBySourceIP(after)
	for i := range top {
		av, ok := a[top[i].IP]
		if !ok {
			continue
		}
		bv := b[top[i].IP]
		up := int64(float64(av[0]-bv[0]) / dtSeconds)
		down := int64(float64(av[1]-bv[1]) / dtSeconds)
		if up < 0 {
			up = 0
		}
		if down < 0 {
			down = 0
		}
		top[i].UpRateBps = up
		top[i].DownRateBps = down
	}
}

// IsDirectName 判断名称是否表示直连（DIRECT / 直连）或 REJECT
func IsDirectName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "direct" || n == "direct!" || n == "reject" {
		return true
	}
	return strings.Contains(n, "direct") || strings.Contains(name, "直连")
}

func isDirectGroupName(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "direct") || strings.Contains(name, "直连")
}

func delayOf(proxies map[string]ProxyInfo, name string) int {
	if name == "" {
		return 0
	}
	if p, ok := proxies[name]; ok {
		return p.LatestDelay()
	}
	return 0
}

// BuildGroups 从 /proxies 提取策略组状态，并检测直连策略组是否被误选为代理
func BuildGroups(proxies map[string]ProxyInfo) ([]GroupStatus, []string) {
	out := []GroupStatus{}
	suspicious := []string{}
	for name, p := range proxies {
		if len(p.All) == 0 {
			continue
		}
		gs := GroupStatus{
			Name:     name,
			Type:     p.Type,
			Now:      p.Now,
			Delay:    delayOf(proxies, p.Now),
			IsDirect: isDirectGroupName(name),
		}
		if gs.IsDirect && p.Now != "" && !IsDirectName(p.Now) {
			suspicious = append(suspicious, name)
		}
		out = append(out, gs)
	}
	sort.Slice(out, func(i, j int) bool { return groupRank(out[i].Name) < groupRank(out[j].Name) })
	sort.Strings(suspicious)
	return out, suspicious
}

func groupRank(name string) int {
	lower := strings.ToLower(name)
	switch {
	case lower == "proxies" || lower == "proxy":
		return 0
	case strings.Contains(lower, "final") || strings.Contains(name, "漏网之鱼"):
		return 1
	case isDirectGroupName(name):
		return 2
	case strings.Contains(lower, "select") || strings.Contains(name, "选择"):
		return 3
	default:
		return 5
	}
}

// Ring 固定容量日志环形缓冲区（保留最近 warning/error）
type Ring struct {
	mu  sync.Mutex
	buf []LogEntry
	cap int
}

// NewRing 创建环形缓冲区
func NewRing(capacity int) *Ring {
	if capacity <= 0 {
		capacity = 200
	}
	return &Ring{cap: capacity, buf: make([]LogEntry, 0, capacity)}
}

// Add 写入一条日志
func (r *Ring) Add(e LogEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.buf) >= r.cap {
		copy(r.buf, r.buf[1:])
		r.buf = r.buf[:len(r.buf)-1]
	}
	r.buf = append(r.buf, e)
}

// List 返回全部日志（时间正序副本）
func (r *Ring) List() []LogEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]LogEntry, len(r.buf))
	copy(out, r.buf)
	return out
}

// Since 返回 sinceMS 之后的日志
func (r *Ring) Since(sinceMS int64) []LogEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []LogEntry{}
	for _, e := range r.buf {
		if e.TS >= sinceMS {
			out = append(out, e)
		}
	}
	return out
}

// Size 当前条目数
func (r *Ring) Size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.buf)
}
