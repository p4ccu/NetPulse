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
type SourceAggregate struct {
	IP       string   `json:"ip"`
	Total    int      `json:"total"`
	Web      int      `json:"web"`
	HighPort int      `json:"highPort"`
	Upload   int64    `json:"upload"`
	Download int64    `json:"download"`
	Hosts    []string `json:"hosts,omitempty"`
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
	UploadTotal         int64             `json:"uploadTotal"`
	DownloadTotal       int64             `json:"downloadTotal"`
	UploadSpeed         int64             `json:"uploadSpeed"`
	DownloadSpeed       int64             `json:"downloadSpeed"`
	TopTalkers          []SourceAggregate `json:"topTalkers"`
	Warnings            []LogEntry        `json:"warnings"`
}

// AggregateConnections 按源 IP 聚合连接（区分 80/443 网页连接与高端口连接）
func AggregateConnections(conns []Connection) (top []SourceAggregate, total, web, highPort int) {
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
		switch {
		case port == 80 || port == 443:
			agg.Web++
			web++
		case port >= 1024:
			agg.HighPort++
			highPort++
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
	return out, total, web, highPort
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
