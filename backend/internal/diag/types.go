// Package diag 实现级联根因诊断引擎（DNS 交叉比对 / 局域网基线 / OpenClash 快照 / tcpdump / SSH / 规则判定）。
package diag

import (
	"netpulse/internal/clash"
	"netpulse/internal/config"
	"netpulse/internal/model"
)

// DNSProbeResult 单个 DNS 服务器解析结果
type DNSProbeResult struct {
	Label    string   `json:"label"` // system | bypass | alidns | dnspod
	Server   string   `json:"server"`
	Method   string   `json:"method,omitempty"` // udp（标准 53） | doh（HTTPS/443 直连基准）
	Note     string   `json:"note,omitempty"`
	RTTMS    float64  `json:"rttMs"`
	Answers  []string `json:"answers"`
	RCode    string   `json:"rcode"`
	Error    string   `json:"error,omitempty"`
	Timeout  bool     `json:"timeout"`
	FakeIP   bool     `json:"fakeIp"`
	ULA      bool     `json:"ula"`
	Resolved bool     `json:"resolved"`
}

// DNSStageData 阶段 1：DNS 交叉比对
type DNSStageData struct {
	Domain             string           `json:"domain"`
	Results            []DNSProbeResult `json:"results"`
	SystemDNSServers   []string         `json:"systemDnsServers"`
	AnyTimeout         bool             `json:"anyTimeout"`
	SystemOK           bool             `json:"systemOk"`
	SystemSlow         bool             `json:"systemSlow"`
	PublicOK           bool             `json:"publicOk"`
	FakeIPActive       bool             `json:"fakeIpActive"`
	FakeIPNotEffective bool             `json:"fakeIpNotEffective"`
	HasULA             bool             `json:"hasUla"`
	Summary            string           `json:"summary"`
}

// PingEntry 单个局域网目标 Ping 结果
type PingEntry struct {
	Role     string  `json:"role"` // main | bypass
	IP       string  `json:"ip"`
	Sent     int     `json:"sent"`
	Received int     `json:"received"`
	LossPct  float64 `json:"lossPct"`
	MinMS    float64 `json:"minMs"`
	AvgMS    float64 `json:"avgMs"`
	MaxMS    float64 `json:"maxMs"`
	JitterMS float64 `json:"jitterMs"`
	OK       bool    `json:"ok"`
	Error    string  `json:"error,omitempty"`
}

// PingStageData 阶段 2：局域网链路基线
type PingStageData struct {
	MainRouterIP   string      `json:"mainRouterIp"`
	BypassRouterIP string      `json:"bypassRouterIp"`
	Results        []PingEntry `json:"results"`
	LANOK          bool        `json:"lanOk"`
	Summary        string      `json:"summary"`
}

// ClashWarningSample 分类去重后的 OpenClash warning 日志样本
type ClashWarningSample struct {
	Payload     string `json:"payload"`
	Host        string `json:"host,omitempty"`
	Port        int    `json:"port,omitempty"`
	Kind        string `json:"kind"` // timeout | refused | other
	IsBTTracker bool   `json:"isBtTracker"`
	Count       int    `json:"count"`
	TS          int64  `json:"ts"`
}

// ClashStageData 阶段 3：OpenClash 状态与高并发风暴快照
type ClashStageData struct {
	Enabled                bool                      `json:"enabled"`
	OK                     bool                      `json:"ok"`
	Error                  string                    `json:"error,omitempty"`
	Version                string                    `json:"version"`
	Mode                   string                    `json:"mode"`
	TotalConnections       int                       `json:"totalConnections"`
	WebConnections         int                       `json:"webConnections"`
	HighPortConnections    int                       `json:"highPortConnections"`
	OtherConnections       int                       `json:"otherConnections"`
	TopTalkers             []clash.SourceAggregate   `json:"topTalkers"`
	MatchedConnections     []clash.MatchedConnection `json:"matchedConnections"`
	Groups                 []clash.GroupStatus       `json:"groups"`
	MisconfiguredGroups    []string                  `json:"misconfiguredGroups"`
	WarningsTotal          int                       `json:"warningsTotal"`
	WarningsRelated        []clash.LogEntry          `json:"warningsRelated"`
	IOTimeoutCount         int                       `json:"ioTimeoutCount"` // 业务超时 + BT Tracker 超时（兼容字段）
	BusinessTimeoutCount   int                       `json:"businessTimeoutCount"`
	BTTrackerTimeoutCount  int                       `json:"btTrackerTimeoutCount"`
	ConnectionRefusedCount int                       `json:"connectionRefusedCount"`
	BusinessTimeoutSamples []ClashWarningSample      `json:"businessTimeoutSamples"`
	NoiseSamples           []ClashWarningSample      `json:"noiseSamples"`
	HighPortSuspicious     bool                      `json:"highPortSuspicious"`
	TopHighPortCount       int                       `json:"topHighPortCount"`
	TopHighPortIP          string                    `json:"topHighPortIp"`
	SuspiciousHighPortIPs  []string                  `json:"suspiciousHighPortIPs"`
	TopSuspiciousIP        string                    `json:"topSuspiciousIp"`
	TopSuspiciousHighPort  int                       `json:"topSuspiciousHighPort"`
	UploadRateBps          int64                     `json:"uploadRateBps"`
	DownloadRateBps        int64                     `json:"downloadRateBps"`
	SampleIntervalMS       int64                     `json:"sampleIntervalMs"`
	Summary                string                    `json:"summary"`
}

// TcpdumpAnalysis 阶段 4：短时定向抓包分析
type TcpdumpAnalysis struct {
	Available                bool               `json:"available"`
	PermissionDenied         bool               `json:"permissionDenied"`
	Interface                string             `json:"interface,omitempty"`
	FallbackAny              bool               `json:"fallbackAny,omitempty"`
	Filter                   string             `json:"filter"`
	PacketCount              int                `json:"packetCount"`
	SynCount                 int                `json:"synCount"`
	SynAckSeen               bool               `json:"synAckSeen"`
	RstSeen                  bool               `json:"rstSeen"`
	RstDirection             string             `json:"rstDirection,omitempty"`     // client | server（首个 RST 的方向）
	RstRelativeMs            int64              `json:"rstRelativeMs,omitempty"`    // 相对首包的时间戳（毫秒）
	RstAfterResponse         bool               `json:"rstAfterResponse,omitempty"` // 探测成功且 RST 发生在最后一条服务端数据回包之后（正常拆链）
	HandshakeComplete        bool               `json:"handshakeComplete"`
	ClientHelloSeen          bool               `json:"clientHelloSeen"`
	ServerDataPackets        int                `json:"serverDataPackets"`
	SynRetransmitIntervalsMS []float64          `json:"synRetransmitIntervalsMs"`
	Pattern                  string             `json:"pattern"`
	Timeline                 []string           `json:"timeline"`
	RawLines                 []string           `json:"rawLines"`
	RetryProbe               *model.ProbeResult `json:"retryProbe,omitempty"`
	DurationMS               int64              `json:"durationMs"`
}

// SSHCheckResult 阶段 5：软路由只读 SSH 检查
type SSHCheckResult struct {
	Enabled           bool              `json:"enabled"`
	OK                bool              `json:"ok"`
	Error             string            `json:"error,omitempty"`
	Host              string            `json:"host"`
	DurationMS        int64             `json:"durationMs"`
	ConntrackCount    int64             `json:"conntrackCount"`
	ConntrackMax      int64             `json:"conntrackMax"`
	ConntrackUsagePct float64           `json:"conntrackUsagePct"`
	Chains            map[string]string `json:"chains"`
	ExpectKeywords    []string          `json:"expectKeywords"`
	FoundKeywords     []string          `json:"foundKeywords"`
	MissingKeywords   []string          `json:"missingKeywords"`
	RulesMissing      bool              `json:"rulesMissing"`
}

// Evidence 供规则判定使用的全部证据
type Evidence struct {
	Probe           *model.ProbeResult
	Region          string
	WarnMS          int
	DNS             *DNSStageData
	Ping            *PingStageData
	Clash           *ClashStageData
	Tcpdump         *TcpdumpAnalysis
	SSH             *SSHCheckResult
	DomesticHealthy bool
	OverseasHealthy bool
	DomesticTotal   int
	OverseasTotal   int
	Thresholds      config.Thresholds
	IPv6ULADetected bool
}
