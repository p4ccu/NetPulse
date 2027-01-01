// Package model 定义 NetPulse 的核心数据结构，供存储、探测、诊断与 API 层共享。
package model

// 区域常量
const (
	RegionDomestic = "domestic"
	RegionOverseas = "overseas"
)

// 探测错误分类（规范化）
const (
	ErrNone                = ""
	ErrDNSTimeout          = "DNS_TIMEOUT"
	ErrDNSError            = "DNS_ERROR"
	ErrTCPTimeout          = "TCP_TIMEOUT"
	ErrTCPRefused          = "TCP_REFUSED"
	ErrTLSHandshakeTimeout = "TLS_HANDSHAKE_TIMEOUT"
	ErrTLSEOF              = "TLS_EOF"
	ErrTTFBTimeout         = "TTFB_TIMEOUT"
	ErrHTTPError           = "HTTP_ERROR"
	ErrUnreachable         = "NETWORK_UNREACHABLE"
	ErrUnknown             = "UNKNOWN"
)

// Target 拨测目标
type Target struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Region      string `json:"region"`
	Enabled     bool   `json:"enabled"`
	IntervalSec int    `json:"intervalSec"`
	TimeoutMS   int    `json:"timeoutMs"`
	WarnMS      int    `json:"warnMs"`
}

// ProbeResult 单次拨测结果（httptrace 五段耗时）
type ProbeResult struct {
	ID         int64   `json:"id"`
	TS         int64   `json:"ts"`
	TargetID   string  `json:"targetId"`
	TargetName string  `json:"targetName"`
	URL        string  `json:"url"`
	Region     string  `json:"region"`
	DNSMS      float64 `json:"dnsMs"`
	TCPMS      float64 `json:"tcpMs"`
	TLSMS      float64 `json:"tlsMs"`
	TTFBMS     float64 `json:"ttfbMs"`
	TotalMS    float64 `json:"totalMs"`
	RemoteIP   string  `json:"remoteIp"`
	IsFakeIP   bool    `json:"isFakeIp"`
	HTTPStatus int     `json:"httpStatus"`
	Success    bool    `json:"success"`
	ErrorType  string  `json:"errorType"`
	ErrorMsg   string  `json:"errorMsg"`
}

// GatewayPing 网关 ICMP 检测结果
type GatewayPing struct {
	ID       int64   `json:"id"`
	TS       int64   `json:"ts"`
	IP       string  `json:"ip"`
	Role     string  `json:"role"` // main | bypass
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

// SeriesPoint 历史趋势聚合点
type SeriesPoint struct {
	TS       int64   `json:"ts"`
	AvgTotal float64 `json:"avgTotalMs"`
	MaxTotal float64 `json:"maxTotalMs"`
	AvgDNS   float64 `json:"avgDnsMs"`
	AvgTCP   float64 `json:"avgTcpMs"`
	Success  int     `json:"success"`
	Total    int     `json:"total"`
}

// Conclusion 诊断结论
type Conclusion struct {
	FaultModel      string   `json:"faultModel"`
	Title           string   `json:"title"`
	RootCause       string   `json:"rootCause"`
	Severity        string   `json:"severity"` // critical | warning | info
	Confidence      float64  `json:"confidence"`
	Summary         string   `json:"summary"`
	Evidence        []string `json:"evidence"`
	Recommendations []string `json:"recommendations"`
}

// StageResult 单个诊断阶段结果
type StageResult struct {
	Index      int    `json:"index"`
	Name       string `json:"name"`
	Status     string `json:"status"` // ok | warning | failed | skipped
	Summary    string `json:"summary"`
	DurationMS int64  `json:"durationMs"`
	Data       any    `json:"data,omitempty"`
	Raw        string `json:"raw,omitempty"`
	Error      string `json:"error,omitempty"`
}

// DiagnosticReport 诊断报告
type DiagnosticReport struct {
	ID           int64         `json:"id"`
	TS           int64         `json:"ts"`
	Trigger      string        `json:"trigger"` // auto | manual
	Mode         string        `json:"mode"`    // target | full | domain
	TargetName   string        `json:"targetName"`
	TargetURL    string        `json:"targetUrl"`
	Domain       string        `json:"domain"`
	TargetIP     string        `json:"targetIp"`
	DurationMS   int64         `json:"durationMs"`
	Conclusion   Conclusion    `json:"conclusion"`
	Stages       []StageResult `json:"stages"`
	LLMAnalysis  string        `json:"llmAnalysis,omitempty"`
	ProbeSummary *ProbeResult  `json:"probeSummary,omitempty"`
}
