// Package clash 对接 OpenClash / Mihomo External Controller API。
package clash

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client 极简 Mihomo REST 客户端
type Client struct {
	baseURL string
	secret  string
	httpc   *http.Client
}

// NewClient 创建客户端
func NewClient(baseURL, secret string) *Client {
	return &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		secret:  strings.TrimSpace(secret),
		httpc:   &http.Client{Timeout: 6 * time.Second},
	}
}

// BaseURL 返回控制面地址
func (c *Client) BaseURL() string { return c.baseURL }

// Secret 返回访问密钥
func (c *Client) Secret() string { return c.secret }

func (c *Client) get(ctx context.Context, path string, out any) error {
	if c.baseURL == "" {
		return fmt.Errorf("OpenClash 地址未配置")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("OpenClash API %s 返回 HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(truncateStr(string(body), 160)))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("解析 %s 响应失败: %w", path, err)
	}
	return nil
}

// VersionResp /version 响应
type VersionResp struct {
	Version string `json:"version"`
	Meta    bool   `json:"meta"`
}

// ConfigsResp /configs 响应（仅取需要的字段）
type ConfigsResp struct {
	Mode      string `json:"mode"`
	Port      int    `json:"port"`
	SocksPort int    `json:"socks-port"`
	MixedPort int    `json:"mixed-port"`
	AllowLan  bool   `json:"allow-lan"`
	IPv6      bool   `json:"ipv6"`
	LogLevel  string `json:"log-level"`
}

// HistoryItem 节点延迟历史
type HistoryItem struct {
	Time  string `json:"time"`
	Delay int    `json:"delay"`
}

// ProxyInfo /proxies 中单个节点/策略组
type ProxyInfo struct {
	Name    string        `json:"name"`
	Type    string        `json:"type"`
	Now     string        `json:"now"`
	All     []string      `json:"all"`
	Alive   bool          `json:"alive"`
	History []HistoryItem `json:"history"`
}

// LatestDelay 返回最近一次延迟测量值（ms），0 表示未知/超时
func (p ProxyInfo) LatestDelay() int {
	if len(p.History) == 0 {
		return 0
	}
	return p.History[len(p.History)-1].Delay
}

// ConnMetadata 连接元数据
type ConnMetadata struct {
	Network         string `json:"network"`
	Type            string `json:"type"`
	SourceIP        string `json:"sourceIP"`
	DestinationIP   string `json:"destinationIP"`
	SourcePort      string `json:"sourcePort"`
	DestinationPort string `json:"destinationPort"`
	Host            string `json:"host"`
	DNSMode         string `json:"dnsMode"`
	SniffHost       string `json:"sniffHost"`
	Process         string `json:"process"`
}

// Connection 活动连接
type Connection struct {
	ID          string       `json:"id"`
	Metadata    ConnMetadata `json:"metadata"`
	Upload      int64        `json:"upload"`
	Download    int64        `json:"download"`
	Start       string       `json:"start"`
	Chains      []string     `json:"chains"`
	Rule        string       `json:"rule"`
	RulePayload string       `json:"rulePayload"`
}

// ConnectionsResp /connections 响应
type ConnectionsResp struct {
	DownloadTotal int64        `json:"downloadTotal"`
	UploadTotal   int64        `json:"uploadTotal"`
	Connections   []Connection `json:"connections"`
}

// Rule 分流规则
type Rule struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

// RulesResp /rules 响应
type RulesResp struct {
	Rules []Rule `json:"rules"`
}

// LogEntry 日志条目
type LogEntry struct {
	TS      int64  `json:"ts"`
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

// Version 读取 /version
func (c *Client) Version(ctx context.Context) (*VersionResp, error) {
	var v VersionResp
	if err := c.get(ctx, "/version", &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// Configs 读取 /configs
func (c *Client) Configs(ctx context.Context) (*ConfigsResp, error) {
	var v ConfigsResp
	if err := c.get(ctx, "/configs", &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// Proxies 读取 /proxies
func (c *Client) Proxies(ctx context.Context) (map[string]ProxyInfo, error) {
	var v map[string]ProxyInfo
	if err := c.get(ctx, "/proxies", &v); err != nil {
		return nil, err
	}
	return v, nil
}

// Connections 读取 /connections
func (c *Client) Connections(ctx context.Context) (*ConnectionsResp, error) {
	var v ConnectionsResp
	if err := c.get(ctx, "/connections", &v); err != nil {
		return nil, err
	}
	return &v, nil
}

// Rules 读取 /rules
func (c *Client) Rules(ctx context.Context) ([]Rule, error) {
	var v RulesResp
	if err := c.get(ctx, "/rules", &v); err != nil {
		return nil, err
	}
	return v.Rules, nil
}

// DNSQuery 通过 Mihomo 内置 DNS 查询（返回解析到的 IP 列表）
func (c *Client) DNSQuery(ctx context.Context, domain, qtype string) ([]string, error) {
	if qtype == "" {
		qtype = "A"
	}
	path := "/dns/query?name=" + url.QueryEscape(domain) + "&type=" + url.QueryEscape(qtype)
	var resp struct {
		Status int
		Answer []struct {
			Name string `json:"name"`
			Type int    `json:"type"`
			TTL  int    `json:"TTL"`
			Data string `json:"data"`
		}
	}
	if err := c.get(ctx, path, &resp); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(resp.Answer))
	for _, a := range resp.Answer {
		// type 1 = A, 28 = AAAA
		if a.Type == 1 || a.Type == 28 {
			out = append(out, a.Data)
		}
	}
	return out, nil
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
