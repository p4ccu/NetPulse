// Package config 管理系统设置（默认值、环境变量引导、SQLite 持久化）。
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"

	"netpulse/internal/model"
	"netpulse/internal/store"
)

const settingsKey = "settings"

// Thresholds 异常判定阈值
type Thresholds struct {
	DomesticWarnMS       int `json:"domesticWarnMs"`
	OverseasWarnMS       int `json:"overseasWarnMs"`
	CooldownSec          int `json:"cooldownSec"`
	P2PHighPortThreshold int `json:"p2pHighPortThreshold"`
	TotalConnThreshold   int `json:"totalConnThreshold"`
	WarningLookbackSec   int `json:"warningLookbackSec"`
	DNSSlowMS            int `json:"dnsSlowMs"`
}

// LocalConfig 局域网与 DNS 配置
type LocalConfig struct {
	MainRouterIP    string `json:"mainRouterIp"`
	BypassRouterIP  string `json:"bypassRouterIp"`
	BypassDNS       string `json:"bypassDns"`
	PingIntervalSec int    `json:"pingIntervalSec"`
	PingCount       int    `json:"pingCount"`
}

// OpenClashConfig OpenClash / Mihomo External Controller 配置
type OpenClashConfig struct {
	Enabled         bool   `json:"enabled"`
	BaseURL         string `json:"baseUrl"`
	Secret          string `json:"secret"`
	PollIntervalSec int    `json:"pollIntervalSec"`
}

// SSHConfig 可选软路由只读 SSH 探针配置
type SSHConfig struct {
	Enabled        bool     `json:"enabled"`
	Host           string   `json:"host"`
	Port           int      `json:"port"`
	User           string   `json:"user"`
	Password       string   `json:"password"`
	PrivateKeyPath string   `json:"privateKeyPath"`
	ChainNames     []string `json:"chainNames"`
	ExpectKeywords []string `json:"expectKeywords"`
}

// LLMConfig OpenAI 兼容 API 配置
type LLMConfig struct {
	Enabled bool   `json:"enabled"`
	BaseURL string `json:"baseUrl"`
	APIKey  string `json:"apiKey"`
	Model   string `json:"model"`
}

// NotifyConfig Webhook 告警通知
type NotifyConfig struct {
	Enabled         bool   `json:"enabled"`
	WebhookURL      string `json:"webhookUrl"`
	BarkURL         string `json:"barkUrl"`
	FeishuURL       string `json:"feishuUrl"`
	OnAutoDiagnosis bool   `json:"onAutoDiagnosis"`
}

// StorageConfig 数据保留策略
type StorageConfig struct {
	ProbeRetentionDays int `json:"probeRetentionDays"`
	MaxReports         int `json:"maxReports"`
}

// DiagnosticsConfig 自动诊断配置
type DiagnosticsConfig struct {
	AutoEnabled       bool   `json:"autoEnabled"`
	TcpdumpEnabled    bool   `json:"tcpdumpEnabled"`
	TcpdumpSeconds    int    `json:"tcpdumpSeconds"`
	TcpdumpMaxPackets int    `json:"tcpdumpMaxPackets"`
	TcpdumpInterface  string `json:"tcpdumpInterface"` // 留空自动通过 ip route get 识别出站接口
}

// Settings 全部应用设置
type Settings struct {
	Targets     []model.Target    `json:"targets"`
	Thresholds  Thresholds        `json:"thresholds"`
	Local       LocalConfig       `json:"local"`
	OpenClash   OpenClashConfig   `json:"openClash"`
	SSH         SSHConfig         `json:"ssh"`
	LLM         LLMConfig         `json:"llm"`
	Notify      NotifyConfig      `json:"notify"`
	Storage     StorageConfig     `json:"storage"`
	Diagnostics DiagnosticsConfig `json:"diagnostics"`
}

// Defaults 返回内置默认配置（含环境变量引导值）
func Defaults() *Settings {
	s := &Settings{
		Targets: defaultTargets(),
		Thresholds: Thresholds{
			DomesticWarnMS:       1000,
			OverseasWarnMS:       3000,
			CooldownSec:          300,
			P2PHighPortThreshold: 80,
			TotalConnThreshold:   600,
			WarningLookbackSec:   60,
			DNSSlowMS:            500,
		},
		Local: LocalConfig{
			MainRouterIP:    os.Getenv("NETPULSE_MAIN_ROUTER"),
			BypassRouterIP:  os.Getenv("NETPULSE_BYPASS_ROUTER"),
			BypassDNS:       os.Getenv("NETPULSE_BYPASS_DNS"),
			PingIntervalSec: 60,
			PingCount:       5,
		},
		OpenClash: OpenClashConfig{
			Enabled:         os.Getenv("NETPULSE_OPENCLASH_URL") != "",
			BaseURL:         os.Getenv("NETPULSE_OPENCLASH_URL"),
			Secret:          os.Getenv("NETPULSE_OPENCLASH_SECRET"),
			PollIntervalSec: 5,
		},
		SSH: SSHConfig{
			Enabled:        false,
			Port:           22,
			User:           "root",
			ChainNames:     []string{"openclash", "openclash_mangle"},
			ExpectKeywords: []string{"Bypass BT"},
		},
		LLM: LLMConfig{
			Enabled: false,
			BaseURL: "https://api.openai.com/v1",
			Model:   "gpt-4o-mini",
		},
		Notify: NotifyConfig{
			Enabled:         false,
			OnAutoDiagnosis: true,
		},
		Storage: StorageConfig{
			ProbeRetentionDays: 7,
			MaxReports:         100,
		},
		Diagnostics: DiagnosticsConfig{
			AutoEnabled:       true,
			TcpdumpEnabled:    true,
			TcpdumpSeconds:    6,
			TcpdumpMaxPackets: 200,
		},
	}
	s.Normalize()
	return s
}

func defaultTargets() []model.Target {
	return []model.Target{
		{ID: "jd", Name: "京东", URL: "https://www.jd.com/", Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000},
		{ID: "163", Name: "网易", URL: "https://www.163.com/", Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000},
		{ID: "bilibili", Name: "哔哩哔哩", URL: "https://www.bilibili.com/", Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000},
		{ID: "qqmail", Name: "QQ邮箱", URL: "https://mail.qq.com/", Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000},
		{ID: "baidu", Name: "百度", URL: "https://www.baidu.com/", Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000},
		{ID: "google", Name: "Google", URL: "https://www.google.com/generate_204", Region: model.RegionOverseas, Enabled: true, IntervalSec: 120, TimeoutMS: 12000, WarnMS: 3000},
		{ID: "github", Name: "GitHub", URL: "https://github.com/", Region: model.RegionOverseas, Enabled: true, IntervalSec: 120, TimeoutMS: 12000, WarnMS: 3000},
		{ID: "youtube", Name: "YouTube", URL: "https://www.youtube.com/", Region: model.RegionOverseas, Enabled: true, IntervalSec: 120, TimeoutMS: 12000, WarnMS: 3000},
		{ID: "x", Name: "X", URL: "https://x.com/", Region: model.RegionOverseas, Enabled: true, IntervalSec: 120, TimeoutMS: 12000, WarnMS: 3000},
	}
}

var (
	idSanitizer = regexp.MustCompile(`[^a-z0-9_-]+`)
	chainNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	ipCharsRe   = regexp.MustCompile(`^[0-9a-fA-F:.]+$`)
	ifaceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,32}$`)
)

// Normalize 归一化与范围钳制，保证运行时配置合法
func (s *Settings) Normalize() {
	if s.Thresholds.DomesticWarnMS <= 0 {
		s.Thresholds.DomesticWarnMS = 1000
	}
	if s.Thresholds.OverseasWarnMS <= 0 {
		s.Thresholds.OverseasWarnMS = 3000
	}
	if s.Thresholds.CooldownSec <= 0 {
		s.Thresholds.CooldownSec = 300
	}
	if s.Thresholds.P2PHighPortThreshold <= 0 {
		s.Thresholds.P2PHighPortThreshold = 80
	}
	if s.Thresholds.TotalConnThreshold <= 0 {
		s.Thresholds.TotalConnThreshold = 600
	}
	if s.Thresholds.WarningLookbackSec <= 0 {
		s.Thresholds.WarningLookbackSec = 60
	}
	if s.Thresholds.DNSSlowMS <= 0 {
		s.Thresholds.DNSSlowMS = 500
	}

	s.Local.MainRouterIP = strings.TrimSpace(s.Local.MainRouterIP)
	s.Local.BypassRouterIP = strings.TrimSpace(s.Local.BypassRouterIP)
	s.Local.BypassDNS = strings.TrimSpace(s.Local.BypassDNS)
	if s.Local.PingIntervalSec < 10 {
		s.Local.PingIntervalSec = 60
	}
	if s.Local.PingCount < 1 || s.Local.PingCount > 10 {
		s.Local.PingCount = 5
	}

	s.OpenClash.BaseURL = strings.TrimRight(strings.TrimSpace(s.OpenClash.BaseURL), "/")
	if s.OpenClash.PollIntervalSec < 2 {
		s.OpenClash.PollIntervalSec = 5
	}
	if s.OpenClash.BaseURL == "" {
		s.OpenClash.Enabled = false
	}

	if s.SSH.Port < 1 || s.SSH.Port > 65535 {
		s.SSH.Port = 22
	}
	if s.SSH.User == "" {
		s.SSH.User = "root"
	}
	if len(s.SSH.ChainNames) == 0 {
		s.SSH.ChainNames = []string{"openclash", "openclash_mangle"}
	}

	s.LLM.BaseURL = strings.TrimRight(strings.TrimSpace(s.LLM.BaseURL), "/")

	if s.Storage.ProbeRetentionDays < 1 {
		s.Storage.ProbeRetentionDays = 7
	}
	if s.Storage.MaxReports < 10 {
		s.Storage.MaxReports = 100
	}
	if s.Diagnostics.TcpdumpSeconds < 2 || s.Diagnostics.TcpdumpSeconds > 20 {
		s.Diagnostics.TcpdumpSeconds = 6
	}
	if s.Diagnostics.TcpdumpMaxPackets < 20 || s.Diagnostics.TcpdumpMaxPackets > 2000 {
		s.Diagnostics.TcpdumpMaxPackets = 200
	}
	// 抓包接口名：留空表示自动识别；非法字符一律清空回退自动，避免注入到 tcpdump 参数
	s.Diagnostics.TcpdumpInterface = strings.TrimSpace(s.Diagnostics.TcpdumpInterface)
	if s.Diagnostics.TcpdumpInterface != "" && !ifaceNameRe.MatchString(s.Diagnostics.TcpdumpInterface) {
		s.Diagnostics.TcpdumpInterface = ""
	}

	for i := range s.Targets {
		t := &s.Targets[i]
		t.Name = strings.TrimSpace(t.Name)
		t.URL = strings.TrimSpace(t.URL)
		if t.Name == "" {
			t.Name = t.URL
		}
		if t.Region != model.RegionOverseas {
			t.Region = model.RegionDomestic
		}
		if t.ID == "" {
			t.ID = SlugID(t.URL)
		}
		if t.IntervalSec < 10 {
			t.IntervalSec = 60
		}
		if t.IntervalSec > 3600 {
			t.IntervalSec = 3600
		}
		if t.TimeoutMS < 1000 {
			t.TimeoutMS = 8000
		}
		if t.TimeoutMS > 60000 {
			t.TimeoutMS = 60000
		}
		if t.WarnMS <= 0 {
			if t.Region == model.RegionOverseas {
				t.WarnMS = s.Thresholds.OverseasWarnMS
			} else {
				t.WarnMS = s.Thresholds.DomesticWarnMS
			}
		}
	}
}

// SlugID 从 URL 生成稳定的目标 ID
func SlugID(raw string) string {
	u, err := url.Parse(raw)
	host := raw
	if err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	host = strings.ToLower(host)
	host = strings.TrimPrefix(host, "www.")
	id := idSanitizer.ReplaceAllString(host, "-")
	id = strings.Trim(id, "-")
	if id == "" {
		return "target"
	}
	return id
}

// Validate 校验配置合法性
func (s *Settings) Validate() error {
	if len(s.Targets) == 0 {
		return errors.New("至少需要保留 1 个拨测目标")
	}
	seen := map[string]bool{}
	for i, t := range s.Targets {
		if t.ID == "" {
			return fmt.Errorf("第 %d 个目标缺少 ID", i+1)
		}
		if seen[t.ID] {
			return fmt.Errorf("目标 ID 重复: %s", t.ID)
		}
		seen[t.ID] = true
		u, err := url.Parse(t.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("目标「%s」的 URL 不合法（需 http/https）: %s", t.Name, t.URL)
		}
	}
	for name, ip := range map[string]string{
		"主路由 IP": s.Local.MainRouterIP,
		"旁路由 IP": s.Local.BypassRouterIP,
	} {
		if ip != "" && !validHost(ip) {
			return fmt.Errorf("%s 不合法: %s", name, ip)
		}
	}
	if s.Local.BypassDNS != "" {
		host := s.Local.BypassDNS
		if i := strings.LastIndex(host, ":"); i > 0 && strings.Count(host, ":") == 1 {
			host = host[:i]
		}
		if !validHost(host) {
			return fmt.Errorf("旁路由 DNS 不合法: %s", s.Local.BypassDNS)
		}
	}
	if s.OpenClash.BaseURL != "" {
		u, err := url.Parse(s.OpenClash.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("OpenClash 地址不合法: %s", s.OpenClash.BaseURL)
		}
	}
	if s.SSH.Enabled && s.SSH.Host == "" {
		return errors.New("启用 SSH 探针时必须填写软路由地址")
	}
	if s.LLM.Enabled && (s.LLM.BaseURL == "" || s.LLM.Model == "") {
		return errors.New("启用 AI 分析时必须填写 Base URL 与模型名称")
	}
	for _, n := range s.SSH.ChainNames {
		if !chainNameRe.MatchString(n) {
			return fmt.Errorf("nft 链名不合法: %s", n)
		}
	}
	return nil
}

func validHost(h string) bool {
	return ipCharsRe.MatchString(h) && !strings.Contains(h, "..")
}

// Clone 深拷贝设置，避免并发读写竞争
func (s *Settings) Clone() *Settings {
	if s == nil {
		return Defaults()
	}
	b, err := json.Marshal(s)
	if err != nil {
		return Defaults()
	}
	out := &Settings{}
	if err := json.Unmarshal(b, out); err != nil {
		return Defaults()
	}
	return out
}

// Manager 线程安全的设置管理器
type Manager struct {
	store   *store.Store
	mu      sync.RWMutex
	current *Settings
}

// NewManager 从存储加载设置，缺失时写入默认值
func NewManager(st *store.Store) *Manager {
	m := &Manager{store: st}
	if raw, err := st.GetSetting(settingsKey); err == nil && raw != "" {
		s := &Settings{}
		if json.Unmarshal([]byte(raw), s) == nil {
			s.Normalize()
			m.current = s
			return m
		}
	}
	def := Defaults()
	m.current = def
	if b, err := json.Marshal(def); err == nil {
		_ = st.SetSetting(settingsKey, string(b))
	}
	return m
}

// Get 返回当前设置的副本
func (m *Manager) Get() *Settings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current.Clone()
}

// Update 归一化、校验并持久化新设置
func (m *Manager) Update(s *Settings) (*Settings, error) {
	if s == nil {
		return nil, errors.New("设置内容为空")
	}
	next := s.Clone()
	next.Normalize()
	if err := next.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(next)
	if err != nil {
		return nil, err
	}
	if err := m.store.SetSetting(settingsKey, string(b)); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.current = next
	m.mu.Unlock()
	return next.Clone(), nil
}
