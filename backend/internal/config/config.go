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

// PresetBilibiliURL 国内默认首选目标（置顶）
const PresetBilibiliURL = "https://www.bilibili.com/"

func domesticTarget(id, name, rawURL string) model.Target {
	return model.Target{ID: id, Name: name, URL: rawURL, Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000}
}

func overseasTarget(id, name, rawURL string) model.Target {
	return model.Target{ID: id, Name: name, URL: rawURL, Region: model.RegionOverseas, Enabled: true, IntervalSec: 120, TimeoutMS: 12000, WarnMS: 3000}
}

func defaultTargets() []model.Target {
	// 国内组：Bilibili 为默认首选（置顶），随后微信、抖音与原有站点
	// 海外组：新增 Gemini（gemini.google.com）
	return []model.Target{
		domesticTarget("bilibili", "哔哩哔哩", PresetBilibiliURL),
		domesticTarget("weixin", "微信", "https://weixin.qq.com/"),
		domesticTarget("douyin", "抖音", "https://www.douyin.com/"),
		domesticTarget("jd", "京东", "https://www.jd.com/"),
		domesticTarget("163", "网易", "https://www.163.com/"),
		domesticTarget("qqmail", "QQ邮箱", "https://mail.qq.com/"),
		domesticTarget("baidu", "百度", "https://www.baidu.com/"),
		overseasTarget("google", "Google", "https://www.google.com/generate_204"),
		overseasTarget("github", "GitHub", "https://github.com/"),
		overseasTarget("youtube", "YouTube", "https://www.youtube.com/"),
		overseasTarget("x", "X", "https://x.com/"),
		overseasTarget("gemini", "Gemini", "https://gemini.google.com/"),
	}
}

// presetBackfillTargets 需要在既有 SQLite 数据库上幂等补齐的新增内置预设
func presetBackfillTargets() []model.Target {
	return []model.Target{
		domesticTarget("weixin", "微信", "https://weixin.qq.com/"),
		domesticTarget("douyin", "抖音", "https://www.douyin.com/"),
		overseasTarget("gemini", "Gemini", "https://gemini.google.com/"),
	}
}

// normalizeTargetURL 归一化目标 URL（scheme/host 小写、去末尾斜杠、忽略 query/fragment），
// 用于按 URL 幂等匹配内置预设。
func normalizeTargetURL(raw string) string {
	s := strings.TrimSpace(raw)
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return strings.TrimRight(strings.ToLower(s), "/")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	path := strings.TrimRight(u.Path, "/")
	return scheme + "://" + host + path
}

// ensureBilibiliFirstDomestic 将 Bilibili 稳定移动到国内目标组首位（其他目标相对顺序不变）
func ensureBilibiliFirstDomestic(targets []model.Target) ([]model.Target, bool) {
	want := normalizeTargetURL(PresetBilibiliURL)
	idx := -1
	for i, t := range targets {
		if t.Region == model.RegionDomestic && normalizeTargetURL(t.URL) == want {
			idx = i
			break
		}
	}
	if idx < 0 {
		return targets, false
	}
	// 找到第一个国内目标位置；若 Bilibili 已在其位则无需移动
	firstDomestic := -1
	for i, t := range targets {
		if t.Region == model.RegionDomestic {
			firstDomestic = i
			break
		}
	}
	if firstDomestic == -1 || firstDomestic == idx {
		return targets, false
	}
	item := targets[idx]
	out := make([]model.Target, 0, len(targets))
	out = append(out, targets[:firstDomestic]...)
	out = append(out, item)
	out = append(out, targets[firstDomestic:idx]...)
	out = append(out, targets[idx+1:]...)
	return out, true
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

// EnsurePresetTargets 幂等补齐内置预设与默认排序（用于已有 SQLite 数据库的平滑升级）：
//   - 按 URL 归一化检查微信 / 抖音 / Gemini 是否已存在，不存在则补插（ID 冲突时自动生成唯一 ID）；
//   - 确保 Bilibili 位于国内组首位（稳定移动，不改变其他目标相对顺序）；
//   - 不修改用户已自定义编辑或手动添加的其他目标；
//   - 无变化时不写库，可安全重复调用。
func (m *Manager) EnsurePresetTargets() (bool, error) {
	next := m.Get()
	changed := false

	// 1) 先将 Bilibili 稳定移动到国内组首位（作为后续国内预设的插入锚点）
	if moved, ok := ensureBilibiliFirstDomestic(next.Targets); ok {
		next.Targets = moved
		changed = true
	}

	existingURL := map[string]bool{}
	usedIDs := map[string]bool{}
	for _, t := range next.Targets {
		existingURL[normalizeTargetURL(t.URL)] = true
		usedIDs[t.ID] = true
	}
	backfilledDomestic := map[string]bool{}
	// 2) 按组补齐新增预设：国内预设（微信/抖音）紧跟在 Bilibili 之后并保持顺序，
	//    海外预设（Gemini）插入到海外组末尾；用户既有目标相对顺序不变
	for _, preset := range presetBackfillTargets() {
		if existingURL[normalizeTargetURL(preset.URL)] {
			continue
		}
		p := preset
		if usedIDs[p.ID] {
			for i := 2; ; i++ {
				cand := fmt.Sprintf("%s-%d", p.ID, i)
				if !usedIDs[cand] {
					p.ID = cand
					break
				}
			}
		}
		usedIDs[p.ID] = true
		existingURL[normalizeTargetURL(p.URL)] = true

		if p.Region == model.RegionDomestic {
			pos := -1
			for i, t := range next.Targets {
				if normalizeTargetURL(t.URL) == normalizeTargetURL(PresetBilibiliURL) {
					pos = i + 1
					for pos < len(next.Targets) && backfilledDomestic[next.Targets[pos].ID] {
						pos++
					}
					break
				}
			}
			if pos < 0 {
				// 用户已删除 Bilibili：追加到国内组末尾
				pos = lastIndexRegion(next.Targets, model.RegionDomestic) + 1
			}
			next.Targets = insertTargetAt(next.Targets, pos, p)
			backfilledDomestic[p.ID] = true
		} else {
			// 海外预设插入到海外组末尾（无海外目标时追加到列表末尾）
			pos := lastIndexRegion(next.Targets, model.RegionOverseas) + 1
			next.Targets = insertTargetAt(next.Targets, pos, p)
		}
		changed = true
	}

	if !changed {
		return false, nil
	}
	if _, err := m.Update(next); err != nil {
		return false, err
	}
	return true, nil
}

// lastIndexRegion 返回指定区域目标在列表中的最后索引（不存在返回 -1）
func lastIndexRegion(targets []model.Target, region string) int {
	idx := -1
	for i, t := range targets {
		if t.Region == region {
			idx = i
		}
	}
	return idx
}

// insertTargetAt 在指定位置插入目标（越界则追加到末尾）
func insertTargetAt(targets []model.Target, pos int, t model.Target) []model.Target {
	if pos < 0 {
		pos = 0
	}
	if pos > len(targets) {
		pos = len(targets)
	}
	out := make([]model.Target, 0, len(targets)+1)
	out = append(out, targets[:pos]...)
	out = append(out, t)
	out = append(out, targets[pos:]...)
	return out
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
