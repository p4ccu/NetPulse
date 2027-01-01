package config

import (
	"path/filepath"
	"strings"
	"testing"

	"netpulse/internal/store"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "config-test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestDefaultsContainsExpectedTargets(t *testing.T) {
	s := Defaults()
	if len(s.Targets) != 12 {
		t.Fatalf("默认目标数量应为 12（国内 7 + 海外 5），实际: %d", len(s.Targets))
	}
	if err := s.Validate(); err != nil {
		t.Fatalf("默认配置应通过校验: %v", err)
	}
	ids := map[string]bool{}
	for _, tg := range s.Targets {
		ids[tg.ID] = true
	}
	for _, want := range []string{"bilibili", "weixin", "douyin", "jd", "163", "qqmail", "baidu", "google", "github", "youtube", "x", "gemini"} {
		if !ids[want] {
			t.Errorf("缺少默认目标 %s", want)
		}
	}
	// 国内默认排序：Bilibili 置顶，其次微信、抖音，其余国内站点顺延
	domesticOrder := []string{}
	for _, tg := range s.Targets {
		if tg.Region == "domestic" {
			domesticOrder = append(domesticOrder, tg.ID)
		}
	}
	wantOrder := []string{"bilibili", "weixin", "douyin", "jd", "163", "qqmail", "baidu"}
	if len(domesticOrder) != len(wantOrder) {
		t.Fatalf("国内目标数量错误: %v", domesticOrder)
	}
	for i := range wantOrder {
		if domesticOrder[i] != wantOrder[i] {
			t.Errorf("国内目标排序错误：want %v, got %v", wantOrder, domesticOrder)
			break
		}
	}
	urls := map[string]bool{}
	for _, tg := range s.Targets {
		urls[normalizeTargetURL(tg.URL)] = true
	}
	for _, u := range []string{"https://weixin.qq.com", "https://www.douyin.com", "https://gemini.google.com"} {
		if !urls[u] {
			t.Errorf("缺少新增默认预设 %s", u)
		}
	}
	if s.Thresholds.CooldownSec != 300 || s.Storage.ProbeRetentionDays != 7 || s.Storage.MaxReports != 100 {
		t.Errorf("默认阈值/保留策略不符合预期: %+v %+v", s.Thresholds, s.Storage)
	}
	if s.Diagnostics.TcpdumpSeconds != 6 || s.Diagnostics.TcpdumpMaxPackets != 200 {
		t.Errorf("默认抓包参数不符合预期: %+v", s.Diagnostics)
	}
}

func TestNormalizeClampsInvalidValues(t *testing.T) {
	s := &Settings{
		Targets:     defaultTargets(),
		Local:       LocalConfig{PingIntervalSec: 1, PingCount: 99},
		OpenClash:   OpenClashConfig{BaseURL: "http://host:9090/", PollIntervalSec: -1},
		SSH:         SSHConfig{Port: 0, User: ""},
		Storage:     StorageConfig{ProbeRetentionDays: 0, MaxReports: 1},
		Diagnostics: DiagnosticsConfig{TcpdumpSeconds: 100, TcpdumpMaxPackets: 1},
	}
	s.Normalize()
	if s.Thresholds.DomesticWarnMS != 1000 || s.Thresholds.OverseasWarnMS != 3000 {
		t.Errorf("阈值未回填默认值: %+v", s.Thresholds)
	}
	if s.Local.PingIntervalSec != 60 || s.Local.PingCount != 5 {
		t.Errorf("Ping 参数未钳制: %+v", s.Local)
	}
	if s.OpenClash.BaseURL != "http://host:9090" || s.OpenClash.PollIntervalSec != 5 {
		t.Errorf("OpenClash 归一化失败: %+v", s.OpenClash)
	}
	if s.SSH.Port != 22 || s.SSH.User != "root" || len(s.SSH.ChainNames) != 2 {
		t.Errorf("SSH 默认值回填失败: %+v", s.SSH)
	}
	if s.Storage.ProbeRetentionDays != 7 || s.Storage.MaxReports != 100 {
		t.Errorf("存储默认值回填失败: %+v", s.Storage)
	}
	if s.Diagnostics.TcpdumpSeconds != 6 || s.Diagnostics.TcpdumpMaxPackets != 200 {
		t.Errorf("抓包参数未钳制: %+v", s.Diagnostics)
	}
}

func TestNormalizeTcpdumpInterface(t *testing.T) {
	s := Defaults()
	s.Diagnostics.TcpdumpInterface = "  br0  "
	s.Normalize()
	if s.Diagnostics.TcpdumpInterface != "br0" {
		t.Errorf("合法接口名应保留并去除空白: %q", s.Diagnostics.TcpdumpInterface)
	}
	s.Diagnostics.TcpdumpInterface = "br0; rm -rf /"
	s.Normalize()
	if s.Diagnostics.TcpdumpInterface != "" {
		t.Errorf("非法接口名必须清空回退自动识别: %q", s.Diagnostics.TcpdumpInterface)
	}
}

func TestValidateErrors(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(s *Settings)
		want   string
	}{
		{"空目标列表", func(s *Settings) { s.Targets = nil }, "至少需要保留"},
		{"非法URL", func(s *Settings) { s.Targets[0].URL = "ftp://x" }, "URL 不合法"},
		{"重复ID", func(s *Settings) { s.Targets[1].ID = s.Targets[0].ID }, "目标 ID 重复"},
		{"非法主路由IP", func(s *Settings) { s.Local.MainRouterIP = "abc!!" }, "主路由 IP 不合法"},
		{"SSH启用无地址", func(s *Settings) { s.SSH.Enabled = true; s.SSH.Host = "" }, "软路由地址"},
		{"非法链名", func(s *Settings) { s.SSH.ChainNames = []string{"bad;rm -rf /"} }, "nft 链名不合法"},
		{"LLM缺模型", func(s *Settings) { s.LLM.Enabled = true; s.LLM.Model = "" }, "模型名称"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := Defaults()
			tc.mutate(s)
			err := s.Validate()
			if err == nil {
				t.Fatalf("期望校验失败，但通过")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("错误信息不含 %q: %v", tc.want, err)
			}
		})
	}
}

func TestSlugID(t *testing.T) {
	cases := map[string]string{
		"https://www.jd.com/":                 "jd-com",
		"https://www.google.com/generate_204": "google-com",
		"":                                    "target",
	}
	for in, want := range cases {
		if got := SlugID(in); got != want {
			t.Errorf("SlugID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestManagerUpdatePersists(t *testing.T) {
	st := newTestStore(t)
	m := NewManager(st)
	s := m.Get()
	s.Thresholds.DomesticWarnMS = 1500
	s.Local.BypassRouterIP = "10.0.0.2"
	saved, err := m.Update(s)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if saved.Thresholds.DomesticWarnMS != 1500 {
		t.Errorf("返回值未更新: %d", saved.Thresholds.DomesticWarnMS)
	}
	// 重新加载应来自 SQLite
	m2 := NewManager(st)
	got := m2.Get()
	if got.Thresholds.DomesticWarnMS != 1500 || got.Local.BypassRouterIP != "10.0.0.2" {
		t.Errorf("持久化失败: %+v", got.Local)
	}
}

func TestManagerUpdateRejectsInvalid(t *testing.T) {
	st := newTestStore(t)
	m := NewManager(st)
	before := m.Get().Thresholds.DomesticWarnMS
	bad := m.Get()
	bad.Targets[0].URL = "not-a-url"
	if _, err := m.Update(bad); err == nil {
		t.Fatal("期望校验失败")
	}
	if m.Get().Thresholds.DomesticWarnMS != before {
		t.Errorf("校验失败后当前配置不应变化")
	}
	if _, err := m.Update(nil); err == nil {
		t.Fatal("nil 设置应报错")
	}
}
