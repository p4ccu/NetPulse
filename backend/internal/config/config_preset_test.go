package config

import (
	"encoding/json"
	"testing"

	"netpulse/internal/model"
)

// 既有 SQLite 数据库升级：幂等补齐微信/抖音/Gemini，Bilibili 移至国内首位，保留用户自定义目标
func TestEnsurePresetTargetsMigration(t *testing.T) {
	st := newTestStore(t)

	// 模拟旧版本（9 个目标，jd 在前，无 weixin/douyin/gemini）+ 用户手动添加的自定义目标
	legacy := &Settings{
		Targets: []model.Target{
			{ID: "jd", Name: "京东", URL: "https://www.jd.com/", Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000},
			{ID: "163", Name: "网易", URL: "https://www.163.com/", Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000},
			{ID: "bilibili", Name: "哔哩哔哩", URL: "https://www.bilibili.com/", Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000},
			{ID: "qqmail", Name: "QQ邮箱", URL: "https://mail.qq.com/", Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000},
			{ID: "baidu", Name: "百度", URL: "https://www.baidu.com/", Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000},
			{ID: "google", Name: "Google", URL: "https://www.google.com/generate_204", Region: model.RegionOverseas, Enabled: true, IntervalSec: 120, TimeoutMS: 12000, WarnMS: 3000},
			{ID: "github", Name: "GitHub", URL: "https://github.com/", Region: model.RegionOverseas, Enabled: true, IntervalSec: 120, TimeoutMS: 12000, WarnMS: 3000},
			{ID: "youtube", Name: "YouTube", URL: "https://www.youtube.com/", Region: model.RegionOverseas, Enabled: true, IntervalSec: 120, TimeoutMS: 12000, WarnMS: 3000},
			{ID: "x", Name: "X", URL: "https://x.com/", Region: model.RegionOverseas, Enabled: true, IntervalSec: 120, TimeoutMS: 12000, WarnMS: 3000},
			// 用户自定义目标（自定义 ID 与名称，必须原样保留）
			{ID: "my-nas", Name: "我的 NAS", URL: "https://nas.example.com/", Region: model.RegionDomestic, Enabled: false, IntervalSec: 300, TimeoutMS: 5000, WarnMS: 800},
		},
	}
	legacy.Normalize()
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	if err := st.SetSetting(settingsKey, string(raw)); err != nil {
		t.Fatalf("seed legacy settings: %v", err)
	}

	m := NewManager(st)
	changed, err := m.EnsurePresetTargets()
	if err != nil {
		t.Fatalf("EnsurePresetTargets: %v", err)
	}
	if !changed {
		t.Fatal("旧数据库首次迁移应返回 changed=true")
	}
	after := m.Get()
	byURL := map[string]model.Target{}
	ids := map[string]bool{}
	for _, tg := range after.Targets {
		byURL[normalizeTargetURL(tg.URL)] = tg
		ids[tg.ID] = true
	}
	for _, want := range []string{"https://weixin.qq.com", "https://www.douyin.com", "https://gemini.google.com"} {
		if _, ok := byURL[want]; !ok {
			t.Errorf("迁移后缺少预设 %s", want)
		}
	}
	// Bilibili 之前不得存在其他国内目标；国内组顺序应为 bilibili → weixin → douyin → 其余国内
	biliIdx := -1
	for i, tg := range after.Targets {
		if normalizeTargetURL(tg.URL) == normalizeTargetURL(PresetBilibiliURL) {
			biliIdx = i
			break
		}
	}
	if biliIdx < 0 {
		t.Fatalf("迁移后应保留 Bilibili")
	}
	for j := 0; j < biliIdx; j++ {
		if after.Targets[j].Region == model.RegionDomestic {
			t.Errorf("Bilibili 前仍存在国内目标: %+v", after.Targets[j])
		}
	}
	domesticIDs := []string{}
	overseasIDs := []string{}
	for _, tg := range after.Targets {
		if tg.Region == model.RegionDomestic {
			domesticIDs = append(domesticIDs, tg.ID)
		} else {
			overseasIDs = append(overseasIDs, tg.ID)
		}
	}
	wantDomestic := []string{"bilibili", "weixin", "douyin", "jd", "163", "qqmail", "baidu", "my-nas"}
	if len(domesticIDs) != len(wantDomestic) {
		t.Fatalf("迁移后国内目标顺序/数量错误: %v", domesticIDs)
	}
	for i := range wantDomestic {
		if domesticIDs[i] != wantDomestic[i] {
			t.Errorf("迁移后国内目标顺序错误：want %v, got %v", wantDomestic, domesticIDs)
			break
		}
	}
	wantOverseas := []string{"google", "github", "youtube", "x", "gemini"}
	if len(overseasIDs) != len(wantOverseas) {
		t.Fatalf("迁移后海外目标顺序/数量错误: %v", overseasIDs)
	}
	for i := range wantOverseas {
		if overseasIDs[i] != wantOverseas[i] {
			t.Errorf("迁移后海外目标顺序错误：want %v, got %v", wantOverseas, overseasIDs)
			break
		}
	}
	// 用户自定义目标原样保留
	custom, ok := byURL["https://nas.example.com"]
	if !ok || custom.ID != "my-nas" || custom.Name != "我的 NAS" || custom.Enabled || custom.IntervalSec != 300 {
		t.Errorf("用户自定义目标被改动: %+v", custom)
	}
	// 数量：9 旧 + 1 自定义 + 3 新增
	if len(after.Targets) != 13 {
		t.Errorf("迁移后目标数量应为 13，实际 %d", len(after.Targets))
	}
	for _, id := range []string{"weixin", "douyin", "gemini", "bilibili", "my-nas"} {
		if !ids[id] {
			t.Errorf("缺少目标 ID: %s", id)
		}
	}

	// 幂等：再次调用不应再改动或重复插入
	changed2, err := m.EnsurePresetTargets()
	if err != nil {
		t.Fatalf("EnsurePresetTargets(2): %v", err)
	}
	if changed2 {
		t.Error("重复调用应返回 changed=false（幂等）")
	}
	if got := len(m.Get().Targets); got != 13 {
		t.Errorf("重复调用后目标数量不应变化: %d", got)
	}

	// 持久化校验：重新加载仍一致
	reloaded := NewManager(st)
	if got := len(reloaded.Get().Targets); got != 13 {
		t.Errorf("迁移结果应已持久化: %d", got)
	}
}

// 已存在同名 URL（仅尾部斜杠/大小写不同）时不得重复插入
func TestEnsurePresetTargetsNoDuplicateByNormalizedURL(t *testing.T) {
	st := newTestStore(t)
	s := Defaults()
	// 移除内置 weixin，改为大小写/无斜杠变体的自定义微信目标（归一化后 URL 相同）
	filtered := []model.Target{}
	for _, tg := range s.Targets {
		if tg.ID != "weixin" {
			filtered = append(filtered, tg)
		}
	}
	filtered = append(filtered, model.Target{
		ID: "wx-custom", Name: "微信(自定义)", URL: "HTTPS://Weixin.QQ.com",
		Region: model.RegionDomestic, Enabled: true, IntervalSec: 90, TimeoutMS: 6000, WarnMS: 1200,
	})
	s.Targets = filtered
	raw, _ := json.Marshal(s)
	_ = st.SetSetting(settingsKey, string(raw))

	m := NewManager(st)
	if _, err := m.EnsurePresetTargets(); err != nil {
		t.Fatalf("EnsurePresetTargets: %v", err)
	}
	count := 0
	for _, tg := range m.Get().Targets {
		if normalizeTargetURL(tg.URL) == "https://weixin.qq.com" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("归一化 URL 相同不应重复插入: 微信目标数 %d", count)
	}
}

// ID 冲突时自动生成唯一 ID，不覆盖用户已有目标
func TestEnsurePresetTargetsIDConflict(t *testing.T) {
	st := newTestStore(t)
	s := Defaults()
	// 移除内置 weixin，换成用户占用了 "weixin" ID 的其它 URL 目标
	filtered := []model.Target{}
	for _, tg := range s.Targets {
		if tg.ID != "weixin" {
			filtered = append(filtered, tg)
		}
	}
	filtered = append(filtered, model.Target{
		ID: "weixin", Name: "我的自定义站点", URL: "https://custom.example.com/",
		Region: model.RegionDomestic, Enabled: true, IntervalSec: 60, TimeoutMS: 8000, WarnMS: 1000,
	})
	s.Targets = filtered
	raw, _ := json.Marshal(s)
	_ = st.SetSetting(settingsKey, string(raw))

	m := NewManager(st)
	if _, err := m.EnsurePresetTargets(); err != nil {
		t.Fatalf("EnsurePresetTargets: %v", err)
	}
	var weixinPreset, custom *model.Target
	for i := range m.Get().Targets {
		tg := m.Get().Targets[i]
		if normalizeTargetURL(tg.URL) == "https://weixin.qq.com" {
			cp := tg
			weixinPreset = &cp
		}
		if tg.ID == "weixin" && normalizeTargetURL(tg.URL) == "https://custom.example.com" {
			cp := tg
			custom = &cp
		}
	}
	if custom == nil {
		t.Fatal("用户占用 weixin ID 的自定义目标被覆盖")
	}
	if weixinPreset == nil {
		t.Fatal("微信预设未补齐")
	}
	if weixinPreset.ID == "weixin" {
		t.Errorf("ID 冲突时应生成唯一 ID: %q", weixinPreset.ID)
	}
}
