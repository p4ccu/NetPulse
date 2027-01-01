<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { apiGet, apiSend, type Settings, type SSHCheckResult } from '../api'
import TargetsEditor from '../components/TargetsEditor.vue'

function emptySettings(): Settings {
  return {
    targets: [],
    thresholds: {
      domesticWarnMs: 1000,
      overseasWarnMs: 3000,
      cooldownSec: 300,
      p2pHighPortThreshold: 80,
      totalConnThreshold: 600,
      warningLookbackSec: 60,
      dnsSlowMs: 500,
    },
    local: { mainRouterIp: '', bypassRouterIp: '', bypassDns: '', pingIntervalSec: 60, pingCount: 5 },
    openClash: { enabled: false, baseUrl: '', secret: '', pollIntervalSec: 5 },
    ssh: {
      enabled: false,
      host: '',
      port: 22,
      user: 'root',
      password: '',
      privateKeyPath: '',
      chainNames: ['openclash', 'openclash_mangle'],
      expectKeywords: ['Bypass BT'],
    },
    llm: { enabled: false, baseUrl: 'https://api.openai.com/v1', apiKey: '', model: 'gpt-4o-mini' },
    notify: { enabled: false, webhookUrl: '', barkUrl: '', feishuUrl: '', onAutoDiagnosis: true },
    storage: { probeRetentionDays: 7, maxReports: 100 },
    diagnostics: { autoEnabled: true, tcpdumpEnabled: true, tcpdumpSeconds: 6, tcpdumpMaxPackets: 200, tcpdumpInterface: '' },
  }
}

const form = ref<Settings>(emptySettings())
const chainNamesText = ref('openclash, openclash_mangle')
const keywordsText = ref('Bypass BT')
const loading = ref(true)
const saving = ref(false)
const message = ref('')
const error = ref('')
const ocTesting = ref(false)
const ocTest = ref<{ ok: boolean; text: string } | null>(null)
const sshTesting = ref(false)
const sshTest = ref<SSHCheckResult | null>(null)

function splitList(text: string): string[] {
  return text
    .split(/[,，\n]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
}

async function load(): Promise<void> {
  loading.value = true
  try {
    const data = await apiGet<Settings>('/api/settings')
    form.value = data
    chainNamesText.value = (data.ssh.chainNames ?? []).join(', ')
    keywordsText.value = (data.ssh.expectKeywords ?? []).join(', ')
    error.value = ''
  } catch (e) {
    error.value = e instanceof Error ? e.message : '加载设置失败'
  } finally {
    loading.value = false
  }
}

async function save(): Promise<void> {
  saving.value = true
  message.value = ''
  error.value = ''
  try {
    const payload = JSON.parse(JSON.stringify(form.value)) as Settings
    payload.ssh.chainNames = splitList(chainNamesText.value)
    payload.ssh.expectKeywords = splitList(keywordsText.value)
    const saved = await apiSend<Settings>('/api/settings', 'PUT', payload)
    form.value = saved
    chainNamesText.value = (saved.ssh.chainNames ?? []).join(', ')
    keywordsText.value = (saved.ssh.expectKeywords ?? []).join(', ')
    message.value = '设置已保存并立即生效'
    window.setTimeout(() => (message.value = ''), 4000)
  } catch (e) {
    error.value = e instanceof Error ? e.message : '保存失败'
  } finally {
    saving.value = false
  }
}

async function testOpenClash(): Promise<void> {
  ocTesting.value = true
  ocTest.value = null
  try {
    const res = await apiSend<{ ok: boolean; version?: string; error?: string }>('/api/settings/test-openclash', 'POST', {
      baseUrl: form.value.openClash.baseUrl,
      secret: form.value.openClash.secret,
    })
    ocTest.value = res.ok
      ? { ok: true, text: `连接成功，核心版本：${res.version || '未知'}` }
      : { ok: false, text: res.error || '连接失败' }
  } catch (e) {
    ocTest.value = { ok: false, text: e instanceof Error ? e.message : '测试失败' }
  } finally {
    ocTesting.value = false
  }
}

async function testSSH(): Promise<void> {
  sshTesting.value = true
  sshTest.value = null
  try {
    const payload = {
      ...form.value.ssh,
      enabled: true,
      chainNames: splitList(chainNamesText.value),
      expectKeywords: splitList(keywordsText.value),
    }
    sshTest.value = await apiSend<SSHCheckResult>('/api/settings/test-ssh', 'POST', payload)
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'SSH 测试失败'
  } finally {
    sshTesting.value = false
  }
}

onMounted(load)
</script>

<template>
  <div class="space-y-5">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <p class="text-xs muted">所有配置均持久化到 SQLite（data/netpulse.db），无需重启即可生效；密钥类信息仅保存在本地数据库。</p>
      <button class="btn btn-primary" :disabled="saving || loading" @click="save">
        {{ saving ? '保存中…' : '保存全部设置' }}
      </button>
    </div>
    <div v-if="message" class="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-2 text-sm text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/30 dark:text-emerald-300">
      {{ message }}
    </div>
    <div v-if="error" class="rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-300">
      {{ error }}
    </div>

    <!-- 拨测站点管理 -->
    <section class="card p-4">
      <div class="mb-3">
        <h2 class="text-sm font-semibold">拨测站点管理</h2>
        <p class="text-[11px] muted">内置国内 / 海外默认目标池，可自由增删改；ID 留空将按域名自动生成</p>
      </div>
      <TargetsEditor v-model="form.targets" />
    </section>

    <!-- 阈值 / 自动诊断 / 存储 -->
    <section class="grid gap-4 lg:grid-cols-3">
      <div class="card p-4">
        <h2 class="card-title mb-3">告警阈值</h2>
        <div class="grid grid-cols-2 gap-3">
          <div><label class="label">国内延迟阈值 (ms)</label><input v-model.number="form.thresholds.domesticWarnMs" type="number" class="input" /></div>
          <div><label class="label">海外延迟阈值 (ms)</label><input v-model.number="form.thresholds.overseasWarnMs" type="number" class="input" /></div>
          <div><label class="label">诊断冷却时间 (s)</label><input v-model.number="form.thresholds.cooldownSec" type="number" class="input" /></div>
          <div><label class="label">DNS 慢阈值 (ms)</label><input v-model.number="form.thresholds.dnsSlowMs" type="number" class="input" /></div>
          <div><label class="label">单 IP 高端口阈值</label><input v-model.number="form.thresholds.p2pHighPortThreshold" type="number" class="input" /></div>
          <div><label class="label">总连接数阈值</label><input v-model.number="form.thresholds.totalConnThreshold" type="number" class="input" /></div>
          <div class="col-span-2"><label class="label">Warning 日志回看窗口 (s)</label><input v-model.number="form.thresholds.warningLookbackSec" type="number" class="input" /></div>
        </div>
      </div>

      <div class="card p-4">
        <h2 class="card-title mb-3">自动诊断</h2>
        <label class="flex items-center gap-2 text-xs">
          <input v-model="form.diagnostics.autoEnabled" type="checkbox" />
          <span>拨测异常 / 超阈值时自动触发级联诊断（带冷却时间）</span>
        </label>
        <label class="mt-2 flex items-center gap-2 text-xs">
          <input v-model="form.diagnostics.tcpdumpEnabled" type="checkbox" />
          <span>启用 tcpdump 短时定向抓包阶段</span>
        </label>
        <div class="mt-3 grid grid-cols-2 gap-3">
          <div><label class="label">抓包时长 (s)</label><input v-model.number="form.diagnostics.tcpdumpSeconds" type="number" min="2" max="20" class="input" /></div>
          <div><label class="label">最大包数</label><input v-model.number="form.diagnostics.tcpdumpMaxPackets" type="number" min="20" max="2000" class="input" /></div>
          <div class="col-span-2">
            <label class="label">抓包网卡接口（留空自动用 `ip route get` 识别出站接口，如 br0 / eth0）</label>
            <input v-model.trim="form.diagnostics.tcpdumpInterface" class="input font-mono" placeholder="留空 = 自动识别" />
          </div>
        </div>
        <p class="mt-2 text-[11px] muted">
          抓包需要容器具备 NET_RAW 权限；缺失时会优雅降级并提示，不影响其他阶段。单接口抓包可避免同一报文在 br0/eth0 上重复出现。
        </p>
      </div>

      <div class="card p-4">
        <h2 class="card-title mb-3">数据保留</h2>
        <div class="grid grid-cols-2 gap-3">
          <div><label class="label">拨测明细保留 (天)</label><input v-model.number="form.storage.probeRetentionDays" type="number" min="1" class="input" /></div>
          <div><label class="label">诊断报告保留 (份)</label><input v-model.number="form.storage.maxReports" type="number" min="10" class="input" /></div>
        </div>
        <p class="mt-2 text-[11px] muted">后台每小时清理一次过期数据，防止 SQLite 无限膨胀。</p>
      </div>
    </section>

    <!-- 局域网与 OpenClash -->
    <section class="grid gap-4 lg:grid-cols-2">
      <div class="card p-4">
        <h2 class="card-title mb-3">局域网与路由</h2>
        <div class="grid grid-cols-2 gap-3">
          <div><label class="label">主路由 IP（留空自动识别默认网关）</label><input v-model.trim="form.local.mainRouterIp" class="input" placeholder="自动识别" /></div>
          <div><label class="label">旁路由 IP</label><input v-model.trim="form.local.bypassRouterIp" class="input" placeholder="可选" /></div>
          <div class="col-span-2">
            <label class="label">旁路由 DNS（留空则用旁路由 IP:53）</label>
            <input v-model.trim="form.local.bypassDns" class="input" placeholder="可选，如 host 或 host:53" />
          </div>
          <div><label class="label">Ping 间隔 (s)</label><input v-model.number="form.local.pingIntervalSec" type="number" min="10" class="input" /></div>
          <div><label class="label">Ping 次数</label><input v-model.number="form.local.pingCount" type="number" min="1" max="10" class="input" /></div>
        </div>
        <p class="mt-2 text-[11px] muted">用于局域网基线检测（阶段 2）与定期网关 Ping，留空不报错。</p>
      </div>

      <div class="card p-4">
        <h2 class="card-title mb-3">OpenClash / Mihomo 控制面</h2>
        <label class="flex items-center gap-2 text-xs">
          <input v-model="form.openClash.enabled" type="checkbox" />
          <span>启用 OpenClash 对接</span>
        </label>
        <div class="mt-3 grid gap-3 sm:grid-cols-2">
          <div class="sm:col-span-2">
            <label class="label">External Controller 地址</label>
            <input v-model.trim="form.openClash.baseUrl" class="input" placeholder="http://<旁路由_IP>:9090" />
          </div>
          <div><label class="label">Secret（Bearer Token）</label><input v-model="form.openClash.secret" type="password" class="input" autocomplete="off" /></div>
          <div><label class="label">轮询间隔 (s)</label><input v-model.number="form.openClash.pollIntervalSec" type="number" min="2" class="input" /></div>
        </div>
        <div class="mt-3 flex flex-wrap items-center gap-2">
          <button class="btn btn-ghost !text-xs" :disabled="ocTesting" @click="testOpenClash">{{ ocTesting ? '测试中…' : '测试连通性' }}</button>
          <span v-if="ocTest" class="text-xs" :class="ocTest.ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'">{{ ocTest.text }}</span>
        </div>
      </div>
    </section>

    <!-- 软路由 SSH 探针 -->
    <section class="card p-4">
      <h2 class="card-title mb-3">软路由 SSH 只读探针（阶段 5，默认关闭）</h2>
      <label class="flex items-center gap-2 text-xs">
        <input v-model="form.ssh.enabled" type="checkbox" />
        <span>启用 SSH 只读检查（nf_conntrack 使用率 + fw4 绕过规则关键字）</span>
      </label>
      <div class="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div><label class="label">软路由地址</label><input v-model.trim="form.ssh.host" class="input" placeholder="如旁路由 IP" /></div>
        <div><label class="label">端口</label><input v-model.number="form.ssh.port" type="number" class="input" /></div>
        <div><label class="label">用户名</label><input v-model.trim="form.ssh.user" class="input" /></div>
        <div><label class="label">密码（可留空改用私钥）</label><input v-model="form.ssh.password" type="password" class="input" autocomplete="new-password" /></div>
        <div class="sm:col-span-2">
          <label class="label">私钥路径（容器内路径，如 /app/data/id_ed25519）</label>
          <input v-model.trim="form.ssh.privateKeyPath" class="input" placeholder="可选" />
        </div>
        <div><label class="label">nft 链名（逗号分隔）</label><input v-model="chainNamesText" class="input" /></div>
        <div><label class="label">预期关键字（逗号分隔）</label><input v-model="keywordsText" class="input" /></div>
      </div>
      <div class="mt-3 flex flex-wrap items-center gap-2">
        <button class="btn btn-ghost !text-xs" :disabled="sshTesting" @click="testSSH">{{ sshTesting ? '连接中…' : '测试 SSH 检查' }}</button>
        <span v-if="sshTest" class="text-xs" :class="sshTest.ok ? (sshTest.rulesMissing ? 'text-amber-600 dark:text-amber-400' : 'text-emerald-600 dark:text-emerald-400') : 'text-rose-600 dark:text-rose-400'">
          <template v-if="sshTest.ok">
            已连接 {{ sshTest.host }}：conntrack {{ sshTest.conntrackCount }}/{{ sshTest.conntrackMax }}（{{ sshTest.conntrackUsagePct }}%）
            <template v-if="sshTest.missingKeywords.length"> · 缺少关键字「{{ sshTest.missingKeywords.join('、') }}」</template>
            <template v-else> · 关键字规则均已命中</template>
          </template>
          <template v-else>{{ sshTest.error || 'SSH 检查失败' }}</template>
        </span>
      </div>
      <p class="mt-2 text-[11px] muted">探针仅执行固定只读命令（cat /proc/sys/net/netfilter/*、nft list chain），不在容器内执行任何用户输入拼接的 Shell 命令。</p>
    </section>

    <!-- AI 与通知 -->
    <section class="grid gap-4 lg:grid-cols-2">
      <div class="card p-4">
        <h2 class="card-title mb-3">AI 深度解读（OpenAI 兼容接口）</h2>
        <label class="flex items-center gap-2 text-xs">
          <input v-model="form.llm.enabled" type="checkbox" />
          <span>启用「AI 深度分析」按钮</span>
        </label>
        <div class="mt-3 grid gap-3 sm:grid-cols-2">
          <div class="sm:col-span-2"><label class="label">Base URL</label><input v-model.trim="form.llm.baseUrl" class="input" placeholder="https://api.openai.com/v1" /></div>
          <div><label class="label">API Key</label><input v-model="form.llm.apiKey" type="password" class="input" autocomplete="off" /></div>
          <div><label class="label">模型名称</label><input v-model.trim="form.llm.model" class="input" placeholder="gpt-4o-mini" /></div>
        </div>
        <p class="mt-2 text-[11px] muted">在诊断报告详情页点击「AI 深度分析」时，将把结构化诊断 JSON 发送至该接口生成排查建议。</p>
      </div>

      <div class="card p-4">
        <h2 class="card-title mb-3">Webhook 告警通知</h2>
        <label class="flex items-center gap-2 text-xs">
          <input v-model="form.notify.enabled" type="checkbox" />
          <span>启用告警推送</span>
        </label>
        <label class="mt-2 flex items-center gap-2 text-xs">
          <input v-model="form.notify.onAutoDiagnosis" type="checkbox" />
          <span>仅自动诊断完成时推送（手动诊断不推送）</span>
        </label>
        <div class="mt-3 space-y-3">
          <div><label class="label">通用 Webhook URL（POST JSON）</label><input v-model.trim="form.notify.webhookUrl" class="input" placeholder="https://example.com/hook" /></div>
          <div><label class="label">Bark URL</label><input v-model.trim="form.notify.barkUrl" class="input" placeholder="https://api.day.app/CHANGE_ME" /></div>
          <div><label class="label">飞书机器人 Webhook URL</label><input v-model.trim="form.notify.feishuUrl" class="input" placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/CHANGE_ME" /></div>
        </div>
      </div>
    </section>

    <div class="flex justify-end">
      <button class="btn btn-primary" :disabled="saving || loading" @click="save">
        {{ saving ? '保存中…' : '保存全部设置' }}
      </button>
    </div>
  </div>
</template>
