<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { apiGet, apiSend, type ClashSnapshot, type LookupResult, type Settings } from '../api'
import { onLive } from '../composables/useLive'
import { delayClass, fmtBytes, fmtSpeed, timeAgo } from '../utils/format'

function fmtRate(bps: number | undefined | null): string {
  const v = Math.max(0, bps ?? 0)
  if (v < 1024) return `${Math.round(v)} B/s`
  const units = ['KB/s', 'MB/s', 'GB/s', 'TB/s']
  let val = v / 1024
  let i = 0
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024
    i++
  }
  return `${val.toFixed(1)} ${units[i]}`
}

const snap = ref<ClashSnapshot | null>(null)
const settings = ref<Settings | null>(null)
const lookupDomain = ref('')
const lookupResult = ref<LookupResult | null>(null)
const lookupError = ref('')
const lookingUp = ref(false)
const logFilter = ref('')

const stopHandlers: Array<() => void> = []

async function loadSnap(): Promise<void> {
  try {
    snap.value = await apiGet<ClashSnapshot>('/api/clash/status')
  } catch {
    /* 保持上一次快照 */
  }
}

async function loadSettings(): Promise<void> {
  try {
    settings.value = await apiGet<Settings>('/api/settings')
  } catch {
    /* 仅用于展示阈值 */
  }
}

async function doLookup(): Promise<void> {
  const domain = lookupDomain.value.trim()
  if (!domain) {
    lookupError.value = '请输入要查询的域名'
    return
  }
  lookingUp.value = true
  lookupError.value = ''
  try {
    lookupResult.value = await apiSend<LookupResult>('/api/clash/lookup', 'POST', { domain })
  } catch (e) {
    lookupError.value = e instanceof Error ? e.message : '查询失败'
    lookupResult.value = null
  } finally {
    lookingUp.value = false
  }
}

onMounted(async () => {
  await Promise.all([loadSnap(), loadSettings()])
  stopHandlers.push(onLive('clash', (data: ClashSnapshot) => (snap.value = data)))
  stopHandlers.push(onLive('settings', loadSettings))
  stopHandlers.push(onLive('settings', loadSnap))
})

onBeforeUnmount(() => {
  stopHandlers.forEach((fn) => fn())
})

const groups = computed(() => snap.value?.groups ?? [])
const misconfigured = computed(() => snap.value?.misconfiguredGroups ?? [])
const topTalkers = computed(() => snap.value?.topTalkers ?? [])
const highPortThreshold = computed(() => settings.value?.thresholds.p2pHighPortThreshold ?? 80)
const logs = computed(() => {
  const list = [...(snap.value?.warnings ?? [])].reverse()
  const q = logFilter.value.trim().toLowerCase()
  const filtered = q ? list.filter((l) => l.payload.toLowerCase().includes(q) || l.type.toLowerCase().includes(q)) : list
  return filtered.slice(0, 80)
})
</script>

<template>
  <div class="space-y-5">
    <div
      v-if="snap && !snap.enabled"
      class="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-800 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-200"
    >
      OpenClash 未启用或未配置控制面地址。请前往
      <router-link to="/settings" class="font-medium underline">系统设置</router-link>
      填写 External Controller 地址与 Secret。
    </div>
    <div
      v-else-if="snap && snap.enabled && !snap.ok"
      class="rounded-lg border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-300"
    >
      OpenClash API 不可达：{{ snap.error || '未知错误' }}
    </div>

    <!-- 运行态概览 -->
    <section class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <div class="card p-4">
        <div class="flex items-center justify-between">
          <span class="card-title">核心信息</span>
          <span class="badge" :class="snap?.ok ? 'badge-ok' : 'badge-muted'">{{ snap?.ok ? snap?.mode || 'rule' : '离线' }}</span>
        </div>
        <div class="mt-2 space-y-1 text-xs muted">
          <div class="flex items-center justify-between"><span>版本</span><span class="font-mono text-slate-700 dark:text-slate-200">{{ snap?.version || '—' }}</span></div>
          <div class="flex items-center justify-between"><span>混合端口</span><span class="font-mono text-slate-700 dark:text-slate-200">{{ snap?.mixedPort || '—' }}</span></div>
          <div class="flex items-center justify-between"><span>更新</span><span>{{ snap?.updatedAt ? timeAgo(snap.updatedAt) : '—' }}</span></div>
        </div>
      </div>
      <div class="card p-4">
        <span class="card-title">活跃连接</span>
        <div class="mt-2 text-2xl font-semibold tracking-tight">{{ snap?.totalConnections ?? 0 }}</div>
        <div class="mt-2 text-xs muted">
          网页(80/443) {{ snap?.webConnections ?? 0 }} · 高端口 {{ snap?.highPortConnections ?? 0 }} · 其他 {{ snap?.otherConnections ?? 0 }}
        </div>
      </div>
      <div class="card p-4">
        <span class="card-title">实时速率</span>
        <div class="mt-2 text-lg font-semibold tracking-tight">↓ {{ fmtSpeed(snap?.downloadSpeed) }}</div>
        <div class="mt-1 text-sm muted">↑ {{ fmtSpeed(snap?.uploadSpeed) }}</div>
      </div>
      <div class="card p-4">
        <span class="card-title">累计流量</span>
        <div class="mt-2 text-sm">↓ {{ fmtBytes(snap?.downloadTotal) }}</div>
        <div class="mt-1 text-sm">↑ {{ fmtBytes(snap?.uploadTotal) }}</div>
      </div>
    </section>

    <!-- 策略组 -->
    <section class="card p-4">
      <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 class="text-sm font-semibold">策略组当前节点与延迟</h2>
        <span v-if="misconfigured.length" class="badge badge-bad">直连策略组被误选为代理：{{ misconfigured.join(', ') }}</span>
      </div>
      <div v-if="groups.length" class="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <div v-for="g in groups" :key="g.name" class="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <div class="flex items-center justify-between gap-2">
            <span class="truncate text-xs font-medium">{{ g.name }}</span>
            <span class="badge" :class="delayClass(g.delay)">{{ g.delay > 0 ? `${g.delay}ms` : '超时' }}</span>
          </div>
          <div class="mt-1.5 flex items-center gap-1.5 text-xs muted">
            <span>当前：</span>
            <span class="truncate font-mono text-slate-700 dark:text-slate-200">{{ g.now || '—' }}</span>
            <span v-if="g.isDirect" class="badge badge-info">直连组</span>
          </div>
          <div v-if="misconfigured.includes(g.name)" class="mt-1.5 text-[11px] text-rose-600 dark:text-rose-400">
            ⚠ 该直连组当前未选中 DIRECT，可能导致流量误走代理
          </div>
        </div>
      </div>
      <div v-else class="text-xs muted">暂无策略组数据（OpenClash 未连接或未返回 /proxies）</div>
    </section>

    <!-- 连接按源 IP 聚合 -->
    <section class="card p-4">
      <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 class="text-sm font-semibold">连接数按局域网源 IP 排行（Top 10）</h2>
          <p class="text-[11px] muted">
            高端口连接 ≥ {{ highPortThreshold }} 条会被高亮；「累计」为连接历史累计字节（≠ 瞬时压力），实时压力以「实时速率」列为准
          </p>
        </div>
      </div>
      <div class="overflow-x-auto">
        <table class="table-base">
          <thead>
            <tr>
              <th>源 IP</th>
              <th class="text-right">总连接</th>
              <th class="text-right">网页连接</th>
              <th class="text-right">高端口连接</th>
              <th class="text-right">其他</th>
              <th class="text-right">实时速率 (↑ / ↓)</th>
              <th class="text-right">累计上传</th>
              <th class="text-right">累计下载</th>
              <th>示例主机</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="t in topTalkers"
              :key="t.ip"
              :class="t.highPort >= highPortThreshold ? 'bg-rose-50/70 dark:bg-rose-950/20' : ''"
            >
              <td class="font-mono">
                {{ t.ip }}
                <span v-if="t.highPort >= highPortThreshold" class="badge badge-bad ml-1">高并发</span>
              </td>
              <td class="text-right font-mono">{{ t.total }}</td>
              <td class="text-right font-mono">{{ t.web }}</td>
              <td class="text-right font-mono" :class="t.highPort >= highPortThreshold ? 'text-rose-600 dark:text-rose-400' : ''">{{ t.highPort }}</td>
              <td class="text-right font-mono">{{ t.other ?? 0 }}</td>
              <td class="text-right font-mono text-emerald-600 dark:text-emerald-400">↑ {{ fmtRate(t.upRateBps) }} / ↓ {{ fmtRate(t.downRateBps) }}</td>
              <td class="text-right font-mono muted">{{ fmtBytes(t.upload) }}</td>
              <td class="text-right font-mono muted">{{ fmtBytes(t.download) }}</td>
              <td class="max-w-[200px] truncate text-[11px] muted">{{ (t.hosts ?? []).join(', ') || '—' }}</td>
            </tr>
            <tr v-if="!topTalkers.length">
              <td colspan="9" class="py-4 text-center muted">暂无连接数据</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- 域名分流在线测试 -->
    <section class="card p-4">
      <div class="mb-3">
        <h2 class="text-sm font-semibold">规则测试 / 域名分流查询</h2>
        <p class="text-[11px] muted">输入任意域名，查看解析 IP（Fake-IP 或真实 IP）、命中的 OpenClash 规则与出口节点</p>
      </div>
      <form class="flex flex-wrap gap-2" @submit.prevent="doLookup">
        <input v-model="lookupDomain" class="input sm:max-w-sm" placeholder="例如 www.google.com" autocomplete="off" />
        <button type="submit" class="btn btn-primary" :disabled="lookingUp">{{ lookingUp ? '查询中…' : '查询分流' }}</button>
      </form>
      <p v-if="lookupError" class="mt-2 text-xs text-rose-600 dark:text-rose-400">{{ lookupError }}</p>

      <div v-if="lookupResult" class="mt-4 grid gap-4 lg:grid-cols-2">
        <div class="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-semibold">{{ lookupResult.domain }}</span>
            <span class="badge badge-muted">{{ lookupResult.dnsFrom }}</span>
          </div>
          <div class="mt-2 flex flex-wrap items-center gap-1.5 text-xs">
            <span v-for="ip in lookupResult.ips" :key="ip" class="badge badge-info font-mono">{{ ip }}</span>
            <span v-if="lookupResult.fakeIp" class="badge badge-warn">Fake-IP</span>
            <span v-if="!lookupResult.ips.length" class="muted">无解析结果</span>
          </div>
          <div class="mt-3 space-y-1 text-xs">
            <div class="flex justify-between gap-2">
              <span class="muted">命中规则</span>
              <span v-if="lookupResult.rule" class="text-right font-mono">
                #{{ lookupResult.rule.index }} {{ lookupResult.rule.type }}({{ lookupResult.rule.payload }}) → {{ lookupResult.rule.proxy }}
              </span>
              <span v-else class="muted">未命中（共 {{ lookupResult.rulesTotal }} 条规则）</span>
            </div>
            <div class="flex justify-between gap-2">
              <span class="muted">出口链</span>
              <span class="font-mono">{{ lookupResult.chain.join(' → ') || '—' }}</span>
            </div>
            <div class="flex justify-between gap-2">
              <span class="muted">最终节点</span>
              <span class="font-mono">
                {{ lookupResult.finalNode || '—' }}
                <span v-if="lookupResult.finalDelay > 0">· {{ lookupResult.finalDelay }}ms</span>
              </span>
            </div>
          </div>
          <p v-if="lookupResult.note" class="mt-2 text-[11px] text-amber-600 dark:text-amber-400">{{ lookupResult.note }}</p>
        </div>

        <div class="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <div class="text-xs font-semibold">当前匹配的活跃连接（最多 10 条）</div>
          <div class="mt-2 overflow-x-auto">
            <table class="table-base">
              <thead>
                <tr><th>源 IP</th><th>目标</th><th>规则</th><th>出口链</th></tr>
              </thead>
              <tbody>
                <tr v-for="(c, i) in lookupResult.matchedConnections" :key="i">
                  <td class="font-mono">{{ c.sourceIp || '—' }}</td>
                  <td class="font-mono">{{ c.host || c.destinationIp }}:{{ c.destinationPort }}</td>
                  <td>{{ c.rule }}({{ c.rulePayload }})</td>
                  <td class="font-mono">{{ (c.chains ?? []).join(' ← ') }}</td>
                </tr>
                <tr v-if="!lookupResult.matchedConnections.length">
                  <td colspan="4" class="py-3 text-center muted">暂无匹配的活动连接</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- 实时 Warning 日志流 -->
    <section class="card p-4">
      <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 class="text-sm font-semibold">OpenClash Warning / Error 日志流</h2>
          <p class="text-[11px] muted">内存环形缓冲区保留最近 200 条（level=warning 订阅），最新在前</p>
        </div>
        <input v-model="logFilter" class="input !w-auto !py-1 !text-xs" placeholder="过滤关键字（如 timeout / 域名）" />
      </div>
      <div class="max-h-80 space-y-1 overflow-y-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] leading-relaxed">
        <div v-for="(l, i) in logs" :key="i" class="flex gap-2">
          <span class="shrink-0 text-slate-500">{{ new Date(l.ts).toLocaleTimeString('zh-CN', { hour12: false }) }}</span>
          <span class="shrink-0" :class="l.type === 'error' ? 'text-rose-400' : 'text-amber-300'">{{ l.type }}</span>
          <span class="break-all text-slate-300">{{ l.payload }}</span>
        </div>
        <div v-if="!logs.length" class="py-4 text-center text-slate-500">暂无 warning/error 日志（需 OpenClash 正常连接）</div>
      </div>
    </section>
  </div>
</template>
