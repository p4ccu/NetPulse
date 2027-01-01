<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { apiGet, apiSend, type DiagnosticReport, type HistoryResponse, type Overview, type TargetCard } from '../api'
import { onLive } from '../composables/useLive'
import { errorTypeLabel, fmtMs, fmtPct, fmtSpeed, fmtTime, severityMeta, statusLabel, timeAgo } from '../utils/format'
import HistoryChart, { type ChartSeries, type ChartThreshold } from '../components/HistoryChart.vue'
import MiniSegments from '../components/MiniSegments.vue'
import StatusSquares from '../components/StatusSquares.vue'

const router = useRouter()
const overview = ref<Overview | null>(null)
const history = ref<HistoryResponse | null>(null)
const range = ref<'1h' | '6h' | '24h' | '7d'>('1h')
// 趋势图默认展示国内首选目标 Bilibili；若目标池中不存在则回退为国内外均值
const selectedTarget = ref('bilibili')
const error = ref('')
const diagnosing = ref('')

let refreshTimer: number | null = null
const stopHandlers: Array<() => void> = []

async function loadOverview(): Promise<void> {
  try {
    overview.value = await apiGet<Overview>('/api/overview')
    error.value = ''
    // 目标池不含 Bilibili（用户自定义删除等）时回退到国内外均值
    if (selectedTarget.value !== 'all') {
      const exists = (overview.value?.targets ?? []).some((t) => t.target.id === selectedTarget.value)
      if (!exists) selectedTarget.value = 'all'
    }
  } catch (e) {
    error.value = e instanceof Error ? e.message : '加载概览失败'
  }
}

async function loadHistory(): Promise<void> {
  try {
    history.value = await apiGet<HistoryResponse>(`/api/history?range=${range.value}&target=${selectedTarget.value}`)
  } catch (e) {
    error.value = e instanceof Error ? e.message : '加载趋势失败'
  }
}

function scheduleRefresh(): void {
  if (refreshTimer) return
  refreshTimer = window.setTimeout(async () => {
    refreshTimer = null
    await loadOverview()
    await loadHistory()
  }, 800)
}

async function refreshAll(): Promise<void> {
  await Promise.all([loadOverview(), loadHistory()])
}

async function diagnose(target: TargetCard): Promise<void> {
  diagnosing.value = target.target.id
  try {
    const rep = await apiSend<DiagnosticReport>('/api/diagnostics/run', 'POST', {
      mode: 'target',
      targetId: target.target.id,
    })
    router.push(`/diagnostics/${rep.id}`)
  } catch (e) {
    error.value = e instanceof Error ? e.message : '诊断失败'
  } finally {
    diagnosing.value = ''
  }
}

watch(range, loadHistory)
watch(selectedTarget, loadHistory)

onMounted(async () => {
  await refreshAll()
  stopHandlers.push(onLive('probe', scheduleRefresh))
  stopHandlers.push(onLive('ping', scheduleRefresh))
  stopHandlers.push(onLive('clash', scheduleRefresh))
  stopHandlers.push(onLive('diagnostic', scheduleRefresh))
})

onBeforeUnmount(() => {
  stopHandlers.forEach((fn) => fn())
  if (refreshTimer) window.clearTimeout(refreshTimer)
})

const chartConfig = computed<{ series: ChartSeries[]; thresholds: ChartThreshold[] }>(() => {
  const h = history.value
  if (!h) return { series: [], thresholds: [] }
  const colors = ['#34d399', '#60a5fa', '#f472b6', '#fbbf24', '#a78bfa', '#22d3ee', '#fb7185', '#4ade80', '#f97316']
  if (selectedTarget.value !== 'all') {
    const s = h.series.find((x) => x.targetId === selectedTarget.value) ?? h.series[0]
    if (!s) return { series: [], thresholds: [] }
    const card = overview.value?.targets.find((t) => t.target.id === s.targetId)
    return {
      series: [
        {
          name: s.targetName,
          color: colors[0],
          data: s.points.map((p) => [p.ts, Math.round(p.avgTotalMs)] as [number, number]),
        },
      ],
      thresholds: card ? [{ name: '告警阈值', value: card.warnMs, color: '#f59e0b' }] : [],
    }
  }
  const build = (region: string): [number, number][] => {
    const map = new Map<number, { sum: number; n: number }>()
    for (const s of h.series) {
      if (s.region !== region) continue
      for (const p of s.points) {
        const cur = map.get(p.ts) ?? { sum: 0, n: 0 }
        cur.sum += p.avgTotalMs
        cur.n += 1
        map.set(p.ts, cur)
      }
    }
    return [...map.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([ts, v]) => [ts, Math.round(v.sum / v.n)] as [number, number])
  }
  const series: ChartSeries[] = []
  const dom = build('domestic')
  const ovs = build('overseas')
  if (dom.length) series.push({ name: '国内均值', color: '#34d399', data: dom })
  if (ovs.length) series.push({ name: '海外均值', color: '#60a5fa', data: ovs })
  return { series, thresholds: [] }
})

const networkBadge = computed(() => {
  const n = overview.value?.network
  if (!n) return { cls: 'badge-muted', text: '未知' }
  const ping = n.mainRouterPing
  const critical = n.warnings.some((w) => w.level === 'critical') || (ping && !ping.ok && ping.sent > 0)
  if (critical) return { cls: 'badge-bad', text: '异常' }
  if (n.warnings.some((w) => w.level === 'warning')) return { cls: 'badge-warn', text: '有隐患' }
  return { cls: 'badge-ok', text: '正常' }
})
</script>

<template>
  <div class="space-y-5">
    <div v-if="error" class="flex items-center justify-between rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-300">
      <span>{{ error }}</span>
      <button class="btn btn-ghost !py-0.5 !text-xs" @click="refreshAll">重试</button>
    </div>

    <!-- 顶部健康状态条 -->
    <section class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <div class="card p-4">
        <div class="flex items-center justify-between">
          <span class="card-title">本机网关 / DNS</span>
          <span class="badge" :class="networkBadge.cls">{{ networkBadge.text }}</span>
        </div>
        <div class="mt-2 space-y-1 text-xs muted">
          <div class="flex items-center justify-between gap-2">
            <span>主路由</span>
            <span class="truncate font-mono text-slate-700 dark:text-slate-200">
              {{ overview?.network.mainRouterIp || '未识别' }}
              <template v-if="overview?.network.mainRouterPing">
                · 丢包 {{ fmtPct(overview.network.mainRouterPing.lossPct) }} · {{ fmtMs(overview.network.mainRouterPing.avgMs) }}
              </template>
            </span>
          </div>
          <div class="flex items-center justify-between gap-2">
            <span>旁路由</span>
            <span class="truncate font-mono text-slate-700 dark:text-slate-200">
              <template v-if="overview?.network.bypassRouterIp">
                {{ overview.network.bypassRouterIp }}
                <template v-if="overview.network.bypassRouterPing">
                  · 丢包 {{ fmtPct(overview.network.bypassRouterPing.lossPct) }} · {{ fmtMs(overview.network.bypassRouterPing.avgMs) }}
                </template>
              </template>
              <template v-else>未配置</template>
            </span>
          </div>
          <div class="flex items-center justify-between gap-2">
            <span>DNS</span>
            <span class="truncate font-mono">{{ overview?.network.dns.slice(0, 2).join(', ') || '—' }}</span>
          </div>
        </div>
        <router-link to="/network" class="mt-2 inline-block text-xs text-emerald-600 hover:underline dark:text-emerald-400">查看网络环境 →</router-link>
      </div>

      <div class="card p-4">
        <div class="flex items-center justify-between">
          <span class="card-title">国内综合健康度</span>
          <span class="badge" :class="severityMeta(overview?.domestic.status ?? 'unknown').badge">
            {{ statusLabel(overview?.domestic.status ?? 'unknown') }}
          </span>
        </div>
        <div class="mt-2 flex items-end gap-2">
          <span class="text-2xl font-semibold tracking-tight">{{ fmtMs(overview?.domestic.avgTotalMs) }}</span>
          <span class="pb-1 text-xs muted">平均耗时</span>
        </div>
        <div class="mt-2 text-xs muted">
          正常 {{ overview?.domestic.healthy ?? 0 }} / {{ overview?.domestic.total ?? 0 }} · 异常 {{ overview?.domestic.failed ?? 0 }}
        </div>
        <div class="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
          <div
            class="h-full rounded-full bg-emerald-500 transition-all"
            :style="{ width: `${overview?.domestic.total ? (overview.domestic.healthy / overview.domestic.total) * 100 : 0}%` }"
          />
        </div>
      </div>

      <div class="card p-4">
        <div class="flex items-center justify-between">
          <span class="card-title">海外综合健康度</span>
          <span class="badge" :class="severityMeta(overview?.overseas.status ?? 'unknown').badge">
            {{ statusLabel(overview?.overseas.status ?? 'unknown') }}
          </span>
        </div>
        <div class="mt-2 flex items-end gap-2">
          <span class="text-2xl font-semibold tracking-tight">{{ fmtMs(overview?.overseas.avgTotalMs) }}</span>
          <span class="pb-1 text-xs muted">平均耗时</span>
        </div>
        <div class="mt-2 text-xs muted">
          正常 {{ overview?.overseas.healthy ?? 0 }} / {{ overview?.overseas.total ?? 0 }} · 异常 {{ overview?.overseas.failed ?? 0 }}
        </div>
        <div class="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
          <div
            class="h-full rounded-full bg-sky-500 transition-all"
            :style="{ width: `${overview?.overseas.total ? (overview.overseas.healthy / overview.overseas.total) * 100 : 0}%` }"
          />
        </div>
      </div>

      <div class="card p-4">
        <div class="flex items-center justify-between">
          <span class="card-title">OpenClash 状态</span>
          <span
            class="badge"
            :class="overview ? (overview.clash.ok ? 'badge-ok' : overview.clash.enabled ? 'badge-bad' : 'badge-muted') : 'badge-muted'"
          >
            {{ overview ? (overview.clash.ok ? overview.clash.mode || 'rule' : overview.clash.enabled ? '不可达' : '未启用') : '—' }}
          </span>
        </div>
        <div class="mt-2 flex items-end gap-2">
          <span class="text-2xl font-semibold tracking-tight">{{ overview?.clash.totalConnections ?? 0 }}</span>
          <span class="pb-1 text-xs muted">活跃连接</span>
        </div>
        <div class="mt-2 flex items-center gap-3 text-xs muted">
          <span>↑ {{ fmtSpeed(overview?.clash.uploadSpeed) }}</span>
          <span>↓ {{ fmtSpeed(overview?.clash.downloadSpeed) }}</span>
        </div>
        <router-link to="/proxy" class="mt-2 inline-block text-xs text-emerald-600 hover:underline dark:text-emerald-400">查看 OpenClash 透视 →</router-link>
      </div>
    </section>

    <!-- 拨测目标卡片网格 -->
    <section>
      <div class="mb-2 flex items-center justify-between">
        <h2 class="text-sm font-semibold">拨测目标</h2>
        <span class="text-xs muted">最新 1 次结果 + 最近 20 次状态色块</span>
      </div>
      <div class="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        <article v-for="card in overview?.targets ?? []" :key="card.target.id" class="card flex flex-col gap-3 p-4">
          <header class="flex items-start justify-between gap-2">
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <span class="h-2 w-2 shrink-0 rounded-full" :class="card.healthy ? 'bg-emerald-500' : 'bg-rose-500'" />
                <h3 class="truncate text-sm font-semibold">{{ card.target.name }}</h3>
                <span class="badge" :class="card.target.region === 'overseas' ? 'badge-info' : 'badge-muted'">
                  {{ card.target.region === 'overseas' ? '海外' : '国内' }}
                </span>
              </div>
              <p class="mt-0.5 truncate text-[11px] muted">{{ card.target.url }}</p>
            </div>
            <button class="btn btn-ghost !px-2 !py-1 !text-xs" :disabled="diagnosing === card.target.id" @click="diagnose(card)">
              {{ diagnosing === card.target.id ? '诊断中…' : '诊断' }}
            </button>
          </header>

          <div class="flex items-end justify-between gap-2">
            <div class="flex items-end gap-2">
              <span class="text-2xl font-semibold tracking-tight" :class="card.healthy ? '' : 'text-rose-600 dark:text-rose-400'">
                {{ card.latest ? fmtMs(card.latest.totalMs) : '—' }}
              </span>
              <span v-if="card.latest" class="pb-1 text-[11px] muted">阈值 {{ card.warnMs }}ms</span>
            </div>
            <span v-if="card.latest" class="badge" :class="card.latest.success ? 'badge-ok' : 'badge-bad'">
              {{ card.latest.success ? `HTTP ${card.latest.httpStatus}` : errorTypeLabel(card.latest.errorType) }}
            </span>
          </div>

          <MiniSegments :result="card.latest" />

          <div class="flex items-center justify-between gap-2 text-[11px] muted">
            <span class="flex min-w-0 items-center gap-1.5">
              <span class="truncate font-mono">{{ card.latest?.remoteIp || '—' }}</span>
              <span v-if="card.latest?.isFakeIp" class="badge badge-warn">Fake-IP</span>
            </span>
            <span>{{ card.latest ? timeAgo(card.latest.ts) : '等待首次拨测' }}</span>
          </div>

          <div class="flex items-center justify-between gap-2">
            <StatusSquares :recent="card.recent" :warn-ms="card.warnMs" />
            <span class="text-[11px] muted">24h 可用率 {{ fmtPct(card.availability, 1) }}</span>
          </div>
        </article>
        <div v-if="!overview?.targets.length" class="card p-6 text-sm muted">
          暂无拨测目标，请前往
          <router-link to="/settings" class="text-emerald-600 hover:underline dark:text-emerald-400">系统设置</router-link>
          添加。
        </div>
      </div>
    </section>

    <!-- 延迟趋势图 -->
    <section class="card p-4">
      <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 class="text-sm font-semibold">延迟趋势</h2>
          <p class="text-[11px] muted">按聚合桶平均值绘制；单站点视图显示告警阈值参考线</p>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <select v-model="selectedTarget" class="input !w-auto !py-1 !text-xs">
            <option value="all">国内外均值</option>
            <option v-for="t in overview?.targets ?? []" :key="t.target.id" :value="t.target.id">{{ t.target.name }}</option>
          </select>
          <div class="flex overflow-hidden rounded-lg border border-slate-200 dark:border-slate-700">
            <button
              v-for="r in (['1h', '6h', '24h', '7d'] as const)"
              :key="r"
              class="px-2.5 py-1 text-xs font-medium transition-colors"
              :class="range === r ? 'bg-emerald-500 text-white dark:text-slate-950' : 'bg-transparent text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'"
              @click="range = r"
            >
              {{ r }}
            </button>
          </div>
        </div>
      </div>
      <HistoryChart :series="chartConfig.series" :thresholds="chartConfig.thresholds" :height="300" />
      <div class="mt-2 text-[11px] muted">更新时间 {{ fmtTime(overview?.generatedAt) }} · 每 {{ history?.bucketSec ?? 60 }}s 聚合</div>
    </section>
  </div>
</template>
