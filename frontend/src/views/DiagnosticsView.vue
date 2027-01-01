<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { apiGet, apiSend, type DiagnosticReport, type Overview } from '../api'
import { onLive } from '../composables/useLive'
import { faultModelLabel, fmtDateTime, severityMeta, timeAgo } from '../utils/format'

const router = useRouter()
const reports = ref<DiagnosticReport[]>([])
const targets = ref<Overview['targets']>([])
const selectedTargetId = ref('')
// 指定域名诊断默认预选国内首选目标 Bilibili
const domainInput = ref('www.bilibili.com')
const busy = ref('')
const error = ref('')
const running = ref(false)

const stopHandlers: Array<() => void> = []

async function loadReports(): Promise<void> {
  try {
    const data = await apiGet<{ reports: DiagnosticReport[] }>('/api/diagnostics?limit=60')
    reports.value = data.reports ?? []
  } catch (e) {
    error.value = e instanceof Error ? e.message : '加载诊断报告失败'
  }
}

async function loadTargets(): Promise<void> {
  try {
    const ov = await apiGet<Overview>('/api/overview')
    targets.value = ov.targets ?? []
    if (!selectedTargetId.value && targets.value.length) {
      // 默认预选国内首选 Bilibili（若已被删除则回退到列表第一个）
      const prefer = targets.value.find((t) => t.target.id === 'bilibili') ?? targets.value[0]
      selectedTargetId.value = prefer.target.id
    }
  } catch {
    /* 忽略 */
  }
}

async function runDiagnostic(payload: { mode: string; targetId?: string; domain?: string }, key: string): Promise<void> {
  if (running.value) return
  running.value = true
  busy.value = key
  error.value = ''
  try {
    const rep = await apiSend<DiagnosticReport>('/api/diagnostics/run', 'POST', payload)
    await loadReports()
    router.push(`/diagnostics/${rep.id}`)
  } catch (e) {
    error.value = e instanceof Error ? e.message : '诊断执行失败'
  } finally {
    running.value = false
    busy.value = ''
  }
}

function runFull(): void {
  void runDiagnostic({ mode: 'full' }, 'full')
}

function runTarget(): void {
  if (!selectedTargetId.value) {
    error.value = '请先选择拨测目标'
    return
  }
  void runDiagnostic({ mode: 'target', targetId: selectedTargetId.value }, 'target')
}

function runDomain(): void {
  const domain = domainInput.value.trim()
  if (!domain) {
    error.value = '请输入要诊断的域名'
    return
  }
  void runDiagnostic({ mode: 'domain', domain }, 'domain')
}

onMounted(async () => {
  await Promise.all([loadReports(), loadTargets()])
  stopHandlers.push(onLive('diagnostic', loadReports))
})

onBeforeUnmount(() => {
  stopHandlers.forEach((fn) => fn())
})
</script>

<template>
  <div class="space-y-5">
    <!-- 触发区 -->
    <section class="card p-4">
      <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 class="text-sm font-semibold">触发诊断</h2>
          <p class="text-[11px] muted">按 DNS → 局域网 → OpenClash → tcpdump → SSH 五阶段采集证据，自动输出根因与修复建议</p>
        </div>
        <span v-if="running" class="badge badge-info">诊断执行中，约需 10~20 秒…</span>
      </div>
      <div class="grid gap-3 lg:grid-cols-3">
        <div class="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <h3 class="text-xs font-semibold">立即全面体检</h3>
          <p class="mt-1 text-[11px] muted">自动挑选当前最差目标，执行完整五阶段诊断</p>
          <button class="btn btn-primary mt-3 w-full" :disabled="running" @click="runFull">
            {{ busy === 'full' ? '体检中…' : '一键全面体检' }}
          </button>
        </div>
        <div class="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <h3 class="text-xs font-semibold">指定拨测目标诊断</h3>
          <select v-model="selectedTargetId" class="input mt-2 !py-1 !text-xs">
            <option v-for="t in targets" :key="t.target.id" :value="t.target.id">
              {{ t.target.name }}（{{ t.target.region === 'overseas' ? '海外' : '国内' }}）
            </option>
          </select>
          <button class="btn btn-ghost mt-2 w-full" :disabled="running" @click="runTarget">
            {{ busy === 'target' ? '诊断中…' : '诊断该目标' }}
          </button>
        </div>
        <div class="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <h3 class="text-xs font-semibold">指定域名诊断</h3>
          <input v-model="domainInput" class="input mt-2 !py-1 !text-xs" placeholder="例如 www.bilibili.com / www.google.com" @keyup.enter="runDomain" />
          <button class="btn btn-ghost mt-2 w-full" :disabled="running" @click="runDomain">
            {{ busy === 'domain' ? '诊断中…' : '诊断该域名' }}
          </button>
        </div>
      </div>
      <p v-if="error" class="mt-3 text-xs text-rose-600 dark:text-rose-400">{{ error }}</p>
    </section>

    <!-- 报告时间线 -->
    <section class="card p-4">
      <div class="mb-3 flex items-center justify-between">
        <h2 class="text-sm font-semibold">诊断报告时间线</h2>
        <span class="text-xs muted">共 {{ reports.length }} 份（默认保留最近 100 份）</span>
      </div>
      <div class="space-y-2">
        <button
          v-for="r in reports"
          :key="r.id"
          class="flex w-full items-start gap-3 rounded-lg border border-slate-200 p-3 text-left transition-colors hover:border-emerald-400 hover:bg-slate-50 dark:border-slate-800 dark:hover:border-emerald-600 dark:hover:bg-slate-800/40"
          @click="router.push(`/diagnostics/${r.id}`)"
        >
          <span
            class="mt-1 h-2.5 w-2.5 shrink-0 rounded-full"
            :class="r.conclusion.severity === 'critical' ? 'bg-rose-500' : r.conclusion.severity === 'warning' ? 'bg-amber-400' : 'bg-sky-400'"
          />
          <div class="min-w-0 flex-1">
            <div class="flex flex-wrap items-center gap-2">
              <span class="truncate text-sm font-medium">{{ r.conclusion.title }}</span>
              <span class="badge" :class="severityMeta(r.conclusion.severity).badge">{{ severityMeta(r.conclusion.severity).label }}</span>
              <span class="badge badge-muted">{{ faultModelLabel(r.conclusion.faultModel) }}</span>
              <span class="badge" :class="r.trigger === 'auto' ? 'badge-warn' : 'badge-info'">{{ r.trigger === 'auto' ? '自动触发' : '手动' }}</span>
              <span v-if="r.llmAnalysis" class="badge badge-info">AI</span>
            </div>
            <div class="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] muted">
              <span>{{ r.targetName || r.domain || '—' }}</span>
              <span>置信度 {{ Math.round((r.conclusion.confidence ?? 0) * 100) }}%</span>
              <span>耗时 {{ (r.durationMs / 1000).toFixed(1) }}s</span>
              <span>{{ fmtDateTime(r.ts) }}（{{ timeAgo(r.ts) }}）</span>
            </div>
          </div>
          <span class="mt-1 text-xs text-slate-400">→</span>
        </button>
        <div v-if="!reports.length" class="rounded-lg border border-dashed border-slate-300 px-4 py-8 text-center text-sm muted dark:border-slate-700">
          暂无诊断报告。点击上方「一键全面体检」，或等待自动触发（拨测超时 / 超阈值且冷却期结束后自动诊断）。
        </div>
      </div>
    </section>
  </div>
</template>
