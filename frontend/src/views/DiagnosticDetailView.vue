<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { apiGet, apiSend, type DiagnosticReport, type StageResult } from '../api'
import { faultModelLabel, fmtDateTime, severityMeta, statusBadge, statusLabel } from '../utils/format'
import StageDetail from '../components/StageDetail.vue'

const route = useRoute()
const report = ref<DiagnosticReport | null>(null)
const loading = ref(true)
const error = ref('')
const aiBusy = ref(false)
const aiError = ref('')
const openStages = ref<Record<number, boolean>>({ 1: false, 2: false, 3: false, 4: false, 5: false })

function toggle(i: number): void {
  openStages.value[i] = !openStages.value[i]
}

async function load(): Promise<void> {
  loading.value = true
  error.value = ''
  try {
    report.value = await apiGet<DiagnosticReport>(`/api/diagnostics/${route.params.id}`)
  } catch (e) {
    error.value = e instanceof Error ? e.message : '加载报告失败'
    report.value = null
  } finally {
    loading.value = false
  }
}

async function runAI(): Promise<void> {
  if (!report.value || aiBusy.value) return
  aiBusy.value = true
  aiError.value = ''
  try {
    report.value = await apiSend<DiagnosticReport>(`/api/diagnostics/${report.value.id}/ai`, 'POST')
  } catch (e) {
    aiError.value = e instanceof Error ? e.message : 'AI 分析失败'
  } finally {
    aiBusy.value = false
  }
}

const stages = computed<StageResult[]>(() => report.value?.stages ?? [])
const confidencePct = computed(() => Math.round((report.value?.conclusion.confidence ?? 0) * 100))
const modeLabel = computed(() => {
  const m = report.value?.mode
  if (m === 'full') return '全面体检'
  if (m === 'domain') return '域名诊断'
  return '指定目标'
})

onMounted(load)
watch(() => route.params.id, load)
</script>

<template>
  <div class="space-y-5">
    <div v-if="loading" class="card p-6 text-sm muted">正在加载诊断报告…</div>
    <div v-else-if="error" class="card p-6 text-sm text-rose-600 dark:text-rose-400">
      {{ error }}
      <router-link to="/diagnostics" class="ml-2 underline">返回诊断中心</router-link>
    </div>

    <template v-else-if="report">
      <!-- 头部信息 -->
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="min-w-0">
          <router-link to="/diagnostics" class="text-xs text-emerald-600 hover:underline dark:text-emerald-400">← 返回诊断中心</router-link>
          <h2 class="mt-1 text-base font-semibold tracking-tight">
            {{ report.targetName || report.domain || '诊断报告' }}
            <span class="ml-1 text-xs font-normal text-slate-500">#{{ report.id }}</span>
          </h2>
          <p class="mt-0.5 truncate text-xs muted">
            {{ report.targetUrl }}
            <template v-if="report.targetIp"> · IP {{ report.targetIp }}</template>
            · {{ fmtDateTime(report.ts) }} · {{ modeLabel }} · 耗时 {{ (report.durationMs / 1000).toFixed(1) }}s
          </p>
        </div>
        <div class="flex items-center gap-2">
          <span class="badge" :class="report.trigger === 'auto' ? 'badge-warn' : 'badge-info'">
            {{ report.trigger === 'auto' ? '自动触发' : '手动触发' }}
          </span>
          <button class="btn btn-ghost" :disabled="aiBusy" @click="runAI">
            {{ aiBusy ? 'AI 分析中…' : report.llmAnalysis ? '重新 AI 深度分析' : '✨ AI 深度分析' }}
          </button>
        </div>
      </div>

      <!-- 最终诊断结论卡片 -->
      <section class="card border-l-4 p-5" :class="severityMeta(report.conclusion.severity).ring">
        <div class="flex flex-wrap items-start justify-between gap-3">
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <span class="badge" :class="severityMeta(report.conclusion.severity).badge">
                {{ severityMeta(report.conclusion.severity).label }}
              </span>
              <span class="badge badge-muted">{{ faultModelLabel(report.conclusion.faultModel) }}</span>
              <span class="font-mono text-[11px] text-slate-500">{{ report.conclusion.faultModel }}</span>
            </div>
            <h3 class="mt-2 text-lg font-semibold tracking-tight">{{ report.conclusion.title }}</h3>
            <p class="mt-1 text-sm text-slate-700 dark:text-slate-300">{{ report.conclusion.rootCause }}</p>
          </div>
          <div class="w-full max-w-[180px] shrink-0">
            <div class="flex items-center justify-between text-[11px] muted">
              <span>置信度</span>
              <span class="font-mono">{{ confidencePct }}%</span>
            </div>
            <div class="mt-1 h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
              <div
                class="h-full rounded-full transition-all"
                :class="report.conclusion.severity === 'critical' ? 'bg-rose-500' : report.conclusion.severity === 'warning' ? 'bg-amber-400' : 'bg-emerald-500'"
                :style="{ width: `${confidencePct}%` }"
              />
            </div>
          </div>
        </div>

        <div class="mt-4 grid gap-4 lg:grid-cols-2">
          <div>
            <h4 class="text-xs font-semibold uppercase tracking-wide text-slate-500">核心证据链</h4>
            <ul class="mt-2 list-none space-y-1.5 pl-0 text-xs">
              <li v-for="(e, i) in report.conclusion.evidence" :key="i" class="flex gap-2">
                <span class="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-slate-400" />
                <span class="text-slate-700 dark:text-slate-300">{{ e }}</span>
              </li>
            </ul>
          </div>
          <div>
            <h4 class="text-xs font-semibold uppercase tracking-wide text-slate-500">修复建议</h4>
            <!-- 使用 ul + list-none 关闭浏览器默认编号，仅保留自定义序号徽章，避免出现「1. 1」双重序号 -->
            <ul class="mt-2 list-none space-y-1.5 pl-0 text-xs">
              <li v-for="(r, i) in report.conclusion.recommendations" :key="i" class="flex gap-2">
                <span class="flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-emerald-500/15 text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
                  {{ i + 1 }}
                </span>
                <span class="text-slate-700 dark:text-slate-300">{{ r }}</span>
              </li>
            </ul>
          </div>
        </div>
        <p class="mt-3 border-t border-slate-200 pt-3 text-[11px] muted dark:border-slate-800">{{ report.conclusion.summary }}</p>
      </section>

      <!-- AI 深度分析 -->
      <section v-if="report.llmAnalysis || aiError" class="card p-4">
        <div class="mb-2 flex items-center justify-between">
          <h3 class="text-sm font-semibold">✨ AI 深度解读</h3>
          <span class="text-[11px] muted">由设置页配置的 OpenAI 兼容模型生成</span>
        </div>
        <p v-if="aiError" class="text-xs text-rose-600 dark:text-rose-400">{{ aiError }}</p>
        <pre v-else class="whitespace-pre-wrap break-words font-sans text-xs leading-relaxed text-slate-700 dark:text-slate-300">{{ report.llmAnalysis }}</pre>
      </section>

      <!-- 阶段流水线 -->
      <section class="card p-4">
        <div class="mb-3 flex items-center justify-between">
          <h3 class="text-sm font-semibold">诊断流水线（5 个阶段）</h3>
          <span class="text-[11px] muted">点击「展开证据」查看 DNS 对比 / OpenClash 快照 / 抓包时序等原始数据</span>
        </div>
        <ol class="space-y-3">
          <li v-for="st in stages" :key="st.index" class="relative border-l-2 border-slate-200 pl-4 dark:border-slate-800">
            <span
              class="absolute -left-[9px] top-1 flex h-4 w-4 items-center justify-center rounded-full text-[10px] font-semibold"
              :class="st.status === 'ok' ? 'bg-emerald-500 text-white' : st.status === 'failed' ? 'bg-rose-500 text-white' : st.status === 'warning' ? 'bg-amber-400 text-slate-900' : 'bg-slate-400 text-white'"
            >
              {{ st.index }}
            </span>
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-2">
                <span class="text-sm font-medium">{{ st.name }}</span>
                <span class="badge" :class="statusBadge(st.status)">{{ statusLabel(st.status) }}</span>
                <span class="text-[11px] muted">{{ st.durationMs }}ms</span>
              </div>
              <button class="btn btn-ghost !px-2 !py-0.5 !text-xs" @click="toggle(st.index)">
                {{ openStages[st.index] ? '收起证据' : '展开证据' }}
              </button>
            </div>
            <p class="mt-1 text-xs text-slate-600 dark:text-slate-400">{{ st.summary }}</p>
            <p v-if="st.error" class="mt-1 text-xs text-rose-600 dark:text-rose-400">{{ st.error }}</p>
            <StageDetail v-if="openStages[st.index]" :stage="st" />
          </li>
          <li v-if="!stages.length" class="text-xs muted">本报告未包含阶段明细（可能为历史数据）。</li>
        </ol>
      </section>
    </template>
  </div>
</template>
