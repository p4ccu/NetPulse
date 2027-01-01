<script setup lang="ts">
import { computed } from 'vue'
import type { ProbeResult } from '../api'

const props = defineProps<{ result?: ProbeResult | null }>()

interface Segment {
  key: string
  value: number
  cls: string
  title: string
}

const segments = computed<Segment[]>(() => {
  const r = props.result
  if (!r) return []
  const total = Math.max(r.totalMs, r.dnsMs + r.tcpMs + r.tlsMs + r.ttfbMs, 1)
  const list: Segment[] = [
    { key: 'dns', value: r.dnsMs, cls: 'bg-sky-500', title: `DNS ${r.dnsMs.toFixed(1)}ms` },
    { key: 'tcp', value: r.tcpMs, cls: 'bg-violet-500', title: `TCP ${r.tcpMs.toFixed(1)}ms` },
    { key: 'tls', value: r.tlsMs, cls: 'bg-amber-500', title: `TLS ${r.tlsMs.toFixed(1)}ms` },
    { key: 'ttfb', value: r.ttfbMs, cls: 'bg-emerald-500', title: `TTFB ${r.ttfbMs.toFixed(1)}ms` },
  ]
  const used = list.reduce((s, x) => s + x.value, 0)
  const rest = Math.max(total - used, 0)
  if (rest > 0.5) {
    list.push({ key: 'other', value: rest, cls: 'bg-slate-400/70 dark:bg-slate-600', title: `传输/其他 ${rest.toFixed(1)}ms` })
  }
  return list.filter((x) => x.value > 0 || x.key !== 'other')
})
</script>

<template>
  <div class="flex h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
    <div
      v-for="s in segments"
      :key="s.key"
      class="h-full transition-all"
      :class="s.cls"
      :style="{ width: `${Math.max((s.value / Math.max(result?.totalMs || 1, 1)) * 100, 0.5)}%` }"
      :title="s.title"
    />
  </div>
  <div class="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 text-[10px] text-slate-500 dark:text-slate-400">
    <span><i class="mr-1 inline-block h-1.5 w-1.5 rounded-sm bg-sky-500" />DNS {{ Math.round(result?.dnsMs ?? 0) }}ms</span>
    <span><i class="mr-1 inline-block h-1.5 w-1.5 rounded-sm bg-violet-500" />TCP {{ Math.round(result?.tcpMs ?? 0) }}ms</span>
    <span><i class="mr-1 inline-block h-1.5 w-1.5 rounded-sm bg-amber-500" />TLS {{ Math.round(result?.tlsMs ?? 0) }}ms</span>
    <span><i class="mr-1 inline-block h-1.5 w-1.5 rounded-sm bg-emerald-500" />TTFB {{ Math.round(result?.ttfbMs ?? 0) }}ms</span>
  </div>
</template>
