<script setup lang="ts">
import { computed } from 'vue'
import type { ProbeResult } from '../api'

const props = defineProps<{ recent: ProbeResult[]; warnMs: number }>()

const squares = computed(() => {
  const list = props.recent.slice(-20)
  const padded: Array<{ cls: string; title: string }> = []
  for (let i = 0; i < 20 - list.length; i++) {
    padded.push({ cls: 'bg-slate-200 dark:bg-slate-800', title: '暂无数据' })
  }
  for (const r of list) {
    let cls = 'bg-emerald-500'
    let title = `成功 ${Math.round(r.totalMs)}ms`
    if (!r.success) {
      cls = 'bg-rose-500'
      title = `失败 ${r.errorType || ''}`
    } else if (r.totalMs > props.warnMs) {
      cls = 'bg-amber-400'
      title = `偏慢 ${Math.round(r.totalMs)}ms（阈值 ${props.warnMs}ms）`
    }
    padded.push({ cls, title })
  }
  return padded
})
</script>

<template>
  <div class="flex items-center gap-[3px]">
    <span v-for="(s, i) in squares" :key="i" class="h-3.5 w-2 rounded-sm transition-colors" :class="s.cls" :title="s.title" />
  </div>
</template>
