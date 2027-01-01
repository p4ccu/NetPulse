<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import * as echarts from 'echarts'
import { theme } from '../composables/useTheme'

export interface ChartSeries {
  name: string
  data: [number, number][]
  color: string
}

export interface ChartThreshold {
  name: string
  value: number
  color: string
}

const props = defineProps<{ series: ChartSeries[]; thresholds?: ChartThreshold[]; height?: number }>()

const el = ref<HTMLDivElement | null>(null)
let chart: echarts.ECharts | null = null
let observer: ResizeObserver | null = null

function render(): void {
  if (!chart) return
  const dark = theme.value === 'dark'
  const axisColor = dark ? '#64748b' : '#94a3b8'
  const textColor = dark ? '#cbd5e1' : '#475569'
  const splitColor = dark ? 'rgba(148,163,184,0.12)' : 'rgba(100,116,139,0.16)'

  chart.setOption(
    {
      backgroundColor: 'transparent',
      animationDuration: 400,
      grid: { left: 48, right: 18, top: 32, bottom: 40 },
      tooltip: {
        trigger: 'axis',
        backgroundColor: dark ? '#0f172a' : '#ffffff',
        borderColor: dark ? '#334155' : '#e2e8f0',
        textStyle: { color: textColor, fontSize: 12 },
        valueFormatter: (v: number) => `${Math.round(Number(v))}ms`,
      },
      legend: {
        top: 0,
        right: 0,
        textStyle: { color: textColor, fontSize: 11 },
        itemWidth: 12,
        itemHeight: 8,
      },
      xAxis: {
        type: 'time',
        axisLine: { lineStyle: { color: splitColor } },
        axisLabel: { color: axisColor, fontSize: 10, hideOverlap: true },
        splitLine: { show: false },
      },
      yAxis: {
        type: 'value',
        name: 'ms',
        nameTextStyle: { color: axisColor, fontSize: 10 },
        axisLabel: { color: axisColor, fontSize: 10 },
        splitLine: { lineStyle: { color: splitColor } },
      },
      series: [
        ...props.series.map((s) => ({
          name: s.name,
          type: 'line',
          smooth: true,
          showSymbol: false,
          connectNulls: false,
          lineStyle: { width: 2, color: s.color },
          itemStyle: { color: s.color },
          areaStyle: { color: s.color, opacity: 0.08 },
          data: s.data,
        })),
        ...(props.thresholds ?? []).map((t) => ({
          name: t.name,
          type: 'line',
          silent: true,
          showSymbol: false,
          lineStyle: { width: 1, type: 'dashed', color: t.color },
          itemStyle: { color: t.color },
          data: [] as [number, number][],
          markLine: {
            silent: true,
            symbol: 'none',
            lineStyle: { color: t.color, type: 'dashed', width: 1 },
            label: { formatter: `${t.name} ${t.value}ms`, color: t.color, fontSize: 10, position: 'insideEndTop' },
            data: [{ yAxis: t.value }],
          },
        })),
      ],
    },
    true,
  )
}

onMounted(() => {
  if (!el.value) return
  chart = echarts.init(el.value)
  render()
  observer = new ResizeObserver(() => chart?.resize())
  observer.observe(el.value)
})

onBeforeUnmount(() => {
  observer?.disconnect()
  chart?.dispose()
  chart = null
})

watch(() => props.series, render, { deep: true })
watch(() => props.thresholds, render, { deep: true })
watch(theme, render)
</script>

<template>
  <div ref="el" :style="{ height: `${height ?? 280}px` }" class="w-full" />
</template>
