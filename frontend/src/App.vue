<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted } from 'vue'
import { useRoute } from 'vue-router'
import { liveState, startLive } from './composables/useLive'
import { theme, toggleTheme } from './composables/useTheme'

const route = useRoute()

const navItems = [
  { to: '/', label: '总览仪表盘', icon: 'M3 13h4l2-7 4 12 3-8 2 3h3' },
  { to: '/proxy', label: 'OpenClash 透视', icon: 'M4 6h16M4 12h10M4 18h6' },
  { to: '/diagnostics', label: '自动诊断中心', icon: 'M12 3v4m0 10v4M3 12h4m10 0h4M6 6l2.5 2.5M15.5 15.5L18 18M18 6l-2.5 2.5M8.5 15.5L6 18' },
  { to: '/network', label: '网络环境', icon: 'M12 3a9 9 0 100 18 9 9 0 000-18zm0 0c3 3 3 15 0 18M3 12h18' },
  { to: '/settings', label: '系统设置', icon: 'M12 15a3 3 0 100-6 3 3 0 000 6zm7.4-3a7.4 7.4 0 00-.1-1.2l2-1.6-2-3.4-2.4 1a7.6 7.6 0 00-2-1.2L14.5 3h-4l-.4 2.6a7.6 7.6 0 00-2 1.2l-2.4-1-2 3.4 2 1.6a7.4 7.4 0 000 2.4l-2 1.6 2 3.4 2.4-1a7.6 7.6 0 002 1.2l.4 2.6h4l.4-2.6a7.6 7.6 0 002-1.2l2.4 1 2-3.4-2-1.6c.1-.4.1-.8.1-1.2z' },
]

const pageTitle = computed(() => (route.meta.title as string | undefined) ?? '总览仪表盘')
const isActive = (to: string): boolean => {
  if (to === '/') return route.path === '/'
  return route.path === to || route.path.startsWith(`${to}/`)
}

let stopHandlers: Array<() => void> = []

onMounted(() => {
  startLive()
})

onBeforeUnmount(() => {
  stopHandlers.forEach((fn) => fn())
  stopHandlers = []
})
</script>

<template>
  <div class="min-h-screen md:flex">
    <aside
      class="flex shrink-0 flex-col gap-1 border-b border-slate-200 bg-white px-3 py-3 dark:border-slate-800 dark:bg-slate-900/80 md:min-h-screen md:w-60 md:border-b-0 md:border-r md:px-4 md:py-5"
    >
      <router-link to="/" class="mb-3 flex items-center gap-2 px-1 md:mb-6">
        <span class="flex h-9 w-9 items-center justify-center rounded-xl bg-slate-900 dark:bg-emerald-500/15">
          <svg viewBox="0 0 24 24" class="h-5 w-5" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M2 13h4l2.2-6 4 12 2.6-7 1.7 1H22" class="text-emerald-500" />
          </svg>
        </span>
        <span class="leading-tight">
          <span class="block text-base font-semibold tracking-tight">NetPulse</span>
          <span class="block text-[11px] text-slate-500 dark:text-slate-400">家庭网络监控与诊断</span>
        </span>
      </router-link>

      <nav class="flex gap-1 overflow-x-auto md:flex-col md:overflow-visible">
        <router-link
          v-for="item in navItems"
          :key="item.to"
          :to="item.to"
          class="flex shrink-0 items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium transition-colors"
          :class="
            isActive(item.to)
              ? 'bg-emerald-500/10 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300'
              : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70'
          "
        >
          <svg viewBox="0 0 24 24" class="h-4 w-4 shrink-0" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path :d="item.icon" />
          </svg>
          <span class="whitespace-nowrap">{{ item.label }}</span>
        </router-link>
      </nav>

      <div class="mt-auto hidden pt-4 md:block">
        <div class="flex items-center justify-between rounded-lg border border-slate-200 px-3 py-2 text-[11px] dark:border-slate-800">
          <span class="flex items-center gap-1.5">
            <span class="h-2 w-2 rounded-full" :class="liveState.connected ? 'bg-emerald-500' : 'bg-slate-400'" />
            <span class="muted">{{ liveState.connected ? '实时连接正常' : '实时连接已断开' }}</span>
          </span>
          <button class="text-slate-500 transition hover:text-slate-900 dark:hover:text-slate-100" title="切换主题" @click="toggleTheme">
            {{ theme === 'dark' ? '🌙' : '☀️' }}
          </button>
        </div>
      </div>
    </aside>

    <div class="flex min-w-0 flex-1 flex-col">
      <header
        class="sticky top-0 z-10 flex items-center justify-between gap-3 border-b border-slate-200 bg-slate-100/80 px-4 py-3 backdrop-blur dark:border-slate-800 dark:bg-slate-950/75 md:px-6"
      >
        <div class="min-w-0">
          <h1 class="truncate text-lg font-semibold tracking-tight">{{ pageTitle }}</h1>
        </div>
        <div class="flex items-center gap-2 text-xs">
          <span class="badge" :class="liveState.connected ? 'badge-ok' : 'badge-muted'">
            <span class="h-1.5 w-1.5 rounded-full" :class="liveState.connected ? 'bg-emerald-500' : 'bg-slate-400'" />
            {{ liveState.connected ? '实时' : '离线' }}
          </span>
          <span class="badge badge-muted font-mono">v{{ liveState.version || 'dev' }}</span>
          <button class="btn btn-ghost !px-2 !py-1 md:hidden" title="切换主题" @click="toggleTheme">
            {{ theme === 'dark' ? '🌙' : '☀️' }}
          </button>
        </div>
      </header>

      <main class="flex-1 px-4 py-4 md:px-6 md:py-5">
        <router-view />
      </main>
    </div>
  </div>
</template>
