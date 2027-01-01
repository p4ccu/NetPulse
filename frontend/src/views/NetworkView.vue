<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { apiGet, apiSend, type GatewayPing, type NetworkInfo } from '../api'
import { onLive } from '../composables/useLive'
import { fmtDateTime, fmtPct, timeAgo } from '../utils/format'

interface PingResult {
  target: string
  sent: number
  received: number
  lossPct: number
  minMs: number
  avgMs: number
  maxMs: number
  jitterMs: number
  ok: boolean
  error?: string
}

const info = ref<NetworkInfo | null>(null)
const pings = ref<GatewayPing[]>([])
const pingIP = ref('')
const pingBusy = ref(false)
const pingResult = ref<PingResult | null>(null)
const pingError = ref('')
const error = ref('')

const stopHandlers: Array<() => void> = []

async function load(): Promise<void> {
  try {
    const data = await apiGet<{ info: NetworkInfo; pings: GatewayPing[] }>('/api/network')
    info.value = data.info
    pings.value = data.pings ?? []
    error.value = ''
  } catch (e) {
    error.value = e instanceof Error ? e.message : '加载网络环境失败'
  }
}

async function manualPing(): Promise<void> {
  const ip = pingIP.value.trim()
  if (!ip) {
    pingError.value = '请输入 IP 地址'
    return
  }
  pingBusy.value = true
  pingError.value = ''
  pingResult.value = null
  try {
    pingResult.value = await apiSend<PingResult>('/api/network/ping', 'POST', { ip })
  } catch (e) {
    pingError.value = e instanceof Error ? e.message : 'Ping 失败'
  } finally {
    pingBusy.value = false
  }
}

function levelClass(level: string): string {
  if (level === 'critical') return 'border-rose-300 bg-rose-50 text-rose-700 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-300'
  if (level === 'warning') return 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-900 dark:bg-amber-950/30 dark:text-amber-200'
  return 'border-sky-300 bg-sky-50 text-sky-700 dark:border-sky-900 dark:bg-sky-950/40 dark:text-sky-300'
}

onMounted(async () => {
  await load()
  stopHandlers.push(onLive('ping', load))
  stopHandlers.push(onLive('settings', load))
})

onBeforeUnmount(() => stopHandlers.forEach((fn) => fn()))
</script>

<template>
  <div class="space-y-5">
    <div v-if="error" class="rounded-lg border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-300">
      {{ error }}
    </div>

    <!-- 自动隐患检测 -->
    <section v-if="(info?.warnings ?? []).length" class="space-y-2">
      <h2 class="text-sm font-semibold">自动隐患检测</h2>
      <div v-for="w in info?.warnings ?? []" :key="w.code" class="rounded-lg border px-4 py-3 text-sm" :class="levelClass(w.level)">
        <div class="flex flex-wrap items-center gap-2 font-medium">
          <span>{{ w.level === 'critical' ? '⛔' : w.level === 'warning' ? '⚠️' : 'ℹ️' }}</span>
          <span>{{ w.title }}</span>
          <span class="badge badge-muted font-mono">{{ w.code }}</span>
        </div>
        <p class="mt-1 text-xs opacity-90">{{ w.detail }}</p>
      </div>
    </section>
    <section v-else-if="info" class="rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-700 dark:border-emerald-900 dark:bg-emerald-950/30 dark:text-emerald-300">
      ✅ 未检测到 IPv6 ULA / DNS 抢占 / 代理环境变量等隐患
    </section>

    <!-- 网关 / DNS / 代理 -->
    <section class="grid gap-4 lg:grid-cols-3">
      <div class="card p-4">
        <h3 class="card-title">宿主机与路由</h3>
        <div class="mt-2 space-y-1.5 text-xs">
          <div class="flex justify-between gap-2"><span class="muted">主机名</span><span class="font-mono">{{ info?.hostname || '—' }}</span></div>
          <div class="flex justify-between gap-2"><span class="muted">IPv4 默认网关</span><span class="font-mono">{{ info?.defaultGatewayV4 || '—' }}</span></div>
          <div class="flex justify-between gap-2"><span class="muted">IPv6 默认网关</span><span class="font-mono">{{ info?.defaultGatewayV6 || '—' }}</span></div>
          <div class="flex justify-between gap-2"><span class="muted">主路由</span><span class="font-mono">{{ info?.mainRouterIp || '未配置（自动识别网关）' }}</span></div>
          <div class="flex justify-between gap-2"><span class="muted">旁路由</span><span class="font-mono">{{ info?.bypassRouterIp || '未配置' }}</span></div>
          <div class="flex justify-between gap-2"><span class="muted">旁路由 DNS</span><span class="font-mono">{{ info?.bypassDns || '未配置' }}</span></div>
          <div class="flex justify-between gap-2"><span class="muted">采集时间</span><span>{{ fmtDateTime(info?.collectedAt) }}</span></div>
        </div>
      </div>

      <div class="card p-4">
        <h3 class="card-title">DNS 列表（/etc/resolv.conf）</h3>
        <div class="mt-2 flex flex-wrap gap-1.5">
          <span v-for="d in info?.dns ?? []" :key="d" class="badge badge-info font-mono">{{ d }}</span>
          <span v-if="!(info?.dns ?? []).length" class="text-xs muted">无 DNS 配置</span>
        </div>
        <div class="mt-3 flex flex-wrap gap-1.5">
          <span v-if="info?.hasIpv6Ula" class="badge badge-warn">检测到 IPv6 ULA</span>
          <span v-if="info?.hasIpv6Dns" class="badge badge-warn">系统 DNS 含 IPv6</span>
        </div>
        <h3 class="card-title mt-4">系统代理环境变量</h3>
        <div class="mt-2 space-y-1 text-xs">
          <div v-for="(v, k) in info?.proxyEnv ?? {}" :key="k" class="flex justify-between gap-2">
            <span class="font-mono muted">{{ k }}</span><span class="truncate font-mono">{{ v }}</span>
          </div>
          <span v-if="!Object.keys(info?.proxyEnv ?? {}).length" class="muted">未设置</span>
        </div>
      </div>

      <div class="card p-4">
        <h3 class="card-title">局域网基线 Ping</h3>
        <div class="mt-2 space-y-2 text-xs">
          <div v-for="p in pings" :key="p.ip + p.role" class="rounded-lg border border-slate-200 p-2 dark:border-slate-800">
            <div class="flex items-center justify-between gap-2">
              <span class="flex items-center gap-1.5">
                <span class="badge badge-muted">{{ p.role === 'main' ? '主路由' : '旁路由' }}</span>
                <span class="font-mono">{{ p.ip }}</span>
              </span>
              <span class="badge" :class="p.ok && p.lossPct < 20 ? 'badge-ok' : 'badge-bad'">
                {{ p.ok && p.lossPct < 20 ? '正常' : '异常' }}
              </span>
            </div>
            <div class="mt-1 flex flex-wrap gap-x-3 text-[11px] muted">
              <span>丢包 {{ fmtPct(p.lossPct) }}</span>
              <span>平均 {{ p.avgMs.toFixed(1) }}ms</span>
              <span>抖动 {{ p.jitterMs.toFixed(1) }}ms</span>
              <span>{{ timeAgo(p.ts) }}</span>
            </div>
          </div>
          <div v-if="!pings.length" class="muted">暂无 Ping 数据（等待首次采集或未配置路由地址）</div>
        </div>

        <h3 class="card-title mt-4">手动 Ping 测试</h3>
        <form class="mt-2 flex gap-2" @submit.prevent="manualPing">
          <input v-model="pingIP" class="input !py-1 !text-xs" placeholder="输入要测试的 IP" />
          <button class="btn btn-ghost !text-xs" :disabled="pingBusy">{{ pingBusy ? '测试中…' : 'Ping' }}</button>
        </form>
        <p v-if="pingError" class="mt-2 text-xs text-rose-600 dark:text-rose-400">{{ pingError }}</p>
        <div v-if="pingResult" class="mt-2 rounded-lg border border-slate-200 p-2 text-xs dark:border-slate-800">
          <div class="flex items-center justify-between">
            <span class="font-mono">{{ pingResult.target }}</span>
            <span class="badge" :class="pingResult.ok ? 'badge-ok' : 'badge-bad'">{{ pingResult.ok ? '可达' : '异常' }}</span>
          </div>
          <div class="mt-1 flex flex-wrap gap-x-3 text-[11px] muted">
            <span>发送/接收 {{ pingResult.received }}/{{ pingResult.sent }}</span>
            <span>丢包 {{ pingResult.lossPct }}%</span>
            <span>平均 {{ pingResult.avgMs.toFixed(1) }}ms</span>
            <span>抖动 {{ pingResult.jitterMs.toFixed(1) }}ms</span>
          </div>
          <p v-if="pingResult.error" class="mt-1 text-[11px] text-amber-600 dark:text-amber-400">{{ pingResult.error }}</p>
        </div>
      </div>
    </section>

    <!-- 网卡列表 -->
    <section class="card p-4">
      <h2 class="mb-3 text-sm font-semibold">宿主机网卡</h2>
      <div class="overflow-x-auto">
        <table class="table-base">
          <thead>
            <tr><th>网卡</th><th>状态</th><th class="text-right">MTU</th><th>MAC</th><th>IPv4</th><th>IPv6</th></tr>
          </thead>
          <tbody>
            <tr v-for="nic in info?.interfaces ?? []" :key="nic.name">
              <td class="font-mono font-medium">{{ nic.name }}</td>
              <td>
                <span class="badge" :class="nic.up ? 'badge-ok' : 'badge-muted'">{{ nic.up ? 'UP' : 'DOWN' }}</span>
                <span v-if="nic.loopback" class="badge badge-muted ml-1">loopback</span>
              </td>
              <td class="text-right font-mono">{{ nic.mtu }}</td>
              <td class="font-mono">{{ nic.mac || '—' }}</td>
              <td>
                <div class="flex flex-wrap gap-1">
                  <span v-for="ip in nic.ipv4" :key="ip" class="badge badge-muted font-mono">{{ ip }}</span>
                  <span v-if="!nic.ipv4.length" class="muted">—</span>
                </div>
              </td>
              <td>
                <div class="flex flex-wrap gap-1">
                  <span
                    v-for="ip in nic.ipv6"
                    :key="ip"
                    class="badge font-mono"
                    :class="ip.toLowerCase().startsWith('fd') || ip.toLowerCase().startsWith('fc') ? 'badge-warn' : 'badge-muted'"
                  >{{ ip }}</span>
                  <span v-if="!nic.ipv6.length" class="muted">—</span>
                </div>
              </td>
            </tr>
            <tr v-if="!(info?.interfaces ?? []).length">
              <td colspan="6" class="py-4 text-center muted">未采集到网卡信息</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>
