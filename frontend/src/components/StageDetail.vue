<script setup lang="ts">
import { computed } from 'vue'
import type { StageResult } from '../api'
import { errorTypeLabel, fmtBytes, fmtMsPrecise } from '../utils/format'

const props = defineProps<{ stage: StageResult }>()

const d = computed<any>(() => props.stage.data ?? {})
const rawLines = computed<string[]>(() => {
  const raw = props.stage.raw || ''
  return raw ? raw.split('\n') : []
})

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
</script>

<template>
  <div class="mt-3 space-y-3 rounded-lg border border-slate-200 bg-slate-50/60 p-3 dark:border-slate-800 dark:bg-slate-950/40">
    <!-- 阶段 1：DNS 交叉比对 -->
    <template v-if="stage.index === 1 && stage.data">
      <div class="flex flex-wrap gap-1.5">
        <span class="badge" :class="d.systemOk ? 'badge-ok' : 'badge-bad'">系统 DNS {{ d.systemOk ? '正常' : '异常' }}</span>
        <span class="badge" :class="d.publicOk ? 'badge-ok' : 'badge-bad'">公共 DNS {{ d.publicOk ? '正常' : '异常' }}</span>
        <span v-if="d.systemSlow" class="badge badge-warn">系统 DNS 偏慢</span>
        <span v-if="d.fakeIpActive" class="badge badge-info">Fake-IP 生效</span>
        <span v-if="d.fakeIpNotEffective" class="badge badge-bad">Fake-IP 未生效</span>
        <span v-if="d.hasUla" class="badge badge-warn">IPv6 ULA</span>
        <span v-if="d.anyTimeout" class="badge badge-warn">存在超时</span>
      </div>
      <div class="overflow-x-auto">
        <table class="table-base">
          <thead>
            <tr><th>来源</th><th>服务器</th><th class="text-right">耗时</th><th>RCODE</th><th>解析结果</th><th>备注</th></tr>
          </thead>
          <tbody>
            <tr v-for="(r, i) in d.results ?? []" :key="i">
              <td>
                <div class="flex flex-wrap items-center gap-1">
                  <span class="badge badge-muted">{{ r.label }}</span>
                  <span class="badge" :class="r.method === 'doh' ? 'badge-info' : 'badge-muted'">
                    {{ r.method === 'doh' ? 'DoH' : r.server ? 'UDP/53' : '—' }}
                  </span>
                </div>
              </td>
              <td class="max-w-[220px] break-all font-mono text-[11px]">{{ r.server || '—' }}</td>
              <td class="text-right font-mono">{{ r.rttMs ? `${Math.round(r.rttMs)}ms` : '—' }}</td>
              <td class="font-mono">{{ r.rcode || '—' }}</td>
              <td>
                <div class="flex flex-wrap gap-1">
                  <span v-for="a in r.answers ?? []" :key="a" class="badge badge-info font-mono">{{ a }}</span>
                  <span v-if="!(r.answers ?? []).length" class="muted">—</span>
                  <span v-if="r.fakeIp" class="badge badge-warn">Fake-IP</span>
                  <span v-if="r.ula" class="badge badge-warn">ULA</span>
                </div>
              </td>
              <td class="text-xs">
                <span v-if="r.timeout" class="text-rose-600 dark:text-rose-400">超时</span>
                <span v-else-if="r.error" class="text-amber-600 dark:text-amber-400">{{ r.error }}</span>
                <span v-else-if="r.resolved" class="text-emerald-600 dark:text-emerald-400">解析成功</span>
                <span v-else class="muted">无记录</span>
                <div v-if="r.note" class="mt-0.5 text-[10px]" :class="r.method === 'doh' ? 'text-sky-600 dark:text-sky-400' : 'muted'">{{ r.note }}</div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="text-[11px] muted">系统 DNS 服务器：{{ (d.systemDnsServers ?? []).join(', ') || '—' }}</p>
    </template>

    <!-- 阶段 2：局域网链路基线 -->
    <template v-else-if="stage.index === 2 && stage.data">
      <div class="overflow-x-auto">
        <table class="table-base">
          <thead>
            <tr><th>角色</th><th>IP</th><th class="text-right">发送/接收</th><th class="text-right">丢包率</th><th class="text-right">最小</th><th class="text-right">平均</th><th class="text-right">最大</th><th class="text-right">抖动</th><th>备注</th></tr>
          </thead>
          <tbody>
            <tr v-for="(r, i) in d.results ?? []" :key="i">
              <td><span class="badge badge-muted">{{ r.role === 'main' ? '主路由' : '旁路由' }}</span></td>
              <td class="font-mono">{{ r.ip }}</td>
              <td class="text-right font-mono">{{ r.received }}/{{ r.sent }}</td>
              <td class="text-right font-mono" :class="r.lossPct >= 20 ? 'text-rose-600 dark:text-rose-400' : ''">{{ r.lossPct }}%</td>
              <td class="text-right font-mono">{{ r.minMs ? `${r.minMs.toFixed(1)}ms` : '—' }}</td>
              <td class="text-right font-mono">{{ r.avgMs ? `${r.avgMs.toFixed(1)}ms` : '—' }}</td>
              <td class="text-right font-mono">{{ r.maxMs ? `${r.maxMs.toFixed(1)}ms` : '—' }}</td>
              <td class="text-right font-mono">{{ r.jitterMs ? `${r.jitterMs.toFixed(1)}ms` : '—' }}</td>
              <td class="text-xs">
                <span v-if="r.ok" class="text-emerald-600 dark:text-emerald-400">正常</span>
                <span v-else class="text-rose-600 dark:text-rose-400">{{ r.error || '异常' }}</span>
              </td>
            </tr>
            <tr v-if="!(d.results ?? []).length">
              <td colspan="9" class="py-3 text-center muted">未执行 Ping（未配置主/旁路由且未识别默认网关）</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>

    <!-- 阶段 3：OpenClash 快照 -->
    <template v-else-if="stage.index === 3 && stage.data">
      <template v-if="d.enabled && d.ok">
        <div class="flex flex-wrap gap-1.5 text-xs">
          <span class="badge badge-muted">总连接 {{ d.totalConnections }}</span>
          <span class="badge badge-muted">网页 {{ d.webConnections }}</span>
          <span class="badge badge-muted">高端口 {{ d.highPortConnections }}</span>
          <span class="badge badge-muted">其他 {{ d.otherConnections ?? 0 }}</span>
          <span class="badge badge-info">实时速率 ↑ {{ fmtRate(d.uploadRateBps) }} ↓ {{ fmtRate(d.downloadRateBps) }}（{{ ((d.sampleIntervalMs ?? 0) / 1000).toFixed(1) }}s 双采样）</span>
          <span class="badge" :class="(d.businessTimeoutCount ?? 0) > 0 ? 'badge-warn' : 'badge-muted'">业务超时 {{ d.businessTimeoutCount ?? 0 }}</span>
          <span class="badge badge-muted">BT Tracker 超时 {{ d.btTrackerTimeoutCount ?? 0 }}</span>
          <span class="badge badge-muted">connection refused {{ d.connectionRefusedCount }}</span>
          <span class="badge badge-muted">Top10 高端口最高 {{ d.topHighPortCount ?? 0 }}（{{ d.topHighPortIp || '—' }}）</span>
          <span v-if="d.highPortSuspicious" class="badge badge-bad">
            超阈值高并发 IP：{{ (d.suspiciousHighPortIPs ?? []).join(', ') }}（最严重 {{ d.topSuspiciousIp }} · {{ d.topSuspiciousHighPort }} 条）
          </span>
          <span v-if="(d.misconfiguredGroups ?? []).length" class="badge badge-bad">直连组误选：{{ d.misconfiguredGroups.join(', ') }}</span>
        </div>

        <div v-if="(d.matchedConnections ?? []).length" class="overflow-x-auto">
          <h4 class="mb-1 text-xs font-semibold">命中目标域名的活动连接</h4>
          <table class="table-base">
            <thead><tr><th>源 IP</th><th>主机</th><th>目标</th><th>规则</th><th>出口链</th></tr></thead>
            <tbody>
              <tr v-for="(c, i) in d.matchedConnections" :key="i">
                <td class="font-mono">{{ c.sourceIp || '—' }}</td>
                <td class="font-mono">{{ c.host || '—' }}</td>
                <td class="font-mono">{{ c.destinationIp }}:{{ c.destinationPort }}</td>
                <td>{{ c.rule }}({{ c.rulePayload }})</td>
                <td class="font-mono">{{ (c.chains ?? []).join(' ← ') }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-if="(d.topTalkers ?? []).length">
          <h4 class="mb-1 text-xs font-semibold">按源 IP 聚合（Top 10）</h4>
          <p class="mb-1 text-[10px] muted">「累计」列为连接历史累计字节（≠ 瞬时压力）；实时压力以「实时速率」列为准</p>
          <div class="overflow-x-auto">
            <table class="table-base">
              <thead>
                <tr>
                  <th>源 IP</th>
                  <th class="text-right">总连接</th>
                  <th class="text-right">网页</th>
                  <th class="text-right">高端口</th>
                  <th class="text-right">其他</th>
                  <th class="text-right">实时速率 (↑ / ↓)</th>
                  <th class="text-right">累计上传</th>
                  <th class="text-right">累计下载</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="t in d.topTalkers" :key="t.ip">
                  <td class="font-mono">{{ t.ip }}</td>
                  <td class="text-right font-mono">{{ t.total }}</td>
                  <td class="text-right font-mono">{{ t.web }}</td>
                  <td class="text-right font-mono" :class="d.highPortSuspicious && (d.suspiciousHighPortIPs ?? []).includes(t.ip) ? 'text-rose-600 dark:text-rose-400' : ''">{{ t.highPort }}</td>
                  <td class="text-right font-mono">{{ t.other ?? 0 }}</td>
                  <td class="text-right font-mono text-emerald-600 dark:text-emerald-400">↑ {{ fmtRate(t.upRateBps) }} / ↓ {{ fmtRate(t.downRateBps) }}</td>
                  <td class="text-right font-mono muted">{{ fmtBytes(t.upload) }}</td>
                  <td class="text-right font-mono muted">{{ fmtBytes(t.download) }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div v-if="(d.groups ?? []).length" class="overflow-x-auto">
          <h4 class="mb-1 text-xs font-semibold">策略组</h4>
          <table class="table-base">
            <thead><tr><th>策略组</th><th>类型</th><th>当前节点</th><th class="text-right">延迟</th></tr></thead>
            <tbody>
              <tr v-for="g in d.groups" :key="g.name">
                <td>{{ g.name }}</td>
                <td class="muted">{{ g.type }}</td>
                <td class="font-mono">{{ g.now || '—' }}</td>
                <td class="text-right font-mono">{{ g.delay > 0 ? `${g.delay}ms` : '超时' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
      <p v-else class="text-xs muted">{{ d.enabled ? `OpenClash 不可达：${d.error || '未知错误'}` : 'OpenClash 未启用，本阶段已跳过' }}</p>

      <details v-if="(d.businessTimeoutSamples ?? []).length" class="text-xs">
        <summary class="cursor-pointer select-none font-semibold">业务超时样本（去重后 {{ d.businessTimeoutSamples.length }} 条，已剔除 BT Tracker 噪音）</summary>
        <div class="pre-block mt-2 max-h-56">
          <div v-for="(s, i) in d.businessTimeoutSamples" :key="i">
            <span v-if="(s.count ?? 0) > 1" class="text-amber-300">×{{ s.count }} </span>{{ s.payload }}
          </div>
        </div>
      </details>

      <details v-if="(d.noiseSamples ?? []).length" class="text-xs">
        <summary class="cursor-pointer select-none font-semibold">BT Tracker / refused 噪音摘要（前 {{ d.noiseSamples.length }} 条，含重复次数）</summary>
        <div class="mt-2 overflow-x-auto">
          <table class="table-base">
            <thead><tr><th class="text-right">重复次数</th><th>类型</th><th>目标</th><th>样本</th></tr></thead>
            <tbody>
              <tr v-for="(s, i) in d.noiseSamples" :key="i">
                <td class="text-right font-mono">×{{ s.count ?? 1 }}</td>
                <td>
                  <span class="badge" :class="s.kind === 'refused' ? 'badge-muted' : 'badge-warn'">
                    {{ s.isBtTracker ? 'BT Tracker ' : '' }}{{ s.kind }}
                  </span>
                </td>
                <td class="font-mono">{{ s.host || '—' }}{{ s.port ? `:${s.port}` : '' }}</td>
                <td class="max-w-[320px] truncate text-[11px] muted" :title="s.payload">{{ s.payload }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </details>

      <details v-if="(d.warningsRelated ?? []).length" class="text-xs">
        <summary class="cursor-pointer select-none font-semibold">与当前目标相关的原始 warning（{{ d.warningsRelated.length }} 条）</summary>
        <div class="pre-block mt-2 max-h-56">
          <div v-for="(w, i) in d.warningsRelated" :key="i">[{{ w.type }}] {{ w.payload }}</div>
        </div>
      </details>
    </template>

    <!-- 阶段 4：tcpdump 抓包分析 -->
    <template v-else-if="stage.index === 4 && stage.data">
      <template v-if="d.available">
        <div class="flex flex-wrap gap-1.5 text-xs">
          <span v-if="d.interface" class="badge badge-muted">接口 {{ d.interface }}{{ d.fallbackAny ? '（回退 any）' : '' }}</span>
          <span class="badge badge-muted">抓包 {{ d.packetCount }} 个</span>
          <span class="badge badge-muted">SYN × {{ d.synCount }}</span>
          <span class="badge" :class="d.synAckSeen ? 'badge-ok' : 'badge-bad'">SYN-ACK {{ d.synAckSeen ? '收到' : '未收到' }}</span>
          <span class="badge" :class="d.handshakeComplete ? 'badge-ok' : 'badge-muted'">握手{{ d.handshakeComplete ? '完成' : '未完成' }}</span>
          <span class="badge" :class="d.clientHelloSeen ? 'badge-info' : 'badge-muted'">ClientHello {{ d.clientHelloSeen ? '已发送' : '未捕获' }}</span>
          <span class="badge" :class="d.serverDataPackets > 0 ? 'badge-ok' : 'badge-bad'">服务端回包 {{ d.serverDataPackets }}</span>
          <span v-if="d.rstSeen" class="badge badge-bad">出现 RST</span>
          <span v-if="(d.synRetransmitIntervalsMs ?? []).length" class="badge badge-warn">
            SYN 重传间隔 {{ d.synRetransmitIntervalsMs.map((v: number) => Math.round(v)).join(' / ') }} ms
          </span>
        </div>
        <p class="text-xs text-slate-700 dark:text-slate-300">{{ d.pattern }}</p>

        <div v-if="d.retryProbe" class="rounded-lg border border-slate-200 p-2 text-xs dark:border-slate-800">
          <span class="font-semibold">并发重试探测：</span>
          <span v-if="d.retryProbe.success" class="text-emerald-600 dark:text-emerald-400">成功</span>
          <span v-else class="text-rose-600 dark:text-rose-400">失败（{{ errorTypeLabel(d.retryProbe.errorType) }}）</span>
          <span class="ml-2 muted">
            总耗时 {{ fmtMsPrecise(d.retryProbe.totalMs) }} · DNS {{ fmtMsPrecise(d.retryProbe.dnsMs) }} · TCP {{ fmtMsPrecise(d.retryProbe.tcpMs) }} ·
            TLS {{ fmtMsPrecise(d.retryProbe.tlsMs) }} · TTFB {{ fmtMsPrecise(d.retryProbe.ttfbMs) }}
          </span>
        </div>

        <div v-if="(d.timeline ?? []).length">
          <h4 class="mb-1 text-xs font-semibold">报文时序</h4>
          <div class="pre-block max-h-56">
            <div v-for="(t, i) in d.timeline" :key="i">{{ t }}</div>
          </div>
        </div>
      </template>
      <p v-else class="text-xs" :class="d.permissionDenied ? 'text-amber-600 dark:text-amber-400' : 'muted'">{{ d.pattern }}</p>
      <p v-if="d.filter" class="text-[11px] muted">过滤表达式：<span class="font-mono">{{ d.filter }}</span></p>
    </template>

    <!-- 阶段 5：SSH 检查 -->
    <template v-else-if="stage.index === 5 && stage.data">
      <template v-if="d.ok">
        <div class="flex flex-wrap gap-1.5 text-xs">
          <span class="badge" :class="d.conntrackUsagePct >= 85 ? 'badge-bad' : 'badge-muted'">
            conntrack {{ d.conntrackCount }}/{{ d.conntrackMax }}（{{ d.conntrackUsagePct }}%）
          </span>
          <span v-for="k in d.foundKeywords ?? []" :key="k" class="badge badge-ok">已命中「{{ k }}」</span>
          <span v-for="k in d.missingKeywords ?? []" :key="k" class="badge badge-bad">缺少「{{ k }}」</span>
        </div>
        <div v-for="(content, name) in d.chains" :key="name">
          <h4 class="mb-1 text-xs font-semibold">nft chain inet fw4 {{ name }}</h4>
          <pre class="pre-block max-h-56">{{ content || '（空）' }}</pre>
        </div>
      </template>
      <p v-else class="text-xs text-rose-600 dark:text-rose-400">SSH 检查失败：{{ d.error || '未知错误' }}</p>
    </template>

    <!-- 原始输出 -->
    <details v-if="rawLines.length" class="text-xs">
      <summary class="cursor-pointer select-none font-semibold">原始输出（{{ rawLines.length }} 行）</summary>
      <pre class="pre-block mt-2 max-h-64">{{ rawLines.join('\n') }}</pre>
    </details>
  </div>
</template>
