export function fmtMs(v: number | undefined | null): string {
  if (v === undefined || v === null || Number.isNaN(v) || v <= 0) return '—'
  if (v >= 1000) return `${(v / 1000).toFixed(2)}s`
  return `${Math.round(v)}ms`
}

export function fmtMsPrecise(v: number | undefined | null): string {
  if (v === undefined || v === null || Number.isNaN(v)) return '—'
  if (v >= 1000) return `${(v / 1000).toFixed(2)}s`
  return `${v.toFixed(1)}ms`
}

export function fmtBytes(n: number | undefined | null): string {
  if (!n || n <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let idx = 0
  let v = n
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024
    idx++
  }
  return `${v.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`
}

export function fmtSpeed(bytesPerSec: number | undefined | null): string {
  return `${fmtBytes(bytesPerSec ?? 0)}/s`
}

export function pad2(n: number): string {
  return n < 10 ? `0${n}` : `${n}`
}

export function fmtTime(ms: number | undefined | null): string {
  if (!ms) return '—'
  const d = new Date(ms)
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`
}

export function fmtDateTime(ms: number | undefined | null): string {
  if (!ms) return '—'
  const d = new Date(ms)
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`
}

export function timeAgo(ms: number | undefined | null): string {
  if (!ms) return '—'
  const diff = Date.now() - ms
  if (diff < 10000) return '刚刚'
  if (diff < 60000) return `${Math.floor(diff / 1000)} 秒前`
  if (diff < 3600000) return `${Math.floor(diff / 60000)} 分钟前`
  if (diff < 86400000) return `${Math.floor(diff / 3600000)} 小时前`
  return `${Math.floor(diff / 86400000)} 天前`
}

export function fmtPct(v: number | undefined | null, digits = 0): string {
  if (v === undefined || v === null) return '—'
  return `${v.toFixed(digits)}%`
}

export function errorTypeLabel(t: string): string {
  const map: Record<string, string> = {
    DNS_TIMEOUT: 'DNS 超时',
    DNS_ERROR: 'DNS 解析失败',
    TCP_TIMEOUT: 'TCP 连接超时',
    TCP_REFUSED: 'TCP 被拒绝',
    TLS_HANDSHAKE_TIMEOUT: 'TLS 握手超时',
    TLS_EOF: 'TLS 连接中断',
    TTFB_TIMEOUT: '等待响应超时',
    HTTP_ERROR: 'HTTP 状态异常',
    NETWORK_UNREACHABLE: '网络不可达',
    UNKNOWN: '未知错误',
  }
  return map[t] ?? t
}

export function severityMeta(s: string): { label: string; badge: string; ring: string } {
  switch (s) {
    case 'critical':
      return { label: '严重', badge: 'badge-bad', ring: 'border-rose-400/60 bg-rose-50 dark:bg-rose-950/30' }
    case 'warning':
      return { label: '警告', badge: 'badge-warn', ring: 'border-amber-400/60 bg-amber-50 dark:bg-amber-950/20' }
    case 'ok':
      return { label: '正常', badge: 'badge-ok', ring: 'border-emerald-400/60 bg-emerald-50 dark:bg-emerald-950/20' }
    default:
      return { label: '提示', badge: 'badge-info', ring: 'border-sky-400/60 bg-sky-50 dark:bg-sky-950/20' }
  }
}

export function statusBadge(status: string): string {
  switch (status) {
    case 'ok':
      return 'badge-ok'
    case 'warning':
      return 'badge-warn'
    case 'failed':
      return 'badge-bad'
    case 'skipped':
      return 'badge-muted'
    default:
      return 'badge-info'
  }
}

export function statusLabel(status: string): string {
  const map: Record<string, string> = {
    ok: '正常',
    warning: '警告',
    failed: '失败',
    skipped: '跳过',
    critical: '严重',
    unknown: '未知',
  }
  return map[status] ?? status
}

export function delayClass(delay: number): string {
  if (delay <= 0) return 'badge-bad'
  if (delay < 300) return 'badge-ok'
  if (delay < 800) return 'badge-warn'
  return 'badge-bad'
}

export function faultModelLabel(model: string): string {
  const map: Record<string, string> = {
    LAN_UPSTREAM: '局域网/上游宽带',
    DNS_HIJACK: 'DNS 异常',
    BT_CONGESTION: 'BT/P2P 拥塞',
    BYPASS_RULE_MISSING: '绕过规则丢失',
    ASYM_ROUTING: '非对称路由',
    PROXY_OR_RULE: '代理/分流故障',
    BT_TRACKER_NOISE: 'BT Tracker 噪音',
    HEALTHY: '链路健康',
    UNKNOWN: '待定',
  }
  return map[model] ?? model
}
