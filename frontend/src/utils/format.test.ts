import { describe, expect, it } from 'vitest'
import {
  delayClass,
  errorTypeLabel,
  faultModelLabel,
  fmtBytes,
  fmtMs,
  fmtMsPrecise,
  fmtPct,
  fmtSpeed,
  severityMeta,
  statusBadge,
  statusLabel,
  timeAgo,
} from './format'

describe('format utils', () => {
  it('fmtMs：0/空返回占位，毫秒与秒分档', () => {
    expect(fmtMs(0)).toBe('—')
    expect(fmtMs(undefined)).toBe('—')
    expect(fmtMs(null)).toBe('—')
    expect(fmtMs(486)).toBe('486ms')
    expect(fmtMs(1500)).toBe('1.50s')
  })

  it('fmtMsPrecise：保留一位小数', () => {
    expect(fmtMsPrecise(12.34)).toBe('12.3ms')
    expect(fmtMsPrecise(2500)).toBe('2.50s')
    expect(fmtMsPrecise(null)).toBe('—')
  })

  it('fmtBytes / fmtSpeed：1024 进位', () => {
    expect(fmtBytes(0)).toBe('0 B')
    expect(fmtBytes(1023)).toBe('1023 B')
    expect(fmtBytes(2048)).toBe('2.0 KB')
    expect(fmtBytes(5 * 1024 * 1024)).toBe('5.0 MB')
    expect(fmtSpeed(1536)).toBe('1.5 KB/s')
  })

  it('fmtPct：百分比与精度', () => {
    expect(fmtPct(75)).toBe('75%')
    expect(fmtPct(75.432, 1)).toBe('75.4%')
    expect(fmtPct(undefined)).toBe('—')
  })

  it('errorTypeLabel：覆盖规范化错误分类并回退原文', () => {
    expect(errorTypeLabel('DNS_TIMEOUT')).toBe('DNS 超时')
    expect(errorTypeLabel('TCP_TIMEOUT')).toBe('TCP 连接超时')
    expect(errorTypeLabel('TLS_HANDSHAKE_TIMEOUT')).toBe('TLS 握手超时')
    expect(errorTypeLabel('TLS_EOF')).toBe('TLS 连接中断')
    expect(errorTypeLabel('HTTP_ERROR')).toBe('HTTP 状态异常')
    expect(errorTypeLabel('NEW_KIND')).toBe('NEW_KIND')
  })

  it('severityMeta / statusLabel / statusBadge：状态映射完整', () => {
    expect(severityMeta('critical').badge).toBe('badge-bad')
    expect(severityMeta('warning').badge).toBe('badge-warn')
    expect(severityMeta('ok').badge).toBe('badge-ok')
    expect(severityMeta('other').badge).toBe('badge-info')
    expect(statusLabel('skipped')).toBe('跳过')
    expect(statusBadge('failed')).toBe('badge-bad')
    expect(statusBadge('unknown')).toBe('badge-info')
  })

  it('delayClass：延迟分档', () => {
    expect(delayClass(0)).toBe('badge-bad')
    expect(delayClass(120)).toBe('badge-ok')
    expect(delayClass(500)).toBe('badge-warn')
    expect(delayClass(1200)).toBe('badge-bad')
  })

  it('faultModelLabel：故障模型中文名', () => {
    expect(faultModelLabel('BT_CONGESTION')).toBe('BT/P2P 拥塞')
    expect(faultModelLabel('BYPASS_RULE_MISSING')).toBe('绕过规则丢失')
    expect(faultModelLabel('HEALTHY')).toBe('链路健康')
    expect(faultModelLabel('BT_TRACKER_NOISE')).toBe('BT Tracker 噪音')
    expect(faultModelLabel('UNKNOWN')).toBe('待定')
    expect(faultModelLabel('X')).toBe('X')
  })

  it('timeAgo：相对时间', () => {
    const now = Date.now()
    expect(timeAgo(now - 1000)).toBe('刚刚')
    expect(timeAgo(now - 30_000)).toBe('30 秒前')
    expect(timeAgo(now - 5 * 60_000)).toBe('5 分钟前')
    expect(timeAgo(now - 2 * 3600_000)).toBe('2 小时前')
    expect(timeAgo(now - 3 * 86400_000)).toBe('3 天前')
    expect(timeAgo(0)).toBe('—')
  })
})
