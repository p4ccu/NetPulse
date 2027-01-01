// 后端 API 类型定义与请求封装

export interface Target {
  id: string
  name: string
  url: string
  region: string
  enabled: boolean
  intervalSec: number
  timeoutMs: number
  warnMs: number
}

export interface ProbeResult {
  id?: number
  ts: number
  targetId: string
  targetName: string
  url: string
  region: string
  dnsMs: number
  tcpMs: number
  tlsMs: number
  ttfbMs: number
  totalMs: number
  remoteIp: string
  isFakeIp: boolean
  httpStatus: number
  success: boolean
  errorType: string
  errorMsg: string
}

export interface GatewayPing {
  id?: number
  ts: number
  ip: string
  role: string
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

export interface WarningItem {
  code: string
  level: string
  title: string
  detail: string
}

export interface OverviewHealth {
  total: number
  healthy: number
  failed: number
  avgTotalMs: number
  status: string
}

export interface ClashLogEntry {
  ts: number
  type: string
  payload: string
}

export interface GroupStatus {
  name: string
  type: string
  now: string
  delay: number
  isDirect: boolean
}

export interface SourceAggregate {
  ip: string
  total: number
  web: number
  highPort: number
  other: number
  upload: number
  download: number
  upRateBps: number
  downRateBps: number
  hosts?: string[]
}

export interface ClashSnapshot {
  enabled: boolean
  ok: boolean
  error?: string
  updatedAt: number
  version: string
  mode: string
  mixedPort: number
  groups: GroupStatus[] | null
  misconfiguredGroups: string[] | null
  totalConnections: number
  webConnections: number
  highPortConnections: number
  otherConnections: number
  uploadTotal: number
  downloadTotal: number
  uploadSpeed: number
  downloadSpeed: number
  topTalkers: SourceAggregate[] | null
  warnings: ClashLogEntry[] | null
}

export interface TargetCard {
  target: Target
  latest?: ProbeResult
  recent: ProbeResult[]
  availability: number
  warnMs: number
  healthy: boolean
}

export interface Overview {
  generatedAt: number
  version: string
  network: {
    hostname: string
    defaultGatewayV4: string
    defaultGatewayV6: string
    dns: string[]
    proxyEnv: Record<string, string>
    mainRouterIp: string
    mainRouterPing?: GatewayPing
    bypassRouterIp: string
    bypassRouterPing?: GatewayPing
    warnings: WarningItem[]
    hasIpv6Ula: boolean
  }
  domestic: OverviewHealth
  overseas: OverviewHealth
  clash: ClashSnapshot
  targets: TargetCard[]
}

export interface SeriesPoint {
  ts: number
  avgTotalMs: number
  maxTotalMs: number
  avgDnsMs: number
  avgTcpMs: number
  success: number
  total: number
}

export interface HistoryResponse {
  range: string
  bucketSec: number
  from: number
  to: number
  series: { targetId: string; targetName: string; region: string; points: SeriesPoint[] }[]
}

export interface Conclusion {
  faultModel: string
  title: string
  rootCause: string
  severity: string
  confidence: number
  summary: string
  evidence: string[]
  recommendations: string[]
}

export interface StageResult {
  index: number
  name: string
  status: string
  summary: string
  durationMs: number
  data?: any
  raw?: string
  error?: string
}

export interface DiagnosticReport {
  id: number
  ts: number
  trigger: string
  mode: string
  targetName: string
  targetUrl: string
  domain: string
  targetIp: string
  durationMs: number
  conclusion: Conclusion
  stages?: StageResult[]
  llmAnalysis?: string
  probeSummary?: ProbeResult
}

export interface InterfaceInfo {
  name: string
  mtu: number
  mac: string
  flags: string[]
  up: boolean
  loopback: boolean
  ipv4: string[]
  ipv6: string[]
}

export interface NetworkInfo {
  hostname: string
  collectedAt: number
  interfaces: InterfaceInfo[]
  defaultGatewayV4: string
  defaultGatewayV6: string
  dns: string[]
  proxyEnv: Record<string, string>
  warnings: WarningItem[]
  hasIpv6Ula: boolean
  hasIpv6Dns: boolean
  mainRouterIp: string
  bypassRouterIp: string
  bypassDns: string
}

export interface Settings {
  targets: Target[]
  thresholds: {
    domesticWarnMs: number
    overseasWarnMs: number
    cooldownSec: number
    p2pHighPortThreshold: number
    totalConnThreshold: number
    warningLookbackSec: number
    dnsSlowMs: number
  }
  local: {
    mainRouterIp: string
    bypassRouterIp: string
    bypassDns: string
    pingIntervalSec: number
    pingCount: number
  }
  openClash: { enabled: boolean; baseUrl: string; secret: string; pollIntervalSec: number }
  ssh: {
    enabled: boolean
    host: string
    port: number
    user: string
    password: string
    privateKeyPath: string
    chainNames: string[]
    expectKeywords: string[]
  }
  llm: { enabled: boolean; baseUrl: string; apiKey: string; model: string }
  notify: {
    enabled: boolean
    webhookUrl: string
    barkUrl: string
    feishuUrl: string
    onAutoDiagnosis: boolean
  }
  storage: { probeRetentionDays: number; maxReports: number }
  diagnostics: {
    autoEnabled: boolean
    tcpdumpEnabled: boolean
    tcpdumpSeconds: number
    tcpdumpMaxPackets: number
    tcpdumpInterface: string
  }
}

export interface LookupResult {
  domain: string
  ips: string[]
  fakeIp: boolean
  dnsMode: string
  dnsFrom: string
  rulesTotal: number
  rule?: { index: number; type: string; payload: string; proxy: string }
  chain: string[]
  finalNode: string
  finalDelay: number
  matchedConnections: {
    sourceIp: string
    host: string
    destinationIp: string
    destinationPort: string
    rule: string
    rulePayload: string
    chains: string[]
    upload: number
    download: number
  }[]
  note?: string
}

export interface SSHCheckResult {
  enabled: boolean
  ok: boolean
  error?: string
  host: string
  durationMs: number
  conntrackCount: number
  conntrackMax: number
  conntrackUsagePct: number
  chains: Record<string, string>
  expectKeywords: string[]
  foundKeywords: string[]
  missingKeywords: string[]
  rulesMissing: boolean
}

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

async function handle<T>(resp: Response): Promise<T> {
  const text = await resp.text()
  let data: any = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = null
  }
  if (!resp.ok) {
    const msg = data?.error || `请求失败（HTTP ${resp.status}）`
    throw new ApiError(msg, resp.status)
  }
  return data as T
}

export async function apiGet<T>(path: string): Promise<T> {
  const resp = await fetch(path, { headers: { Accept: 'application/json' } })
  return handle<T>(resp)
}

export async function apiSend<T>(path: string, method: string, body?: unknown): Promise<T> {
  const resp = await fetch(path, {
    method,
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  return handle<T>(resp)
}
