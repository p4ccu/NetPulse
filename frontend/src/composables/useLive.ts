import { reactive } from 'vue'

type Handler = (data: any) => void

const handlers = new Map<string, Set<Handler>>()

export const liveState = reactive({
  connected: false,
  lastEventAt: 0,
  version: '',
})

let socket: WebSocket | null = null
let retry = 0

export function onLive(type: string, fn: Handler): () => void {
  if (!handlers.has(type)) handlers.set(type, new Set())
  handlers.get(type)!.add(fn)
  return () => {
    handlers.get(type)?.delete(fn)
  }
}

export function startLive(): void {
  if (socket) return
  const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
  const connect = () => {
    try {
      socket = new WebSocket(`${proto}://${window.location.host}/api/ws`)
    } catch {
      scheduleReconnect()
      return
    }
    socket.onopen = () => {
      liveState.connected = true
      retry = 0
    }
    socket.onclose = () => {
      liveState.connected = false
      socket = null
      scheduleReconnect()
    }
    socket.onerror = () => {
      try {
        socket?.close()
      } catch {
        /* noop */
      }
    }
    socket.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data)
        liveState.lastEventAt = Date.now()
        if (msg.type === 'hello') liveState.version = msg.data?.version ?? ''
        handlers.get(msg.type)?.forEach((fn) => fn(msg.data))
        handlers.get('*')?.forEach((fn) => fn(msg))
      } catch {
        /* 忽略无法解析的消息 */
      }
    }
  }
  connect()
}

function scheduleReconnect(): void {
  retry = Math.min(retry + 1, 10)
  window.setTimeout(() => {
    if (!socket) startLive()
  }, 1200 * retry)
}
