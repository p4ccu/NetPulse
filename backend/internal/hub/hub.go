// Package hub 提供进程内广播中心，供 WebSocket 实时推送事件。
package hub

import (
	"encoding/json"
	"sync"
	"time"
)

// Message 广播消息
type Message struct {
	Type string `json:"type"`
	Data any    `json:"data"`
	TS   int64  `json:"ts"`
}

// Hub 订阅/广播中心（非阻塞投递，慢消费者丢包不阻塞业务）
type Hub struct {
	mu      sync.RWMutex
	clients map[chan []byte]struct{}
}

// New 创建 Hub
func New() *Hub {
	return &Hub{clients: map[chan []byte]struct{}{}}
}

// Subscribe 注册一个订阅通道
func (h *Hub) Subscribe() chan []byte {
	ch := make(chan []byte, 64)
	h.mu.Lock()
	h.clients[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

// Unsubscribe 注销订阅通道
func (h *Hub) Unsubscribe(ch chan []byte) {
	h.mu.Lock()
	if _, ok := h.clients[ch]; ok {
		delete(h.clients, ch)
		close(ch)
	}
	h.mu.Unlock()
}

// Broadcast 向所有订阅者广播一条消息
func (h *Hub) Broadcast(msgType string, data any) {
	b, err := json.Marshal(Message{Type: msgType, Data: data, TS: time.Now().UnixMilli()})
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for ch := range h.clients {
		select {
		case ch <- b:
		default:
		}
	}
}

// ClientCount 当前订阅连接数
func (h *Hub) ClientCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}
