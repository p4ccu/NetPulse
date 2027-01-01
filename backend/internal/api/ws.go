package api

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"netpulse/internal/hub"
)

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 4096,
	// 同源部署，额外允许反向代理场景；如需更强限制请在前置代理层做来源校验
	CheckOrigin: func(r *http.Request) bool { return true },
}

// ws 提供实时事件推送（probe / ping / clash / diagnostic / settings）
func (s *Server) ws(c *gin.Context) {
	conn, err := wsUpgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	ch := s.Hub.Subscribe()
	defer s.Hub.Unsubscribe(ch)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()

	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := conn.WriteJSON(hub.Message{Type: "hello", Data: gin.H{"version": s.Version}, TS: time.Now().UnixMilli()}); err != nil {
		_ = conn.Close()
		return
	}

	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			_ = conn.Close()
			return
		case msg, ok := <-ch:
			if !ok {
				_ = conn.Close()
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				_ = conn.Close()
				return
			}
		case <-ticker.C:
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				_ = conn.Close()
				return
			}
		}
	}
}
