package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"netpulse/internal/clash"
)

func (s *Server) clashStatus(c *gin.Context) {
	c.JSON(http.StatusOK, s.Clash.Current())
}

func (s *Server) clashLogs(c *gin.Context) {
	limit := 100
	if v, err := strconv.Atoi(c.DefaultQuery("limit", "100")); err == nil && v > 0 && v <= 200 {
		limit = v
	}
	all := s.Clash.AllWarnings()
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	if all == nil {
		all = []clash.LogEntry{}
	}
	c.JSON(http.StatusOK, gin.H{"logs": all})
}

func (s *Server) clashLookup(c *gin.Context) {
	var body struct {
		Domain string `json:"domain"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Domain) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请输入要查询的域名"})
		return
	}
	res, err := s.Clash.Lookup(c.Request.Context(), body.Domain)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}
