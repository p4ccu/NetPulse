package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"netpulse/internal/config"
	"netpulse/internal/diag"
	"netpulse/internal/model"
)

func (s *Server) getSettings(c *gin.Context) {
	c.JSON(http.StatusOK, s.Settings.Get())
}

func (s *Server) putSettings(c *gin.Context) {
	var body config.Settings
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "设置格式错误: " + err.Error()})
		return
	}
	saved, err := s.Settings.Update(&body)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if s.Hub != nil {
		s.Hub.Broadcast("settings", gin.H{"updatedAt": time.Now().UnixMilli()})
	}
	c.JSON(http.StatusOK, saved)
}

func (s *Server) getTargets(c *gin.Context) {
	cfg := s.Settings.Get()
	c.JSON(http.StatusOK, gin.H{"targets": cfg.Targets, "thresholds": cfg.Thresholds})
}

func (s *Server) putTargets(c *gin.Context) {
	var body []model.Target
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "目标列表格式错误: " + err.Error()})
		return
	}
	cfg := s.Settings.Get()
	cfg.Targets = body
	saved, err := s.Settings.Update(cfg)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"targets": saved.Targets})
}

func (s *Server) testOpenClash(c *gin.Context) {
	var body struct {
		BaseURL string `json:"baseUrl"`
		Secret  string `json:"secret"`
	}
	_ = c.ShouldBindJSON(&body)
	cfg := s.Settings.Get()
	baseURL := strings.TrimSpace(body.BaseURL)
	secret := body.Secret
	if baseURL == "" {
		baseURL = cfg.OpenClash.BaseURL
		secret = cfg.OpenClash.Secret
	}
	if baseURL == "" {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": "未填写 OpenClash 控制面地址"})
		return
	}
	v, err := s.Clash.Test(c.Request.Context(), baseURL, secret)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"ok": false, "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "version": v.Version, "meta": v.Meta})
}

func (s *Server) testSSH(c *gin.Context) {
	cfg := s.Settings.Get()
	sshCfg := cfg.SSH
	var body config.SSHConfig
	if err := c.ShouldBindJSON(&body); err == nil {
		if strings.TrimSpace(body.Host) != "" {
			// 使用表单中提供的候选配置；密码/私钥留空时回落到已保存值
			if body.Password == "" {
				body.Password = sshCfg.Password
			}
			if body.PrivateKeyPath == "" {
				body.PrivateKeyPath = sshCfg.PrivateKeyPath
			}
			if body.Port == 0 {
				body.Port = sshCfg.Port
			}
			if body.User == "" {
				body.User = sshCfg.User
			}
			if len(body.ChainNames) == 0 {
				body.ChainNames = sshCfg.ChainNames
			}
			if len(body.ExpectKeywords) == 0 {
				body.ExpectKeywords = sshCfg.ExpectKeywords
			}
			sshCfg = body
		}
	}
	sshCfg.Enabled = true
	cctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	res := diag.RunSSHCheck(cctx, sshCfg)
	c.JSON(http.StatusOK, res)
}
