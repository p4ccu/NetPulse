package diag

import (
	"context"
	"strings"
	"testing"
	"time"

	"netpulse/internal/config"
)

func TestRunSSHCheckNoHost(t *testing.T) {
	cfg := config.Defaults().SSH
	cfg.Enabled = true
	res := RunSSHCheck(context.Background(), cfg)
	if res.OK || !strings.Contains(res.Error, "未配置") {
		t.Errorf("未配置主机应直接返回错误: %+v", res)
	}
	if res.RulesMissing {
		t.Error("未成功连接时不应判定规则缺失")
	}
}

func TestRunSSHCheckNoAuth(t *testing.T) {
	cfg := config.Defaults().SSH
	cfg.Enabled = true
	cfg.Host = "127.0.0.1"
	res := RunSSHCheck(context.Background(), cfg)
	if res.OK || !strings.Contains(res.Error, "密码或私钥") {
		t.Errorf("缺少凭据应返回明确错误: %+v", res)
	}
}

func TestRunSSHCheckConnectionRefused(t *testing.T) {
	cfg := config.Defaults().SSH
	cfg.Enabled = true
	cfg.Host = "127.0.0.1"
	cfg.Port = 1
	cfg.Password = "x"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res := RunSSHCheck(ctx, cfg)
	if res.OK || !strings.Contains(res.Error, "SSH 连接失败") {
		t.Errorf("连接失败应返回明确错误: %+v", res)
	}
}
