package diag

import (
	"context"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"netpulse/internal/config"
)

var sshChainRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// RunSSHCheck 阶段 5：只读 SSH 探针（nf_conntrack 使用率 + nft 绕过规则检查）
func RunSSHCheck(ctx context.Context, cfg config.SSHConfig) *SSHCheckResult {
	start := time.Now()
	res := &SSHCheckResult{
		Enabled:         cfg.Enabled,
		Host:            cfg.Host,
		Chains:          map[string]string{},
		ExpectKeywords:  append([]string{}, cfg.ExpectKeywords...),
		FoundKeywords:   []string{},
		MissingKeywords: []string{},
	}
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()

	if strings.TrimSpace(cfg.Host) == "" {
		res.Error = "未配置软路由 SSH 地址"
		return res
	}
	auth, err := sshAuthMethods(cfg)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	target := net.JoinHostPort(strings.TrimSpace(cfg.Host), strconv.Itoa(cfg.Port))
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(cctx, "tcp", target)
	if err != nil {
		res.Error = "SSH 连接失败: " + err.Error()
		return res
	}
	defer conn.Close()
	if dl, ok := cctx.Deadline(); ok {
		_ = conn.SetDeadline(dl) // 硬超时，避免远端命令卡死
	}
	clientCfg := &ssh.ClientConfig{
		User: cfg.User,
		Auth: auth,
		// 内网软路由只读探针：不维护 known_hosts，首次连接即信任（README 已说明安全边界）
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         6 * time.Second,
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, target, clientCfg)
	if err != nil {
		res.Error = "SSH 认证/握手失败: " + err.Error()
		return res
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()
	res.OK = true

	// 1) conntrack 使用率
	if out, err := runSSHCmd(client, "cat /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_max"); err == nil {
		fields := strings.Fields(out)
		if len(fields) >= 2 {
			res.ConntrackCount, _ = strconv.ParseInt(fields[0], 10, 64)
			res.ConntrackMax, _ = strconv.ParseInt(fields[1], 10, 64)
			if res.ConntrackMax > 0 {
				res.ConntrackUsagePct = round2(float64(res.ConntrackCount) / float64(res.ConntrackMax) * 100)
			}
		}
	}

	// 2) nft fw4 链内容与关键字检查
	var combined strings.Builder
	for _, chain := range cfg.ChainNames {
		if !sshChainRe.MatchString(chain) {
			continue
		}
		// 固定命令模板，链名已通过白名单正则校验，无用户输入拼接风险
		out, err := runSSHCmd(client, "nft list chain inet fw4 "+chain+" 2>/dev/null || true")
		if err != nil {
			out = ""
		}
		res.Chains[chain] = truncateMsg(strings.TrimSpace(out), 4000)
		combined.WriteString(out)
		combined.WriteString("\n")
	}
	for _, kw := range cfg.ExpectKeywords {
		kw = strings.TrimSpace(kw)
		if kw == "" {
			continue
		}
		if strings.Contains(combined.String(), kw) {
			res.FoundKeywords = append(res.FoundKeywords, kw)
		} else {
			res.MissingKeywords = append(res.MissingKeywords, kw)
		}
	}
	res.RulesMissing = len(res.MissingKeywords) > 0
	return res
}

func sshAuthMethods(cfg config.SSHConfig) ([]ssh.AuthMethod, error) {
	methods := []ssh.AuthMethod{}
	if keyPath := strings.TrimSpace(cfg.PrivateKeyPath); keyPath != "" {
		b, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("读取 SSH 私钥失败: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥失败（不支持带口令私钥）: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		methods = append(methods, ssh.Password(cfg.Password))
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("SSH 未配置密码或私钥")
	}
	return methods, nil
}

func runSSHCmd(client *ssh.Client, cmd string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(cmd)
	return string(out), err
}
