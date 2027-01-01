// Package netinfo 采集宿主机网络环境（网卡 / 路由 / DNS / 代理）并做自动隐患检测。
package netinfo

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"netpulse/internal/netutil"
)

// Interface 网卡信息
type Interface struct {
	Name     string   `json:"name"`
	MTU      int      `json:"mtu"`
	MAC      string   `json:"mac"`
	Flags    []string `json:"flags"`
	Up       bool     `json:"up"`
	Loopback bool     `json:"loopback"`
	IPv4     []string `json:"ipv4"`
	IPv6     []string `json:"ipv6"`
}

// Warning 自动隐患告警
type Warning struct {
	Code   string `json:"code"`
	Level  string `json:"level"` // info | warning | critical
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// Info 网络环境快照
type Info struct {
	Hostname         string            `json:"hostname"`
	CollectedAt      int64             `json:"collectedAt"`
	Interfaces       []Interface       `json:"interfaces"`
	DefaultGatewayV4 string            `json:"defaultGatewayV4"`
	DefaultGatewayV6 string            `json:"defaultGatewayV6"`
	DNS              []string          `json:"dns"`
	ProxyEnv         map[string]string `json:"proxyEnv"`
	Warnings         []Warning         `json:"warnings"`
	HasIPv6ULA       bool              `json:"hasIpv6Ula"`
	HasIPv6DNS       bool              `json:"hasIpv6Dns"`
	MainRouterIP     string            `json:"mainRouterIp"`
	BypassRouterIP   string            `json:"bypassRouterIp"`
	BypassDNS        string            `json:"bypassDns"`
}

// Inspector 网络环境采集器
type Inspector struct {
	resolvPath string
	routePath  string
	route6Path string
}

// New 创建采集器
func New() *Inspector {
	return &Inspector{
		resolvPath: "/etc/resolv.conf",
		routePath:  "/proc/net/route",
		route6Path: "/proc/net/ipv6_route",
	}
}

// DefaultGatewayV4 仅读取 IPv4 默认网关（供定时 Ping 主路由做自动兜底）
func (i *Inspector) DefaultGatewayV4() string {
	if gws := parseProcRoute(i.routePath); len(gws) > 0 {
		return gws[0]
	}
	return ""
}

// SystemDNS 返回 /etc/resolv.conf 中的 nameserver 列表
func SystemDNS() []string { return parseResolvConf("/etc/resolv.conf") }

// Collect 采集完整网络环境；mainRouterIP / bypassRouterIP / bypassDNS 来自设置，用于隐患判定
func (i *Inspector) Collect(mainRouterIP, bypassRouterIP, bypassDNS string) Info {
	host, _ := os.Hostname()
	info := Info{
		Hostname:       host,
		CollectedAt:    time.Now().UnixMilli(),
		ProxyEnv:       map[string]string{},
		DNS:            parseResolvConf(i.resolvPath),
		MainRouterIP:   mainRouterIP,
		BypassRouterIP: bypassRouterIP,
		BypassDNS:      bypassDNS,
	}
	if gws := parseProcRoute(i.routePath); len(gws) > 0 {
		info.DefaultGatewayV4 = gws[0]
	}
	if gw6 := parseProcRoute6(i.route6Path); gw6 != "" {
		info.DefaultGatewayV6 = gw6
	}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, ifc := range ifaces {
			item := Interface{
				Name:     ifc.Name,
				MTU:      ifc.MTU,
				MAC:      ifc.HardwareAddr.String(),
				Up:       ifc.Flags&net.FlagUp != 0,
				Loopback: ifc.Flags&net.FlagLoopback != 0,
				IPv4:     []string{},
				IPv6:     []string{},
			}
			for _, f := range strings.Split(ifc.Flags.String(), "|") {
				if f != "" {
					item.Flags = append(item.Flags, f)
				}
			}
			if addrs, err := ifc.Addrs(); err == nil {
				for _, a := range addrs {
					var ip net.IP
					switch v := a.(type) {
					case *net.IPNet:
						ip = v.IP
					case *net.IPAddr:
						ip = v.IP
					}
					if ip == nil {
						continue
					}
					if v4 := ip.To4(); v4 != nil {
						item.IPv4 = append(item.IPv4, v4.String())
					} else if ip.To16() != nil {
						item.IPv6 = append(item.IPv6, ip.String())
					}
				}
			}
			info.Interfaces = append(info.Interfaces, item)
		}
	}

	for _, key := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"} {
		if v := os.Getenv(key); v != "" {
			info.ProxyEnv[key] = v
		}
	}

	info.HasIPv6ULA, info.HasIPv6DNS = false, false
	for _, d := range info.DNS {
		if strings.Contains(d, ":") {
			info.HasIPv6DNS = true
		}
		if netutil.IsULA(netutil.StripZone(d)) {
			info.HasIPv6ULA = true
		}
	}
	for _, ifc := range info.Interfaces {
		if ifc.Loopback {
			continue
		}
		for _, a := range ifc.IPv6 {
			if netutil.IsULA(a) {
				info.HasIPv6ULA = true
			}
		}
	}
	info.Warnings = buildWarnings(info)
	return info
}

func buildWarnings(info Info) []Warning {
	out := []Warning{}
	if info.HasIPv6ULA {
		out = append(out, Warning{
			Code:   "IPV6_ULA",
			Level:  "warning",
			Title:  "存在 IPv6 私有 ULA 地址（fd00::/8）",
			Detail: "检测到 fc00::/7 私有 IPv6 地址或 ULA DNS。若旁路由未正确下发 IPv6 DNS，客户端可能优先走 IPv6 而绕过 IPv4 旁路由 DNS，导致分流或 Fake-IP 失效。",
		})
	}
	if info.HasIPv6DNS && info.BypassDNS != "" && !netutil.IsIPv6(info.BypassDNS) {
		out = append(out, Warning{
			Code:  "IPV6_DNS_PRIORITY",
			Level: "warning",
			Title: "IPv6 DNS 抢占 IPv4 旁路由 DNS",
			Detail: fmt.Sprintf("系统 DNS 包含 IPv6 地址（%s），而已配置的旁路由 DNS 为 IPv4（%s）。建议在 DHCP 中关闭 IPv6 DNS 下发，或显式指定旁路由 DNS。",
				strings.Join(filterIPv6(info.DNS), ", "), info.BypassDNS),
		})
	}
	if len(info.DNS) == 0 {
		out = append(out, Warning{
			Code:   "NO_DNS",
			Level:  "critical",
			Title:  "未检测到可用 DNS 配置",
			Detail: "/etc/resolv.conf 中没有 nameserver 记录，域名解析将失败。",
		})
	}
	if info.DefaultGatewayV4 == "" && len(info.Interfaces) > 0 {
		out = append(out, Warning{
			Code:   "NO_DEFAULT_GATEWAY",
			Level:  "warning",
			Title:  "未检测到 IPv4 默认网关",
			Detail: "无法自动识别主路由，请在设置页手动填写主路由 IP 以启用局域网基线检测。",
		})
	}
	if len(info.ProxyEnv) > 0 {
		out = append(out, Warning{
			Code:   "PROXY_ENV",
			Level:  "info",
			Title:  "检测到系统代理环境变量",
			Detail: "NetPulse 拨测默认直连（不使用环境代理），代理变量仅作展示。",
		})
	}
	return out
}

func filterIPv6(list []string) []string {
	out := []string{}
	for _, s := range list {
		if strings.Contains(s, ":") {
			out = append(out, s)
		}
	}
	return out
}

// parseResolvConf 解析 /etc/resolv.conf 的 nameserver
func parseResolvConf(path string) []string {
	out := []string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			ip := netutil.StripZone(fields[1])
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	return out
}

// parseProcRoute 解析 /proc/net/route，返回 IPv4 默认网关（小端十六进制）
func parseProcRoute(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	out := []string{}
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		dest, gateway, flags := fields[1], fields[2], fields[3]
		if dest != "00000000" {
			continue
		}
		fl, err := strconv.ParseUint(flags, 16, 32)
		if err != nil || fl&0x2 == 0 {
			continue
		}
		if ip := hexToIPv4LE(gateway); ip != "" {
			out = append(out, ip)
		}
	}
	return out
}

func hexToIPv4LE(h string) string {
	if len(h) != 8 {
		return ""
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 4 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
}

// parseProcRoute6 解析 /proc/net/ipv6_route 的默认路由下一跳
func parseProcRoute6(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	zeros := strings.Repeat("0", 32)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		if fields[0] != zeros || fields[1] != "00" {
			continue
		}
		nextHop := fields[4]
		if nextHop == zeros {
			continue
		}
		raw, err := hex.DecodeString(nextHop)
		if err != nil || len(raw) != 16 {
			continue
		}
		if ip := net.IP(raw).String(); ip != "" && ip != "::" {
			return ip
		}
	}
	return ""
}
