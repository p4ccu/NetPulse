// Package netutil 提供 IP 分类与解析的公共工具函数。
package netutil

import (
	"net/netip"
	"strings"
)

var (
	fakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")
	ulaPrefix    = netip.MustParsePrefix("fc00::/7")
)

// IsFakeIP 判断是否为 Clash/Mihomo Fake-IP 段（198.18.0.0/15）。
func IsFakeIP(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	return fakeIPPrefix.Contains(addr.Unmap())
}

// IsULA 判断是否为 IPv6 唯一本地地址（fc00::/7，含 fd00::/8）。
func IsULA(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	return addr.Is6() && ulaPrefix.Contains(addr)
}

// IsIPv6 判断字符串是否为 IPv6 字面量。
func IsIPv6(ip string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	return addr.Is6()
}

// ValidIP 判断字符串是否为合法 IP。
func ValidIP(ip string) bool {
	_, err := netip.ParseAddr(strings.TrimSpace(ip))
	return err == nil
}

// StripZone 去掉 IPv6 地址的 zone 后缀与 CIDR 前缀。
func StripZone(addr string) string {
	s := strings.TrimSpace(addr)
	if i := strings.Index(s, "%"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	return s
}

// NormalizeDomain 规范化用户输入的域名（去掉协议、路径、端口与首尾空白，转小写）。
func NormalizeDomain(raw string) string {
	d := strings.TrimSpace(strings.ToLower(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if i := strings.Index(d, ":"); i >= 0 {
		// 非 IPv6 字面量的端口
		if strings.Count(d, ":") == 1 {
			d = d[:i]
		}
	}
	return strings.TrimSuffix(d, ".")
}
