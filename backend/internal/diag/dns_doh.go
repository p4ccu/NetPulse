package diag

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	urlpkg "net/url"
	"strings"
	"time"

	"github.com/miekg/dns"

	"netpulse/internal/netutil"
)

// dohTarget 公共 DNS 的 DoH 直连基准（不走 53 端口，避免被旁路由透明劫持）
type dohTarget struct {
	label    string
	wireURLs []string // RFC 8484 wireformat（POST application/dns-message）
	jsonURL  string   // 可选 JSON API 回退（alidns/dnspod 的 /resolve）
}

var publicDoHTargets = []dohTarget{
	{
		label:    "alidns",
		wireURLs: []string{"https://223.5.5.5/dns-query", "https://dns.alidns.com/dns-query"},
		jsonURL:  "https://dns.alidns.com/resolve",
	},
	{
		label:    "dnspod",
		wireURLs: []string{"https://doh.pub/dns-query", "https://1.12.12.12/dns-query"},
		jsonURL:  "https://doh.pub/resolve",
	},
}

const dohQueryTimeout = 5 * time.Second

// dohHTTPClient 直连公网 DoH（禁用环境代理与连接复用），TLS 走系统 CA
var dohHTTPClient = &http.Client{
	Timeout: dohQueryTimeout,
	Transport: &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: 4 * time.Second,
		DisableKeepAlives:     true,
	},
}

// queryDoH 通过 HTTPS/443 的 DoH 解析 A 记录：优先 RFC 8484 wireformat，失败回退 JSON API
func queryDoH(ctx context.Context, target dohTarget, domain string) DNSProbeResult {
	res := DNSProbeResult{Label: target.label, Method: "doh", Answers: []string{}}
	if len(target.wireURLs) == 0 && target.jsonURL == "" {
		res.Error = "未配置 DoH 端点"
		res.RCode = "SKIPPED"
		return res
	}
	if len(target.wireURLs) > 0 {
		res.Server = target.wireURLs[0]
	}

	start := time.Now()
	lastErr := ""
	for _, u := range target.wireURLs {
		answers, rcode, err := dohExchangeWire(ctx, u, domain)
		if err != nil {
			lastErr = fmt.Sprintf("wireformat %s: %v", u, err)
			continue
		}
		finishDoHResult(&res, u, answers, rcode, start)
		return res
	}
	if target.jsonURL != "" {
		answers, rcode, err := dohExchangeJSON(ctx, target.jsonURL, domain)
		if err == nil {
			finishDoHResult(&res, target.jsonURL, answers, rcode, start)
			return res
		}
		lastErr = fmt.Sprintf("%s; json %s: %v", lastErr, target.jsonURL, err)
	}
	res.RTTMS = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	res.RCode = "ERROR"
	res.Error = truncateMsg("DoH 查询失败: "+lastErr, 200)
	lower := strings.ToLower(lastErr)
	res.Timeout = strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline") || errors.Is(ctx.Err(), context.DeadlineExceeded)
	return res
}

func finishDoHResult(res *DNSProbeResult, usedURL string, answers []string, rcode string, start time.Time) {
	res.Server = usedURL
	res.RCode = rcode
	res.Answers = answers
	for _, ip := range answers {
		if netutil.IsFakeIP(ip) {
			res.FakeIP = true
		}
		if netutil.IsULA(ip) {
			res.ULA = true
		}
	}
	res.Resolved = len(answers) > 0
	res.RTTMS = round2(float64(time.Since(start).Microseconds()) / 1000.0)
	res.Note = "DoH 直连基准（HTTPS/443，绕过 UDP/53 劫持）"
}

// dohExchangeWire RFC 8484：POST application/dns-message
func dohExchangeWire(ctx context.Context, endpoint, domain string) ([]string, string, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	msg.RecursionDesired = true
	buf, err := msg.Pack()
	if err != nil {
		return nil, "", err
	}
	cctx, cancel := context.WithTimeout(ctx, dohQueryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, endpoint, bytes.NewReader(buf))
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := dohHTTPClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var r dns.Msg
	if err := r.Unpack(body); err != nil {
		return nil, "", fmt.Errorf("解析 DNS 报文失败: %w", err)
	}
	answers := []string{}
	for _, ans := range r.Answer {
		if a, ok := ans.(*dns.A); ok && a.A != nil {
			answers = append(answers, a.A.String())
		}
	}
	return answers, dns.RcodeToString[r.Rcode], nil
}

// dohExchangeJSON JSON API 回退（GET /resolve?name=&type=A）
func dohExchangeJSON(ctx context.Context, endpoint, domain string) ([]string, string, error) {
	u, err := urlpkg.Parse(endpoint)
	if err != nil {
		return nil, "", err
	}
	q := u.Query()
	q.Set("name", domain)
	q.Set("type", "A")
	u.RawQuery = q.Encode()

	cctx, cancel := context.WithTimeout(ctx, dohQueryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := dohHTTPClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Status int `json:"Status"`
		Answer []struct {
			Name string `json:"name"`
			Type int    `json:"type"`
			TTL  int    `json:"TTL"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, "", err
	}
	answers := []string{}
	for _, a := range parsed.Answer {
		if a.Type == 1 && a.Data != "" {
			answers = append(answers, a.Data)
		}
	}
	rcode := dns.RcodeToString[parsed.Status]
	if rcode == "" {
		rcode = "UNKNOWN"
	}
	return answers, rcode, nil
}
