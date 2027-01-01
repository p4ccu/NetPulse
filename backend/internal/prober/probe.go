// Package prober 实现基于 net/http/httptrace 的定时拨测。
package prober

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"netpulse/internal/model"
	"netpulse/internal/netutil"
)

// traceTimes 记录一次请求各阶段时间戳
type traceTimes struct {
	mu                                     sync.Mutex
	dnsStart, dnsDone, connStart, connDone time.Time
	tlsStart, tlsDone, wroteReq, firstByte time.Time
	gotConn                                bool
}

func (t *traceTimes) mark(dst *time.Time) {
	t.mu.Lock()
	*dst = time.Now()
	t.mu.Unlock()
}

// markStart 仅在该时间戳尚未设置时写入（忽略重试握手产生的多个 ConnectStart）
func (t *traceTimes) markStart(dst *time.Time) {
	t.mu.Lock()
	if dst.IsZero() {
		*dst = time.Now()
	}
	t.mu.Unlock()
}

func (t *traceTimes) markConnDone() {
	t.mu.Lock()
	t.connDone = time.Now()
	t.mu.Unlock()
}

func (t *traceTimes) markGotConn() {
	t.mu.Lock()
	t.gotConn = true
	t.mu.Unlock()
}

type traceSnapshot struct {
	dnsStart, dnsDone, connStart, connDone time.Time
	tlsStart, tlsDone, wroteReq, firstByte time.Time
	gotConn                                bool
}

func (t *traceTimes) snapshot() traceSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	return traceSnapshot{
		dnsStart: t.dnsStart, dnsDone: t.dnsDone, connStart: t.connStart, connDone: t.connDone,
		tlsStart: t.tlsStart, tlsDone: t.tlsDone, wroteReq: t.wroteReq, firstByte: t.firstByte, gotConn: t.gotConn,
	}
}

// probeUserAgent 使用常规现代浏览器 UA，避免微信/抖音等站点直接拦截探测请求
const probeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

// ProbeURL 对单个 URL 发起一次完整拨测，直连（不使用环境代理与连接复用）
func ProbeURL(ctx context.Context, rawURL string, timeout time.Duration) model.ProbeResult {
	start := time.Now()
	res := model.ProbeResult{URL: rawURL, TS: start.UnixMilli()}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		res.ErrorType = model.ErrUnknown
		res.ErrorMsg = "invalid url: " + rawURL
		return res
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr := &traceTimes{}
	trace := &httptrace.ClientTrace{
		DNSStart:             func(httptrace.DNSStartInfo) { tr.markStart(&tr.dnsStart) },
		DNSDone:              func(httptrace.DNSDoneInfo) { tr.mark(&tr.dnsDone) },
		ConnectStart:         func(_, _ string) { tr.markStart(&tr.connStart) },
		ConnectDone:          func(_, _ string, _ error) { tr.markConnDone() },
		TLSHandshakeStart:    func() { tr.markStart(&tr.tlsStart) },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { tr.mark(&tr.tlsDone) },
		GotConn:              func(httptrace.GotConnInfo) { tr.markGotConn() },
		WroteRequest:         func(httptrace.WroteRequestInfo) { tr.mark(&tr.wroteReq) },
		GotFirstResponseByte: func() { tr.mark(&tr.firstByte) },
	}

	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		Proxy: nil, // 直连探测，避免环境代理干扰测量
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			tr.markStart(&tr.connStart)
			conn, err := dialer.DialContext(dctx, network, addr)
			if err != nil {
				return nil, err
			}
			if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
				ip := ta.IP.String()
				tr.mu.Lock()
				res.RemoteIP = ip
				res.IsFakeIP = netutil.IsFakeIP(ip)
				tr.mu.Unlock()
			}
			return conn, nil
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// 不跟随重定向：仅对首跳做完整五段计时；301/302/307/308 视为可达（success=true），
		// 避免 gemini.google.com / douyin.com / weixin.qq.com 未登录跳转被误报 HTTP_ERROR
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(cctx, trace), http.MethodGet, rawURL, nil)
	if err != nil {
		res.ErrorType = model.ErrUnknown
		res.ErrorMsg = err.Error()
		return res
	}
	req.Header.Set("User-Agent", probeUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := client.Do(req)
	end := time.Now()
	if err != nil {
		res.ErrorType = classifyError(err, tr.snapshot())
		res.ErrorMsg = truncate(err.Error(), 280)
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		res.HTTPStatus = resp.StatusCode
		// 2xx 与 3xx（重定向）均判定为连通成功；4xx/5xx 才记为 HTTP_ERROR
		res.Success = resp.StatusCode >= 200 && resp.StatusCode < 400
		if !res.Success {
			res.ErrorType = model.ErrHTTPError
			res.ErrorMsg = fmt.Sprintf("http status %d", resp.StatusCode)
		}
	}

	snap := tr.snapshot()
	res.DNSMS = round2(spanMS(snap.dnsStart, snap.dnsDone))
	res.TCPMS = round2(spanMS(snap.connStart, snap.connDone))
	res.TLSMS = round2(spanMS(snap.tlsStart, snap.tlsDone))
	ref := snap.wroteReq
	if ref.IsZero() {
		ref = firstNonZero(snap.tlsDone, snap.connDone)
	}
	res.TTFBMS = round2(spanMS(ref, snap.firstByte))
	res.TotalMS = round2(float64(end.Sub(start).Microseconds()) / 1000.0)
	return res
}

// classifyError 将底层错误归一化为标准错误分类
func classifyError(err error, s traceSnapshot) string {
	if err == nil {
		return model.ErrNone
	}
	lower := strings.ToLower(err.Error())
	isTimeout := errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		isTimeout = true
	}
	if strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded") {
		isTimeout = true
	}

	switch {
	case errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(lower, "connection refused"):
		return model.ErrTCPRefused
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(lower, "eof"):
		return model.ErrTLSEOF
	case isTimeout:
		if !s.dnsStart.IsZero() && s.dnsDone.IsZero() {
			return model.ErrDNSTimeout
		}
		if !s.connStart.IsZero() && s.connDone.IsZero() {
			return model.ErrTCPTimeout
		}
		if !s.tlsStart.IsZero() && s.tlsDone.IsZero() {
			return model.ErrTLSHandshakeTimeout
		}
		if (s.gotConn || !s.wroteReq.IsZero()) && s.firstByte.IsZero() {
			return model.ErrTTFBTimeout
		}
		return model.ErrTCPTimeout
	case strings.Contains(lower, "tls") || strings.Contains(lower, "x509") || strings.Contains(lower, "handshake"):
		return model.ErrTLSEOF
	case strings.Contains(lower, "no such host") || strings.Contains(lower, "dns"):
		return model.ErrDNSError
	case strings.Contains(lower, "network is unreachable") || strings.Contains(lower, "no route to host"):
		return model.ErrUnreachable
	case strings.Contains(lower, "connection reset") || strings.Contains(lower, "broken pipe"):
		return model.ErrTLSEOF
	default:
		return model.ErrUnknown
	}
}

func spanMS(a, b time.Time) float64 {
	if a.IsZero() || b.IsZero() || b.Before(a) {
		return 0
	}
	return float64(b.Sub(a).Microseconds()) / 1000.0
}

func firstNonZero(ts ...time.Time) time.Time {
	for _, t := range ts {
		if !t.IsZero() {
			return t
		}
	}
	return time.Time{}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
