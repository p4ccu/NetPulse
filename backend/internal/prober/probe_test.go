package prober

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"netpulse/internal/model"
)

func TestProbeURLSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res := ProbeURL(context.Background(), srv.URL, 3*time.Second)
	if !res.Success || res.HTTPStatus != 200 {
		t.Fatalf("探测应成功: %+v", res)
	}
	if res.TCPMS <= 0 || res.TotalMS <= 0 {
		t.Errorf("TCP / Total 耗时应大于 0: %+v", res)
	}
	if res.RemoteIP != "127.0.0.1" {
		t.Errorf("远程 IP 应为 127.0.0.1: %q", res.RemoteIP)
	}
	if res.ErrorType != model.ErrNone {
		t.Errorf("成功时不应有错误类型: %q", res.ErrorType)
	}
}

func TestProbeURLHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	res := ProbeURL(context.Background(), srv.URL, 3*time.Second)
	if res.Success {
		t.Fatal("HTTP 500 不应判定为成功")
	}
	if res.HTTPStatus != 500 || res.ErrorType != model.ErrHTTPError {
		t.Errorf("应归类为 HTTP_ERROR: %+v", res)
	}
}

func TestProbeURLConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	res := ProbeURL(context.Background(), "http://"+addr+"/", 2*time.Second)
	if res.Success {
		t.Fatal("连接已关闭端口不应成功")
	}
	if res.ErrorType == "" {
		t.Errorf("应给出规范化错误分类: %+v", res)
	}
}

func TestProbeURLInvalid(t *testing.T) {
	res := ProbeURL(context.Background(), "not a url", time.Second)
	if res.Success || res.ErrorType != model.ErrUnknown {
		t.Errorf("非法 URL 应返回 UNKNOWN: %+v", res)
	}
}

func TestClassifyError(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name string
		err  error
		snap traceSnapshot
		want string
	}{
		{"DNS 超时", context.DeadlineExceeded, traceSnapshot{dnsStart: now}, model.ErrDNSTimeout},
		{"TCP 超时", context.DeadlineExceeded, traceSnapshot{dnsStart: now, dnsDone: now, connStart: now}, model.ErrTCPTimeout},
		{"TLS 握手超时", context.DeadlineExceeded, traceSnapshot{dnsStart: now, dnsDone: now, connStart: now, connDone: now, tlsStart: now}, model.ErrTLSHandshakeTimeout},
		{"TTFB 超时", context.DeadlineExceeded, traceSnapshot{connStart: now, connDone: now, tlsStart: now, tlsDone: now, wroteReq: now, gotConn: true}, model.ErrTTFBTimeout},
		{"TLS EOF", errors.New("remote error: tls: EOF"), traceSnapshot{tlsStart: now}, model.ErrTLSEOF},
		{"连接被拒绝", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, traceSnapshot{connStart: now}, model.ErrTCPRefused},
		{"DNS 解析失败", fmt.Errorf("dial tcp: lookup example.invalid: no such host"), traceSnapshot{}, model.ErrDNSError},
		{"网络不可达", errors.New("connect: network is unreachable"), traceSnapshot{}, model.ErrUnreachable},
		{"未知错误", errors.New("something weird"), traceSnapshot{}, model.ErrUnknown},
		{"无错误", nil, traceSnapshot{}, model.ErrNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyError(tc.err, tc.snap); got != tc.want {
				t.Errorf("classifyError() = %q, want %q", got, tc.want)
			}
		})
	}
}

// 301/302/307/308 重定向视为连通成功（success=true），不跟随跳转、不误报 HTTP_ERROR，
// 且记录首跳完整耗时。模拟 gemini.google.com / douyin.com / weixin.qq.com 未登录跳转。
func TestProbeURLRedirectTreatedAsSuccess(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		hits := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			if r.URL.Path == "/login" {
				w.WriteHeader(http.StatusOK)
				return
			}
			http.Redirect(w, r, "/login", code)
		}))
		res := ProbeURL(context.Background(), srv.URL+"/", 3*time.Second)
		srv.Close()
		if !res.Success {
			t.Errorf("HTTP %d 重定向应判定成功: %+v", code, res)
		}
		if res.HTTPStatus != code {
			t.Errorf("应记录实际首跳状态码 %d: got %d", code, res.HTTPStatus)
		}
		if res.ErrorType != model.ErrNone {
			t.Errorf("重定向不应归类错误: %q", res.ErrorType)
		}
		if res.TCPMS <= 0 || res.TotalMS <= 0 || res.TTFBMS <= 0 {
			t.Errorf("首跳五段耗时应完整记录: %+v", res)
		}
		if hits != 1 {
			t.Errorf("不应跟随重定向（期望仅 1 次请求）: hits=%d", hits)
		}
	}
}

// 探测请求应携带常规现代浏览器 UA 与语言头，避免微信/抖音拦截
func TestProbeURLBrowserUserAgent(t *testing.T) {
	var gotUA, gotLang, gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotLang = r.Header.Get("Accept-Language")
		gotAccept = r.Header.Get("Accept")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res := ProbeURL(context.Background(), srv.URL, 3*time.Second)
	if !res.Success {
		t.Fatalf("探测应成功: %+v", res)
	}
	if !strings.Contains(gotUA, "Mozilla/5.0") || !strings.Contains(gotUA, "Chrome/") {
		t.Errorf("User-Agent 应为现代浏览器: %q", gotUA)
	}
	if gotLang == "" || !strings.Contains(gotLang, "zh-CN") {
		t.Errorf("应携带 Accept-Language: %q", gotLang)
	}
	if !strings.Contains(gotAccept, "text/html") {
		t.Errorf("Accept 应为浏览器常见值: %q", gotAccept)
	}
}

func TestProbeTargetFillsIdentity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()

	p := New(nil, nil, nil)
	target := model.Target{ID: "t1", Name: "测试目标", URL: srv.URL, Region: model.RegionDomestic, TimeoutMS: 3000}
	res := p.ProbeTarget(context.Background(), target)
	if res.TargetID != "t1" || res.TargetName != "测试目标" || res.Region != model.RegionDomestic {
		t.Errorf("身份字段未填充: %+v", res)
	}
	if !res.Success || res.HTTPStatus != 204 {
		t.Errorf("探测结果异常: %+v", res)
	}
}
