package pinger

import (
	"context"
	"testing"
	"time"
)

func TestParseOutputIputils(t *testing.T) {
	res := Result{}
	text := `PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.

--- 1.1.1.1 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 4005ms
rtt min/avg/max/mdev = 1.123/2.345/3.456/0.789 ms
`
	parseOutput(&res, text)
	if res.Sent != 5 || res.Received != 5 || res.LossPct != 0 {
		t.Errorf("收发统计解析错误: %+v", res)
	}
	if res.MinMS != 1.123 || res.AvgMS != 2.345 || res.MaxMS != 3.456 || res.JitterMS != 0.789 {
		t.Errorf("RTT 解析错误: %+v", res)
	}
}

func TestParseOutputBusyboxWithLoss(t *testing.T) {
	res := Result{}
	text := `5 packets transmitted, 4 packets received, 20% packet loss
round-trip min/avg/max = 0.5/1.5/2.5 ms`
	parseOutput(&res, text)
	if res.Sent != 5 || res.Received != 4 || res.LossPct != 20 {
		t.Errorf("丢包解析错误: %+v", res)
	}
	if res.MinMS != 0.5 || res.AvgMS != 1.5 || res.MaxMS != 2.5 || res.JitterMS != 2.0 {
		t.Errorf("无 mdev 时抖动应取 max-min: %+v", res)
	}
}

func TestPingInvalidIP(t *testing.T) {
	res := Ping(context.Background(), "not-an-ip", 3, time.Second, 2*time.Second)
	if res.OK || res.Error != "invalid ip" {
		t.Errorf("非法 IP 应直接返回错误: %+v", res)
	}
}
