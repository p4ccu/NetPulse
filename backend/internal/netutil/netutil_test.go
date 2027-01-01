package netutil

import "testing"

func TestIsFakeIP(t *testing.T) {
	cases := map[string]bool{
		"198.18.0.1":     true,
		"198.19.255.254": true,
		"198.20.0.1":     false,
		"1.1.1.1":        false,
		"":               false,
		"not-an-ip":      false,
		"192.168.0.1":    false,
	}
	for ip, want := range cases {
		if got := IsFakeIP(ip); got != want {
			t.Errorf("IsFakeIP(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestIsULA(t *testing.T) {
	cases := map[string]bool{
		"fd00::1":      true,
		"fc00::1":      true,
		"fd12:3456::1": true,
		"fe80::1":      false,
		"2400:3200::1": false,
		"192.168.1.1":  false,
		"":             false,
	}
	for ip, want := range cases {
		if got := IsULA(ip); got != want {
			t.Errorf("IsULA(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestIsIPv6AndValidIP(t *testing.T) {
	if !IsIPv6("fd00::1") || IsIPv6("1.1.1.1") || IsIPv6("bad") {
		t.Fatal("IsIPv6 判定错误")
	}
	if !ValidIP("223.5.5.5") || !ValidIP("fd00::1") || ValidIP("223.5.5") || ValidIP("") {
		t.Fatal("ValidIP 判定错误")
	}
}

func TestStripZone(t *testing.T) {
	cases := map[string]string{
		"fe80::1%eth0":    "fe80::1",
		"fd00::1/64":      "fd00::1",
		"fe80::1%eth0/64": "fe80::1",
		"1.2.3.4":         "1.2.3.4",
	}
	for in, want := range cases {
		if got := StripZone(in); got != want {
			t.Errorf("StripZone(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"  WWW.Google.com ":           "www.google.com",
		"https://www.jd.com/path?q=1": "www.jd.com",
		"http://example.com:8080/a":   "example.com",
		"example.com.":                "example.com",
		"":                            "",
	}
	for in, want := range cases {
		if got := NormalizeDomain(in); got != want {
			t.Errorf("NormalizeDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
