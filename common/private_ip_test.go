package common

import (
	"net"
	"testing"
)

func TestIsPrivateIP(t *testing.T) {
	privateCases := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:192.168.1.10",
	}
	for _, s := range privateCases {
		if !IsPrivateIP(net.ParseIP(s)) {
			t.Errorf("expected %s to be detected as private", s)
		}
	}

	publicCases := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	}
	for _, s := range publicCases {
		if IsPrivateIP(net.ParseIP(s)) {
			t.Errorf("expected %s to be public", s)
		}
	}
}
