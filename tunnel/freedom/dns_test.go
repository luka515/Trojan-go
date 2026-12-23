package freedom

import (
	"context"
	"net"
	"testing"
)

func TestOrderIPsHappyEyeballs(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("1.1.1.1"),
		net.ParseIP("1.0.0.1"),
		net.ParseIP("2606:4700:4700::1111"),
		net.ParseIP("2606:4700:4700::1001"),
	}

	interleaved := orderIPs(ips, false)
	if len(interleaved) != 4 {
		t.Fatalf("expected 4 IPs, got %d", len(interleaved))
	}
	if interleaved[0].To4() != nil || interleaved[1].To4() == nil {
		t.Fatalf("expected v6 then v4 interleaving, got %v", interleaved)
	}

	v4First := orderIPs(ips, true)
	if v4First[0].To4() == nil || v4First[1].To4() == nil {
		t.Fatalf("expected v4 first when preferIPv4=true, got %v", v4First)
	}
}

func TestDialHappyEyeballsFallback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err == nil {
			conn.Close()
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	// First candidate is a closed/unreachable IPv6 loopback (or unused port), second is valid IPv4 listener.
	candidates := []net.IP{
		net.ParseIP("::1"),
		net.ParseIP("127.0.0.1"),
	}
	conn, err := dialHappyEyeballs(context.Background(), candidates, tcpAddr.Port, true, true)
	if err != nil {
		t.Fatalf("expected happy eyeballs dial to succeed via IPv4 fallback, got error: %v", err)
	}
	conn.Close()
}
