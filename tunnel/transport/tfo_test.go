package transport

import (
	"context"
	"io"
	"net"
	"testing"
)

func TestListenTCPWithAndWithoutFastOpen(t *testing.T) {
	for _, fastOpen := range []bool{false, true} {
		ln, err := listenTCP(context.Background(), "tcp", "127.0.0.1:0", fastOpen)
		if err != nil {
			t.Fatalf("listenTCP(fastOpen=%v) failed: %v", fastOpen, err)
		}

		done := make(chan error, 1)
		go func() {
			conn, aerr := ln.Accept()
			if aerr != nil {
				done <- aerr
				return
			}
			defer conn.Close()
			_, cerr := io.Copy(conn, conn)
			done <- cerr
		}()

		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			_ = ln.Close()
			t.Fatalf("dial(fastOpen=%v) failed: %v", fastOpen, err)
		}
		if _, err := c.Write([]byte("ping")); err != nil {
			_ = c.Close()
			_ = ln.Close()
			t.Fatalf("write failed: %v", err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			_ = c.Close()
			_ = ln.Close()
			t.Fatalf("read failed: %v", err)
		}
		if string(buf) != "ping" {
			t.Fatalf("unexpected echo %q", string(buf))
		}
		_ = c.Close()
		_ = ln.Close()
		if err := <-done; err != nil {
			t.Fatalf("server echo failed: %v", err)
		}
	}
}
