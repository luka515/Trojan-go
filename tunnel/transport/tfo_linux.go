//go:build linux

package transport

import (
	"context"
	"net"
	"syscall"

	"github.com/p4gefau1t/trojan-go/log"
)

const (
	tcpFastOpenOpt   = 23  // Linux TCP_FASTOPEN socket option
	tcpFastOpenQueue = 256 // Maximum pending TFO connections
)

func listenTCP(ctx context.Context, network, address string, fastOpen bool) (net.Listener, error) {
	lc := net.ListenConfig{}
	if fastOpen {
		lc.Control = func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpFastOpenOpt, tcpFastOpenQueue)
			}); err != nil {
				log.Warn("tcp fast open control failed, falling back to normal listen:", err)
				return nil
			}
			if sockErr != nil {
				log.Warn("tcp fast open setsockopt failed, falling back to normal listen:", sockErr)
			}
			return nil
		}
	}
	return lc.Listen(ctx, network, address)
}
