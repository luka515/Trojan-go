//go:build !linux

package transport

import (
	"context"
	"net"
)

func listenTCP(ctx context.Context, network, address string, _ bool) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, network, address)
}
