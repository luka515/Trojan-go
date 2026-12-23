//go:build !windows
// +build !windows

package tls

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/log"
)

func (s *Server) watchReloadSignal(keyPath, certPath, password string) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	for {
		select {
		case <-sigCh:
			log.Info("received SIGHUP, reloading TLS certificate...")
			if err := s.reloadKeyPair(keyPath, certPath, password); err != nil {
				log.Error(common.NewError("failed to reload TLS certificate on SIGHUP").Base(err))
			} else {
				log.Info("TLS certificate reloaded successfully")
			}
		case <-s.ctx.Done():
			return
		}
	}
}
