//go:build windows
// +build windows

package tls

func (s *Server) watchReloadSignal(keyPath, certPath, password string) {
	// SIGHUP hot-reload is not supported on Windows; use cert_check_rate instead.
}
