package tls

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/log"
)

func setupACME(ctx context.Context, cfg ACMEConfig, fallbackSNI string) (*autocert.Manager, error) {
	domains := make([]string, 0, len(cfg.Domains))
	for _, d := range cfg.Domains {
		d = strings.TrimSpace(d)
		if d != "" {
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 && strings.TrimSpace(fallbackSNI) != "" {
		domains = append(domains, strings.TrimSpace(fallbackSNI))
	}
	if len(domains) == 0 {
		return nil, common.NewError("ssl.acme.enabled is true but neither ssl.acme.domains nor ssl.sni is specified")
	}

	cacheDir := strings.TrimSpace(cfg.CacheDir)
	if cacheDir == "" {
		cacheDir = filepath.Join(common.GetProgramDir(), "acme-certs")
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, common.NewError("failed to create acme cache dir: " + cacheDir).Base(err)
	}

	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(domains...),
		Cache:      autocert.DirCache(cacheDir),
		Email:      strings.TrimSpace(cfg.Email),
	}
	if dirURL := strings.TrimSpace(cfg.DirectoryURL); dirURL != "" {
		manager.Client = &acme.Client{
			DirectoryURL: dirURL,
		}
	}

	if httpAddr := strings.TrimSpace(cfg.HTTPAddr); httpAddr != "" {
		ln, err := net.Listen("tcp", httpAddr)
		if err != nil {
			return nil, common.NewError("failed to start ACME HTTP-01 listener on " + httpAddr).Base(err)
		}
		srv := &http.Server{
			Handler:           manager.HTTPHandler(nil),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdownCtx)
		}()
		go func() {
			log.Info("ACME HTTP-01 challenge server listening on", ln.Addr().String())
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				log.Error("ACME HTTP-01 server error:", err)
			}
		}()
	}

	log.Info("built-in ACME autocert enabled for domains:", strings.Join(domains, ", "), "cache:", cacheDir)
	return manager, nil
}
