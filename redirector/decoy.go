package redirector

import (
	"context"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
)

const DecoyName = "FALLBACK_SERVER"

type FallbackServerConfig struct {
	Enabled      bool   `json:"enabled" yaml:"enabled"`
	ListenAddr   string `json:"listen_addr" yaml:"listen-addr"`
	Mode         string `json:"mode" yaml:"mode"`
	StaticDir    string `json:"static_dir" yaml:"static-dir"`
	ReverseProxy string `json:"reverse_proxy" yaml:"reverse-proxy"`
	ServerHeader string `json:"server_header" yaml:"server-header"`
}

type DecoyConfig struct {
	FallbackServer FallbackServerConfig `json:"fallback_server" yaml:"fallback-server"`
}

func init() {
	config.RegisterConfigCreator(DecoyName, func() interface{} {
		return &DecoyConfig{
			FallbackServer: FallbackServerConfig{
				Enabled:      false,
				ListenAddr:   "127.0.0.1:8080",
				Mode:         "static",
				ServerHeader: "nginx/1.24.0",
			},
		}
	})
}

const defaultDecoyHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Welcome</title>
<style>
body { width: 35em; margin: 0 auto; font-family: Tahoma, Verdana, Arial, sans-serif; color: #222; }
</style>
</head>
<body>
<h1>Welcome</h1>
<p>If you see this page, the web server is successfully installed and working.</p>
</body>
</html>
`

func buildDecoyHandler(cfg FallbackServerConfig) (http.Handler, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		if cfg.ReverseProxy != "" {
			mode = "reverse_proxy"
		} else {
			mode = "static"
		}
	}

	serverHeader := cfg.ServerHeader
	if serverHeader == "" {
		serverHeader = "nginx/1.24.0"
	}

	switch mode {
	case "reverse_proxy":
		if cfg.ReverseProxy == "" {
			return nil, common.NewError("fallback_server mode is reverse_proxy but reverse_proxy URL is empty")
		}
		target, err := url.Parse(cfg.ReverseProxy)
		if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
			return nil, common.NewError("invalid fallback_server reverse_proxy URL: " + cfg.ReverseProxy).Base(err)
		}
		rp := httputil.NewSingleHostReverseProxy(target)
		origDirector := rp.Director
		rp.Director = func(req *http.Request) {
			origDirector(req)
			req.Host = target.Host
		}
		rp.Transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          32,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
		}
		return rp, nil

	case "static":
		var inner http.Handler
		if cfg.StaticDir != "" {
			inner = http.FileServer(http.Dir(cfg.StaticDir))
		} else {
			inner = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" && r.URL.Path != "/index.html" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(defaultDecoyHTML))
			})
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", serverHeader)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			inner.ServeHTTP(w, r)
		}), nil

	default:
		return nil, common.NewError("unknown fallback_server mode: " + cfg.Mode)
	}
}

// StartDecoyServer starts the optional built-in lightweight HTTP fallback server
// when fallback_server.enabled is true in config. It listens synchronously so
// downstream fallback checks immediately succeed, and stops when ctx is canceled.
func StartDecoyServer(ctx context.Context) error {
	rawCfg := config.FromContext(ctx, DecoyName)
	if rawCfg == nil {
		return nil
	}
	cfg := rawCfg.(*DecoyConfig).FallbackServer
	if !cfg.Enabled {
		return nil
	}
	_, err := startDecoyServerWithConfig(ctx, cfg)
	return err
}

func startDecoyServerWithConfig(ctx context.Context, cfg FallbackServerConfig) (net.Addr, error) {
	handler, err := buildDecoyHandler(cfg)
	if err != nil {
		return nil, err
	}
	listenAddr := cfg.ListenAddr
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8080"
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, common.NewError("failed to listen built-in fallback server on " + listenAddr).Base(err)
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	go func() {
		log.Info("built-in fallback decoy server listening on", ln.Addr().String(), "mode:", cfg.Mode)
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Error("built-in fallback decoy server error:", err)
		}
	}()

	return ln.Addr(), nil
}
