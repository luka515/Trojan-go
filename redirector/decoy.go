package redirector

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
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

func writeNginxError(w http.ResponseWriter, r *http.Request, code int, title string, serverHeader string) {
	w.Header().Set("Server", serverHeader)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	if r.Method == http.MethodHead {
		return
	}
	body := fmt.Sprintf("<html>\r\n<head><title>%s</title></head>\r\n<body>\r\n<center><h1>%s</h1></center>\r\n<hr><center>%s</center>\r\n</body>\r\n</html>\r\n",
		title, title, serverHeader)
	_, _ = io.WriteString(w, body)
}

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
		rp := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				pr.Out.Host = target.Host
				// Strip proxy-identifying headers to mimic a native origin server.
				pr.Out.Header.Del("X-Forwarded-For")
				pr.Out.Header.Del("X-Forwarded-Host")
				pr.Out.Header.Del("X-Forwarded-Proto")
				pr.Out.Header.Del("Forwarded")
				pr.Out.Header.Del("Via")

				inHost := pr.In.Host
				if origin := pr.Out.Header.Get("Origin"); origin != "" {
					if u, err := url.Parse(origin); err == nil && strings.EqualFold(u.Host, inHost) {
						u.Scheme = target.Scheme
						u.Host = target.Host
						pr.Out.Header.Set("Origin", u.String())
					}
				}
				if ref := pr.Out.Header.Get("Referer"); ref != "" {
					if u, err := url.Parse(ref); err == nil && strings.EqualFold(u.Host, inHost) {
						u.Scheme = target.Scheme
						u.Host = target.Host
						pr.Out.Header.Set("Referer", u.String())
					}
				}
			},
			ModifyResponse: func(resp *http.Response) error {
				resp.Header.Del("X-Powered-By")
				if loc := resp.Header.Get("Location"); loc != "" {
					if u, err := url.Parse(loc); err == nil && strings.EqualFold(u.Host, target.Host) {
						u.Scheme = ""
						u.Host = ""
						if u.Path == "" {
							u.Path = "/"
						}
						resp.Header.Set("Location", u.String())
					}
				}
				return nil
			},
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   10 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				ForceAttemptHTTP2:     true,
				MaxIdleConns:          32,
				IdleConnTimeout:       65 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 15 * time.Second,
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
				writeNginxError(w, r, http.StatusBadGateway, "502 Bad Gateway", serverHeader)
			},
		}
		return rp, nil

	case "static":
		var inner http.Handler
		if cfg.StaticDir != "" {
			fsys := http.Dir(cfg.StaticDir)
			fileServer := http.FileServer(fsys)
			inner = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet && r.Method != http.MethodHead {
					writeNginxError(w, r, http.StatusMethodNotAllowed, "405 Not Allowed", serverHeader)
					return
				}
				cleanPath := path.Clean("/" + r.URL.Path)
				f, err := fsys.Open(cleanPath)
				if err != nil {
					writeNginxError(w, r, http.StatusNotFound, "404 Not Found", serverHeader)
					return
				}
				stat, err := f.Stat()
				_ = f.Close()
				if err != nil {
					writeNginxError(w, r, http.StatusNotFound, "404 Not Found", serverHeader)
					return
				}
				if stat.IsDir() {
					idx, err := fsys.Open(path.Join(cleanPath, "index.html"))
					if err != nil {
						writeNginxError(w, r, http.StatusForbidden, "403 Forbidden", serverHeader)
						return
					}
					_ = idx.Close()
				}
				fileServer.ServeHTTP(w, r)
			})
		} else {
			inner = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet && r.Method != http.MethodHead {
					writeNginxError(w, r, http.StatusMethodNotAllowed, "405 Not Allowed", serverHeader)
					return
				}
				if r.URL.Path != "/" && r.URL.Path != "/index.html" {
					writeNginxError(w, r, http.StatusNotFound, "404 Not Found", serverHeader)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte(defaultDecoyHTML))
				}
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

// StartDecoyServer starts the optional built-in lightweight HTTP/1.1 + HTTP/2 (h2c)
// fallback server when fallback_server.enabled is true in config.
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

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	srv := &http.Server{
		Handler:           handler,
		Protocols:         protocols,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       65 * time.Second,
		MaxHeaderBytes:    64 * 1024,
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
