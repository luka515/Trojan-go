package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/pprof"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/p4gefau1t/trojan-go/log"
)

type RuntimeMetrics struct {
	ActiveTCPConns atomic.Int64
	TotalTCPConns  atomic.Uint64
	ActiveUDPConns atomic.Int64
	TotalUDPConns  atomic.Uint64
	FailedDials    atomic.Uint64
	startTime      time.Time
}

func NewRuntimeMetrics() *RuntimeMetrics {
	return &RuntimeMetrics{
		startTime: time.Now(),
	}
}

func (m *RuntimeMetrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP trojan_go_active_tcp_connections Current active TCP proxy connections.\n")
	fmt.Fprintf(w, "# TYPE trojan_go_active_tcp_connections gauge\n")
	fmt.Fprintf(w, "trojan_go_active_tcp_connections %d\n", m.ActiveTCPConns.Load())

	fmt.Fprintf(w, "# HELP trojan_go_total_tcp_connections Total handled TCP proxy connections.\n")
	fmt.Fprintf(w, "# TYPE trojan_go_total_tcp_connections counter\n")
	fmt.Fprintf(w, "trojan_go_total_tcp_connections %d\n", m.TotalTCPConns.Load())

	fmt.Fprintf(w, "# HELP trojan_go_active_udp_connections Current active UDP proxy sessions.\n")
	fmt.Fprintf(w, "# TYPE trojan_go_active_udp_connections gauge\n")
	fmt.Fprintf(w, "trojan_go_active_udp_connections %d\n", m.ActiveUDPConns.Load())

	fmt.Fprintf(w, "# HELP trojan_go_total_udp_connections Total handled UDP proxy sessions.\n")
	fmt.Fprintf(w, "# TYPE trojan_go_total_udp_connections counter\n")
	fmt.Fprintf(w, "trojan_go_total_udp_connections %d\n", m.TotalUDPConns.Load())

	fmt.Fprintf(w, "# HELP trojan_go_failed_dials_total Total failed outbound dial attempts.\n")
	fmt.Fprintf(w, "# TYPE trojan_go_failed_dials_total counter\n")
	fmt.Fprintf(w, "trojan_go_failed_dials_total %d\n", m.FailedDials.Load())

	fmt.Fprintf(w, "# HELP trojan_go_goroutines Current number of goroutines.\n")
	fmt.Fprintf(w, "# TYPE trojan_go_goroutines gauge\n")
	fmt.Fprintf(w, "trojan_go_goroutines %d\n", runtime.NumGoroutine())

	fmt.Fprintf(w, "# HELP trojan_go_memory_alloc_bytes Current heap bytes allocated and in use.\n")
	fmt.Fprintf(w, "# TYPE trojan_go_memory_alloc_bytes gauge\n")
	fmt.Fprintf(w, "trojan_go_memory_alloc_bytes %d\n", mem.Alloc)

	fmt.Fprintf(w, "# HELP trojan_go_memory_sys_bytes Total bytes of memory obtained from the OS.\n")
	fmt.Fprintf(w, "# TYPE trojan_go_memory_sys_bytes gauge\n")
	fmt.Fprintf(w, "trojan_go_memory_sys_bytes %d\n", mem.Sys)

	fmt.Fprintf(w, "# HELP trojan_go_gc_cycles_total Total completed GC cycles.\n")
	fmt.Fprintf(w, "# TYPE trojan_go_gc_cycles_total counter\n")
	fmt.Fprintf(w, "trojan_go_gc_cycles_total %d\n", mem.NumGC)

	fmt.Fprintf(w, "# HELP trojan_go_uptime_seconds Process uptime in seconds.\n")
	fmt.Fprintf(w, "# TYPE trojan_go_uptime_seconds gauge\n")
	fmt.Fprintf(w, "trojan_go_uptime_seconds %.2f\n", time.Since(m.startTime).Seconds())
}

func startMetricsServer(ctx context.Context, cfg MetricsConfig, metrics *RuntimeMetrics) {
	if !cfg.Enabled {
		return
	}
	addr := cfg.Addr
	if addr == "" {
		addr = "127.0.0.1:9090"
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", metrics)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	if cfg.Pprof {
		mux.HandleFunc("/debug/pprof/", pprof.Index)
		mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	go func() {
		log.Info("metrics server listening on", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Error("metrics server error:", err)
		}
	}()
}
