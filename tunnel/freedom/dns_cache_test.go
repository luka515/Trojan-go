package freedom

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFallbackResolverSingleflight(t *testing.T) {
	r := newFallbackResolver(nil)
	var calls atomic.Int32
	r.lookupFn = func(ctx context.Context, host string) ([]net.IP, error) {
		calls.Add(1)
		time.Sleep(40 * time.Millisecond)
		return []net.IP{net.ParseIP("1.1.1.1")}, nil
	}

	const concurrency = 20
	var wg sync.WaitGroup
	errs := make(chan error, concurrency)
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ips, err := r.ResolveIPs(context.Background(), "hot.example.com", true)
			if err != nil {
				errs <- err
				return
			}
			if len(ips) != 1 || !ips[0].Equal(net.ParseIP("1.1.1.1")) {
				errs <- fmt.Errorf("unexpected ips: %v", ips)
			}
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 upstream call via singleflight, got %d", got)
	}
}

func TestFallbackResolverStaleWhileRevalidate(t *testing.T) {
	r := newFallbackResolver(nil)
	r.ttl = 80 * time.Millisecond
	r.refreshTTL = 25 * time.Millisecond
	r.staleTTL = 400 * time.Millisecond

	var calls atomic.Int32
	r.lookupFn = func(ctx context.Context, host string) ([]net.IP, error) {
		n := calls.Add(1)
		if n == 1 {
			return []net.IP{net.ParseIP("1.1.1.1")}, nil
		}
		time.Sleep(45 * time.Millisecond)
		return []net.IP{net.ParseIP("2.2.2.2")}, nil
	}

	ips, err := r.ResolveIPs(context.Background(), "swr.example.com", true)
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("1.1.1.1")) {
		t.Fatalf("initial resolve failed: ips=%v err=%v", ips, err)
	}

	// 超过 refreshTTL 后，应 0ms 立即返回旧 IP 并触发后台刷新
	time.Sleep(35 * time.Millisecond)
	start := time.Now()
	ips, err = r.ResolveIPs(context.Background(), "swr.example.com", true)
	elapsed := time.Since(start)
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("1.1.1.1")) {
		t.Fatalf("swr hit failed: ips=%v err=%v", ips, err)
	}
	if elapsed > 20*time.Millisecond {
		t.Fatalf("expected immediate cached return, took %v", elapsed)
	}

	// 等待后台刷新完成，下次应命中新 IP
	time.Sleep(80 * time.Millisecond)
	ips, err = r.ResolveIPs(context.Background(), "swr.example.com", true)
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("2.2.2.2")) {
		t.Fatalf("expected refreshed ip 2.2.2.2, got ips=%v err=%v", ips, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 upstream lookups, got %d", got)
	}
}

func TestFallbackResolverPartialEviction(t *testing.T) {
	r := newFallbackResolver(nil)
	r.maxEntries = 8

	for i := 0; i < 8; i++ {
		r.storeCache(fmt.Sprintf("host-%d.example.com", i), []net.IP{net.ParseIP("1.1.1.1")})
		time.Sleep(2 * time.Millisecond)
	}
	// 访问最早写入的热点 host-0，刷新其 lastUsed
	if _, ok := r.lookupCache("host-0.example.com"); !ok {
		t.Fatal("expected host-0 in cache")
	}

	// 触发淘汰：应仅清理最久未用的 25%（2 条），保留热点 host-0
	r.storeCache("host-new.example.com", []net.IP{net.ParseIP("8.8.8.8")})

	if _, ok := r.lookupCache("host-0.example.com"); !ok {
		t.Fatal("hot entry host-0 should survive partial eviction")
	}
	r.mu.RLock()
	size := len(r.cache)
	r.mu.RUnlock()
	if size != 7 {
		t.Fatalf("expected 7 entries after evicting 25%% and inserting 1, got %d", size)
	}
}
