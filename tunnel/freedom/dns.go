package freedom

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/log"
)

const (
	defaultDNSCacheTTL        = 60 * time.Second
	defaultDNSCacheRefreshTTL = 45 * time.Second
	defaultDNSCacheStaleTTL   = 180 * time.Second
	maxDNSCacheEntries        = 4096
	dnsLookupTimeout          = 3 * time.Second
	happyEyeballsDelay        = 250 * time.Millisecond
	defaultDialTimeout        = 15 * time.Second
	defaultKeepAlive          = 30 * time.Second
	maxHappyEyeballsTargets   = 8
)

var defaultFallbackDNSServers = []string{
	"1.1.1.1:53",
	"8.8.8.8:53",
}

type dnsCacheEntry struct {
	ips        []net.IP
	refreshAt  time.Time
	staleUntil time.Time
	lastUsed   atomic.Int64
}

type dnsFlight struct {
	done chan struct{}
	ips  []net.IP
	err  error
}

type fallbackResolver struct {
	servers    []string
	ttl        time.Duration
	refreshTTL time.Duration
	staleTTL   time.Duration
	maxEntries int
	lookupFn   func(ctx context.Context, host string) ([]net.IP, error)

	mu    sync.RWMutex
	cache map[string]*dnsCacheEntry

	flightMu sync.Mutex
	inflight map[string]*dnsFlight
}

var sharedDefaultResolver = newFallbackResolver(nil)

func newFallbackResolver(customServers []string) *fallbackResolver {
	servers := make([]string, 0, len(defaultFallbackDNSServers))
	for _, s := range customServers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		servers = append(servers, s)
	}
	if len(servers) == 0 {
		servers = append(servers, defaultFallbackDNSServers...)
	}
	return &fallbackResolver{
		servers:    servers,
		ttl:        defaultDNSCacheTTL,
		refreshTTL: defaultDNSCacheRefreshTTL,
		staleTTL:   defaultDNSCacheStaleTTL,
		maxEntries: maxDNSCacheEntries,
		cache:      make(map[string]*dnsCacheEntry),
		inflight:   make(map[string]*dnsFlight),
	}
}

func (r *fallbackResolver) lookupCache(key string) ([]net.IP, bool) {
	ips, ok, _ := r.lookupCacheEntry(key)
	return ips, ok
}

func (r *fallbackResolver) lookupCacheEntry(key string) (ips []net.IP, hit bool, needsRefresh bool) {
	now := time.Now()
	r.mu.RLock()
	entry, ok := r.cache[key]
	r.mu.RUnlock()
	if !ok || now.After(entry.staleUntil) {
		return nil, false, false
	}
	entry.lastUsed.Store(now.UnixNano())
	out := make([]net.IP, len(entry.ips))
	copy(out, entry.ips)
	return out, true, !now.Before(entry.refreshAt)
}

func (r *fallbackResolver) storeCache(key string, ips []net.IP) {
	now := time.Now()
	stored := make([]net.IP, len(ips))
	copy(stored, ips)

	ttl := r.ttl
	if ttl <= 0 {
		ttl = defaultDNSCacheTTL
	}
	refreshTTL := r.refreshTTL
	if refreshTTL <= 0 || refreshTTL > ttl {
		refreshTTL = ttl * 3 / 4
	}
	staleTTL := r.staleTTL
	if staleTTL < ttl {
		staleTTL = ttl
	}
	limit := r.maxEntries
	if limit <= 0 {
		limit = maxDNSCacheEntries
	}

	entry := &dnsCacheEntry{
		ips:        stored,
		refreshAt:  now.Add(refreshTTL),
		staleUntil: now.Add(staleTTL),
	}
	entry.lastUsed.Store(now.UnixNano())

	r.mu.Lock()
	if r.cache == nil {
		r.cache = make(map[string]*dnsCacheEntry)
	}
	if _, exists := r.cache[key]; !exists && len(r.cache) >= limit {
		r.evictLocked(now, limit)
	}
	r.cache[key] = entry
	r.mu.Unlock()
}

func (r *fallbackResolver) evictLocked(now time.Time, limit int) {
	for k, v := range r.cache {
		if now.After(v.staleUntil) {
			delete(r.cache, k)
		}
	}
	if len(r.cache) < limit {
		return
	}

	type candidate struct {
		key      string
		lastUsed int64
	}
	items := make([]candidate, 0, len(r.cache))
	for k, v := range r.cache {
		items = append(items, candidate{key: k, lastUsed: v.lastUsed.Load()})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].lastUsed < items[j].lastUsed
	})

	evictCount := len(items) / 4
	if evictCount < 1 {
		evictCount = 1
	}
	for i := 0; i < evictCount; i++ {
		delete(r.cache, items[i].key)
	}
}

func (r *fallbackResolver) lookupBudget() time.Duration {
	return dnsLookupTimeout * time.Duration(len(r.servers)+1)
}

func (r *fallbackResolver) startFlight(key string) *dnsFlight {
	r.flightMu.Lock()
	if r.inflight == nil {
		r.inflight = make(map[string]*dnsFlight)
	}
	if call, ok := r.inflight[key]; ok {
		r.flightMu.Unlock()
		return call
	}
	call := &dnsFlight{done: make(chan struct{})}
	r.inflight[key] = call
	r.flightMu.Unlock()

	go func() {
		lookupCtx, cancel := context.WithTimeout(context.Background(), r.lookupBudget())
		defer cancel()

		var (
			ips []net.IP
			err error
		)
		if r.lookupFn != nil {
			ips, err = r.lookupFn(lookupCtx, key)
		} else {
			ips, err = r.lookupUpstream(lookupCtx, key)
		}
		if err == nil && len(ips) > 0 {
			r.storeCache(key, ips)
		}

		call.ips = ips
		call.err = err
		r.flightMu.Lock()
		delete(r.inflight, key)
		r.flightMu.Unlock()
		close(call.done)
	}()

	return call
}

func (r *fallbackResolver) lookupUpstream(ctx context.Context, key string) ([]net.IP, error) {
	// 1. Try system default resolver first.
	sysCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
	addrs, err := net.DefaultResolver.LookupIPAddr(sysCtx, key)
	cancel()

	var ips []net.IP
	if err == nil {
		ips = dedupIPAddrs(addrs)
	}

	// 2. Fallback to configured public DNS servers if system DNS fails or returns nothing.
	if len(ips) == 0 {
		lastErr := err
		for _, srv := range r.servers {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			fallbackIPs, ferr := r.lookupWithServer(ctx, srv, key)
			if ferr == nil && len(fallbackIPs) > 0 {
				log.Debug("dns fallback resolved", key, "via", srv)
				ips = fallbackIPs
				break
			}
			if ferr != nil {
				lastErr = ferr
			}
		}
		if len(ips) == 0 {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, common.NewError("no IP address resolved for " + key)
		}
	}
	return ips, nil
}

func (r *fallbackResolver) lookupWithServer(ctx context.Context, server, host string) ([]net.IP, error) {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{Timeout: dnsLookupTimeout}
			return d.DialContext(dialCtx, network, server)
		},
	}
	lookupCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
	defer cancel()
	addrs, err := resolver.LookupIPAddr(lookupCtx, host)
	if err != nil {
		return nil, err
	}
	return dedupIPAddrs(addrs), nil
}

func dedupIPAddrs(addrs []net.IPAddr) []net.IP {
	seen := make(map[string]struct{}, len(addrs))
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if a.IP == nil {
			continue
		}
		key := a.IP.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, a.IP)
	}
	return out
}

func (r *fallbackResolver) ResolveIPs(ctx context.Context, host string, preferIPv4 bool) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}

	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if key == "" {
		return nil, common.NewError("empty hostname")
	}

	if cached, ok, needsRefresh := r.lookupCacheEntry(key); ok {
		if needsRefresh {
			_ = r.startFlight(key)
		}
		return orderIPs(cached, preferIPv4), nil
	}

	call := r.startFlight(key)
	select {
	case <-call.done:
		if call.err != nil {
			return nil, call.err
		}
		return orderIPs(call.ips, preferIPv4), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// orderIPs orders candidate IPs according to RFC 8305 (Happy Eyeballs):
// - If preferIPv4 is true: IPv4 addresses first, followed by IPv6 as fallback.
// - Otherwise: interleave IPv6 and IPv4 ([v6_0, v4_0, v6_1, v4_1, ...]) for dual-stack racing.
func orderIPs(ips []net.IP, preferIPv4 bool) []net.IP {
	var v4, v6 []net.IP
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			v4 = append(v4, ip4)
		} else {
			v6 = append(v6, ip)
		}
	}
	if preferIPv4 {
		out := make([]net.IP, 0, len(v4)+len(v6))
		out = append(out, v4...)
		out = append(out, v6...)
		return out
	}
	out := make([]net.IP, 0, len(v4)+len(v6))
	i, j := 0, 0
	for i < len(v6) || j < len(v4) {
		if i < len(v6) {
			out = append(out, v6[i])
			i++
		}
		if j < len(v4) {
			out = append(out, v4[j])
			j++
		}
	}
	return out
}

type dialResult struct {
	conn net.Conn
	err  error
}

// dialHappyEyeballs races multiple IP candidates with RFC 8305 staggered attempts.
// On an IPv4-only or broken-IPv6 host, failed attempts immediately advance to the next IP
// without waiting for the stagger timer, and all losing attempts are canceled and closed cleanly.
func dialHappyEyeballs(ctx context.Context, ips []net.IP, port int, keepAlive, noDelay bool) (net.Conn, error) {
	if len(ips) == 0 {
		return nil, common.NewError("no target IP to dial")
	}
	if len(ips) > maxHappyEyeballsTargets {
		ips = ips[:maxHappyEyeballsTargets]
	}

	portStr := strconv.Itoa(port)
	dialOne := func(dialCtx context.Context, ip net.IP) (net.Conn, error) {
		network := "tcp6"
		if ip.To4() != nil {
			network = "tcp4"
		}
		d := &net.Dialer{
			Timeout:   defaultDialTimeout,
			KeepAlive: defaultKeepAlive,
		}
		conn, err := d.DialContext(dialCtx, network, net.JoinHostPort(ip.String(), portStr))
		if err != nil {
			return nil, err
		}
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.SetKeepAlive(keepAlive)
			_ = tcpConn.SetNoDelay(noDelay)
		}
		return conn, nil
	}

	if len(ips) == 1 {
		return dialOne(ctx, ips[0])
	}

	dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
	defer cancel()

	results := make(chan dialResult, len(ips))
	var (
		mu     sync.Mutex
		closed bool
	)

	launch := func(ip net.IP) {
		go func() {
			conn, err := dialOne(dialCtx, ip)
			if err == nil {
				mu.Lock()
				if !closed {
					closed = true
					results <- dialResult{conn: conn}
					mu.Unlock()
					return
				}
				mu.Unlock()
				conn.Close()
				return
			}
			results <- dialResult{err: err}
		}()
	}

	cleanupAndReturn := func(err error) (net.Conn, error) {
		mu.Lock()
		closed = true
		for {
			select {
			case res := <-results:
				if res.conn != nil {
					res.conn.Close()
				}
			default:
				mu.Unlock()
				return nil, err
			}
		}
	}

	nextIdx := 0
	inFlight := 0
	var lastErr error

	launch(ips[nextIdx])
	nextIdx++
	inFlight++

	timer := time.NewTimer(happyEyeballsDelay)
	defer timer.Stop()

	for inFlight > 0 || nextIdx < len(ips) {
		var timerC <-chan time.Time
		if nextIdx < len(ips) {
			timerC = timer.C
		}

		select {
		case res := <-results:
			inFlight--
			if res.err == nil && res.conn != nil {
				return res.conn, nil
			}
			lastErr = res.err
			// Early failure: immediately launch next candidate without waiting for stagger delay.
			if nextIdx < len(ips) {
				launch(ips[nextIdx])
				nextIdx++
				inFlight++
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				if nextIdx < len(ips) {
					timer.Reset(happyEyeballsDelay)
				}
			}
		case <-timerC:
			if nextIdx < len(ips) {
				launch(ips[nextIdx])
				nextIdx++
				inFlight++
				if nextIdx < len(ips) {
					timer.Reset(happyEyeballsDelay)
				}
			}
		case <-dialCtx.Done():
			if lastErr == nil {
				lastErr = dialCtx.Err()
			}
			return cleanupAndReturn(lastErr)
		}
	}

	if lastErr == nil {
		lastErr = common.NewError("all dial attempts failed")
	}
	return cleanupAndReturn(lastErr)
}
