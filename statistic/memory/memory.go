package memory

import (
	"context"
	"crypto/subtle"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/statistic"
)

const Name = "MEMORY"

type User struct {
	// Go 1.19+ typed atomics guarantee 64-bit alignment on 32-bit architectures.
	sent      atomic.Uint64
	recv      atomic.Uint64
	lastSent  atomic.Uint64
	lastRecv  atomic.Uint64
	sendSpeed atomic.Uint64
	recvSpeed atomic.Uint64

	hash        string
	ipLock      sync.Mutex
	ipTable     map[string]struct{}
	ipNum       atomic.Int32
	maxIPNum    atomic.Int32
	limiterLock sync.RWMutex
	sendLimiter *rate.Limiter
	recvLimiter *rate.Limiter
	ctx         context.Context
	cancel      context.CancelFunc
}

func (u *User) Close() error {
	u.ResetTraffic()
	u.cancel()
	return nil
}

func (u *User) AddIP(ip string) bool {
	maxIP := int(u.maxIPNum.Load())
	if maxIP <= 0 {
		return true
	}
	u.ipLock.Lock()
	defer u.ipLock.Unlock()
	if u.ipTable == nil {
		u.ipTable = make(map[string]struct{})
	}
	if _, found := u.ipTable[ip]; found {
		return true
	}
	if len(u.ipTable)+1 > maxIP {
		return false
	}
	u.ipTable[ip] = struct{}{}
	u.ipNum.Store(int32(len(u.ipTable)))
	return true
}

func (u *User) DelIP(ip string) bool {
	if u.maxIPNum.Load() <= 0 {
		return true
	}
	u.ipLock.Lock()
	defer u.ipLock.Unlock()
	if _, found := u.ipTable[ip]; !found {
		return false
	}
	delete(u.ipTable, ip)
	u.ipNum.Store(int32(len(u.ipTable)))
	return true
}

func (u *User) GetIP() int {
	return int(u.ipNum.Load())
}

func (u *User) SetIPLimit(n int) {
	u.maxIPNum.Store(int32(n))
}

func (u *User) GetIPLimit() int {
	return int(u.maxIPNum.Load())
}

func waitLimiter(ctx context.Context, lim *rate.Limiter, n int) {
	if lim == nil || n <= 0 {
		return
	}
	burst := lim.Burst()
	if burst <= 0 {
		return
	}
	for n > 0 {
		chunk := n
		if chunk > burst {
			chunk = burst
		}
		if err := lim.WaitN(ctx, chunk); err != nil {
			return
		}
		n -= chunk
	}
}

func (u *User) AddTraffic(sent, recv int) {
	// Snapshot limiters under RLock and release before blocking in WaitN,
	// avoiding starvation/deadlock when SetSpeedLimit acquires write Lock.
	u.limiterLock.RLock()
	sendLim := u.sendLimiter
	recvLim := u.recvLimiter
	u.limiterLock.RUnlock()

	if sendLim != nil && sent > 0 {
		waitLimiter(u.ctx, sendLim, sent)
	}
	if recvLim != nil && recv > 0 {
		waitLimiter(u.ctx, recvLim, recv)
	}
	if sent > 0 {
		u.sent.Add(uint64(sent))
	}
	if recv > 0 {
		u.recv.Add(uint64(recv))
	}
}

func (u *User) SetSpeedLimit(send, recv int) {
	u.limiterLock.Lock()
	defer u.limiterLock.Unlock()

	if send <= 0 {
		u.sendLimiter = nil
	} else {
		u.sendLimiter = rate.NewLimiter(rate.Limit(send), send*2)
	}
	if recv <= 0 {
		u.recvLimiter = nil
	} else {
		u.recvLimiter = rate.NewLimiter(rate.Limit(recv), recv*2)
	}
}

func (u *User) GetSpeedLimit() (send, recv int) {
	u.limiterLock.RLock()
	defer u.limiterLock.RUnlock()

	if u.sendLimiter != nil {
		send = int(u.sendLimiter.Limit())
	}
	if u.recvLimiter != nil {
		recv = int(u.recvLimiter.Limit())
	}
	return
}

func (u *User) Hash() string {
	return u.hash
}

func (u *User) SetTraffic(send, recv uint64) {
	u.sent.Store(send)
	u.recv.Store(recv)
}

func (u *User) GetTraffic() (uint64, uint64) {
	return u.sent.Load(), u.recv.Load()
}

func (u *User) ResetTraffic() (uint64, uint64) {
	sent := u.sent.Swap(0)
	recv := u.recv.Swap(0)
	u.lastSent.Store(0)
	u.lastRecv.Store(0)
	return sent, recv
}

func (u *User) speedUpdater() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-u.ctx.Done():
			return
		case <-ticker.C:
			sent, recv := u.GetTraffic()
			lastSent := u.lastSent.Swap(sent)
			lastRecv := u.lastRecv.Swap(recv)
			if sent >= lastSent {
				u.sendSpeed.Store(sent - lastSent)
			} else {
				u.sendSpeed.Store(0)
			}
			if recv >= lastRecv {
				u.recvSpeed.Store(recv - lastRecv)
			} else {
				u.recvSpeed.Store(0)
			}
		}
	}
}

func (u *User) GetSpeed() (uint64, uint64) {
	return u.sendSpeed.Load(), u.recvSpeed.Load()
}

type Authenticator struct {
	users sync.Map
	ctx   context.Context
}

func (a *Authenticator) AuthUser(hash string) (bool, statistic.User) {
	var matchedUser *User
	hashBytes := []byte(hash)
	a.users.Range(func(k, v interface{}) bool {
		keyStr, ok := k.(string)
		if ok && len(keyStr) == len(hashBytes) && subtle.ConstantTimeCompare([]byte(keyStr), hashBytes) == 1 {
			matchedUser = v.(*User)
		}
		return true
	})
	if matchedUser != nil {
		return true, matchedUser
	}
	return false, nil
}

func (a *Authenticator) AddUser(hash string) error {
	if _, found := a.users.Load(hash); found {
		return common.NewError("hash " + hash + " is already exist")
	}
	ctx, cancel := context.WithCancel(a.ctx)
	meter := &User{
		hash:    hash,
		ipTable: make(map[string]struct{}),
		ctx:     ctx,
		cancel:  cancel,
	}
	if _, loaded := a.users.LoadOrStore(hash, meter); loaded {
		cancel()
		return common.NewError("hash " + hash + " is already exist")
	}
	go meter.speedUpdater()
	return nil
}

func (a *Authenticator) DelUser(hash string) error {
	meter, found := a.users.LoadAndDelete(hash)
	if !found {
		return common.NewError("hash " + hash + " not found")
	}
	meter.(*User).Close()
	return nil
}

func (a *Authenticator) ListUsers() []statistic.User {
	result := make([]statistic.User, 0)
	a.users.Range(func(k, v interface{}) bool {
		result = append(result, v.(*User))
		return true
	})
	return result
}

func (a *Authenticator) Close() error {
	a.users.Range(func(k, v interface{}) bool {
		v.(*User).Close()
		a.users.Delete(k)
		return true
	})
	return nil
}

func NewAuthenticator(ctx context.Context) (statistic.Authenticator, error) {
	cfg := config.FromContext(ctx, Name).(*Config)
	u := &Authenticator{
		ctx: ctx,
	}
	for _, password := range cfg.Passwords {
		hash := common.SHA224String(password)
		u.AddUser(hash)
	}
	log.Debug("memory authenticator created")
	return u, nil
}

func init() {
	statistic.RegisterAuthenticatorCreator(Name, NewAuthenticator)
}
