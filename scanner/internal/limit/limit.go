// Package limit spaces out connections per destination, so a large scan
// never sends a burst to one server (an address) or one hosting network (an
// IPv4 /24 or an IPv6 /48), however many of the targets live there.
package limit

import (
	"context"
	"net"
	"sync"
	"time"
)

// Limiter allows at most MaxConc connections at a time per key, and starts
// them at least Interval apart. The key is the address's prefix, or the
// address itself with PerAddress. A nil *Limiter allows everything.
type Limiter struct {
	Interval   time.Duration
	MaxConc    int
	PerAddress bool

	mu sync.Mutex
	m  map[string]*prefix
}

type prefix struct {
	next     time.Time // earliest start of the next connection
	inflight int
}

// New returns a per-prefix limiter with rate connection starts per second
// and maxConc concurrent connections per prefix, or nil if rate is 0 (no
// limit).
func New(rate float64, maxConc int) *Limiter {
	if rate <= 0 {
		return nil
	}
	return &Limiter{Interval: time.Duration(float64(time.Second) / rate), MaxConc: max(maxConc, 1)}
}

// NewPerAddress is New with one budget per address instead of per prefix.
func NewPerAddress(rate float64, maxConc int) *Limiter {
	l := New(rate, maxConc)
	if l != nil {
		l.PerAddress = true
	}
	return l
}

// Chain applies several limiters in order (e.g. per address, then per
// prefix). Nil members are skipped; a chain of nils allows everything.
type Chain []*Limiter

// Active reports whether any member limits anything.
func (c Chain) Active() bool {
	for _, l := range c {
		if l != nil {
			return true
		}
	}
	return false
}

// Wait waits on every member in order and returns one release for all.
func (c Chain) Wait(ctx context.Context, addr string) (release func(), err error) {
	var rel []func()
	all := func() {
		for i := len(rel) - 1; i >= 0; i-- {
			rel[i]()
		}
	}
	for _, l := range c {
		r, err := l.Wait(ctx, addr)
		if err != nil {
			all()
			return nil, err
		}
		rel = append(rel, r)
	}
	return all, nil
}

// Prefix returns the /24 (IPv4) or /48 (IPv6) of addr, or addr itself if it
// is not an IP address.
func Prefix(addr string) string {
	ip := net.ParseIP(addr)
	if ip == nil {
		return addr
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return ip.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

// Wait blocks until a connection to addr may start, and returns the function
// that releases it. Waiting happens before any timeout of the connection
// itself starts, so a busy prefix delays probes instead of failing them.
func (l *Limiter) Wait(ctx context.Context, addr string) (release func(), err error) {
	if l == nil {
		return func() {}, nil
	}
	key := addr
	if !l.PerAddress {
		key = Prefix(addr)
	}
	for {
		l.mu.Lock()
		if l.m == nil {
			l.m = map[string]*prefix{}
		}
		p := l.m[key]
		if p == nil {
			p = &prefix{}
			l.m[key] = p
		}
		now := time.Now()
		wait := 20 * time.Millisecond // all slots busy: poll
		if p.inflight < l.MaxConc {
			if !now.Before(p.next) {
				p.next = now.Add(l.Interval)
				p.inflight++
				l.mu.Unlock()
				var once sync.Once
				return func() { once.Do(func() { l.release(key) }) }, nil
			}
			wait = p.next.Sub(now)
		}
		l.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (l *Limiter) release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.m[key]
	p.inflight--
	// Forget idle prefixes so the map stays small over a long scan.
	if p.inflight == 0 && !time.Now().Before(p.next) {
		delete(l.m, key)
	}
}
