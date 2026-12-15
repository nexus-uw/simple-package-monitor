package ui

import (
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	loginWindow   = 15 * time.Minute
	loginLock     = 15 * time.Minute
	userFailLimit = 5
	ipFailLimit   = 30
)

// gate counts failed logins in memory for this process only. A second
// spm-server does not see these counters.
type gate struct {
	mu    sync.Mutex
	now   func() time.Time
	users map[string]*attempts
	ips   map[string]*attempts
}

type attempts struct {
	at       []time.Time
	until    time.Time
	lockedAt time.Time
	cleared  time.Time
}

func newGate(now func() time.Time) *gate {
	if now == nil {
		now = time.Now
	}
	return &gate{
		now:   now,
		users: map[string]*attempts{},
		ips:   map[string]*attempts{},
	}
}

func (g *gate) blocked(m map[string]*attempts, key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	b := m[key]
	if b == nil || b.until.IsZero() {
		return false
	}
	if !g.now().Before(b.until) {
		b.until = time.Time{}
		b.lockedAt = time.Time{}
		b.at = nil
		return false
	}
	return true
}

// fail records one failure. fresh is true only on the attempt that starts a lock.
func (g *gate) fail(m map[string]*attempts, key string, limit int) (fresh bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	b := m[key]
	if b == nil {
		b = &attempts{}
		m[key] = b
	}
	if now.Before(b.until) {
		return false
	}
	cutoff := now.Add(-loginWindow)
	var kept []time.Time
	for _, at := range b.at {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	b.at = append(kept, now)
	if len(b.at) < limit {
		return false
	}
	b.until = now.Add(loginLock)
	b.lockedAt = now
	b.at = nil
	return true
}

func (g *gate) noteClear(name string, at time.Time) {
	if at.IsZero() {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.users[name]
	if b == nil || !at.After(b.cleared) {
		return
	}
	b.cleared = at
	var kept []time.Time
	for _, failed := range b.at {
		if failed.After(at) {
			kept = append(kept, failed)
		}
	}
	b.at = kept
	if !b.lockedAt.After(at) {
		b.until = time.Time{}
		b.lockedAt = time.Time{}
	}
}

func (g *gate) reset(m map[string]*attempts, key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(m, key)
}

// clientIP is the TCP peer. There is no trusted-proxy allowlist, so
// X-Forwarded-For is ignored and RemoteAddr is the client.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		return r.RemoteAddr
	}
	return host
}
