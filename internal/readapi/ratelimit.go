package readapi

import (
	"sync"
	"time"
)

const (
	defaultRatePerSec = 1.0 // 60 requests per minute
	defaultBurst      = 20.0
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is an in-memory per-token token-bucket rate limiter.
type Limiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	now     func() time.Time
	buckets map[int64]*bucket
}

// NewLimiter returns a token-bucket limiter allowing ratePerSec with burst.
func NewLimiter(ratePerSec, burst float64) *Limiter {
	if ratePerSec <= 0 {
		ratePerSec = defaultRatePerSec
	}
	if burst <= 0 {
		burst = defaultBurst
	}
	return &Limiter{
		rate:    ratePerSec,
		burst:   burst,
		now:     time.Now,
		buckets: make(map[int64]*bucket),
	}
}

// Allow reports whether tokenID may proceed right now.
func (l *Limiter) Allow(tokenID int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[tokenID]
	if !ok {
		l.buckets[tokenID] = &bucket{tokens: l.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
