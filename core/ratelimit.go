package core

import (
	"sync"
	"time"
)

// RateLimiter throttles attempts per key (e.g. "login:<ip>:<email>").
type RateLimiter interface {
	// Allow reports whether the key is below the limit; a denied call
	// counts as a hit.
	Allow(key string) error
	// Reset clears the key after a successful attempt.
	Reset(key string)
}

// MemoryRateLimiter is a fixed-window in-memory limiter, suitable for
// single-instance deployments. Swap in Redis etc. via the interface for
// clustered setups.
type MemoryRateLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	max     int
	buckets map[string]*bucket
	now     func() time.Time
	swept   int64 // window in which stale buckets were last evicted
}

type bucket struct {
	count    int
	windowID int64
}

// NewMemoryRateLimiter allows max attempts per window for each key.
func NewMemoryRateLimiter(window time.Duration, max int) *MemoryRateLimiter {
	return &MemoryRateLimiter{
		window:  window,
		max:     max,
		buckets: map[string]*bucket{},
		now:     time.Now,
	}
}

func (l *MemoryRateLimiter) Allow(key string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	id := now.UnixNano() / int64(l.window)
	b, ok := l.buckets[key]
	if !ok || b.windowID != id {
		// Evict stale buckets, at most once per window.
		if len(l.buckets) > 10_000 && l.swept != id {
			l.swept = id
			for k, v := range l.buckets {
				if v.windowID != id {
					delete(l.buckets, k)
				}
			}
		}
		b = &bucket{windowID: id}
		l.buckets[key] = b
	}
	if b.count >= l.max {
		return ErrRateLimited
	}
	b.count++
	return nil
}

func (l *MemoryRateLimiter) Reset(key string) {
	l.mu.Lock()
	delete(l.buckets, key)
	l.mu.Unlock()
}
