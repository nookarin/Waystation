package accounts

import (
	"sync"
	"time"
)

// Limiter is a small in-memory sliding-window limiter keyed by string
// (client IP, account name, ...). ACC-5.
type Limiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	hits   map[string][]time.Time
	now    func() time.Time
}

// NewLimiter allows at most limit events per window per key.
func NewLimiter(limit int, window time.Duration) *Limiter {
	return &Limiter{limit: limit, window: window, hits: map[string][]time.Time{}, now: time.Now}
}

func (l *Limiter) prune(key string, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	h := l.hits[key]
	i := 0
	for i < len(h) && !h[i].After(cutoff) {
		i++
	}
	h = h[i:]
	if len(h) == 0 {
		delete(l.hits, key)
		return nil
	}
	l.hits[key] = h
	return h
}

// Blocked reports whether key is already at its limit, without recording.
func (l *Limiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, l.now())) >= l.limit
}

// Allow records an event and reports whether it is within the limit.
// A rejected event is not recorded, so a blocked client cannot extend its own
// lockout indefinitely by hammering.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.hits) > 10000 { // opportunistic sweep to bound memory
		for k := range l.hits {
			l.prune(k, now)
		}
	}
	if len(l.prune(key, now)) >= l.limit {
		return false
	}
	l.hits[key] = append(l.hits[key], now)
	return true
}

// Record notes an event unconditionally (used for failed logins).
func (l *Limiter) Record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.hits) > 10000 {
		for k := range l.hits {
			l.prune(k, now)
		}
	}
	l.prune(key, now)
	l.hits[key] = append(l.hits[key], now)
}

// Reset clears a key (used after a successful login).
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, key)
}
