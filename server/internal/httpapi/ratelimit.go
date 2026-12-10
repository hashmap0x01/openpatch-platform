package httpapi

import (
	"strings"
	"sync"
	"time"
)

// loginLimiter slows down credential guessing without adding a hard dependency
// on Redis. It is per process, which is the right unit for a single control
// plane; a horizontally scaled deployment should put an equivalent limit in
// front of the API as well.
type loginLimiter struct {
	mu       sync.Mutex
	attempts map[string]*loginAttempt
	max      int
	window   time.Duration
	now      func() time.Time
}

type loginAttempt struct {
	failures     int
	windowStart  time.Time
	blockedUntil time.Time
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	if max <= 0 {
		max = 8
	}
	if window <= 0 {
		window = 10 * time.Minute
	}
	return &loginLimiter{
		attempts: make(map[string]*loginAttempt),
		max:      max,
		window:   window,
		now:      time.Now,
	}
}

func loginKey(ip, email string) string {
	return strings.TrimSpace(ip) + "|" + strings.ToLower(strings.TrimSpace(email))
}

// blocked reports how long the caller must wait, if the key is locked out.
func (l *loginLimiter) blocked(key string) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, ok := l.attempts[key]
	if !ok {
		return 0, false
	}
	now := l.now()
	if now.Before(entry.blockedUntil) {
		return entry.blockedUntil.Sub(now), true
	}
	if now.Sub(entry.windowStart) > l.window {
		delete(l.attempts, key)
	}
	return 0, false
}

func (l *loginLimiter) fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	entry, ok := l.attempts[key]
	if !ok || now.Sub(entry.windowStart) > l.window {
		entry = &loginAttempt{windowStart: now}
		l.attempts[key] = entry
	}
	entry.failures++
	if entry.failures >= l.max {
		entry.blockedUntil = now.Add(l.window)
		entry.failures = 0
		entry.windowStart = now
	}
	// Bound memory under a spray of random accounts.
	if len(l.attempts) > 5000 {
		for candidate, item := range l.attempts {
			if now.Sub(item.windowStart) > l.window && now.After(item.blockedUntil) {
				delete(l.attempts, candidate)
			}
		}
	}
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}
