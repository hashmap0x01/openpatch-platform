package httpapi

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openpatch/server/internal/config"
)

func TestLoginLimiterBlocksAfterRepeatedFailures(t *testing.T) {
	limiter := newLoginLimiter(3, time.Minute)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	key := loginKey("10.0.0.5", "Ops@Example.com")
	for i := 0; i < 3; i++ {
		if _, blocked := limiter.blocked(key); blocked {
			t.Fatalf("blocked too early on attempt %d", i)
		}
		limiter.fail(key)
	}
	wait, blocked := limiter.blocked(key)
	if !blocked || wait <= 0 {
		t.Fatalf("expected a lockout, got blocked=%v wait=%v", blocked, wait)
	}
	now = now.Add(time.Minute + time.Second)
	if _, blocked := limiter.blocked(key); blocked {
		t.Fatal("lockout should expire after the window")
	}
}

func TestLoginLimiterResetClearsFailures(t *testing.T) {
	limiter := newLoginLimiter(2, time.Minute)
	key := loginKey("10.0.0.6", "user@example.com")
	limiter.fail(key)
	limiter.reset(key)
	limiter.fail(key)
	if _, blocked := limiter.blocked(key); blocked {
		t.Fatal("a successful sign-in should clear the counter")
	}
}

func TestSecurityHeaders(t *testing.T) {
	api := &API{cfg: config.Config{AllowedOrigin: "https://console.example.internal"}, log: slog.Default()}
	handler := api.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	for header, want := range map[string]string{
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Cache-Control":             "no-store",
		"Strict-Transport-Security": "max-age=31536000",
	} {
		got := recorder.Header().Get(header)
		if !strings.Contains(got, want) {
			t.Fatalf("%s = %q, want it to contain %q", header, got, want)
		}
	}
	csp := recorder.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "https://console.example.internal") {
		t.Fatalf("unexpected CSP: %s", csp)
	}
}
