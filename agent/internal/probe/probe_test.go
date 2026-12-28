package probe

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func noSleep(time.Duration) {}

func TestValidateRejectsInjectionAndBadKinds(t *testing.T) {
	bad := []Probe{
		{Kind: "command", Target: "id", TimeoutSeconds: 5},
		{Kind: "systemd-active", Target: "nginx; rm -rf /", TimeoutSeconds: 5},
		{Kind: "process-alive", Target: "/usr/bin/nginx", TimeoutSeconds: 5},
		{Kind: "tcp-port", Target: "localhost", TimeoutSeconds: 5},
		{Kind: "http-get", Target: "file:///etc/passwd", TimeoutSeconds: 5},
		{Kind: "systemd-active", Target: "ssh.service", TimeoutSeconds: 0},
		{Kind: "systemd-active", Target: "ssh.service", TimeoutSeconds: 5, Retries: 9},
	}
	for i, p := range bad {
		if err := Validate(p); err == nil {
			t.Fatalf("case %d must be rejected: %+v", i, p)
		}
	}
}

func TestSystemdProbePassesAndRetriesThenFails(t *testing.T) {
	calls := 0
	e := &Executor{Sleep: noSleep, Exec: func(_ context.Context, argv ...string) ([]byte, error) {
		calls++
		if argv[0] != "systemctl" || argv[len(argv)-1] != "nginx.service" {
			t.Fatalf("unexpected argv %v", argv)
		}
		return nil, errors.New("inactive")
	}}
	res := e.Run(context.Background(), Probe{Name: "web", Kind: "systemd-active", Target: "nginx.service", TimeoutSeconds: 2, Retries: 2})
	if res.Passed || res.Attempts != 3 || calls != 3 {
		t.Fatalf("expected 3 failed attempts, got %+v calls=%d", res, calls)
	}
}

func TestSystemdProbeRecoversOnRetry(t *testing.T) {
	calls := 0
	e := &Executor{Sleep: noSleep, Exec: func(context.Context, ...string) ([]byte, error) {
		calls++
		if calls < 2 {
			return nil, errors.New("starting")
		}
		return nil, nil
	}}
	res := e.Run(context.Background(), Probe{Name: "web", Kind: "systemd-active", Target: "nginx.service", TimeoutSeconds: 2, Retries: 3})
	if !res.Passed || res.Attempts != 2 {
		t.Fatalf("expected pass on attempt 2, got %+v", res)
	}
}

func TestProcessProbe(t *testing.T) {
	e := &Executor{Sleep: noSleep, Exec: func(_ context.Context, argv ...string) ([]byte, error) {
		if argv[0] != "pgrep" || argv[1] != "-x" {
			t.Fatalf("argv %v", argv)
		}
		return []byte("4242\n"), nil
	}}
	res := e.Run(context.Background(), Probe{Name: "app", Kind: "process-alive", Target: "gunicorn", TimeoutSeconds: 2})
	if !res.Passed || !strings.Contains(res.Output, "4242") {
		t.Fatalf("process probe failed: %+v", res)
	}
}

func TestTCPProbeUsesInjectedDialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	e := &Executor{Sleep: noSleep}
	res := e.Run(context.Background(), Probe{Name: "port", Kind: "tcp-port", Target: ln.Addr().String(), TimeoutSeconds: 2})
	if !res.Passed {
		t.Fatalf("tcp probe to a live listener should pass: %+v", res)
	}
	closed := e.Run(context.Background(), Probe{Name: "port", Kind: "tcp-port", Target: "127.0.0.1:1", TimeoutSeconds: 1})
	if closed.Passed {
		t.Fatal("tcp probe to a closed port must fail")
	}
}

func TestHTTPProbeStatusAndExpectedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	e := &Executor{Sleep: noSleep, HTTP: srv.Client()}
	pass := e.Run(context.Background(), Probe{Name: "h", Kind: "http-get", Target: srv.URL + "/healthz", Expected: `"ok"`, TimeoutSeconds: 2})
	if !pass.Passed {
		t.Fatalf("expected http probe to pass: %+v", pass)
	}
	wrongBody := e.Run(context.Background(), Probe{Name: "h", Kind: "http-get", Target: srv.URL + "/healthz", Expected: "degraded", TimeoutSeconds: 2})
	if wrongBody.Passed {
		t.Fatal("body substring mismatch must fail")
	}
	badStatus := e.Run(context.Background(), Probe{Name: "h", Kind: "http-get", Target: srv.URL + "/bad", TimeoutSeconds: 2})
	if badStatus.Passed || !strings.Contains(badStatus.Output, "503") {
		t.Fatalf("5xx must fail with status in output: %+v", badStatus)
	}
}

func TestSummarise(t *testing.T) {
	if !Summarise([]Result{{Passed: true}, {Passed: true}}) {
		t.Fatal("all passed should summarise true")
	}
	if Summarise([]Result{{Passed: true}, {Passed: false}}) {
		t.Fatal("any failure should summarise false")
	}
	if !Summarise(nil) {
		t.Fatal("no probes means nothing to gate on, so true")
	}
}
