// Package probe runs operator-defined health probes after a patch install
// (T1.3). Probes are typed: the server only sends a kind plus a target and the
// agent maps that onto a fixed argv command. Nothing from the network is ever
// interpreted by a shell.
package probe

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Probe is the definition the server sends in an UPDATE/INSTALL task.
type Probe struct {
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	Target         string `json:"target"`
	Expected       string `json:"expected,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	Retries        int    `json:"retries"`
}

// Result is one probe outcome, recorded in the task ledger.
type Result struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Target    string `json:"target"`
	Passed    bool   `json:"passed"`
	Attempts  int    `json:"attempts"`
	LatencyMS int64  `json:"latency_ms"`
	Output    string `json:"output,omitempty"`
}

// Runner executes an argv command and returns its combined output.
type Runner func(ctx context.Context, argv ...string) ([]byte, error)

// HTTPDoer is the subset of http.Client the http-get probe needs.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// Executor holds injectable dependencies so tests run without systemd or a network.
type Executor struct {
	Exec  Runner
	HTTP  HTTPDoer
	Dial  func(ctx context.Context, network, address string) (net.Conn, error)
	Sleep func(time.Duration)
}

var (
	unitRe    = regexp.MustCompile(`^[A-Za-z0-9@._:\-]{1,128}$`)
	procRe    = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	maxOutput = 400
)

// Validate rejects anything that could change the command shape. The server
// validates first; the agent validates again because it never trusts input.
func Validate(p Probe) error {
	if p.TimeoutSeconds < 1 || p.TimeoutSeconds > 60 {
		return fmt.Errorf("timeout must be 1-60 seconds")
	}
	if p.Retries < 0 || p.Retries > 5 {
		return fmt.Errorf("retries must be 0-5")
	}
	switch p.Kind {
	case "systemd-active":
		if !unitRe.MatchString(p.Target) {
			return fmt.Errorf("invalid systemd unit %q", p.Target)
		}
	case "process-alive":
		if !procRe.MatchString(p.Target) {
			return fmt.Errorf("invalid process name %q", p.Target)
		}
	case "tcp-port":
		if _, _, err := net.SplitHostPort(p.Target); err != nil {
			return fmt.Errorf("tcp-port target must be host:port")
		}
	case "http-get":
		u, err := url.Parse(p.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("http-get target must be an http(s) URL")
		}
	default:
		return fmt.Errorf("unsupported probe kind %q", p.Kind)
	}
	return nil
}

// Run executes one probe with retries and a delay between attempts. A probe
// passes on the first success; the result records how many attempts it took.
func (e *Executor) Run(ctx context.Context, p Probe) Result {
	res := Result{Name: p.Name, Kind: p.Kind, Target: p.Target}
	if err := Validate(p); err != nil {
		res.Output = err.Error()
		return res
	}
	timeout := time.Duration(p.TimeoutSeconds) * time.Second
	start := time.Now()
	sleep := e.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	for attempt := 1; attempt <= p.Retries+1; attempt++ {
		res.Attempts = attempt
		actx, cancel := context.WithTimeout(ctx, timeout)
		ok, out := e.once(actx, p)
		cancel()
		res.Output = truncate(out)
		if ok {
			res.Passed = true
			break
		}
		if attempt <= p.Retries {
			sleep(time.Duration(attempt) * time.Second) // linear backoff for service restarts
		}
	}
	res.LatencyMS = time.Since(start).Milliseconds()
	return res
}

func (e *Executor) once(ctx context.Context, p Probe) (bool, string) {
	switch p.Kind {
	case "systemd-active":
		out, err := e.Exec(ctx, "systemctl", "is-active", "--quiet", p.Target)
		if err != nil {
			return false, fmt.Sprintf("unit %s not active: %v %s", p.Target, err, strings.TrimSpace(string(out)))
		}
		return true, "active"
	case "process-alive":
		out, err := e.Exec(ctx, "pgrep", "-x", p.Target)
		if err != nil {
			return false, fmt.Sprintf("no process named %s", p.Target)
		}
		return true, "pid " + strings.TrimSpace(strings.Split(string(out), "\n")[0])
	case "tcp-port":
		dial := e.Dial
		if dial == nil {
			d := &net.Dialer{}
			dial = d.DialContext
		}
		conn, err := dial(ctx, "tcp", p.Target)
		if err != nil {
			return false, fmt.Sprintf("tcp connect failed: %v", err)
		}
		_ = conn.Close()
		return true, "connected"
	case "http-get":
		client := e.HTTP
		if client == nil {
			client = &http.Client{}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Target, nil)
		if err != nil {
			return false, err.Error()
		}
		resp, err := client.Do(req)
		if err != nil {
			return false, fmt.Sprintf("http get failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return false, fmt.Sprintf("http status %d", resp.StatusCode)
		}
		if p.Expected != "" {
			buf := make([]byte, 64*1024)
			n, _ := resp.Body.Read(buf)
			if !strings.Contains(string(buf[:n]), p.Expected) {
				return false, "response body does not contain expected text"
			}
		}
		return true, fmt.Sprintf("http %d", resp.StatusCode)
	}
	return false, "unsupported probe kind"
}

// Summarise reports whether every probe passed, the gate T1.4 rollback uses.
func Summarise(results []Result) bool {
	for _, r := range results {
		if !r.Passed {
			return false
		}
	}
	return true
}

func truncate(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxOutput {
		return s[:maxOutput]
	}
	return s
}

// ExecRunner runs argv directly, never through a shell.
func ExecRunner(ctx context.Context, argv ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	return cmd.CombinedOutput()
}
