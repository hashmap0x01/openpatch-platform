// Command loadtest drives a synthetic OpenPatch fleet against a disposable
// server to capture the capacity baseline described in docs/roadmap.md (T0.7).
//
// It creates enrollment tokens, registers N hosts, posts their first
// inventory, then runs the normal agent cycle (heartbeat, task poll, periodic
// inventory) for the given duration. It never talks to a production server by
// design: point it at a throwaway stack only.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type config struct {
	server            string
	adminToken        string
	nodes             int
	interval          time.Duration
	duration          time.Duration
	jitter            time.Duration
	inventoryInterval time.Duration
	apps              int
	updates           int
	checks            int
	concurrency       int
	prefix            string
	runID             string
	timeout           time.Duration
	jsonPath          string
	metrics           bool
	completeTasks     bool
	protocol          string
	longPoll          bool
	gzip              bool
	dispatchProbe     bool
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.server, "server", env("OPENPATCH_SERVER_URL", ""), "disposable server base URL (required)")
	flag.StringVar(&cfg.adminToken, "admin-token", "", "admin bearer token used to create enrollment tokens (defaults to $OPENPATCH_ADMIN_TOKEN)")
	flag.IntVar(&cfg.nodes, "nodes", 100, "number of synthetic agents")
	flag.DurationVar(&cfg.interval, "interval", 30*time.Second, "agent cycle interval (heartbeat + task poll)")
	flag.DurationVar(&cfg.duration, "duration", 2*time.Minute, "steady-state run duration after enrollment (0 = until interrupted)")
	flag.DurationVar(&cfg.jitter, "jitter", 0, "max deterministic hash(node_id) phase offset per agent, e.g. 15s (0 = all agents tick together)")
	flag.DurationVar(&cfg.inventoryInterval, "inventory-interval", 6*time.Hour, "full inventory refresh interval after the initial report")
	flag.IntVar(&cfg.apps, "apps", 150, "synthetic packages per inventory")
	flag.IntVar(&cfg.updates, "updates", 5, "synthetic pending updates per inventory")
	flag.IntVar(&cfg.checks, "checks", 10, "synthetic hardening checks per inventory")
	flag.IntVar(&cfg.concurrency, "concurrency", 64, "max concurrent enrollments")
	flag.StringVar(&cfg.prefix, "prefix", "loadsim", "hostname prefix")
	flag.StringVar(&cfg.runID, "run-id", "", "run identifier used in hostnames (default: random)")
	flag.DurationVar(&cfg.timeout, "timeout", 60*time.Second, "per-request timeout")
	flag.StringVar(&cfg.jsonPath, "json", "", "write the report as JSON to this path")
	flag.BoolVar(&cfg.metrics, "metrics", true, "scrape the server /metrics endpoint before and after the run")
	flag.BoolVar(&cfg.completeTasks, "complete-tasks", true, "stub-complete any tasks returned (no downloads or installs are performed)")
	flag.StringVar(&cfg.protocol, "protocol", "v1", "agent protocol: v1 (heartbeat + tasks polling) or v2 (single /agents/sync request)")
	flag.BoolVar(&cfg.longPoll, "long-poll", false, "v2 only: keep the sync request open so the server can push tasks immediately")
	flag.BoolVar(&cfg.gzip, "gzip", false, "compress JSON request bodies with gzip (server supports gzip/deflate)")
	flag.BoolVar(&cfg.dispatchProbe, "dispatch-probe", false, "after steady start, push a pipeline-test task to the first agent and measure sync dispatch latency")
	flag.Parse()
	if cfg.adminToken == "" {
		cfg.adminToken = env("OPENPATCH_ADMIN_TOKEN", "")
	}
	if cfg.server == "" {
		fmt.Fprintln(os.Stderr, "-server (or OPENPATCH_SERVER_URL) is required")
		os.Exit(2)
	}
	if cfg.adminToken == "" {
		fmt.Fprintln(os.Stderr, "-admin-token (or OPENPATCH_ADMIN_TOKEN) is required")
		os.Exit(2)
	}
	if cfg.nodes < 1 || cfg.interval <= 0 {
		fmt.Fprintln(os.Stderr, "-nodes must be >= 1 and -interval > 0")
		os.Exit(2)
	}
	cfg.protocol = strings.ToLower(strings.TrimSpace(cfg.protocol))
	if cfg.protocol != "v1" && cfg.protocol != "v2" {
		fmt.Fprintln(os.Stderr, "-protocol must be v1 or v2")
		os.Exit(2)
	}
	cfg.server = strings.TrimRight(cfg.server, "/")
	if cfg.runID == "" {
		buf := make([]byte, 4)
		_, _ = cryptorand.Read(buf)
		cfg.runID = hex.EncodeToString(buf)
	}
	return cfg
}

// ---------------------------------------------------------------------------
// Latency and error statistics
// ---------------------------------------------------------------------------

type endpointStats struct {
	mu        sync.Mutex
	durations []int64 // nanoseconds
	errors    map[string]int
}

func newEndpointStats() *endpointStats {
	return &endpointStats{errors: make(map[string]int)}
}

func (s *endpointStats) record(elapsed time.Duration, err error) {
	s.mu.Lock()
	s.durations = append(s.durations, elapsed.Nanoseconds())
	if err != nil {
		key := err.Error()
		if len(key) > 120 {
			key = key[:120]
		}
		s.errors[key]++
	}
	s.mu.Unlock()
}

type endpointSummary struct {
	Name        string         `json:"name"`
	Requests    int            `json:"requests"`
	Errors      int            `json:"errors"`
	ErrorSample map[string]int `json:"error_detail,omitempty"`
	RPS         float64        `json:"rps"`
	MeanMS      float64        `json:"mean_ms"`
	P50MS       float64        `json:"p50_ms"`
	P95MS       float64        `json:"p95_ms"`
	P99MS       float64        `json:"p99_ms"`
	MaxMS       float64        `json:"max_ms"`
}

func (s *endpointStats) summary(name string, elapsed time.Duration) endpointSummary {
	s.mu.Lock()
	d := append([]int64(nil), s.durations...)
	errs := make(map[string]int, len(s.errors))
	errCount := 0
	for k, v := range s.errors {
		errs[k] = v
		errCount += v
	}
	s.mu.Unlock()
	out := endpointSummary{Name: name, Requests: len(d), Errors: errCount, ErrorSample: errs}
	if errCount == 0 {
		out.ErrorSample = nil
	}
	if len(d) == 0 {
		return out
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	var sum int64
	for _, v := range d {
		sum += v
	}
	pct := func(q float64) float64 {
		idx := int(float64(len(d)-1) * q)
		return float64(d[idx]) / 1e6
	}
	out.MeanMS = float64(sum) / float64(len(d)) / 1e6
	out.P50MS = pct(0.50)
	out.P95MS = pct(0.95)
	out.P99MS = pct(0.99)
	out.MaxMS = float64(d[len(d)-1]) / 1e6
	if elapsed > 0 {
		out.RPS = float64(len(d)) / elapsed.Seconds()
	}
	return out
}

// ---------------------------------------------------------------------------
// HTTP runner
// ---------------------------------------------------------------------------

type runner struct {
	cfg      config
	http     *http.Client
	stats    map[string]*endpointStats
	statLock sync.Mutex
	total    atomic.Int64
	failed   atomic.Int64
}

func newRunner(cfg config) *runner {
	transport := &http.Transport{
		MaxIdleConns:        cfg.nodes * 2,
		MaxIdleConnsPerHost: cfg.nodes * 2,
		MaxConnsPerHost:     0,
		IdleConnTimeout:     90 * time.Second,
	}
	return &runner{
		cfg:   cfg,
		http:  &http.Client{Timeout: cfg.timeout, Transport: transport},
		stats: make(map[string]*endpointStats),
	}
}

func (r *runner) stat(endpoint string) *endpointStats {
	r.statLock.Lock()
	defer r.statLock.Unlock()
	if s, ok := r.stats[endpoint]; ok {
		return s
	}
	s := newEndpointStats()
	r.stats[endpoint] = s
	return s
}

func (r *runner) request(ctx context.Context, endpoint, method, path, bearer string, payload any, out any) error {
	start := time.Now()
	var body io.Reader
	compressed := false
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		if r.cfg.gzip && len(encoded) > 256 {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			if _, err := zw.Write(encoded); err != nil {
				return err
			}
			if err := zw.Close(); err != nil {
				return err
			}
			body = &buf
			compressed = true
		} else {
			body = bytes.NewReader(encoded)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, r.cfg.server+path, body)
	if err != nil {
		return err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
		if compressed {
			req.Header.Set("Content-Encoding", "gzip")
		}
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("User-Agent", "OpenPatch-Loadtest/1.0")
	resp, err := r.http.Do(req)
	var status int
	if resp != nil {
		status = resp.StatusCode
	}
	if err == nil {
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			err = readErr
		} else if status < 200 || status >= 300 {
			snippet := strings.TrimSpace(string(raw))
			if len(snippet) > 100 {
				snippet = snippet[:100]
			}
			err = fmt.Errorf("HTTP %d: %s", status, snippet)
		} else if out != nil && len(raw) > 0 {
			if decErr := json.Unmarshal(raw, out); decErr != nil {
				err = decErr
			}
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
		return ctx.Err()
	}
	r.total.Add(1)
	if err != nil {
		r.failed.Add(1)
	}
	r.stat(endpoint).record(time.Since(start), err)
	return err
}

// ---------------------------------------------------------------------------
// Synthetic agent payloads
// ---------------------------------------------------------------------------

type agent struct {
	index          int
	hostname       string
	token          string
	nodeID         string
	secret         string
	offset         time.Duration
	pendingResults []syncResult
	lastInventory  time.Time
	apps           []map[string]any
	updates        []map[string]any
	checks         []map[string]any
	host           map[string]any
}

func buildHost(hostname string, index int, cfg config) map[string]any {
	ip := fmt.Sprintf("10.%d.%d.%d", 200+index/65536, (index/256)%256, index%256)
	return map[string]any{
		"hostname":        hostname,
		"fqdn":            hostname + ".loadtest.internal",
		"os_type":         "linux",
		"os_version":      "Debian GNU/Linux 13 (trixie)",
		"os_build":        "loadtest-build",
		"os_ecosystem":    "Debian:13",
		"kernel_version":  "6.1.0-loadtest",
		"arch":            "amd64",
		"ip_address":      ip,
		"mac_address":     fmt.Sprintf("02:00:00:00:%02x:%02x", (index/256)%256, index%256),
		"agent_version":   "loadsim-0.4.1",
		"agent_privilege": "root",
		"network_mode":    "online",
	}
}

func buildInventoryPayloads(hostname string, index int, cfg config, host map[string]any) (apps, updates, checks []map[string]any) {
	apps = make([]map[string]any, 0, cfg.apps)
	for j := 0; j < cfg.apps; j++ {
		name := fmt.Sprintf("pkg-%04d", j)
		version := fmt.Sprintf("1.%d.%d", j%9, (index+j)%4)
		apps = append(apps, map[string]any{
			"name":           name,
			"version":        version,
			"publisher":      "Debian",
			"source_manager": "dpkg",
			"ecosystem":      "Debian:13",
			"cpe_string":     fmt.Sprintf("cpe:2.3:a:debian:%s:%s:*:*:*:*:*:*:*", name, version),
		})
	}
	updates = make([]map[string]any, 0, cfg.updates)
	for j := 0; j < cfg.updates; j++ {
		name := fmt.Sprintf("pkg-%04d", j)
		updates = append(updates, map[string]any{
			"package_name":    name,
			"current_version": fmt.Sprintf("1.%d.%d", j%9, (index+j)%4),
			"target_version":  fmt.Sprintf("1.%d.9", j%9),
			"severity":        "medium",
			"advisory_id":     "OS-UPDATE:apt",
			"is_security":     j%2 == 0,
			"source_manager":  "apt",
		})
	}
	checks = make([]map[string]any, 0, cfg.checks)
	for j := 0; j < cfg.checks; j++ {
		checks = append(checks, map[string]any{
			"check_id":         fmt.Sprintf("loadtest-check-%02d", j),
			"category":         "hardening",
			"title":            fmt.Sprintf("Synthetic hardening check %02d", j),
			"status":           "pass",
			"evidence":         "loadtest",
			"remediation_hint": "none",
		})
	}
	return apps, updates, checks
}

// ---------------------------------------------------------------------------
// Token creation and enrollment
// ---------------------------------------------------------------------------

func (r *runner) createTokens(ctx context.Context, count int) ([]string, error) {
	// The server caps max_uses at 100 per token, so create ceil(nodes/100)
	// tokens of up to 100 uses each.
	var tokens []string
	for created := 0; created < count; created += 100 {
		batch := 100
		if count-created < batch {
			batch = count - created
		}
		var resp struct {
			Token string `json:"token"`
		}
		payload := map[string]any{
			"note":             fmt.Sprintf("loadtest %s (%d-%d)", r.cfg.runID, created, created+batch),
			"expires_in_hours": 24,
			"max_uses":         batch,
		}
		if err := r.request(ctx, "token_create", http.MethodPost, "/api/v1/tokens", r.cfg.adminToken, payload, &resp); err != nil {
			return nil, err
		}
		if resp.Token == "" {
			return nil, fmt.Errorf("token response did not include a token")
		}
		tokens = append(tokens, resp.Token)
	}
	return tokens, nil
}

type registerResponse struct {
	NodeID    string `json:"node_id"`
	Secret    string `json:"agent_secret"`
	Heartbeat int    `json:"heartbeat_interval_seconds"`
}

func (r *runner) register(ctx context.Context, a *agent) error {
	payload := map[string]any{
		"token":           a.token,
		"hostname":        a.hostname,
		"fqdn":            a.host["fqdn"],
		"os_type":         a.host["os_type"],
		"os_version":      a.host["os_version"],
		"os_build":        a.host["os_build"],
		"kernel_version":  a.host["kernel_version"],
		"arch":            a.host["arch"],
		"ip_address":      a.host["ip_address"],
		"mac_address":     a.host["mac_address"],
		"agent_version":   a.host["agent_version"],
		"agent_privilege": a.host["agent_privilege"],
		"network_mode":    a.host["network_mode"],
		"tags":            []string{"loadtest", "run:" + r.cfg.runID},
	}
	var resp registerResponse
	if err := r.request(ctx, "register", http.MethodPost, "/api/v1/agents/register", "", payload, &resp); err != nil {
		return err
	}
	if resp.NodeID == "" || resp.Secret == "" {
		return fmt.Errorf("incomplete enrollment response")
	}
	a.nodeID, a.secret = resp.NodeID, resp.Secret
	return nil
}

func (r *runner) sendInventory(ctx context.Context, a *agent) error {
	payload := map[string]any{
		"node_id": a.nodeID,
		"host":    a.host,
		"apps":    a.apps,
		"checks":  a.checks,
		"updates": a.updates,
	}
	err := r.request(ctx, "inventory", http.MethodPost, "/api/v1/agents/inventory", a.secret, payload, nil)
	if err == nil {
		a.lastInventory = time.Now()
	}
	return err
}

func (r *runner) heartbeat(ctx context.Context, a *agent) error {
	payload := map[string]any{
		"status":          "online",
		"pending_reboot":  false,
		"ip_address":      a.host["ip_address"],
		"os_build":        a.host["os_build"],
		"agent_version":   a.host["agent_version"],
		"kernel_version":  a.host["kernel_version"],
		"agent_privilege": a.host["agent_privilege"],
		"network_mode":    "online",
	}
	return r.request(ctx, "heartbeat", http.MethodPost, "/api/v1/agents/heartbeat", a.secret, payload, nil)
}

type taskItem struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

type syncTask struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

type syncResult struct {
	TaskID   string `json:"task_id"`
	Status   string `json:"status"`
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"`
}

type syncResponse struct {
	Protocol                 string     `json:"protocol"`
	Tasks                    []syncTask `json:"tasks"`
	HeartbeatIntervalSeconds int        `json:"heartbeat_interval_seconds"`
	JitterSeconds            int        `json:"jitter_seconds"`
	LongPollSeconds          int        `json:"long_poll_seconds"`
	ResultsAccepted          int        `json:"results_accepted"`
}

// deterministicOffset mirrors the agent's hash(node_id) jitter so the harness
// exercises the same fleet-spreading behaviour as real endpoints.
func deterministicOffset(nodeID string, max time.Duration) time.Duration {
	if max <= 0 || nodeID == "" {
		return 0
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(nodeID))
	span := uint64(max / time.Millisecond)
	if span == 0 {
		return 0
	}
	return time.Duration(h.Sum64()%span) * time.Millisecond
}

type dispatchProbe struct {
	triggeredAtNanos atomic.Int64
	latencyMS        atomic.Int64
}

func (p *dispatchProbe) trigger() {
	p.triggeredAtNanos.Store(time.Now().UnixNano())
}

func (p *dispatchProbe) observe() {
	if p == nil {
		return
	}
	started := p.triggeredAtNanos.Load()
	if started == 0 {
		return
	}
	elapsed := time.Since(time.Unix(0, started)).Milliseconds()
	p.latencyMS.CompareAndSwap(0, elapsed)
}

func (r *runner) runAgentV2(ctx context.Context, a *agent, tasksDone *atomic.Int64, probe *dispatchProbe) {
	if a.offset > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(a.offset):
		}
	}
	for {
		if ctx.Err() != nil {
			return
		}
		payload := map[string]any{
			"node_id":         a.nodeID,
			"status":          "online",
			"pending_reboot":  false,
			"ip_address":      a.host["ip_address"],
			"os_build":        a.host["os_build"],
			"agent_version":   a.host["agent_version"],
			"arch":            a.host["arch"],
			"kernel_version":  a.host["kernel_version"],
			"agent_privilege": a.host["agent_privilege"],
			"network_mode":    "online",
			"protocol":        "v2",
			"long_poll":       r.cfg.longPoll,
		}
		if len(a.pendingResults) > 0 {
			payload["results"] = a.pendingResults
		}
		start := time.Now()
		var resp syncResponse
		err := r.request(ctx, "sync", http.MethodPost, "/api/v1/agents/sync", a.secret, payload, &resp)
		elapsed := time.Since(start)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}
		a.pendingResults = nil
		if len(resp.Tasks) > 0 {
			for _, task := range resp.Tasks {
				if task.ID == "" {
					continue
				}
				if r.cfg.completeTasks {
					a.pendingResults = append(a.pendingResults, syncResult{
						TaskID: task.ID, Status: "succeeded", ExitCode: 0,
						Output: "loadtest stub task completion (no artifact downloaded or installed)",
					})
				}
				tasksDone.Add(1)
				if a.index == 0 {
					probe.observe()
				}
			}
			if len(a.pendingResults) > 0 {
				continue
			}
		}
		delay := r.cfg.interval - elapsed
		if delay < 200*time.Millisecond {
			delay = 200 * time.Millisecond
		}
		if r.cfg.jitter > 0 {
			delay += a.offset
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (r *runner) pollTasks(ctx context.Context, a *agent) (int, error) {
	var resp struct {
		Tasks []taskItem `json:"tasks"`
	}
	if err := r.request(ctx, "tasks", http.MethodGet, "/api/v1/agents/tasks", a.secret, nil, &resp); err != nil {
		return 0, err
	}
	if !r.cfg.completeTasks {
		return 0, nil
	}
	completed := 0
	for _, task := range resp.Tasks {
		if task.ID == "" {
			continue
		}
		payload := map[string]any{
			"status":    "succeeded",
			"exit_code": 0,
			"output":    "loadtest stub task completion (no artifact downloaded or installed)",
		}
		if err := r.request(ctx, "task_result", http.MethodPost, "/api/v1/agents/tasks/"+task.ID+"/result", a.secret, payload, nil); err != nil {
			return completed, err
		}
		completed++
	}
	return completed, nil
}

func (r *runner) cycle(ctx context.Context, a *agent) (tasksCompleted int, err error) {
	if hbErr := r.heartbeat(ctx, a); hbErr != nil {
		err = hbErr
	}
	if time.Since(a.lastInventory) >= r.cfg.inventoryInterval {
		if invErr := r.sendInventory(ctx, a); invErr != nil && err == nil {
			err = invErr
		}
	}
	done, taskErr := r.pollTasks(ctx, a)
	if taskErr != nil && err == nil {
		err = taskErr
	}
	return done, err
}

func (r *runner) runAgent(ctx context.Context, a *agent, tasksDone *atomic.Int64) {
	if a.offset > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(a.offset):
		}
	}
	ticker := time.NewTicker(r.cfg.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			completed, _ := r.cycle(ctx, a)
			if completed > 0 {
				tasksDone.Add(int64(completed))
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Optional server metric scrape
// ---------------------------------------------------------------------------

func scrapeMetrics(ctx context.Context, cfg config) map[string]float64 {
	if !cfg.metrics {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.server+"/metrics", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+cfg.adminToken)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil
	}
	out := make(map[string]float64)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, err := strconv.ParseFloat(fields[len(fields)-1], 64)
		if err != nil {
			continue
		}
		out[fields[0]] = value
	}
	return out
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

type report struct {
	RunID              string             `json:"run_id"`
	Server             string             `json:"server"`
	StartedAt          string             `json:"started_at"`
	FinishedAt         string             `json:"finished_at"`
	Nodes              int                `json:"nodes"`
	IntervalSeconds    float64            `json:"interval_seconds"`
	DurationSeconds    float64            `json:"requested_duration_seconds"`
	JitterSeconds      float64            `json:"jitter_seconds"`
	Protocol           string             `json:"protocol"`
	LongPoll           bool               `json:"long_poll"`
	Gzip               bool               `json:"gzip"`
	Enrolled           int                `json:"enrolled"`
	EnrollErrors       int                `json:"enroll_errors"`
	EnrollSeconds      float64            `json:"enroll_seconds"`
	SteadySeconds      float64            `json:"steady_seconds"`
	TotalRequests      int64              `json:"total_requests"`
	TotalErrors        int64              `json:"total_errors"`
	RequestsPerSecond  float64            `json:"requests_per_second"`
	SteadyRPS          float64            `json:"steady_requests_per_second"`
	TasksCompleted     int64              `json:"tasks_completed"`
	TaskDispatchMS     int64              `json:"task_dispatch_ms,omitempty"`
	ErrorRatePercent   float64            `json:"error_rate_percent"`
	Endpoints          []endpointSummary  `json:"endpoints"`
	GoHeapAllocMB      float64            `json:"go_heap_alloc_mb"`
	GoSysMB            float64            `json:"go_sys_mb"`
	ProcessRSSMB       float64            `json:"process_rss_mb"`
	GoGoroutines       int                `json:"go_goroutines"`
	ServerMetricsStart map[string]float64 `json:"-"`
	ServerMetricsDelta map[string]float64 `json:"server_metrics_delta,omitempty"`
}

func round(v float64, places int) float64 {
	p := 1.0
	for i := 0; i < places; i++ {
		p *= 10
	}
	return float64(int64(v*p+0.5)) / p
}

func processRSSMB() float64 {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseFloat(fields[1], 64)
				if err == nil {
					return round(kb/1024, 1)
				}
			}
		}
	}
	return 0
}

func (r *runner) buildReport(start time.Time, enrolled, enrollErrors int, enrollDur, steadyDur time.Duration, tasksDone int64, steadyRequests int64, dispatchMS int64, before, after map[string]float64) report {
	rep := report{
		RunID:              r.cfg.runID,
		Server:             r.cfg.server,
		StartedAt:          start.UTC().Format(time.RFC3339),
		FinishedAt:         time.Now().UTC().Format(time.RFC3339),
		Nodes:              r.cfg.nodes,
		IntervalSeconds:    r.cfg.interval.Seconds(),
		DurationSeconds:    r.cfg.duration.Seconds(),
		JitterSeconds:      r.cfg.jitter.Seconds(),
		Protocol:           r.cfg.protocol,
		LongPoll:           r.cfg.longPoll,
		Gzip:               r.cfg.gzip,
		Enrolled:           enrolled,
		EnrollErrors:       enrollErrors,
		EnrollSeconds:      round(enrollDur.Seconds(), 3),
		SteadySeconds:      round(steadyDur.Seconds(), 3),
		TotalRequests:      r.total.Load(),
		TotalErrors:        r.failed.Load(),
		TasksCompleted:     tasksDone,
		TaskDispatchMS:     dispatchMS,
		ServerMetricsStart: before,
	}
	total := rep.TotalRequests
	if total > 0 {
		rep.ErrorRatePercent = round(float64(rep.TotalErrors)/float64(total)*100, 3)
	}
	totalDur := enrollDur + steadyDur
	if totalDur > 0 {
		rep.RequestsPerSecond = round(float64(total)/totalDur.Seconds(), 2)
	}
	if steadyDur > 0 {
		rep.SteadyRPS = round(float64(steadyRequests)/steadyDur.Seconds(), 2)
	}
	names := make([]string, 0, len(r.stats))
	for name := range r.stats {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		rep.Endpoints = append(rep.Endpoints, r.stats[name].summary(name, totalDur))
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	rep.GoHeapAllocMB = round(float64(mem.HeapAlloc)/(1<<20), 1)
	rep.GoSysMB = round(float64(mem.Sys)/(1<<20), 1)
	rep.ProcessRSSMB = processRSSMB()
	rep.GoGoroutines = runtime.NumGoroutine()
	if after != nil && before != nil {
		delta := make(map[string]float64)
		for key, value := range after {
			if !strings.HasPrefix(key, "openpatch_") || strings.Contains(key, "_bucket") {
				continue
			}
			if prev, ok := before[key]; ok {
				if value-prev != 0 {
					delta[key] = value - prev
				}
			} else {
				delta[key] = value
			}
		}
		rep.ServerMetricsDelta = delta
	}
	return rep
}

func printReport(rep report) {
	fmt.Println()
	fmt.Printf("OpenPatch loadtest run %s against %s\n", rep.RunID, rep.Server)
	fmt.Printf("  nodes=%d interval=%.0fs duration=%.0fs jitter=%.0fs protocol=%s long_poll=%t gzip=%t\n",
		rep.Nodes, rep.IntervalSeconds, rep.DurationSeconds, rep.JitterSeconds, rep.Protocol, rep.LongPoll, rep.Gzip)
	fmt.Printf("  enrolled=%d/%d errors=%d in %.2fs; steady window %.1fs\n", rep.Enrolled, rep.Nodes, rep.EnrollErrors, rep.EnrollSeconds, rep.SteadySeconds)
	fmt.Printf("  requests=%d errors=%d (%.3f%%) total_rps=%.1f steady_rps=%.1f tasks_stubbed=%d\n",
		rep.TotalRequests, rep.TotalErrors, rep.ErrorRatePercent, rep.RequestsPerSecond, rep.SteadyRPS, rep.TasksCompleted)
	if rep.TaskDispatchMS > 0 {
		fmt.Printf("  task dispatch latency (long-poll/push probe): %d ms\n", rep.TaskDispatchMS)
	}
	fmt.Printf("  client process: RSS=%.1f MB go_heap=%.1f MB go_sys=%.1f MB goroutines=%d\n",
		rep.ProcessRSSMB, rep.GoHeapAllocMB, rep.GoSysMB, rep.GoGoroutines)
	fmt.Println("  endpoint latency (ms):")
	fmt.Printf("    %-14s %9s %9s %8s %8s %8s %8s %8s\n", "endpoint", "requests", "errors", "mean", "p50", "p95", "p99", "max")
	for _, e := range rep.Endpoints {
		fmt.Printf("    %-14s %9d %9d %8.1f %8.1f %8.1f %8.1f %8.1f\n",
			e.Name, e.Requests, e.Errors, e.MeanMS, e.P50MS, e.P95MS, e.P99MS, e.MaxMS)
		if len(e.ErrorSample) > 0 {
			for msg, count := range e.ErrorSample {
				fmt.Printf("      error x%d: %s\n", count, msg)
			}
		}
	}
	if len(rep.ServerMetricsDelta) > 0 {
		fmt.Println("  server /metrics delta (non-zero):")
		keys := make([]string, 0, len(rep.ServerMetricsDelta))
		for k := range rep.ServerMetricsDelta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("    %s %+.3g\n", k, rep.ServerMetricsDelta[k])
		}
	}
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

func main() {
	cfg := parseFlags()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	r := newRunner(cfg)

	before := scrapeMetrics(ctx, cfg)

	tokenStart := time.Now()
	tokens, err := r.createTokens(ctx, cfg.nodes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create enrollment tokens: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("created %d enrollment token(s) in %.2fs\n", len(tokens), time.Since(tokenStart).Seconds())

	agents := make([]*agent, cfg.nodes)
	for i := range agents {
		hostname := fmt.Sprintf("%s-%s-%05d", cfg.prefix, cfg.runID, i+1)
		host := buildHost(hostname, i, cfg)
		apps, updates, checks := buildInventoryPayloads(hostname, i, cfg, host)
		token := tokens[i/100]
		agents[i] = &agent{
			index: i, hostname: hostname, token: token,
			host: host, apps: apps, updates: updates, checks: checks,
		}
	}

	// Enroll with bounded concurrency, then send each agent's first inventory
	// (matching the real agent, which reports inventory immediately after
	// registration).
	start := time.Now()
	var enrolled atomic.Int64
	var enrollErrors atomic.Int64
	sem := make(chan struct{}, cfg.concurrency)
	var wg sync.WaitGroup
	enrollCtx, cancelEnroll := context.WithCancel(ctx)
	defer cancelEnroll()
	for _, a := range agents {
		wg.Add(1)
		go func(a *agent) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-enrollCtx.Done():
				return
			}
			defer func() { <-sem }()
			if err := r.register(enrollCtx, a); err != nil {
				if enrollCtx.Err() != nil {
					return
				}
				enrollErrors.Add(1)
				fmt.Fprintf(os.Stderr, "enroll %s: %v\n", a.hostname, err)
				return
			}
			if err := r.sendInventory(enrollCtx, a); err != nil && enrollCtx.Err() == nil {
				fmt.Fprintf(os.Stderr, "inventory %s: %v\n", a.hostname, err)
			}
			enrolled.Add(1)
		}(a)
	}
	wg.Wait()
	enrollDur := time.Since(start)
	if enrolled.Load() == 0 {
		fmt.Fprintln(os.Stderr, "no synthetic agents enrolled; aborting")
		os.Exit(1)
	}
	fmt.Printf("enrolled %d/%d agents in %.2fs\n", enrolled.Load(), cfg.nodes, enrollDur.Seconds())
	if cfg.jitter > 0 {
		for _, a := range agents {
			a.offset = deterministicOffset(a.nodeID, cfg.jitter)
		}
	}
	// Enrollment leaves long-idle keep-alive connections on big fleets; drop
	// them so the steady window does not measure stale-connection retries.
	r.http.CloseIdleConnections()

	steadyStart := time.Now()
	steadyCtx := ctx
	var cancelSteady context.CancelFunc
	if cfg.duration > 0 {
		steadyCtx, cancelSteady = context.WithTimeout(ctx, cfg.duration)
		if cancelSteady != nil {
			defer cancelSteady()
		}
	}
	var tasksDone atomic.Int64
	requestsAtSteadyStart := r.total.Load()
	probe := &dispatchProbe{}
	if cfg.dispatchProbe && len(agents) > 0 {
		go func() {
			// Wait until the first agent has had time to open its first
			// long-poll (its deterministic boot jitter may be a few seconds).
			wait := 3*time.Second + agents[0].offset
			select {
			case <-steadyCtx.Done():
				return
			case <-time.After(wait):
			}
			if agents[0].nodeID == "" {
				return
			}
			probe.trigger()
			var ignored map[string]any
			_ = r.request(steadyCtx, "dispatch_probe_trigger", http.MethodPost,
				"/api/v1/nodes/"+agents[0].nodeID+"/pipeline-test", cfg.adminToken,
				map[string]any{"action": "install"}, &ignored)
		}()
	}
	var swarm sync.WaitGroup
	for _, a := range agents {
		if a.secret == "" {
			continue
		}
		swarm.Add(1)
		go func(a *agent) {
			defer swarm.Done()
			if cfg.protocol == "v2" {
				r.runAgentV2(steadyCtx, a, &tasksDone, probe)
			} else {
				r.runAgent(steadyCtx, a, &tasksDone)
			}
		}(a)
	}
	swarm.Wait()
	steadyDur := time.Since(steadyStart)
	steadyRequests := r.total.Load() - requestsAtSteadyStart

	after := scrapeMetrics(context.Background(), cfg)
	rep := r.buildReport(start, int(enrolled.Load()), int(enrollErrors.Load()), enrollDur, steadyDur, tasksDone.Load(), steadyRequests, probe.latencyMS.Load(), before, after)
	printReport(rep)
	if cfg.jsonPath != "" {
		encoded, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "encode report: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(cfg.jsonPath, append(encoded, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write report: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\nreport written to %s\n", cfg.jsonPath)
	}
	if int(enrolled.Load()) < cfg.nodes || r.failed.Load() > 0 {
		os.Exit(1)
	}
}
