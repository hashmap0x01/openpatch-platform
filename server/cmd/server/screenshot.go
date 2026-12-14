package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/openpatch/server/internal/version"
	"github.com/openpatch/server/internal/webui"
)

// runScreenshot renders the dashboard to a PNG without starting the database
// or the API. It is used by documentation, CI and Craft Anything's visual
// check: `openpatch-server --screenshot docs/dashboard.png`.
//
// A headless browser is launched rather than a native window. The dashboard
// opens in sample mode because no API token is configured.
func runScreenshot(target string) int {
	dir := webui.Resolve("")
	if dir == "" {
		fmt.Fprintln(os.Stderr, "screenshot: dashboard files not found; build them with `make web` or use the packaged server image")
		return 1
	}
	browser := findBrowser()
	if browser == "" {
		fmt.Fprintln(os.Stderr, "screenshot: no headless Chrome/Chromium found; set OPENPATCH_CHROME to its path")
		return 1
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "screenshot:", err)
		return 1
	}
	// Documentation screenshots should show a stable example address in the
	// generated install command, not the throwaway port this capture uses.
	publicURL := strings.TrimSpace(os.Getenv("OPENPATCH_SCREENSHOT_PUBLIC_URL"))
	if publicURL == "" {
		publicURL = "https://openpatch.example.com"
	}
	server := &http.Server{Handler: screenshotHandler(dir, publicURL), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	output, err := filepath.Abs(target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "screenshot:", err)
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "screenshot:", err)
		return 1
	}
	_ = os.Remove(output)

	profile, err := os.MkdirTemp("", "openpatch-shot-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "screenshot:", err)
		return 1
	}
	defer os.RemoveAll(profile)

	url := "http://" + listener.Addr().String() + "/"
	if path := strings.TrimSpace(os.Getenv("OPENPATCH_SCREENSHOT_PATH")); path != "" {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		url = "http://" + listener.Addr().String() + path
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, browser,
		"--headless=new",
		"--disable-gpu",
		"--no-sandbox",
		"--hide-scrollbars",
		"--no-first-run",
		"--no-default-browser-check",
		"--force-device-scale-factor=1",
		"--window-size=1440,900",
		"--virtual-time-budget=5000",
		"--user-data-dir="+profile,
		"--screenshot="+output,
		url,
	)
	if raw, err := command.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "screenshot: browser failed: %v\n%s\n", err, tail(string(raw), 800))
		return 1
	}

	info, err := os.Stat(output)
	if err != nil || info.Size() < 100 {
		fmt.Fprintln(os.Stderr, "screenshot: the browser did not save a picture")
		return 1
	}
	file, err := os.Open(output)
	if err != nil {
		fmt.Fprintln(os.Stderr, "screenshot:", err)
		return 1
	}
	signature := make([]byte, 8)
	_, _ = file.Read(signature)
	file.Close()
	if string(signature) != "\x89PNG\r\n\x1a\n" {
		fmt.Fprintln(os.Stderr, "screenshot: the saved file is not a PNG")
		return 1
	}
	slog.Info("dashboard screenshot saved", "file", output, "bytes", info.Size())
	fmt.Printf("openpatch: saved dashboard screenshot to %s\n", output)
	return 0
}

// screenshotHandler serves the dashboard plus a tiny read-only API that
// returns an empty fleet. The captured image is honest: it shows the real
// first-run state, not invented endpoints. No database or admin token is used.
func screenshotHandler(dir, publicURL string) http.Handler {
	mux := http.NewServeMux()
	jsonResponse := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write([]byte(body))
		}
	}
	mux.HandleFunc("GET /api/v1/auth/local", jsonResponse(`{"token":"screenshot-local","via":"screenshot"}`))
	mux.HandleFunc("GET /api/v1/health", jsonResponse(`{"status":"ok","database":"ok","redis":"ok","cache":"ok","version":"`+version.String()+`"}`))
	mux.HandleFunc("GET /api/v1/dashboard/totals", jsonResponse(`{"nodes":0,"online":0,"cache_bytes":0,"open_vulnerabilities":0,"kev_vulnerabilities":0,"enrolled_last_24h":0}`))
	mux.HandleFunc("GET /api/v1/dashboard/trend", jsonResponse(`{"points":[]}`))
	mux.HandleFunc("GET /api/v1/nodes", jsonResponse(`{"nodes":[]}`))
	mux.HandleFunc("GET /api/v1/vulnerabilities", jsonResponse(`{"vulnerabilities":[]}`))
	mux.HandleFunc("GET /api/v1/patch-cache", jsonResponse(`{"patch_cache":[]}`))
	// A real first start seeds these three rings; they are structure, not
	// invented fleet rows, so the empty screenshot matches that state.
	mux.HandleFunc("GET /api/v1/rings", jsonResponse(`{"rings":[
		{"id":"canary","name":"Canary","priority_order":1,"auto_approve_severity":"critical","maintenance_window_cron":"0 2 * * 2","timezone":"UTC","max_failure_percent_threshold":2,"reboot_policy":"prompt_user_deferrable","node_count":0,"state":"scheduled","pause_reason":"","total_patches":0,"completed_patches":0,"failures":0,"progress":0,"within_window":false,"pending_tasks":0,"running_tasks":0,"succeeded_tasks":0,"failed_tasks":0},
		{"id":"pilot","name":"Pilot","priority_order":2,"auto_approve_severity":"critical","maintenance_window_cron":"0 2 * * 4","timezone":"UTC","max_failure_percent_threshold":5,"reboot_policy":"prompt_user_deferrable","node_count":0,"state":"scheduled","pause_reason":"","total_patches":0,"completed_patches":0,"failures":0,"progress":0,"within_window":false,"pending_tasks":0,"running_tasks":0,"succeeded_tasks":0,"failed_tasks":0},
		{"id":"production","name":"Production","priority_order":3,"auto_approve_severity":"high","maintenance_window_cron":"0 2 * * 6","timezone":"UTC","max_failure_percent_threshold":8,"reboot_policy":"auto_if_required","node_count":0,"state":"scheduled","pause_reason":"","total_patches":0,"completed_patches":0,"failures":0,"progress":0,"within_window":false,"pending_tasks":0,"running_tasks":0,"succeeded_tasks":0,"failed_tasks":0}
	]}`))
	mux.HandleFunc("GET /api/v1/rings/activity", jsonResponse(`{"activity":[],"summary":{"pending":0,"running":0,"succeeded":0,"failed":0,"server_time":"2026-01-01T00:00:00Z"},"total":0}`))
	mux.HandleFunc("GET /api/v1/tokens", jsonResponse(`{"tokens":[]}`))
	mux.HandleFunc("GET /api/v1/audit-logs", jsonResponse(`{"audit_logs":[]}`))
	mux.HandleFunc("GET /api/v1/certificates", jsonResponse(`{"certificates":[]}`))
	mux.HandleFunc("GET /api/v1/deployments", jsonResponse(`{"deployments":[]}`))
	mux.HandleFunc("GET /api/v1/airgap/bundles", jsonResponse(`{"bundles":[]}`))
	mux.HandleFunc("GET /api/v1/feeds", jsonResponse(`{"feeds":[]}`))
	mux.HandleFunc("GET /api/v1/integrations/directory", jsonResponse(`{"integration":null}`))
	mux.HandleFunc("GET /api/v1/pki/status", jsonResponse(`{}`))
	mux.HandleFunc("GET /api/v1/auth/sessions", jsonResponse(`{"sessions":[]}`))
	mux.HandleFunc("GET /api/", jsonResponse(`{}`))
	mux.Handle("GET /", dashboardSnapshot(dir, publicURL))
	return mux
}

// dashboardSnapshot serves the compiled dashboard, adding the example public
// address that the install snippets display. Real requests never use this
// handler; the running server builds those commands from its own origin.
func dashboardSnapshot(dir, publicURL string) http.Handler {
	dashboard := webui.Handler(dir)
	index, err := os.ReadFile(filepath.Join(dir, "index.html"))
	if err != nil || publicURL == "" {
		return dashboard
	}
	page := strings.Replace(
		string(index),
		"</head>",
		fmt.Sprintf(`<script>window.__OPENPATCH_PUBLIC_URL=%q;</script></head>`, publicURL),
		1,
	)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			dashboard.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = io.WriteString(w, page)
	})
}

func findBrowser() string {
	if configured := strings.TrimSpace(os.Getenv("OPENPATCH_CHROME")); configured != "" {
		if info, err := os.Stat(configured); err == nil && !info.IsDir() {
			return configured
		}
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	home, _ := os.UserHomeDir()
	candidates := []string{
		filepath.Join(home, ".cache", "ms-playwright"),
		"/usr/lib/chromium",
		"/snap/bin",
	}
	for _, root := range candidates {
		patterns := []string{
			filepath.Join(root, "chromium-*", "chrome-linux*", "chrome"),
			filepath.Join(root, "chromium-*", "chrome-linux*", "headless_shell"),
			filepath.Join(root, "chromium"),
			filepath.Join(root, "chrome"),
		}
		for _, pattern := range patterns {
			matches, _ := filepath.Glob(pattern)
			for _, match := range matches {
				if info, err := os.Stat(match); err == nil && !info.IsDir() {
					return match
				}
			}
		}
	}
	return ""
}

func tail(text string, limit int) string {
	text = strings.TrimSpace(text)
	if len(text) <= limit {
		return text
	}
	return "…" + text[len(text)-limit:]
}
