package httpapi

import (
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openpatch/server/internal/bundle"
	"github.com/openpatch/server/internal/cache"
	"github.com/openpatch/server/internal/config"
	"github.com/openpatch/server/internal/events"
	"github.com/openpatch/server/internal/health"
	"github.com/openpatch/server/internal/metrics"
	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/notify"
	"github.com/openpatch/server/internal/pki"
	"github.com/openpatch/server/internal/redisx"
	"github.com/openpatch/server/internal/secret"
	"github.com/openpatch/server/internal/store"
	"github.com/openpatch/server/internal/va"
	"github.com/openpatch/server/internal/version"
	"github.com/openpatch/server/internal/webui"
)

type API struct {
	cfg           config.Config
	store         *store.Store
	startedAt     time.Time
	log           *slog.Logger
	ca            *pki.CA
	cache         *cache.Store
	secrets       *secret.Box
	syncer        *va.Syncer
	bundleDir     string
	bundleTrust   []string
	deploymentDir string
	loginLimiter  *loginLimiter
	events        *events.Hub
	metrics       *metrics.Registry
	metricsOnce   sync.Once
	notifier      *notify.Dispatcher
	feedSync      atomic.Bool

	rdb         *redisx.Client
	waiters     *agentWaiters
	resultQueue chan taskResultJob
	runtimeOnce sync.Once
}

func New(cfg config.Config, st *store.Store, logger *slog.Logger) (*API, error) {
	patchCache, err := cache.New(cfg.CacheDir)
	if err != nil {
		return nil, err
	}
	var box *secret.Box
	if cfg.MasterKey != "" {
		box, err = secret.New(cfg.MasterKey)
		if err != nil {
			return nil, fmt.Errorf("OPENPATCH_MASTER_KEY: %w", err)
		}
	}
	ca, err := pki.LoadOrCreate(cfg.CADir)
	if err != nil {
		return nil, fmt.Errorf("internal CA: %w", err)
	}
	bundleDir := cfg.BundleDir
	if strings.TrimSpace(bundleDir) == "" {
		bundleDir = "./data/bundles"
	}
	if err := os.MkdirAll(bundleDir, 0o750); err != nil {
		return nil, fmt.Errorf("bundle directory: %w", err)
	}
	deploymentDir := cfg.DeploymentDir
	if strings.TrimSpace(deploymentDir) == "" {
		deploymentDir = "./data/deployments"
	}
	if err := os.MkdirAll(deploymentDir, 0o750); err != nil {
		return nil, fmt.Errorf("deployment directory: %w", err)
	}
	// This server's own CA is always a valid signer, which makes an export and
	// import between two instances of the same install work out of the box. An
	// isolated server pins the staging root through OPENPATCH_BUNDLE_TRUST_PEM.
	trust := []string{ca.RootFingerprint()}
	if strings.TrimSpace(cfg.BundleTrustFile) != "" {
		body, err := os.ReadFile(cfg.BundleTrustFile)
		if err != nil {
			return nil, fmt.Errorf("OPENPATCH_BUNDLE_TRUST_PEM: %w", err)
		}
		fingerprints, err := bundle.FingerprintsFromPEM(body)
		if err != nil {
			return nil, fmt.Errorf("OPENPATCH_BUNDLE_TRUST_PEM: %w", err)
		}
		trust = append(trust, fingerprints...)
	}
	var rdb *redisx.Client
	if cfg.RedisAddr != "" {
		if client, err := redisx.New(cfg.RedisAddr); err == nil {
			rdb = client
		} else {
			logger.Warn("redis unavailable; presence batching, wakeups and agent rate limits fall back", "error", err)
		}
	}
	api := &API{
		cfg:           cfg,
		store:         st,
		startedAt:     time.Now(),
		log:           logger,
		ca:            ca,
		cache:         patchCache,
		secrets:       box,
		bundleDir:     bundleDir,
		bundleTrust:   trust,
		deploymentDir: deploymentDir,
		loginLimiter:  newLoginLimiter(cfg.LoginMaxAttempts, cfg.LoginWindow),
		events:        events.New(),
		metrics:       metrics.New(),
		rdb:           rdb,
		waiters:       newAgentWaiters(),
		resultQueue:   make(chan taskResultJob, agentResultsQueueSize),
	}
	api.syncer = va.New(cfg, st, logger)
	api.notifier = notify.New(st, box, logger)
	st.SetAlertSink(func(event, subject string, payload map[string]any) {
		go api.notifier.Notify(context.Background(), event, subject, payload)
	})
	return api, nil
}

// StartBackgroundWorkers launches best-effort feed synchronisation. The
// server remains healthy even when all upstreams are unreachable.
func (a *API) StartBackgroundWorkers(ctx context.Context) {
	go func() {
		inserted, err := a.store.BackfillSystemUpdates(ctx)
		if err != nil {
			a.log.Warn("backfill system updates", "error", err)
			return
		}
		if inserted > 0 {
			a.log.Info("backfilled system updates from existing inventory", "patches", inserted)
		}
	}()
	// Repair queued tasks left on an old window (for example after the operator
	// changed the pilot schedule). This runs before the first agent poll, so a
	// corrected window takes effect immediately instead of at the old opening.
	go func() {
		updated, err := a.store.RescheduleAllPendingRingTasks(ctx, time.Now())
		if err != nil {
			a.log.Warn("reschedule queued rollout tasks", "error", err)
			return
		}
		if updated > 0 {
			a.log.Info("re-timed queued rollout tasks for the current maintenance windows", "tasks", updated)
		}
	}()
	go a.syncer.Run(ctx)
	a.startAgentWorkers(ctx)
}

func (a *API) Routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", a.healthz)
	mux.HandleFunc("GET /api/v1/health", a.health)
	// One authenticated notification stream keeps the dashboard live without
	// polling every table on every open tab.
	mux.Handle("GET /api/v1/events", a.requirePerm("", http.HandlerFunc(a.eventsStream)))
	// Prometheus scrape endpoint. It uses the same admin/session auth as the
	// API so fleet counts are not exposed anonymously on the LAN.
	mux.Handle("GET /metrics", a.requirePerm("*", http.HandlerFunc(a.metricsPage)))

	// Agent-facing endpoints. Every call is authenticated with the node's
	// single-use enrollment secret or its persistent agent bearer token;
	// agents never open an inbound listener.
	mux.HandleFunc("POST /api/v1/agents/register", a.registerAgent)
	mux.HandleFunc("POST /api/v1/agents/heartbeat", a.heartbeat)
	mux.HandleFunc("POST /api/v1/agents/sync", a.agentSync)
	mux.HandleFunc("POST /api/v1/agents/inventory", a.submitInventory)
	mux.HandleFunc("GET /api/v1/agents/tasks", a.listAgentTasks)
	mux.HandleFunc("POST /api/v1/agents/tasks/{id}/result", a.completeAgentTask)
	mux.HandleFunc("GET /api/v1/agents/patches/{id}", a.downloadCachedPatch)
	mux.HandleFunc("GET /api/v1/agents/releases/manifest", a.agentReleaseManifest)
	mux.HandleFunc("GET /api/v1/agents/install.sh", a.installScript)
	mux.HandleFunc("GET /api/v1/agents/install.ps1", a.installScript)
	mux.HandleFunc("GET /api/v1/agents/{binary}", a.downloadAgentBinary)
	mux.HandleFunc("POST /api/v1/agents/{id}/certificate", a.rotateAgentCertificate)

	// Public authentication and certificate revocation surface. The CRL is
	// unsigned data about serials only and is safe for agents to poll.
	mux.HandleFunc("GET /api/v1/pki/crl.pem", a.crl)
	mux.HandleFunc("POST /api/v1/auth/login", a.login)
	mux.HandleFunc("POST /api/v1/auth/mfa/verify", a.verifyMFA)
	// The dashboard served on this machine's loopback address asks for a
	// console token so it opens already connected. A request that arrives
	// through a LAN address or a public host name is refused.
	mux.HandleFunc("GET /api/v1/auth/local", a.localConsoleToken)

	// Console/admin endpoints. Every route names the permission it needs, so a
	// patch operator cannot change access control and an auditor cannot deploy.
	mux.Handle("POST /api/v1/auth/logout", a.requirePerm("", http.HandlerFunc(a.logout)))
	mux.Handle("GET /api/v1/auth/me", a.requirePerm("", http.HandlerFunc(a.me)))
	mux.Handle("GET /api/v1/auth/mfa", a.requirePerm("", http.HandlerFunc(a.mfaStatus)))
	mux.Handle("POST /api/v1/auth/mfa/enroll", a.requirePerm("", http.HandlerFunc(a.enrollMFA)))
	mux.Handle("POST /api/v1/auth/mfa/confirm", a.requirePerm("", http.HandlerFunc(a.confirmMFA)))
	mux.Handle("POST /api/v1/auth/mfa/disable", a.requirePerm("", http.HandlerFunc(a.disableMFA)))
	mux.Handle("GET /api/v1/auth/sessions", a.requirePerm("", http.HandlerFunc(a.listMySessions)))

	mux.Handle("GET /api/v1/users", a.requirePerm("users:read", http.HandlerFunc(a.listUsers)))
	mux.Handle("POST /api/v1/users", a.requirePerm("users:write", http.HandlerFunc(a.createUser)))
	mux.Handle("PATCH /api/v1/users/{id}", a.requirePerm("users:write", http.HandlerFunc(a.updateUser)))
	mux.Handle("GET /api/v1/roles", a.requirePerm("users:read", http.HandlerFunc(a.listRoles)))

	mux.Handle("POST /api/v1/tokens", a.requirePerm("tokens:write", http.HandlerFunc(a.createToken)))
	mux.Handle("GET /api/v1/tokens", a.requirePerm("tokens:read", http.HandlerFunc(a.listTokens)))
	mux.Handle("DELETE /api/v1/tokens/{id}", a.requirePerm("tokens:write", http.HandlerFunc(a.revokeToken)))

	mux.Handle("GET /api/v1/nodes", a.requirePerm("nodes:read", http.HandlerFunc(a.listNodes)))
	mux.Handle("POST /api/v1/nodes/ring", a.requirePerm("patches:write", http.HandlerFunc(a.moveNodesToRing)))
	mux.Handle("GET /api/v1/nodes/{id}", a.requirePerm("nodes:read", http.HandlerFunc(a.getNode)))
	mux.Handle("GET /api/v1/nodes/{id}/apps", a.requirePerm("nodes:read", http.HandlerFunc(a.nodeApps)))
	mux.Handle("GET /api/v1/nodes/{id}/patches", a.requirePerm("patches:read", http.HandlerFunc(a.nodePatches)))
	mux.Handle("POST /api/v1/nodes/{id}/pipeline-test", a.requirePerm("patches:write", http.HandlerFunc(a.pipelineTest)))
	mux.Handle("POST /api/v1/nodes/{id}/agent-update", a.requirePerm("patches:write", http.HandlerFunc(a.nodeAgentUpdate)))
	mux.Handle("GET /api/v1/nodes/{id}/vulnerabilities", a.requirePerm("vulnerabilities:read", http.HandlerFunc(a.nodeVulnerabilities)))
	mux.Handle("POST /api/v1/nodes/{id}/certificate", a.requirePerm("certificates:write", http.HandlerFunc(a.rotateCertificate)))
	mux.Handle("POST /api/v1/nodes/{id}/certificates/revoke", a.requirePerm("certificates:write", http.HandlerFunc(a.revokeNodeCertificates)))

	mux.Handle("GET /api/v1/certificates", a.requirePerm("certificates:read", http.HandlerFunc(a.listCertificates)))
	mux.Handle("POST /api/v1/certificates/{serial}/revoke", a.requirePerm("certificates:write", http.HandlerFunc(a.revokeCertificate)))
	mux.Handle("GET /api/v1/pki/status", a.requirePerm("certificates:read", http.HandlerFunc(a.pkiStatus)))

	mux.Handle("GET /api/v1/patches", a.requirePerm("patches:read", http.HandlerFunc(a.listPatches)))
	mux.Handle("POST /api/v1/patches/{id}/actions", a.requirePerm("patches:write", http.HandlerFunc(a.patchAction)))
	mux.Handle("GET /api/v1/patch-cache", a.requirePerm("cache:read", http.HandlerFunc(a.listPatchCache)))
	mux.Handle("POST /api/v1/patch-cache", a.requirePerm("cache:write", http.HandlerFunc(a.uploadPatchCache)))
	mux.Handle("GET /api/v1/patch-cache/{id}/download", a.requirePerm("cache:read", http.HandlerFunc(a.adminDownloadPatchCache)))
	mux.Handle("GET /api/v1/vulnerabilities", a.requirePerm("vulnerabilities:read", http.HandlerFunc(a.listVulnerabilities)))
	mux.Handle("GET /api/v1/rings", a.requirePerm("rings:read", http.HandlerFunc(a.listRings)))
	mux.Handle("GET /api/v1/rings/activity", a.requirePerm("rings:read", http.HandlerFunc(a.listRingActivity)))
	mux.Handle("POST /api/v1/rings", a.requirePerm("rings:write", http.HandlerFunc(a.createRing)))
	mux.Handle("PATCH /api/v1/rings/{id}", a.requirePerm("rings:write", http.HandlerFunc(a.updateRing)))
	mux.Handle("POST /api/v1/rings/{id}/actions", a.requirePerm("rings:write", http.HandlerFunc(a.ringAction)))
	mux.Handle("GET /api/v1/feeds", a.requirePerm("feeds:read", http.HandlerFunc(a.listFeeds)))
	mux.Handle("POST /api/v1/feeds/sync", a.requirePerm("feeds:write", http.HandlerFunc(a.syncFeeds)))
	mux.Handle("GET /api/v1/integrations/directory", a.requirePerm("directory:read", http.HandlerFunc(a.getDirectory)))
	mux.Handle("PUT /api/v1/integrations/directory", a.requirePerm("directory:write", http.HandlerFunc(a.putDirectory)))
	mux.Handle("POST /api/v1/integrations/directory/test", a.requirePerm("directory:read", http.HandlerFunc(a.testDirectory)))
	mux.Handle("POST /api/v1/integrations/directory/discover", a.requirePerm("directory:read", http.HandlerFunc(a.discoverDirectory)))
	mux.Handle("POST /api/v1/integrations/directory/sync", a.requirePerm("directory:write", http.HandlerFunc(a.syncDirectory)))
	mux.Handle("GET /api/v1/deployments", a.requirePerm("deployment:read", http.HandlerFunc(a.listDeployments)))
	mux.Handle("POST /api/v1/deployments", a.requirePerm("deployment:write", http.HandlerFunc(a.createDeployment)))
	mux.Handle("GET /api/v1/deployments/{id}", a.requirePerm("deployment:read", http.HandlerFunc(a.getDeployment)))
	mux.Handle("GET /api/v1/deployments/{id}/artifact", a.requirePerm("deployment:read", http.HandlerFunc(a.downloadDeploymentArtifact)))
	mux.Handle("POST /api/v1/deployments/{id}/status", a.requirePerm("deployment:write", http.HandlerFunc(a.updateDeploymentStatus)))
	mux.Handle("POST /api/v1/integrations/ollama", a.requirePerm("patches:read", http.HandlerFunc(a.testOllama)))
	mux.Handle("GET /api/v1/integrations/ai", a.requirePerm("ai:read", http.HandlerFunc(a.getAISettings)))
	mux.Handle("PUT /api/v1/integrations/ai", a.requirePerm("ai:write", http.HandlerFunc(a.putAISettings)))
	mux.Handle("POST /api/v1/integrations/ai/test", a.requirePerm("ai:read", http.HandlerFunc(a.testAISettings)))
	mux.Handle("GET /api/v1/integrations/ai/models", a.requirePerm("ai:read", http.HandlerFunc(a.listAIModels)))
	mux.Handle("POST /api/v1/integrations/ai/models", a.requirePerm("ai:read", http.HandlerFunc(a.listAIModels)))
	mux.Handle("POST /api/v1/ai/chat", a.requirePerm("ai:read", http.HandlerFunc(a.aiChat)))
	mux.Handle("GET /api/v1/dashboard/totals", a.requirePerm("nodes:read", http.HandlerFunc(a.dashboardTotals)))
	mux.Handle("GET /api/v1/dashboard/trend", a.requirePerm("nodes:read", http.HandlerFunc(a.dashboardTrend)))
	mux.Handle("GET /api/v1/audit-logs", a.requirePerm("audit:read", http.HandlerFunc(a.listAuditLogs)))

	// Air-gap transfer and operator downloads. Exporting and importing touch
	// the patch cache, so they need cache:write; the read-only audit and
	// compliance exports need reports:read.
	mux.Handle("GET /api/v1/airgap/bundles", a.requirePerm("cache:read", http.HandlerFunc(a.listAirgapBundles)))
	mux.Handle("POST /api/v1/airgap/bundles", a.requirePerm("cache:write", http.HandlerFunc(a.exportAirgapBundle)))
	mux.Handle("POST /api/v1/airgap/bundles/import", a.requirePerm("cache:write", http.HandlerFunc(a.importAirgapBundle)))
	mux.Handle("GET /api/v1/airgap/bundles/{id}/download", a.requirePerm("cache:read", http.HandlerFunc(a.downloadAirgapBundle)))
	mux.Handle("GET /api/v1/reports/export", a.requirePerm("reports:read", http.HandlerFunc(a.exportReport)))
	mux.Handle("GET /api/v1/reports/gpo", a.requirePerm("reports:read", http.HandlerFunc(a.exportGPO)))

	mux.Handle("GET /api/v1/notifications", a.requirePerm("*", http.HandlerFunc(a.listNotificationChannels)))
	mux.Handle("POST /api/v1/notifications/channels", a.requirePerm("*", http.HandlerFunc(a.createNotificationChannel)))
	mux.Handle("PATCH /api/v1/notifications/channels/{id}", a.requirePerm("*", http.HandlerFunc(a.updateNotificationChannel)))
	mux.Handle("DELETE /api/v1/notifications/channels/{id}", a.requirePerm("*", http.HandlerFunc(a.deleteNotificationChannel)))
	mux.Handle("POST /api/v1/notifications/channels/{id}/test", a.requirePerm("*", http.HandlerFunc(a.testNotificationChannel)))
	mux.Handle("GET /api/v1/notifications/deliveries", a.requirePerm("*", http.HandlerFunc(a.listNotificationDeliveries)))

	mux.Handle("GET /api/v1/keygen", a.requirePerm("*", http.HandlerFunc(a.generateKey)))

	// Unknown API paths stay JSON instead of falling through to the dashboard.
	mux.HandleFunc("GET /api/", a.apiNotFound)

	// The compiled React dashboard is served by the same process and port as
	// the API. A deep link such as /rings is handled by the single-page app.
	mux.Handle("GET /", webui.Handler(a.cfg.WebDir))

	return a.middleware(mux)
}

// metricRegistry lazily creates the registry for tests and embedders that build
// an API value directly instead of calling New.
func (a *API) metricRegistry() *metrics.Registry {
	a.metricsOnce.Do(func() {
		if a.metrics == nil {
			a.metrics = metrics.New()
		}
	})
	return a.metrics
}

func (a *API) apiNotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, "not_found", "no such API endpoint: "+r.URL.Path)
}

// statusWriter records the final status for metrics and logging while keeping
// streaming (Flush) available to the SSE handler.
type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status = code
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		w.status = http.StatusOK
		w.wrote = true
	}
	return w.ResponseWriter.Write(body)
}

func (w *statusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (a *API) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		writer := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		finish := a.metricRegistry().RequestStarted(r.Method)
		defer func() {
			finish(writer.status, time.Since(start))
			if recovered := recover(); recovered != nil {
				a.log.Error("panic serving request", "path", r.URL.Path, "recover", recovered)
				writeError(writer, http.StatusInternalServerError, "internal_error", "unexpected server error")
			}
			a.log.Info("request", "method", r.Method, "path", r.URL.Path,
				"status", writer.status, "duration", time.Since(start).String())
		}()

		w = writer

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		w.Header().Set("X-Permitted-Cross-Domain-Policies", "none")
		csp := "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
			"img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'"
		if configured := strings.TrimSpace(a.cfg.AllowedOrigin); configured != "" && configured != "*" {
			csp += " " + configured
		}
		csp += "; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
		w.Header().Set("Content-Security-Policy", csp)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		origin := a.cfg.AllowedOrigin
		if origin == "" {
			origin = "*"
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Admin-Token")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := decompressRequestBody(r); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_encoding", err.Error())
			return
		}
		next.ServeHTTP(w, r)
	})
}

// decompressRequestBody transparently decodes gzip or deflate request bodies
// so agents can compress large inventory and sync payloads.
func decompressRequestBody(r *http.Request) error {
	encoding := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	if encoding == "" || encoding == "identity" {
		return nil
	}
	switch encoding {
	case "gzip":
		reader, err := gzip.NewReader(r.Body)
		if err != nil {
			return fmt.Errorf("invalid gzip body: %w", err)
		}
		r.Body = &decompressedBody{Reader: reader, closer: reader, original: r.Body}
		r.ContentLength = -1
		r.Header.Del("Content-Encoding")
		return nil
	case "deflate":
		reader, err := zlib.NewReader(r.Body)
		if err != nil {
			return fmt.Errorf("invalid deflate body: %w", err)
		}
		r.Body = &decompressedBody{Reader: reader, closer: reader, original: r.Body}
		r.ContentLength = -1
		r.Header.Del("Content-Encoding")
		return nil
	default:
		return fmt.Errorf("unsupported Content-Encoding %q", encoding)
	}
}

type decompressedBody struct {
	io.Reader
	closer   io.Closer
	original io.ReadCloser
}

func (b *decompressedBody) Close() error {
	_ = b.closer.Close()
	return b.original.Close()
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

func bearerToken(r *http.Request) string {
	value := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(value) > 7 && strings.EqualFold(value[:7], "Bearer ") {
		return strings.TrimSpace(value[7:])
	}
	return ""
}

// publicBaseURL is the address an endpoint should use to reach this server.
// A configured public URL wins; otherwise the request host is used, including
// the standard reverse-proxy forwarding headers. Without this an agent on
// another machine would receive download links pointing at localhost.
func (a *API) publicBaseURL(r *http.Request) string {
	if configured := strings.TrimSpace(a.cfg.PublicURL); configured != "" &&
		!strings.Contains(configured, "localhost") && !strings.Contains(configured, "127.0.0.1") {
		return strings.TrimRight(configured, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if forwarded := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); forwarded != "" {
		if strings.EqualFold(forwarded, "https") {
			scheme = "https"
		}
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		return strings.TrimRight(a.cfg.PublicURL, "/")
	}
	return scheme + "://" + host
}

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

func (a *API) healthz(w http.ResponseWriter, r *http.Request) {
	// Liveness only: never depend on PostgreSQL or Redis here. The container
	// healthcheck runs this while the fleet is busy; readiness with dependency
	// details is GET /api/v1/health.
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (a *API) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	cacheBytes, cacheErr := a.cache.Uses()
	payload := map[string]any{
		"status":         "ok",
		"version":        version.String(),
		"time":           time.Now().UTC(),
		"uptime_seconds": int(time.Since(a.startedAt).Seconds()),
		"database":       "ok",
		"redis":          "disabled",
		"cache":          "ok",
		"cache_bytes":    cacheBytes,
		"mtls_enabled":   a.ca != nil,
	}

	if err := a.store.Ping(ctx); err != nil {
		a.log.Error("health: database ping failed", "error", err)
		payload["status"] = "degraded"
		payload["database"] = "unavailable"
	}
	if a.cfg.RedisAddr != "" {
		if err := health.RedisPing(ctx, a.cfg.RedisAddr); err != nil {
			a.log.Error("health: redis ping failed", "error", err)
			payload["redis"] = "unavailable"
			payload["status"] = "degraded"
		} else {
			payload["redis"] = "ok"
		}
	}
	if cacheErr != nil {
		a.log.Error("health: cache check failed", "error", cacheErr)
		payload["cache"] = "unavailable"
		payload["status"] = "degraded"
	}

	status := http.StatusOK
	if payload["status"] != "ok" {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, payload)
}

// ---------------------------------------------------------------------------
// Enrollment tokens
// ---------------------------------------------------------------------------

type createTokenRequest struct {
	Note           string `json:"note"`
	ExpiresInHours int    `json:"expires_in_hours"`
	MaxUses        int    `json:"max_uses"`
}

func (a *API) createToken(w http.ResponseWriter, r *http.Request) {
	var req createTokenRequest
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	if req.ExpiresInHours == 0 {
		req.ExpiresInHours = 24
	}
	if req.ExpiresInHours < 1 || req.ExpiresInHours > 720 {
		writeError(w, http.StatusBadRequest, "invalid_expiry", "expires_in_hours must be between 1 and 720")
		return
	}
	if req.MaxUses == 0 {
		req.MaxUses = 1
	}
	if req.MaxUses < 1 || req.MaxUses > 100 {
		writeError(w, http.StatusBadRequest, "invalid_max_uses", "max_uses must be between 1 and 100")
		return
	}

	issued, err := a.store.CreateToken(r.Context(), req.Note, time.Duration(req.ExpiresInHours)*time.Hour, req.MaxUses)
	if err != nil {
		a.log.Error("create token", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not create enrollment token")
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "token.created", "enrollment_token", issued.ID,
		clientIP(r), map[string]any{"max_uses": issued.MaxUses, "expires_at": issued.ExpiresAt, "note": issued.Note})
	a.publish("tokens.changed", map[string]any{"token_id": issued.ID, "action": "created"})

	writeJSON(w, http.StatusCreated, issued)
}

func (a *API) listTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := a.store.ListTokens(r.Context(), queryInt(r, "limit", 100))
	if err != nil {
		a.log.Error("list tokens", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list tokens")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens, "total": len(tokens)})
}

func (a *API) revokeToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.store.RevokeToken(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "enrollment token not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "database_error", "could not revoke token")
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "token.revoked", "enrollment_token", id, clientIP(r), nil)
	a.publish("tokens.changed", map[string]any{"token_id": id, "action": "revoked"})
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "revoked": true})
}

// ---------------------------------------------------------------------------
// Agent endpoints
// ---------------------------------------------------------------------------

func (a *API) registerAgent(w http.ResponseWriter, r *http.Request) {
	var req model.RegisterRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Hostname = strings.TrimSpace(req.Hostname)
	if req.Token == "" || req.Hostname == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "token and hostname are required")
		return
	}
	if len(req.Hostname) > 255 || len(req.Tags) > 50 {
		writeError(w, http.StatusBadRequest, "invalid_fields", "hostname is too long or too many tags")
		return
	}
	switch strings.ToLower(req.OSType) {
	case "windows", "linux", "macos", "android", "darwin", "osx", "mac", "unknown", "":
	default:
		writeError(w, http.StatusBadRequest, "invalid_os_type", "os_type must be windows, linux, macos or android")
		return
	}

	result, err := a.store.RegisterAgent(r.Context(), req, a.cfg.HeartbeatEvery)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvalidToken):
			writeError(w, http.StatusUnauthorized, "invalid_token", err.Error())
		case errors.Is(err, store.ErrTokenExpired), errors.Is(err, store.ErrTokenRevoked):
			writeError(w, http.StatusGone, "token_unusable", err.Error())
		case errors.Is(err, store.ErrTokenExhausted):
			writeError(w, http.StatusConflict, "token_exhausted", err.Error())
		default:
			a.log.Error("register agent", "error", err, "hostname", req.Hostname)
			writeError(w, http.StatusInternalServerError, "database_error", "could not register agent")
		}
		return
	}
	if a.ca != nil {
		certificate, err := a.ca.IssueClient(result.NodeID, req.Hostname)
		if err != nil {
			a.log.Error("issue agent certificate", "error", err, "hostname", req.Hostname)
			writeError(w, http.StatusInternalServerError, "certificate_error", "could not issue the agent certificate")
			return
		}
		if err := a.store.RecordCertificate(r.Context(), result.NodeID, certificate.Serial,
			certificate.Fingerprint, certificate.ExpiresAt); err != nil {
			a.log.Error("record agent certificate", "error", err)
		}
		result.Certificate = &model.Certificate{
			CertPEM:     certificate.CertPEM,
			KeyPEM:      certificate.KeyPEM,
			RootCAPEM:   certificate.RootCAPEM,
			Serial:      certificate.Serial,
			Fingerprint: certificate.Fingerprint,
			ExpiresAt:   certificate.ExpiresAt,
		}
		result.RootCA = certificate.RootCAPEM
	}
	if a.rdb != nil && result.AgentSecret != "" {
		_ = a.rdb.CacheNodeID(r.Context(), agentSecretHash(result.AgentSecret), result.NodeID)
	}
	a.publish("nodes.changed", map[string]any{"node_id": result.NodeID, "hostname": req.Hostname, "action": "enrolled"})
	writeJSON(w, http.StatusCreated, result)
}

func (a *API) heartbeat(w http.ResponseWriter, r *http.Request) {
	secret := bearerToken(r)
	if secret == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized", "agent secret is required")
		return
	}
	var req model.HeartbeatRequest
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	nodeID, err := a.resolveAgentNode(r.Context(), secret)
	if err != nil {
		if cancelledRequest(w, r) {
			return
		}
		if errors.Is(err, store.ErrUnauthorized) {
			writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
			return
		}
		a.log.Error("heartbeat resolve agent", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not process heartbeat")
		return
	}
	if req.NodeID != "" && req.NodeID != nodeID {
		writeError(w, http.StatusUnauthorized, "unauthorized", "node id does not match the agent credential")
		return
	}
	if !a.allowAgentRate(r.Context(), w, nodeID) {
		return
	}
	presence := model.NodePresence{
		NodeID:         nodeID,
		Status:         strings.TrimSpace(req.Status),
		PendingReboot:  req.PendingReboot,
		Arch:           stringValue(req.Arch),
		OSType:         stringValue(req.OSType),
		IPAddress:      stringValue(req.IPAddress),
		OSBuild:        stringValue(req.OSBuild),
		AgentVersion:   stringValue(req.AgentVersion),
		KernelVersion:  stringValue(req.KernelVersion),
		AgentPrivilege: stringValue(req.AgentPrivilege),
		NetworkMode:    stringValue(req.NetworkMode),
	}
	if err := a.recordPresence(r.Context(), presence); err != nil {
		if cancelledRequest(w, r) {
			return
		}
		a.log.Error("heartbeat", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not process heartbeat")
		return
	}
	pending, reboot, err := a.store.NodeHeartbeatState(r.Context(), nodeID)
	if err != nil {
		if cancelledRequest(w, r) {
			return
		}
		a.log.Error("heartbeat state", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not process heartbeat")
		return
	}
	if req.PendingReboot != nil {
		reboot = *req.PendingReboot
	}
	writeJSON(w, http.StatusOK, model.HeartbeatResult{
		NodeID:               nodeID,
		ServerTime:           time.Now().UTC(),
		PendingPatches:       pending,
		PendingReboot:        reboot,
		NextHeartbeatSeconds: int(a.cfg.HeartbeatEvery.Seconds()),
	})
}

// ---------------------------------------------------------------------------
// Read endpoints
// ---------------------------------------------------------------------------

func (a *API) listNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := a.store.ListNodes(r.Context(), store.NodeFilter{
		Search:         r.URL.Query().Get("search"),
		Status:         r.URL.Query().Get("status"),
		OSType:         r.URL.Query().Get("os_type"),
		IncludeDetails: r.URL.Query().Get("include") == "details",
		Limit:          queryInt(r, "limit", 100),
		Offset:         queryInt(r, "offset", 0),
	})
	if err != nil {
		a.log.Error("list nodes", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list nodes")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes, "total": len(nodes)})
}

func (a *API) getNode(w http.ResponseWriter, r *http.Request) {
	node, err := a.store.GetNode(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		a.log.Error("get node", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read node")
		return
	}
	writeJSON(w, http.StatusOK, node)
}

// moveNodesToRing is the promotion step between rollout stages. Patch
// approvals do not cascade, so an operator moves endpoints deliberately from
// Canary to Pilot to Production and then pushes the approved work again.
func (a *API) moveNodesToRing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeIDs []string `json:"node_ids"`
		Ring    string   `json:"ring"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if len(req.NodeIDs) == 0 {
		writeError(w, http.StatusBadRequest, "no_nodes", "select at least one endpoint")
		return
	}
	if len(req.NodeIDs) > 500 {
		writeError(w, http.StatusBadRequest, "too_many_nodes", "move at most 500 endpoints at a time")
		return
	}
	if strings.TrimSpace(req.Ring) == "" {
		writeError(w, http.StatusBadRequest, "ring_required", "choose a target ring")
		return
	}
	actor, _ := a.actor(r)
	updated, hosts, err := a.store.MoveNodesToRing(r.Context(), req.NodeIDs, req.Ring, actor, clientIP(r))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "ring_not_found", "that rollout ring does not exist")
			return
		}
		a.log.Error("move endpoints to ring", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not move endpoints")
		return
	}
	a.publish("nodes.changed", map[string]any{"action": "ring_move", "ring": req.Ring, "count": updated})
	writeJSON(w, http.StatusOK, map[string]any{
		"updated": updated, "hosts": hosts, "ring": req.Ring,
	})
}

func (a *API) nodeApps(w http.ResponseWriter, r *http.Request) {
	node, err := a.store.GetNode(r.Context(), r.PathValue("id"))
	if err != nil {
		writeNodeError(a, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"apps": node.InstalledApps, "total": len(node.InstalledApps)})
}

func (a *API) nodePatches(w http.ResponseWriter, r *http.Request) {
	node, err := a.store.GetNode(r.Context(), r.PathValue("id"))
	if err != nil {
		writeNodeError(a, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"patches": node.Patches, "total": len(node.Patches)})
}

func (a *API) nodeVulnerabilities(w http.ResponseWriter, r *http.Request) {
	node, err := a.store.GetNode(r.Context(), r.PathValue("id"))
	if err != nil {
		writeNodeError(a, w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"vulnerabilities": node.Vulnerabilities, "total": len(node.Vulnerabilities)})
}

func writeNodeError(a *API, w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "node not found")
		return
	}
	a.log.Error("node read", "error", err)
	writeError(w, http.StatusInternalServerError, "database_error", "could not read node")
}

func (a *API) listPatches(w http.ResponseWriter, r *http.Request) {
	patches, err := a.store.ListPatches(r.Context(), store.PatchFilter{
		NodeID:   r.URL.Query().Get("node_id"),
		Status:   r.URL.Query().Get("status"),
		Severity: r.URL.Query().Get("severity"),
		Search:   r.URL.Query().Get("search"),
		Limit:    queryInt(r, "limit", 200),
		Offset:   queryInt(r, "offset", 0),
	})
	if err != nil {
		a.log.Error("list patches", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list patches")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"patches": patches, "total": len(patches)})
}

func (a *API) listPatchCache(w http.ResponseWriter, r *http.Request) {
	items, err := a.store.ListPatchCache(r.Context(), r.URL.Query().Get("status"), r.URL.Query().Get("search"), queryInt(r, "limit", 200))
	if err != nil {
		a.log.Error("list patch cache", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list patch cache")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"patch_cache": items, "total": len(items)})
}

func (a *API) listVulnerabilities(w http.ResponseWriter, r *http.Request) {
	var kev *bool
	if raw := r.URL.Query().Get("kev"); raw != "" {
		value := raw == "true" || raw == "1"
		kev = &value
	}
	vulns, err := a.store.ListVulnerabilities(r.Context(), store.VulnFilter{
		Severity: r.URL.Query().Get("severity"),
		KEV:      kev,
		Search:   r.URL.Query().Get("search"),
		Limit:    queryInt(r, "limit", 200),
		Offset:   queryInt(r, "offset", 0),
	})
	if err != nil {
		a.log.Error("list vulnerabilities", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list vulnerabilities")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"vulnerabilities": vulns, "total": len(vulns)})
}

func (a *API) listAuditLogs(w http.ResponseWriter, r *http.Request) {
	logs, err := a.store.ListAuditLogs(r.Context(), r.URL.Query().Get("search"), r.URL.Query().Get("actor_type"), queryInt(r, "limit", 200))
	if err != nil {
		a.log.Error("list audit logs", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list audit logs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"audit_logs": logs, "total": len(logs)})
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		slog.Error("write json", "error", err)
	}
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{"code": code, "message": message},
	})
}

func queryInt(r *http.Request, key string, fallback int) int {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return value
}

func clientIP(r *http.Request) string {
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		return strings.TrimSpace(strings.Split(forwarded, ",")[0])
	}
	host := r.RemoteAddr
	if idx := strings.LastIndex(host, ":"); idx > 0 {
		host = host[:idx]
	}
	return host
}
