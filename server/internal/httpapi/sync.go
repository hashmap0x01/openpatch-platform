package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

const (
	agentResultsQueueSize = 4096
	agentResultsWorkers   = 8
	agentEnsureThrottle   = 120 * time.Second
)

// agentWaiters fans task wakeups out to long-polling sync requests.
type agentWaiters struct {
	mu sync.Mutex
	m  map[string]map[chan struct{}]struct{}
}

func newAgentWaiters() *agentWaiters {
	return &agentWaiters{m: make(map[string]map[chan struct{}]struct{})}
}

// Wait registers interest in new work for nodeID. The returned cancel function
// must be called when the request ends.
func (w *agentWaiters) Wait(nodeID string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	w.mu.Lock()
	set := w.m[nodeID]
	if set == nil {
		set = make(map[chan struct{}]struct{})
		w.m[nodeID] = set
	}
	set[ch] = struct{}{}
	w.mu.Unlock()
	var once sync.Once
	cancel := func() {
		once.Do(func() {
			w.mu.Lock()
			if current := w.m[nodeID]; current != nil {
				delete(current, ch)
				if len(current) == 0 {
					delete(w.m, nodeID)
				}
			}
			w.mu.Unlock()
		})
	}
	return ch, cancel
}

// Wake notifies every waiter for nodeID without blocking.
func (w *agentWaiters) Wake(nodeID string) {
	w.mu.Lock()
	for ch := range w.m[nodeID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	w.mu.Unlock()
}

type taskResultJob struct {
	nodeID string
	taskID string
	result model.TaskResultRequest
}

// initAgentRuntime makes the agent runtime safe for embedders and tests that
// construct an API value without calling New.
func (a *API) initAgentRuntime() {
	a.runtimeOnce.Do(func() {
		if a.waiters == nil {
			a.waiters = newAgentWaiters()
		}
		if a.resultQueue == nil {
			a.resultQueue = make(chan taskResultJob, agentResultsQueueSize)
		}
		if a.log == nil {
			a.log = slog.Default()
		}
	})
}

// startAgentWorkers launches the async task-result pool, the presence flush
// loop and the Redis wakeup subscriber. It is called once from
// StartBackgroundWorkers.
func (a *API) startAgentWorkers(ctx context.Context) {
	a.initAgentRuntime()
	for i := 0; i < agentResultsWorkers; i++ {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-a.resultQueue:
					a.processTaskResult(job)
				}
			}
		}()
	}
	if a.rdb == nil {
		return
	}
	go func() {
		for {
			if err := a.rdb.SubscribeWakes(ctx, func(nodeID string) {
				if a.waiters != nil {
					a.waiters.Wake(nodeID)
				}
			}); err != nil {
				a.log.Warn("redis task wakeup subscriber", "error", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}()
	go a.presenceFlushLoop(ctx)
}

func (a *API) presenceFlushLoop(ctx context.Context) {
	every := a.cfg.PresenceFlushEvery
	if every <= 0 {
		every = 5 * time.Second
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for i := 0; i < 8; i++ {
				batch, err := a.rdb.PopDirtyPresence(ctx, 1000)
				if err != nil {
					a.log.Warn("presence pop", "error", err)
					break
				}
				if len(batch) == 0 {
					break
				}
				flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				err = a.store.BulkTouchPresence(flushCtx, batch)
				cancel()
				if err != nil {
					a.log.Warn("presence flush", "error", err, "rows", len(batch))
					break
				}
				if len(batch) < 1000 {
					break
				}
			}
		}
	}
}

func (a *API) processTaskResult(job taskResultJob) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := a.store.CompleteTaskForNode(ctx, job.nodeID, job.taskID, job.result); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return
		}
		a.log.Warn("complete task (async)", "error", err, "task_id", job.taskID)
		return
	}
	exitCode := 0
	if job.result.ExitCode != nil {
		exitCode = *job.result.ExitCode
	}
	a.publish("patches.changed", map[string]any{
		"task_id": job.taskID, "action": "completed",
		"exit_code": exitCode, "status": job.result.Status,
	})
}

// submitTaskResult hands a finished task to the worker pool. The sync request
// is acknowledged immediately; if the queue is full the result runs out of
// band instead of blocking the agent.
func (a *API) submitTaskResult(job taskResultJob) {
	a.initAgentRuntime()
	select {
	case a.resultQueue <- job:
	default:
		go a.processTaskResult(job)
	}
}

// wakeAgent tells long-polling sync handlers (locally and on other server
// instances through Redis pub/sub) that the node has new work.
func (a *API) wakeAgent(nodeID string) {
	if strings.TrimSpace(nodeID) == "" {
		return
	}
	a.initAgentRuntime()
	a.waiters.Wake(nodeID)
	if a.rdb != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = a.rdb.PublishWake(ctx, nodeID)
		cancel()
	}
}

func agentSecretHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// resolveAgentNode resolves an agent bearer secret to a node id, using the
// short-lived Redis cache before falling back to PostgreSQL.
func (a *API) resolveAgentNode(ctx context.Context, secret string) (string, error) {
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return "", store.ErrUnauthorized
	}
	hash := agentSecretHash(secret)
	if a.rdb != nil {
		if nodeID, ok, err := a.rdb.CachedNodeID(ctx, hash); err == nil && ok {
			return nodeID, nil
		}
	}
	nodeID, err := a.store.NodeIDForSecret(ctx, secret)
	if err != nil {
		return "", err
	}
	if a.rdb != nil {
		_ = a.rdb.CacheNodeID(ctx, hash, nodeID)
	}
	return nodeID, nil
}

// recordPresence writes presence to Redis when available (batched into
// PostgreSQL later) or falls back to a single-row update.
func (a *API) recordPresence(ctx context.Context, presence model.NodePresence) error {
	if presence.Status == "" {
		presence.Status = "online"
	}
	if a.rdb != nil {
		if err := a.rdb.TouchPresence(ctx, presence, time.Now().UTC()); err == nil {
			return nil
		} else {
			a.log.Warn("redis presence unavailable; using database", "error", err)
		}
	}
	return a.store.TouchPresence(ctx, presence)
}

// allowAgentRate enforces the per-agent token bucket in Redis. A nil Redis
// client or a disabled limit allows the request.
func (a *API) allowAgentRate(ctx context.Context, w http.ResponseWriter, nodeID string) bool {
	if a.rdb == nil || a.cfg.AgentRatePerMinute <= 0 {
		return true
	}
	allowed, wait, err := a.rdb.AllowRate(ctx, nodeID, a.cfg.AgentRatePerMinute, a.cfg.AgentRateBurst)
	if err != nil {
		return true
	}
	if allowed {
		return true
	}
	seconds := int(math.Ceil(wait.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests for this agent; retry after the indicated delay")
	return false
}

// allowAgentSecretRate applies the per-agent token bucket to legacy endpoints
// that authenticate with an agent secret but have not resolved the node id.
func (a *API) allowAgentSecretRate(ctx context.Context, w http.ResponseWriter, secret string) bool {
	if strings.TrimSpace(secret) == "" {
		return true
	}
	return a.allowAgentRate(ctx, w, "secret:"+agentSecretHash(secret))
}

// cancelledRequest detects a client that went away and records a quiet 499 so
// disconnect noise is not reported as a server error.
func cancelledRequest(w http.ResponseWriter, r *http.Request) bool {
	if r.Context().Err() == nil {
		return false
	}
	if sw, ok := w.(*statusWriter); ok && !sw.wrote {
		sw.status = 499
		sw.wrote = true
		sw.ResponseWriter.WriteHeader(499)
	} else if !ok {
		w.WriteHeader(499)
	}
	return true
}

func stringValue(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

func (a *API) syncTasks(ctx context.Context, nodeID string, r *http.Request) ([]model.AgentTask, error) {
	ensure := true
	if a.rdb != nil {
		if ok, err := a.rdb.AllowEnsure(ctx, nodeID, agentEnsureThrottle); err == nil {
			ensure = ok
		}
	}
	return a.store.ListAgentTasksForNode(ctx, nodeID, a.publicBaseURL(r), a.cfg.HeartbeatEvery, a.cfg.WindowJitter, ensure)
}

// agentSync is the v2 agent endpoint: presence, metadata updates and finished
// task results arrive in one request, and newly claimed tasks are returned in
// the same response. It can hold the connection briefly (long poll) until a
// task is queued for this node.
func (a *API) agentSync(w http.ResponseWriter, r *http.Request) {
	a.initAgentRuntime()
	secret := bearerToken(r)
	if secret == "" {
		secret = strings.TrimSpace(r.Header.Get("X-Agent-Token"))
	}
	if secret == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized", "agent secret is required")
		return
	}
	nodeID, err := a.resolveAgentNode(r.Context(), secret)
	if err != nil {
		if cancelledRequest(w, r) {
			return
		}
		if errors.Is(err, store.ErrUnauthorized) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid agent token")
			return
		}
		a.log.Error("sync resolve agent", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not resolve the agent")
		return
	}
	if !a.allowAgentRate(r.Context(), w, nodeID) {
		return
	}
	var req model.AgentSyncRequest
	if err := decodeJSON(w, r, &req); err != nil {
		if cancelledRequest(w, r) {
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.NodeID != "" && req.NodeID != nodeID {
		writeError(w, http.StatusUnauthorized, "unauthorized", "node id does not match the agent credential")
		return
	}
	presence := model.NodePresence{
		NodeID:         nodeID,
		Status:         strings.TrimSpace(req.Status),
		PendingReboot:  req.PendingReboot,
		Arch:           strings.TrimSpace(req.Arch),
		OSType:         strings.TrimSpace(req.OSType),
		IPAddress:      strings.TrimSpace(req.IPAddress),
		OSBuild:        strings.TrimSpace(req.OSBuild),
		AgentVersion:   strings.TrimSpace(req.AgentVersion),
		KernelVersion:  strings.TrimSpace(req.KernelVersion),
		AgentPrivilege: strings.TrimSpace(req.AgentPrivilege),
		NetworkMode:    strings.TrimSpace(req.NetworkMode),
	}
	if err := a.recordPresence(r.Context(), presence); err != nil {
		if cancelledRequest(w, r) {
			return
		}
		a.log.Error("sync presence", "error", err, "node_id", nodeID)
		writeError(w, http.StatusInternalServerError, "database_error", "could not record agent presence")
		return
	}
	accepted := 0
	for _, result := range req.Results {
		taskID := strings.TrimSpace(result.TaskID)
		if taskID == "" {
			continue
		}
		a.submitTaskResult(taskResultJob{
			nodeID: nodeID,
			taskID: taskID,
			result: model.TaskResultRequest{Status: result.Status, ExitCode: result.ExitCode, Output: result.Output},
		})
		accepted++
	}
	longPoll := req.LongPoll && a.cfg.SyncLongPoll > 0
	var waitCh <-chan struct{}
	if longPoll {
		var cancelWait func()
		waitCh, cancelWait = a.waiters.Wait(nodeID)
		defer cancelWait()
	}
	tasks, err := a.syncTasks(r.Context(), nodeID, r)
	if err != nil {
		if cancelledRequest(w, r) {
			return
		}
		if errors.Is(err, store.ErrUnauthorized) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid agent token")
			return
		}
		a.log.Error("sync tasks", "error", err, "node_id", nodeID)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list agent tasks")
		return
	}
	if longPoll && len(tasks) == 0 {
		timer := time.NewTimer(a.cfg.SyncLongPoll)
		select {
		case <-waitCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			tasks, err = a.syncTasks(r.Context(), nodeID, r)
			if err != nil {
				if cancelledRequest(w, r) {
					return
				}
				if errors.Is(err, store.ErrUnauthorized) {
					writeError(w, http.StatusUnauthorized, "unauthorized", "invalid agent token")
					return
				}
				a.log.Error("sync tasks after wake", "error", err, "node_id", nodeID)
				writeError(w, http.StatusInternalServerError, "database_error", "could not list agent tasks")
				return
			}
		case <-timer.C:
		case <-r.Context().Done():
			cancelledRequest(w, r)
			return
		}
	}
	writeJSON(w, http.StatusOK, model.AgentSyncResponse{
		Protocol:                 "v2",
		ServerTime:               time.Now().UTC(),
		Tasks:                    tasks,
		HeartbeatIntervalSeconds: int(a.cfg.HeartbeatEvery.Seconds()),
		JitterSeconds:            int(a.cfg.SyncJitter.Seconds()),
		LongPollSeconds:          int(a.cfg.SyncLongPoll.Seconds()),
		ResultsAccepted:          accepted,
	})
}
