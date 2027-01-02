package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/openpatch/server/internal/ai"
	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

const maxCacheObjectBytes = 2 << 30 // 2 GiB per patch object

// ---------------------------------------------------------------------------
// Agent operations
// ---------------------------------------------------------------------------

func (a *API) agentSecret(r *http.Request) (string, bool) {
	secret := bearerToken(r)
	if secret == "" {
		secret = strings.TrimSpace(r.Header.Get("X-Agent-Token"))
	}
	return secret, secret != ""
}

func (a *API) submitInventory(w http.ResponseWriter, r *http.Request) {
	secret, ok := a.agentSecret(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "agent token is required")
		return
	}
	if !a.allowAgentSecretRate(r.Context(), w, secret) {
		return
	}
	var req model.InventoryRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	apps, checks, updates, err := a.store.SaveInventory(r.Context(), secret, req)
	if err != nil {
		if cancelledRequest(w, r) {
			return
		}
		if errors.Is(err, store.ErrUnauthorized) {
			writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
			return
		}
		a.log.Error("save inventory", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not save inventory")
		return
	}
	a.publish("nodes.changed", map[string]any{"action": "inventory", "apps": apps, "updates": updates})
	writeJSON(w, http.StatusOK, map[string]any{
		"accepted": true, "apps": apps, "checks": checks, "updates": updates,
		"next_inventory_seconds": 3600,
	})
}

func (a *API) listAgentTasks(w http.ResponseWriter, r *http.Request) {
	secret, ok := a.agentSecret(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "agent token is required")
		return
	}
	if !a.allowAgentSecretRate(r.Context(), w, secret) {
		return
	}
	tasks, err := a.store.ListAgentTasks(r.Context(), secret, a.publicBaseURL(r), a.cfg.HeartbeatEvery, a.cfg.WindowJitter)
	if err != nil {
		if cancelledRequest(w, r) {
			return
		}
		if errors.Is(err, store.ErrUnauthorized) {
			writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
			return
		}
		a.log.Error("list agent tasks", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list tasks")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tasks": tasks, "poll_seconds": int(a.cfg.HeartbeatEvery.Seconds()),
	})
}

func (a *API) completeAgentTask(w http.ResponseWriter, r *http.Request) {
	secret, ok := a.agentSecret(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "agent token is required")
		return
	}
	if !a.allowAgentSecretRate(r.Context(), w, secret) {
		return
	}
	var req model.TaskResultRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := a.store.CompleteTask(r.Context(), secret, r.PathValue("id"), req); err != nil {
		if cancelledRequest(w, r) {
			return
		}
		if errors.Is(err, store.ErrUnauthorized) {
			writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "task not found for this agent")
			return
		}
		a.log.Error("complete task", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not complete task")
		return
	}
	exitCode := 0
	if req.ExitCode != nil {
		exitCode = *req.ExitCode
	}
	a.publish("patches.changed", map[string]any{
		"task_id": r.PathValue("id"), "action": "completed",
		"exit_code": exitCode, "status": req.Status,
	})
	writeJSON(w, http.StatusOK, map[string]any{"accepted": true})
}

// downloadCachedPatch streams a cached object with Range support. Only the
// node the patch was approved for can download it, and the URL is minted per
// task so a token alone cannot enumerate the cache.
func (a *API) downloadCachedPatch(w http.ResponseWriter, r *http.Request) {
	secret, ok := a.agentSecret(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "agent token is required")
		return
	}
	node, err := a.store.NodeForSecret(r.Context(), secret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid agent token")
		return
	}
	item, err := a.store.PatchCacheForDownload(r.Context(), r.PathValue("id"), node.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "patch is not approved for this node")
			return
		}
		a.log.Error("patch download", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read patch")
		return
	}
	a.streamCacheObject(w, r, item.MinioObjectKey, item.SHA256Hash, item.PackageName)
}

func (a *API) streamCacheObject(w http.ResponseWriter, r *http.Request, key, checksum, filename string) {
	file, info, err := a.cache.Open(key)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "cached object is missing")
		return
	}
	defer file.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(filename)))
	w.Header().Set("X-Checksum-Sha256", checksum)
	w.Header().Set("Accept-Ranges", "bytes")
	start := int64(0)
	end := info.Size() - 1
	if raw := r.Header.Get("Range"); strings.HasPrefix(raw, "bytes=") {
		parts := strings.SplitN(strings.TrimPrefix(raw, "bytes="), "-", 2)
		if parsed, err := strconv.ParseInt(parts[0], 10, 64); err == nil && parsed >= 0 && parsed < info.Size() {
			start = parsed
		}
		if len(parts) == 2 && parts[1] != "" {
			if parsed, err := strconv.ParseInt(parts[1], 10, 64); err == nil && parsed >= start && parsed < info.Size() {
				end = parsed
			}
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, info.Size()))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
		w.WriteHeader(http.StatusOK)
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		a.log.Error("seek cache object", "error", err)
		return
	}
	_, _ = io.CopyN(w, file, end-start+1)
}

// installScript serves a script pre-wired with the server URL. The operator
// still supplies a one-time enrollment token at install time.
func (a *API) installScript(w http.ResponseWriter, r *http.Request) {
	windows := strings.HasSuffix(r.URL.Path, ".ps1")
	serverURL := a.publicBaseURL(r)
	if raw := strings.TrimSpace(r.URL.Query().Get("server_url")); raw != "" && isAllowedScriptURL(raw) {
		serverURL = strings.TrimRight(raw, "/")
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if windows {
		_, _ = io.WriteString(w, powershellInstaller(serverURL))
		return
	}
	_, _ = io.WriteString(w, shellInstaller(serverURL))
}

func isAllowedScriptURL(raw string) bool {
	return strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://localhost:") || strings.HasPrefix(raw, "http://127.0.0.1:")
}

// downloadAgentBinary serves a pre-built agent from OPENPATCH_AGENT_DIR. The
// filename is validated against the build matrix rather than trusting the path.
func (a *API) downloadAgentBinary(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.PathValue("binary"))
	allowed := map[string]bool{
		"openpatch-agent-windows-amd64.exe": true,
		"openpatch-agent-windows-arm64.exe": true,
		"openpatch-agent-linux-amd64":       true,
		"openpatch-agent-linux-arm64":       true,
		"openpatch-agent-darwin-amd64":      true,
		"openpatch-agent-darwin-arm64":      true,
	}
	if !allowed[name] {
		writeError(w, http.StatusNotFound, "not_found", "agent binary not found")
		return
	}
	path := ""
	for _, candidate := range agentBinaryCandidates(a.cfg.AgentDir, name) {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			path = candidate
			break
		}
	}
	if path == "" {
		writeError(w, http.StatusNotFound, "agent_binary_missing",
			"the agent binary has not been built on this server; run `make build` or rebuild the Compose image")
		return
	}
	file, err := os.Open(path)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "agent binary has not been built yet")
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "io_error", "could not stat agent binary")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	http.ServeContent(w, r, name, info.ModTime(), file)
}

// agentBinaryCandidates looks where a checkout, a release directory or the
// Compose image normally keeps cross-built agents. The configured directory
// wins; the fallbacks make a local `make build` work without copying files.
func agentBinaryCandidates(configured, name string) []string {
	var candidates []string
	add := func(path string) {
		if path == "" {
			return
		}
		clean := filepath.Clean(path)
		for _, existing := range candidates {
			if existing == clean {
				return
			}
		}
		candidates = append(candidates, clean)
	}
	if configured != "" {
		add(filepath.Join(configured, name))
	}
	add(filepath.Join("dist", "agent", name))
	add(filepath.Join("data", "agent", name))
	add(filepath.Join("/usr/local/share/openpatch/agents", name))
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		add(filepath.Join(dir, name))
		add(filepath.Join(dir, "dist", "agent", name))
		add(filepath.Join(dir, "data", "agent", name))
		// A locally built agent uses the generic name. It only matches the
		// platform that is running this server.
		if name == "openpatch-agent-"+runtime.GOOS+"-"+runtime.GOARCH || name == "openpatch-agent-"+runtime.GOOS+"-"+runtime.GOARCH+".exe" {
			add(filepath.Join(dir, "openpatch-agent"))
			add(filepath.Join("dist", "agent", "openpatch-agent-"+runtime.GOOS+"-"+runtime.GOARCH))
		}
	}
	return candidates
}

func (a *API) rotateCertificate(w http.ResponseWriter, r *http.Request) {
	if a.ca == nil {
		writeError(w, http.StatusConflict, "mtls_disabled", "set OPENPATCH_CA_DIR to enable mTLS")
		return
	}
	node, err := a.store.GetNode(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "database_error", "could not read node")
		return
	}
	certificate, err := a.issueRotatedCertificate(r, node.ID, node.Hostname)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "certificate_error", "could not issue certificate")
		return
	}
	writeJSON(w, http.StatusOK, certificate)
}

// rotateAgentCertificate is the agent-facing rotation path. The existing agent
// secret proves the caller owns the node, and the previous certificate serial
// is revoked as superseded in the same transaction.
func (a *API) rotateAgentCertificate(w http.ResponseWriter, r *http.Request) {
	if a.ca == nil {
		writeError(w, http.StatusConflict, "mtls_disabled", "set OPENPATCH_CA_DIR to enable mTLS")
		return
	}
	secret, ok := a.agentSecret(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "agent token is required")
		return
	}
	node, err := a.store.NodeForSecret(r.Context(), secret)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid agent token")
		return
	}
	if node.ID != r.PathValue("id") {
		writeError(w, http.StatusForbidden, "forbidden", "this token belongs to a different node")
		return
	}
	certificate, err := a.issueRotatedCertificate(r, node.ID, node.Hostname)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "certificate_error", "could not issue certificate")
		return
	}
	writeJSON(w, http.StatusOK, certificate)
}

func (a *API) issueRotatedCertificate(r *http.Request, nodeID, hostname string) (*model.Certificate, error) {
	certificate, err := a.ca.IssueClient(nodeID, hostname)
	if err != nil {
		a.log.Error("rotate certificate", "error", err)
		return nil, err
	}
	if err := a.store.RecordRotatedCertificate(r.Context(), nodeID, certificate.Serial,
		certificate.Fingerprint, certificate.ExpiresAt, clientIP(r)); err != nil {
		a.log.Error("record rotated certificate", "error", err)
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "certificate.rotated", "node", nodeID,
		clientIP(r), map[string]any{"serial": certificate.Serial, "expires_at": certificate.ExpiresAt})
	a.publish("certificates.changed", map[string]any{"node_id": nodeID, "action": "rotated"})
	return &model.Certificate{
		CertPEM: certificate.CertPEM, KeyPEM: certificate.KeyPEM, RootCAPEM: certificate.RootCAPEM,
		Serial: certificate.Serial, Fingerprint: certificate.Fingerprint, ExpiresAt: certificate.ExpiresAt,
	}, nil
}

// ---------------------------------------------------------------------------
// Patch actions and cache
// ---------------------------------------------------------------------------

func (a *API) patchAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action       string `json:"action"`
		NodeID       string `json:"node_id"`
		PatchID      string `json:"patch_id"`
		RunNow       bool   `json:"run_now"`
		ChangeTicket string `json:"change_ticket"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	action := store.PatchAction(strings.ToLower(strings.TrimSpace(req.Action)))
	if action != store.ActionApprove && action != store.ActionCache && action != store.ActionPush && action != store.ActionRollback && action != store.ActionIgnore {
		writeError(w, http.StatusBadRequest, "invalid_action", "action must be approve, cache, push, rollback or ignore")
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "missing_node_id", "node_id is required")
		return
	}
	actor, _ := a.actor(r)
	ip := clientIP(r)
	if action == store.ActionPush {
		var policy *store.ApprovalPolicy
		if found, err := a.store.GetApprovalPolicy(r.Context(), nodeID); err == nil {
			policy = found
		}
		ticket, ok := a.changeTicketFor(w, policy, req.ChangeTicket)
		if !ok {
			return
		}
		if policy != nil && policy.RequireSecondApproval {
			patchLabel := " all eligible patches"
			if trimmed := strings.TrimSpace(req.PatchID); trimmed != "" {
				if len(trimmed) > 8 {
					trimmed = trimmed[:8]
				}
				patchLabel = " " + trimmed + "…"
			}
			summary := "Push patch" + patchLabel + " on " + policy.Hostname
			if policy.RingName != "" {
				summary += " (" + policy.RingName + ")"
			}
			if a.gateSecondApproval(w, r, policy, "patch.push", summary, ticket,
				"Patch push", map[string]any{
					"patch_id": strings.TrimSpace(req.PatchID), "run_now": req.RunNow,
				}, actor, ip) {
				return
			}
		}
		if ticket != "" {
			a.store.ApprovalAuditTicket(r.Context(), actor, nodeID, "patch.push", ticket,
				map[string]any{"patch_id": strings.TrimSpace(req.PatchID), "run_now": req.RunNow}, ip)
		}
	}
	outcome, err := a.store.ApplyPatchAction(r.Context(), nodeID, action,
		strings.TrimSpace(req.PatchID), req.RunNow, a.cfg.WindowJitter, actor, ip)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		a.log.Error("patch action", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not apply patch action")
		return
	}
	if outcome.Blocked {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   map[string]any{"code": "rollout_blocked", "message": outcome.Reason},
			"outcome": outcome,
		})
		return
	}
	a.publish("patches.changed", map[string]any{
		"node_id": nodeID, "action": string(action), "patch_id": strings.TrimSpace(req.PatchID),
	})
	a.wakeAgent(nodeID)
	writeJSON(w, http.StatusOK, outcome)
}

// pipelineTest creates and dispatches a harmless self-test artifact through the
// real cache, task and agent path. Nothing on the endpoint's system is changed:
// the artifact writes one marker file and can remove it again on rollback.
func (a *API) pipelineTest(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	node, err := a.store.GetNode(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		a.log.Error("pipeline test node", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the node")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "install"
	}
	actor, _ := a.actor(r)
	ip := clientIP(r)

	if action == "rollback" {
		patchID, err := a.store.LatestInstalledPipelineTest(r.Context(), nodeID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusConflict, "nothing_to_roll_back",
					"no installed pipeline self-test was found on this endpoint; run the install test first")
				return
			}
			writeError(w, http.StatusInternalServerError, "database_error", "could not find the self-test patch")
			return
		}
		outcome, err := a.store.ApplyPatchAction(r.Context(), nodeID, store.ActionRollback,
			patchID, true, a.cfg.WindowJitter, actor, ip)
		if err != nil {
			a.log.Error("pipeline rollback", "error", err)
			writeError(w, http.StatusInternalServerError, "database_error", "could not queue the rollback")
			return
		}
		a.publish("patches.changed", map[string]any{"node_id": nodeID, "action": "rollback_test", "patch_id": patchID})
		a.wakeAgent(nodeID)
		writeJSON(w, http.StatusOK, map[string]any{
			"action": "rollback", "patch_id": patchID, "outcome": outcome,
			"message": "Rollback task queued. The agent downloads the same verified artifact and removes its marker.",
		})
		return
	}
	if action != "install" {
		writeError(w, http.StatusBadRequest, "invalid_action", "action must be install or rollback")
		return
	}

	osType := strings.ToLower(strings.TrimSpace(node.OSType))
	version := time.Now().UTC().Format("20060102T150405Z")
	ext, script := pipelineTestScript(osType, node.ID, version)
	if script == "" {
		writeError(w, http.StatusBadRequest, "unsupported_os",
			"the pipeline self-test supports Windows, Linux and macOS endpoints")
		return
	}
	objectKey := fmt.Sprintf("%s/%s/%s-%s%s", osType, store.PipelineTestPackage, version, node.ID, ext)
	storedKey, size, err := a.cache.Save(objectKey, strings.NewReader(script), 64<<10)
	if err != nil {
		a.log.Error("pipeline test cache", "error", err)
		writeError(w, http.StatusInternalServerError, "cache_error", "could not store the self-test artifact")
		return
	}
	checksum := ""
	if path, pathErr := a.cache.Path(storedKey); pathErr == nil {
		checksum, _ = cacheChecksum(path)
	}
	now := time.Now().UTC()
	cacheID, err := a.store.UpsertCachedPatch(r.Context(), model.PatchCache{
		OSType: osType, PackageName: store.PipelineTestPackage, Version: version,
		AdvisoryOrKBID: store.PipelineTestAdvisory, MinioObjectKey: storedKey,
		SHA256Hash: checksum, FileSizeBytes: size, DownloadStatus: "cached",
		LastAccessedAt: &now, CachedAt: &now, CreatedAt: now,
	})
	if err != nil {
		a.log.Error("pipeline test cache record", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not record the self-test artifact")
		return
	}
	patchID, err := a.store.CreatePipelineTestPatch(r.Context(), nodeID, version, cacheID, checksum, size)
	if err != nil {
		a.log.Error("pipeline test patch", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not create the self-test patch")
		return
	}
	outcome, err := a.store.ApplyPatchAction(r.Context(), nodeID, store.ActionPush,
		patchID, true, a.cfg.WindowJitter, actor, ip)
	if err != nil {
		a.log.Error("pipeline test push", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not dispatch the self-test patch")
		return
	}
	if outcome.Blocked {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":   map[string]any{"code": "rollout_blocked", "message": outcome.Reason},
			"outcome": outcome,
		})
		return
	}
	_ = a.store.RecordAudit(r.Context(), actor, "user", "patches.pipeline_test", "node", nodeID, ip,
		map[string]any{"patch_id": patchID, "version": version, "checksum": checksum})
	a.publish("patches.changed", map[string]any{"node_id": nodeID, "action": "pipeline_test", "patch_id": patchID})
	a.wakeAgent(nodeID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"action": "install", "patch_id": patchID, "cache_id": cacheID,
		"package_name": store.PipelineTestPackage, "version": version,
		"advisory_id": store.PipelineTestAdvisory, "sha256": checksum,
		"file_size_bytes": size, "outcome": outcome,
		"message": "Self-test patch approved and dispatched immediately. The agent downloads the checksum-verified artifact, runs it and reports the real exit code.",
	})
}

// pipelineTestScript builds a platform-appropriate, side-effect-free artifact.
// It writes a single marker under the agent data directory (or the user's temp
// directory) and removes it when invoked with the rollback argument.
func pipelineTestScript(osType, nodeID, version string) (string, string) {
	replace := func(body string) string {
		return strings.NewReplacer("__NODE__", nodeID, "__VERSION__", version).Replace(body)
	}
	switch osType {
	case "windows":
		return ".ps1", replace(`param([string]$Mode = "install")
$ErrorActionPreference = "Stop"
$target = Join-Path $env:TEMP "openpatch-pipeline-__NODE__.marker"
if ($Mode -eq "rollback") {
  Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
  Write-Output "OpenPatch pipeline self-test rollback complete on $env:COMPUTERNAME"
  exit 0
}
@(
  "OpenPatch patch pipeline self-test",
  "node=__NODE__",
  "version=__VERSION__",
  "host=$env:COMPUTERNAME",
  "installed_at=$((Get-Date).ToUniversalTime().ToString('o'))"
) | Set-Content -LiteralPath $target -Encoding UTF8
Write-Output "OpenPatch pipeline self-test installed on $env:COMPUTERNAME"
Write-Output "marker=$target"
`)
	case "linux", "macos":
		return ".sh", replace(`#!/bin/sh
# OpenPatch patch-pipeline self-test. It only writes and removes one marker file.
set -eu
mode="${1:-install}"
state_dir="${OPENPATCH_DATA_DIR:-${TMPDIR:-/tmp}}"
target="$state_dir/openpatch-pipeline-__NODE__.marker"
if [ "$mode" = "rollback" ]; then
  rm -f "$target"
  echo "OpenPatch pipeline self-test rollback complete on $(hostname) at $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  exit 0
fi
{
  echo "OpenPatch patch pipeline self-test"
  echo "node=__NODE__"
  echo "version=__VERSION__"
  echo "host=$(hostname)"
  echo "installed_at=$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
} > "$target"
echo "OpenPatch pipeline self-test installed on $(hostname) at $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "marker=$target"
`)
	default:
		return "", ""
	}
}

func (a *API) uploadPatchCache(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(maxCacheObjectBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
		return
	}
	defer func() { _ = r.MultipartForm.RemoveAll() }()
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "missing_file", "multipart field 'file' is required")
		return
	}
	defer file.Close()
	value := func(key string) string { return strings.TrimSpace(r.FormValue(key)) }
	osType := value("os_type")
	packageName := value("package_name")
	version := value("version")
	if osType == "" || packageName == "" || version == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "os_type, package_name and version are required")
		return
	}
	advisory := value("advisory_or_kb_id")
	expected := strings.ToLower(strings.TrimSpace(value("sha256")))
	extension := cacheArtifactExtension(header.Filename)
	objectKey := fmt.Sprintf("%s/%s/%s-%s-%s%s", osType, packageName, version, advisory,
		fmt.Sprintf("%d", time.Now().UnixNano()), extension)
	objectKey = strings.NewReplacer(" ", "_", "/", "_", "\\", "_", "..", "").Replace(strings.ToLower(objectKey))
	storedKey, size, err := a.cache.Save(objectKey, file, maxCacheObjectBytes)
	if err != nil {
		a.log.Error("cache upload", "error", err)
		writeError(w, http.StatusInternalServerError, "cache_error", "could not store object")
		return
	}
	path, err := a.cache.Path(storedKey)
	if err == nil {
		actual, sumErr := cacheChecksum(path)
		if sumErr == nil {
			if expected != "" && actual != expected {
				_ = os.Remove(path)
				writeError(w, http.StatusBadRequest, "checksum_mismatch", "uploaded file does not match the supplied sha256")
				return
			}
			expected = actual
		}
	}
	now := time.Now().UTC()
	item := model.PatchCache{
		OSType: osType, PackageName: packageName, Version: version,
		AdvisoryOrKBID: advisory, MinioObjectKey: storedKey,
		SHA256Hash: expected, FileSizeBytes: size, DownloadStatus: "cached",
		LastAccessedAt: &now, CachedAt: &now, CreatedAt: now,
	}
	id, err := a.store.UpsertCachedPatch(r.Context(), item)
	if err != nil {
		_ = a.cache.Remove(storedKey)
		a.log.Error("cache upsert", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not record cached object")
		return
	}
	item.ID = id
	attached, attachErr := a.store.AttachUploadedCache(r.Context(), id, value("patch_id"),
		osType, packageName, version, advisory)
	if attachErr != nil {
		a.log.Warn("attach uploaded cache", "error", attachErr)
	}
	// Android has no package-manager update feed, so an uploaded APK becomes a
	// pending patch for every enrolled Android endpoint; the agent hands it to
	// PackageInstaller and the device user confirms the install.
	androidPatches := 0
	if strings.EqualFold(osType, "android") {
		created, createErr := a.store.CreateAndroidAPKPatch(r.Context(), id, packageName, version, advisory)
		if createErr != nil {
			a.log.Warn("create android apk patches", "error", createErr)
		} else {
			androidPatches = created
			if created > 0 {
				a.publish("patches.changed", map[string]any{"action": "apk_uploaded", "package": packageName})
			}
		}
	}
	a.publish("cache.changed", map[string]any{"action": "uploaded", "cache_id": id})
	writeJSON(w, http.StatusCreated, map[string]any{
		"cache": item, "id": id, "patches_attached": attached,
		"android_patches_created": androidPatches,
	})
}

// cacheArtifactExtension keeps the installer type visible to the agent. The
// cache stores an opaque object key, but the agent chooses wusa, msiexec, dpkg,
// rpm, pacman, installer or /bin/sh from the downloaded file's extension.
func cacheArtifactExtension(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".msu", ".cab", ".msi", ".msp", ".exe", ".ps1", ".bat", ".cmd",
		".deb", ".rpm", ".apk", ".pkg", ".mpkg", ".dmg", ".sh", ".zst", ".tar":
		return strings.ToLower(filepath.Ext(name))
	}
	return ""
}

func cacheChecksum(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (a *API) adminDownloadPatchCache(w http.ResponseWriter, r *http.Request) {
	var key, checksum, name string
	err := a.store.Pool().QueryRow(r.Context(), `
		SELECT minio_object_key, COALESCE(sha256_hash,''), package_name
		FROM patch_cache WHERE id::text = $1 AND download_status = 'cached'`,
		r.PathValue("id")).Scan(&key, &checksum, &name)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "cached object not found")
		return
	}
	a.streamCacheObject(w, r, key, checksum, name)
}

// ---------------------------------------------------------------------------
// Rings, feeds, integrations and dashboard
// ---------------------------------------------------------------------------

func (a *API) listRings(w http.ResponseWriter, r *http.Request) {
	rings, err := a.store.ListRings(r.Context())
	if err != nil {
		a.log.Error("list rings", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list rings")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rings": rings, "total": len(rings)})
}

func (a *API) ringAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		RunNow bool   `json:"run_now"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "start" {
		action = "resume"
	}
	switch action {
	case "resume", "pause", "rollback", "retry":
	default:
		writeError(w, http.StatusBadRequest, "invalid_action", "action must be resume, pause, rollback or retry")
		return
	}
	ringID := r.PathValue("id")
	actor, _ := a.actor(r)
	outcome, err := a.store.ApplyRingAction(r.Context(), ringID, action, actor, clientIP(r), req.RunNow)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "patch ring not found")
			return
		}
		if strings.Contains(err.Error(), "not valid") {
			writeError(w, http.StatusConflict, "invalid_transition", err.Error())
			return
		}
		a.log.Error("ring action", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not update ring")
		return
	}
	a.publish("rings.changed", map[string]any{"ring_id": ringID, "action": action})
	writeJSON(w, http.StatusOK, outcome)
}

func (a *API) listFeeds(w http.ResponseWriter, r *http.Request) {
	feeds, err := a.store.ListFeedStates(r.Context())
	if err != nil {
		a.log.Error("list feeds", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list feed state")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"feeds": feeds, "total": len(feeds)})
}

// syncFeeds kicks a feed sync off in the background. A full sync (KEV, the
// ~300k-row EPSS file and up to 800 OSV detail documents) takes longer than the
// server's 60s write timeout, so doing it inline drops the response; the feeds
// view refreshes over SSE when it finishes.
func (a *API) syncFeeds(w http.ResponseWriter, r *http.Request) {
	if !a.feedSync.CompareAndSwap(false, true) {
		writeJSON(w, http.StatusAccepted, map[string]any{
			"status":  "already_running",
			"message": "A feed sync is already running; the view updates when it finishes.",
		})
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "feeds.sync", "feeds", "", clientIP(r), nil)
	go func() {
		defer a.feedSync.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		results := a.syncer.SyncAll(ctx)
		a.publish("feeds.changed", map[string]any{"feeds": len(results)})
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":  "started",
		"message": "Feed sync started; the feeds view updates when it finishes.",
	})
}

func (a *API) getDirectory(w http.ResponseWriter, r *http.Request) {
	item, err := a.store.GetDirectoryIntegration(r.Context())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusOK, map[string]any{"integration": nil})
			return
		}
		writeError(w, http.StatusInternalServerError, "database_error", "could not read directory integration")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"integration": item})
}

func (a *API) putDirectory(w http.ResponseWriter, r *http.Request) {
	var req model.DirectoryUpdate
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Host = strings.TrimSpace(req.Host)
	if req.Host == "" {
		req.Host = a.cfg.DirectoryHost
	}
	if req.Host == "" {
		writeError(w, http.StatusBadRequest, "missing_host", "host is required")
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		if req.UseTLS {
			req.Port = 636
		} else {
			req.Port = 389
		}
	}
	// A typo in a group role mapping would otherwise fail every directory
	// sign-in at the database layer. Reject it while the operator is saving.
	if len(req.GroupRoleMappings) > 0 {
		var mappings []model.GroupRoleMapping
		if err := json.Unmarshal(req.GroupRoleMappings, &mappings); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_group_mapping", "group role mappings must be a JSON array of {group, role}")
			return
		}
		for _, mapping := range mappings {
			if strings.TrimSpace(mapping.Group) == "" || strings.TrimSpace(mapping.Role) == "" {
				writeError(w, http.StatusBadRequest, "invalid_group_mapping", "each group mapping needs both a group and a role")
				return
			}
			if _, err := a.store.RolePermissions(r.Context(), mapping.Role); err != nil {
				if errors.Is(err, store.ErrRoleUnknown) {
					writeError(w, http.StatusBadRequest, "unknown_role", "role "+mapping.Role+" does not exist")
					return
				}
				writeError(w, http.StatusInternalServerError, "database_error", "could not validate the group role mapping")
				return
			}
		}
	}
	encryptedPassword := ""
	if req.BindPassword != "" {
		if a.secrets == nil {
			writeError(w, http.StatusConflict, "master_key_missing", "set OPENPATCH_MASTER_KEY before saving a bind password")
			return
		}
		var err error
		encryptedPassword, err = a.secrets.Encrypt(req.BindPassword)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encryption_error", "could not encrypt bind password")
			return
		}
	}
	item, err := a.store.SaveDirectoryIntegration(r.Context(), req, encryptedPassword)
	if err != nil {
		a.log.Error("save directory integration", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not save directory integration")
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "integrations.directory_saved", "directory_integration", item.ID,
		clientIP(r), map[string]any{"host": req.Host, "enabled": req.Enabled})
	a.publish("directory.changed", map[string]any{"action": "saved", "enabled": req.Enabled})
	writeJSON(w, http.StatusOK, map[string]any{"integration": item})
}

// testOllama is kept for older clients. It now honours the saved AI settings
// (including a sealed API key) and falls back to the environment configuration.
func (a *API) testOllama(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Prompt string `json:"prompt"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	resolved, err := a.resolveAI(r.Context())
	if err != nil {
		writeError(w, http.StatusConflict, "ai_settings_unreadable", err.Error())
		return
	}
	client := ai.New(resolved.settings)
	if !client.Configured() {
		writeError(w, http.StatusConflict, "ai_not_configured", "save a base URL and model in the AI copilot settings")
		return
	}
	if strings.TrimSpace(req.Prompt) == "" {
		req.Prompt = "Summarise the OpenPatch fleet risk in one sentence."
	}
	body, err := client.Complete(r.Context(), []ai.Message{
		{Role: "system", Content: "You are a concise security operations analyst. Do not invent facts."},
		{Role: "user", Content: req.Prompt},
	}, 400)
	if err != nil {
		a.log.Warn("AI request failed", "error", err)
		writeError(w, http.StatusBadGateway, "ai_unreachable", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"response": body, "model": client.Model(), "source": resolved.source})
}

func (a *API) dashboardTotals(w http.ResponseWriter, r *http.Request) {
	bytes, err := a.cache.Uses()
	if err != nil {
		bytes = 0
	}
	totals, err := a.store.Totals(r.Context(), bytes)
	if err != nil {
		a.log.Error("dashboard totals", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read dashboard totals")
		return
	}
	writeJSON(w, http.StatusOK, totals)
}

func (a *API) generateKey(w http.ResponseWriter, r *http.Request) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		writeError(w, http.StatusInternalServerError, "random_error", "could not generate key")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"openpatch_master_key": base64.StdEncoding.EncodeToString(raw),
		"note":                 "Store this in your secret manager; it is shown once.",
	})
}

// ---------------------------------------------------------------------------
// Installer templates
// ---------------------------------------------------------------------------

func shellInstaller(serverURL string) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
# OpenPatch outbound-only agent installer. Generated by %[1]s.
#
# The agent is a system service because applying operating-system and
# application patches needs administrator rights. On Linux and macOS that
# means root; on Windows it is installed as LocalSystem. It never opens an
# inbound port and only makes outbound connections to the server.
#
# Recommended one-line install:
#
#   curl -fsSL %[1]s/api/v1/agents/install.sh | \
#     sudo OPENPATCH_TOKEN=<enrollment-token> OPENPATCH_RING=canary bash
#
# If the script is started without sudo it re-runs itself once under sudo, so
# the operator sees a single command. No token is ever written to a world-
# readable location.
set -euo pipefail
umask 022

SERVER_URL=%[1]q
TOKEN="${OPENPATCH_TOKEN:-${1:-}}"
RING="${OPENPATCH_RING:-${2:-}}"
INSTALL_ROOT="${OPENPATCH_INSTALL_ROOT:-}"
SKIP_SERVICE="${OPENPATCH_SKIP_SERVICE:-0}"
CHECK_ONLY=0
for arg in "$@"; do
  case "$arg" in
    -h|--help)
      cat <<'USAGE'
OpenPatch agent installer

The installer runs as root and starts a system service, because a patch agent
must be able to install OS and application updates.

  curl -fsSL <server>/api/v1/agents/install.sh | \
    sudo OPENPATCH_TOKEN=<enrollment-token> OPENPATCH_RING=canary bash

Options:
  --check                 report OS, architecture, curl, systemd and root
  OPENPATCH_INSTALL_ROOT  test install into a temporary root (no service)
  OPENPATCH_SKIP_SERVICE  write the unit but do not start systemd/launchd
  OPENPATCH_TOKEN         one-use enrollment token (required)
  OPENPATCH_RING          initial patch ring (optional)
USAGE
      exit 0
      ;;
    --check) CHECK_ONLY=1 ;;
  esac
done

case "$(uname -s)" in
  Linux)
    OS=linux
    ARCH="$(uname -m)"
    case "$ARCH" in
      aarch64|arm64) ARCH=arm64 ;;
      x86_64|amd64) ARCH=amd64 ;;
      *) echo "Unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  Darwin)
    OS=darwin
    ARCH="$(uname -m)"
    case "$ARCH" in
      arm64) ARCH=arm64 ;;
      x86_64) ARCH=amd64 ;;
      *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *) echo "Unsupported operating system: $(uname -s). Use install.ps1 on Windows." >&2; exit 1 ;;
esac

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required to download the OpenPatch agent. Install it and retry." >&2
  exit 1
fi
if [[ "$CHECK_ONLY" != "1" && "$OS" == "linux" && -z "$INSTALL_ROOT" && "$SKIP_SERVICE" != "1" ]] && ! command -v systemctl >/dev/null 2>&1; then
  echo "systemctl is required to install the root OpenPatch service on this host." >&2
  exit 1
fi

if [[ "$CHECK_ONLY" == "1" ]]; then
  echo "OpenPatch agent installer check"
  echo "  os:             $OS ($ARCH)"
  echo "  server:         $SERVER_URL"
  echo "  current user:   $(id -un 2>/dev/null || whoami) (uid $(id -u))"
  echo "  root:           $([[ "$(id -u)" -eq 0 ]] && echo yes || echo no)"
  echo "  curl:           $(command -v curl || echo missing)"
  if [[ "$OS" == "linux" ]]; then
    echo "  systemctl:      $(command -v systemctl || echo missing)"
    echo "  systemd active: $([[ -d /run/systemd/system ]] && echo yes || echo no)"
  fi
  echo "  install root:   ${INSTALL_ROOT:-/}"
  echo "  service action: $([[ "$SKIP_SERVICE" == "1" || -n "$INSTALL_ROOT" ]] && echo skipped || echo install)"
  exit 0
fi

if [[ -z "$TOKEN" ]]; then
  echo "usage: OPENPATCH_TOKEN=<enrollment-token> [OPENPATCH_RING=<ring>] bash install.sh" >&2
  echo "   or: curl -fsSL $SERVER_URL/api/v1/agents/install.sh | sudo OPENPATCH_TOKEN=... bash" >&2
  echo "The installer runs as root and starts a system service." >&2
  exit 2
fi

# A test install into a temporary root (OPENPATCH_INSTALL_ROOT) is the only
# non-root mode. A real install always needs root for /usr/local/bin,
# /etc/openpatch and the system service.
if [[ -z "$INSTALL_ROOT" && "$(id -u)" -ne 0 ]]; then
  if [[ "${OPENPATCH_ELEVATED:-0}" == "1" ]]; then
    echo "OpenPatch needs root rights; sudo did not grant them." >&2
    exit 3
  fi
  if ! command -v sudo >/dev/null 2>&1; then
    echo "OpenPatch needs root rights. Re-run this command with sudo or as root." >&2
    exit 3
  fi
  echo "OpenPatch installs a root system service; asking sudo for privileges."
  SELF="$(mktemp "${TMPDIR:-/tmp}/openpatch-install.XXXXXX.sh")"
  trap 'rm -f "$SELF"' EXIT
  curl -fsSL "$SERVER_URL/api/v1/agents/install.sh" -o "$SELF"
  chmod 0700 "$SELF"
  exec sudo env \
    OPENPATCH_ELEVATED=1 \
    OPENPATCH_TOKEN="$TOKEN" \
    OPENPATCH_RING="$RING" \
    OPENPATCH_SERVER_URL="$SERVER_URL" \
    OPENPATCH_CONFIG_DIR="${OPENPATCH_CONFIG_DIR:-}" \
    OPENPATCH_DATA_DIR="${OPENPATCH_DATA_DIR:-}" \
    OPENPATCH_SKIP_SERVICE="$SKIP_SERVICE" \
    OPENPATCH_INSECURE="${OPENPATCH_INSECURE:-0}" \
    bash "$SELF" "$@"
fi

BASE="$SERVER_URL/api/v1/agents"
BIN="openpatch-agent-${OS}-${ARCH}"
TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT
json_escape() { printf '%%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
HOST_VALUE="$(hostname -f 2>/dev/null || hostname)"

echo "Checking $BASE/$BIN"
if ! curl -fsSL "$BASE/$BIN" -o "$TMP/openpatch-agent"; then
  echo "Could not download the agent binary from $BASE/$BIN." >&2
  echo "Build it on the server with 'make build' or 'docker compose build', then retry." >&2
  exit 1
fi
chmod 0755 "$TMP/openpatch-agent"
if ! "$TMP/openpatch-agent" version >/dev/null 2>&1; then
  echo "The downloaded agent binary did not run on this host ($OS/$ARCH)." >&2
  exit 1
fi

REGISTER="$TMP/register.json"
BODY="$(printf '{"token":"%%s","hostname":"%%s","os_type":"%%s","ring_id":"%%s"}' \
  "$(json_escape "$TOKEN")" "$(json_escape "$HOST_VALUE")" "$OS" "$(json_escape "$RING")")"
echo "Registering $HOST_VALUE with the server"
if ! curl -fsSL -X POST "$BASE/register" -H 'Content-Type: application/json' -d "$BODY" -o "$REGISTER"; then
  echo "Enrollment failed. Server response:" >&2
  cat "$REGISTER" 2>/dev/null || true
  exit 1
fi
field() { sed -n 's/.*"'"$1"'":"\([^"]*\)".*/\1/p' "$REGISTER" | head -1; }
SECRET="$(field agent_secret)"
NODE_ID="$(field node_id)"
if [[ -z "$SECRET" || -z "$NODE_ID" ]]; then
  echo "The server did not return an agent secret and node id. Response:" >&2
  cat "$REGISTER" >&2
  exit 1
fi

PREFIX="${INSTALL_ROOT%%/}"
BIN_DIR="${PREFIX}/usr/local/bin"
CONFIG_DIR="${OPENPATCH_CONFIG_DIR:-${PREFIX}/etc/openpatch}"
DATA_DIR="${OPENPATCH_DATA_DIR:-${PREFIX}/var/lib/openpatch}"
UNIT_DIR="${PREFIX}/etc/systemd/system"
install -d -m 0755 "$BIN_DIR"
install -d -m 0750 "$CONFIG_DIR"
install -d -m 0750 "$DATA_DIR"
cat > "$CONFIG_DIR/agent.env" <<EOF
OPENPATCH_SERVER_URL=$SERVER_URL
OPENPATCH_NODE_ID=$NODE_ID
OPENPATCH_AGENT_SECRET=$SECRET
OPENPATCH_DATA_DIR=$DATA_DIR
EOF
chmod 0600 "$CONFIG_DIR/agent.env"
install -m 0755 "$TMP/openpatch-agent" "$BIN_DIR/openpatch-agent"
if command -v chown >/dev/null 2>&1 && [[ "$(id -u)" -eq 0 ]]; then
  chown root:root "$BIN_DIR/openpatch-agent" "$CONFIG_DIR/agent.env" 2>/dev/null || true
fi

if [[ "$OS" == "Darwin" ]]; then
  PLIST_DIR="${PREFIX}/Library/LaunchDaemons"
  PLIST="$PLIST_DIR/com.openpatch.agent.plist"
  install -d -m 0755 "$PLIST_DIR"
  cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.openpatch.agent</string>
<key>ProgramArguments</key><array><string>$BIN_DIR/openpatch-agent</string></array>
<key>EnvironmentVariables</key><dict><key>OPENPATCH_CONFIG_FILE</key><string>$CONFIG_DIR/agent.env</string></dict>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>/var/log/openpatch-agent.log</string>
<key>StandardErrorPath</key><string>/var/log/openpatch-agent.log</string>
</dict></plist>
EOF
  chmod 0644 "$PLIST"
  if [[ -n "$INSTALL_ROOT" || "$SKIP_SERVICE" == "1" ]]; then
    echo "OpenPatch agent enrolled as $NODE_ID"
    echo "Service definition written to $PLIST (launchctl skipped in test mode)."
    exit 0
  fi
  launchctl bootout system "$PLIST" >/dev/null 2>&1 || true
  launchctl bootstrap system "$PLIST"
  echo "OpenPatch agent enrolled as $NODE_ID and running as a root LaunchDaemon."
  exit 0
fi

UNIT="$UNIT_DIR/openpatch-agent.service"
install -d -m 0755 "$UNIT_DIR"
cat > "$UNIT" <<EOF
[Unit]
Description=OpenPatch outbound patch agent (root service)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=$CONFIG_DIR/agent.env
Environment=OPENPATCH_CONFIG_FILE=$CONFIG_DIR/agent.env
ExecStart=$BIN_DIR/openpatch-agent
Restart=always
RestartSec=5
UMask=0022
# A patch agent must be able to write the package database, /usr, /etc and
# /boot. ProtectSystem=strict would make those read-only and block apt, dnf,
# pacman, rpm and dpkg. The agent still has no inbound listener.
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$UNIT"

if [[ -n "$INSTALL_ROOT" || "$SKIP_SERVICE" == "1" ]]; then
  echo "OpenPatch agent enrolled as $NODE_ID"
  echo "Service definition written to $UNIT"
  echo "systemctl skipped because this is a test install or OPENPATCH_SKIP_SERVICE=1."
  echo "To run it manually: OPENPATCH_CONFIG_FILE=$CONFIG_DIR/agent.env $BIN_DIR/openpatch-agent"
  exit 0
fi

systemctl daemon-reload
systemctl enable --now openpatch-agent
if ! systemctl is-active --quiet openpatch-agent; then
  echo "OpenPatch agent service did not start. Recent log:" >&2
  journalctl -u openpatch-agent -n 30 --no-pager >&2 2>/dev/null || true
  exit 1
fi

# A previous user-mode install may still be enabled for the sudo caller. Stop
# it so two agents do not heartbeat the same hostname and race on tasks.
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  user_uid="$(id -u "$SUDO_USER" 2>/dev/null || true)"
  if [[ -n "$user_uid" && -d "/run/user/$user_uid" ]]; then
    sudo -u "$SUDO_USER" env \
      XDG_RUNTIME_DIR="/run/user/$user_uid" \
      DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$user_uid/bus" \
      systemctl --user disable --now openpatch-agent.service >/dev/null 2>&1 || true
    echo "Stopped a previous user-mode OpenPatch agent for $SUDO_USER."
  fi
fi

echo "OpenPatch agent enrolled as $NODE_ID"
echo "Service: openpatch-agent (systemd, User=root, enabled at boot)"
echo "Verify with: systemctl status openpatch-agent --no-pager"
`, serverURL)
}

func powershellInstaller(serverURL string) string {
	return fmt.Sprintf(`# OpenPatch outbound-only Windows agent installer. Generated by %[1]s.
#
# The agent is installed as the OpenPatchAgent Windows service running as
# LocalSystem, because applying Windows and third-party patches needs
# administrator rights. Run this in an elevated PowerShell window:
#
#   $env:OPENPATCH_TOKEN="<enrollment-token>"
#   $env:OPENPATCH_RING="canary"
#   iwr %[1]s/api/v1/agents/install.ps1 -UseBasicParsing | iex
#
param(
  [Parameter(Mandatory=$true)][string]$Token,
  [string]$ServerUrl = %[1]q,
  [string]$Ring = "",
  [string]$AgentPath = "C:\Program Files\OpenPatch"
)
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "OpenPatch installs a LocalSystem service. Re-run this in PowerShell as Administrator (right-click > Run as administrator), or deploy it through GPO/WinRM."
}

$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "windows-arm64" } else { "windows-amd64" }
$binary = "openpatch-agent-$arch.exe"
$tmp = Join-Path $env:TEMP ("openpatch-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp,$AgentPath -Force | Out-Null
try {
  Invoke-WebRequest -Uri "$ServerUrl/api/v1/agents/$binary" -OutFile (Join-Path $tmp "openpatch-agent.exe") -UseBasicParsing
  $hostName = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
  $body = @{ token = $Token; hostname = $hostName; os_type = "windows"; ring_id = $Ring } | ConvertTo-Json -Compress
  $result = Invoke-RestMethod -Method Post -Uri "$ServerUrl/api/v1/agents/register" -ContentType "application/json" -Body $body
  $configDir = Join-Path $env:ProgramData "OpenPatch"
  New-Item -ItemType Directory -Path $configDir -Force | Out-Null
  $configFile = Join-Path $configDir "agent.env"
  @(
    "OPENPATCH_SERVER_URL=$ServerUrl",
    "OPENPATCH_NODE_ID=$($result.node_id)",
    "OPENPATCH_AGENT_SECRET=$($result.agent_secret)",
    "OPENPATCH_DATA_DIR=$AgentPath\data"
  ) | Set-Content -LiteralPath $configFile -Encoding ASCII
  # The secret is a bearer credential. Only SYSTEM and Administrators may read
  # it; do not put it in a machine-wide environment variable.
  icacls $configFile /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
  [Environment]::SetEnvironmentVariable("OPENPATCH_CONFIG_FILE", $configFile, "Machine")
  Copy-Item (Join-Path $tmp "openpatch-agent.exe") (Join-Path $AgentPath "openpatch-agent.exe") -Force
  $svc = Get-Service -Name "OpenPatchAgent" -ErrorAction SilentlyContinue
  if ($null -eq $svc) {
    New-Service -Name "OpenPatchAgent" -DisplayName "OpenPatch Agent" -BinaryPathName "$AgentPath\openpatch-agent.exe" -StartupType Automatic | Out-Null
  } else {
    sc.exe config OpenPatchAgent binPath= "$AgentPath\openpatch-agent.exe" start= auto | Out-Null
  }
  Start-Service -Name "OpenPatchAgent"
  $running = Get-Service -Name "OpenPatchAgent"
  if ($running.Status -ne "Running") { throw "The OpenPatchAgent service did not start." }
  Write-Host "OpenPatch agent enrolled as $($result.node_id)"
  Write-Host "Service OpenPatchAgent is running as LocalSystem and starts automatically."
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
`, serverURL)
}
