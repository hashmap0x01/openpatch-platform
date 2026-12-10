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
	var req model.InventoryRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	apps, checks, err := a.store.SaveInventory(r.Context(), secret, req)
	if err != nil {
		if errors.Is(err, store.ErrUnauthorized) {
			writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
			return
		}
		a.log.Error("save inventory", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not save inventory")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"accepted": true, "apps": apps, "checks": checks,
		"next_inventory_seconds": 3600,
	})
}

func (a *API) listAgentTasks(w http.ResponseWriter, r *http.Request) {
	secret, ok := a.agentSecret(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "agent token is required")
		return
	}
	tasks, err := a.store.ListAgentTasks(r.Context(), secret, a.publicBaseURL(r), a.cfg.HeartbeatEvery)
	if err != nil {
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
	var req model.TaskResultRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := a.store.CompleteTask(r.Context(), secret, r.PathValue("id"), req); err != nil {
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
		Action string `json:"action"`
		NodeID string `json:"node_id"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	action := store.PatchAction(strings.ToLower(strings.TrimSpace(req.Action)))
	if action != store.ActionApprove && action != store.ActionCache && action != store.ActionPush && action != store.ActionRollback {
		writeError(w, http.StatusBadRequest, "invalid_action", "action must be approve, cache, push or rollback")
		return
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		writeError(w, http.StatusBadRequest, "missing_node_id", "node_id is required")
		return
	}
	actor, _ := a.actor(r)
	outcome, err := a.store.ApplyPatchAction(r.Context(), nodeID, action, actor, clientIP(r))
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
	writeJSON(w, http.StatusOK, outcome)
}

func (a *API) uploadPatchCache(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(maxCacheObjectBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
		return
	}
	defer func() { _ = r.MultipartForm.RemoveAll() }()
	file, _, err := r.FormFile("file")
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
	objectKey := fmt.Sprintf("%s/%s/%s-%s-%s", osType, packageName, version, advisory, fmt.Sprintf("%d", time.Now().UnixNano()))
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
	writeJSON(w, http.StatusCreated, map[string]any{
		"cache": item, "id": id, "patches_attached": attached,
	})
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
	outcome, err := a.store.ApplyRingAction(r.Context(), ringID, action, actor, clientIP(r))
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

func (a *API) syncFeeds(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	results := a.syncer.SyncAll(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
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
# OpenPatch outbound-only agent installer. Generated by %s.
set -euo pipefail
umask 022
SERVER_URL=%q
TOKEN="${OPENPATCH_TOKEN:-${1:-}}"
RING="${OPENPATCH_RING:-${2:-}}"
if [[ -z "$TOKEN" ]]; then
  echo "usage: OPENPATCH_TOKEN=<enrollment-token> [OPENPATCH_RING=<ring>] bash install.sh" >&2
  exit 2
fi
case "$(uname -s)" in
  Linux) OS=linux; ARCH="$(uname -m)"; case "$ARCH" in aarch64|arm64) ARCH=arm64;; *) ARCH=amd64;; esac ;;
  Darwin) OS=darwin; ARCH=arm64 ;;
  *) echo "Unsupported operating system" >&2; exit 1 ;;
esac
BASE="$SERVER_URL/api/v1/agents"
BIN="openpatch-agent-${OS}-${ARCH}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
umask 077
json_escape() { printf '%%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
HOST_VALUE="$(hostname -f 2>/dev/null || hostname)"
echo "Downloading $BASE/$BIN"
if ! curl -fsSL "$BASE/$BIN" -o "$TMP/openpatch-agent"; then
  echo "Could not download the agent binary from $BASE/$BIN." >&2
  echo "Build it on the server with 'make build' or 'docker compose build', then retry." >&2
  exit 1
fi
chmod 0755 "$TMP/openpatch-agent"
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
INSTALL_ROOT="${OPENPATCH_INSTALL_ROOT:-}"
BIN_DIR="${INSTALL_ROOT}/usr/local/bin"
CONFIG_DIR="${OPENPATCH_CONFIG_DIR:-${INSTALL_ROOT}/etc/openpatch}"
DATA_DIR="${OPENPATCH_DATA_DIR:-${INSTALL_ROOT}/var/lib/openpatch}"
mkdir -p "$BIN_DIR" "$CONFIG_DIR" "$DATA_DIR"
cat > "$CONFIG_DIR/agent.env" <<EOF
OPENPATCH_SERVER_URL=$SERVER_URL
OPENPATCH_NODE_ID=$NODE_ID
OPENPATCH_AGENT_SECRET=$SECRET
OPENPATCH_DATA_DIR=$DATA_DIR
EOF
chmod 0600 "$CONFIG_DIR/agent.env"
install -m 0755 "$TMP/openpatch-agent" "$BIN_DIR/openpatch-agent"
if [[ "${OPENPATCH_SKIP_SERVICE:-0}" == "1" ]]; then
  echo "OpenPatch agent enrolled as $NODE_ID"
  echo "Service installation skipped. Run it with:"
  echo "  OPENPATCH_CONFIG_FILE=$CONFIG_DIR/agent.env sudo -E $BIN_DIR/openpatch-agent"
  exit 0
fi
if [[ "$(uname -s)" == "Darwin" ]]; then
  PLIST="${INSTALL_ROOT}/Library/LaunchDaemons/com.openpatch.agent.plist"
  mkdir -p "$(dirname "$PLIST")"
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
  launchctl bootstrap system "$PLIST" 2>/dev/null || launchctl load "$PLIST"
else
  cat > /etc/systemd/system/openpatch-agent.service <<EOF
[Unit]
Description=OpenPatch outbound patch agent
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
EnvironmentFile=$CONFIG_DIR/agent.env
ExecStart=$BIN_DIR/openpatch-agent
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$DATA_DIR
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now openpatch-agent
fi
echo "OpenPatch agent enrolled as $NODE_ID"
`, serverURL, serverURL)
}

func powershellInstaller(serverURL string) string {
	return fmt.Sprintf(`# OpenPatch outbound-only Windows agent installer. Generated by %s.
param(
  [Parameter(Mandatory=$true)][string]$Token,
  [string]$ServerUrl = %q,
  [string]$Ring = "",
  [string]$AgentPath = "C:\Program Files\OpenPatch"
)
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "windows-arm64" } else { "windows-amd64" }
$binary = "openpatch-agent-$arch.exe"
$tmp = Join-Path $env:TEMP ("openpatch-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp,$AgentPath -Force | Out-Null
try {
  Invoke-WebRequest -Uri "$ServerUrl/api/v1/agents/$binary" -OutFile (Join-Path $tmp "openpatch-agent.exe") -UseBasicParsing
  $hostName = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
  $body = @{ token = $Token; hostname = $hostName; os_type = "windows"; ring_id = $Ring } | ConvertTo-Json -Compress
  $result = Invoke-RestMethod -Method Post -Uri "$ServerUrl/api/v1/agents/register" -ContentType "application/json" -Body $body
  [Environment]::SetEnvironmentVariable("OPENPATCH_AGENT_SECRET", $result.agent_secret, "Machine")
  [Environment]::SetEnvironmentVariable("OPENPATCH_SERVER_URL", $ServerUrl, "Machine")
  [Environment]::SetEnvironmentVariable("OPENPATCH_NODE_ID", $result.node_id, "Machine")
  [Environment]::SetEnvironmentVariable("OPENPATCH_DATA_DIR", "$AgentPath\data", "Machine")
  Copy-Item (Join-Path $tmp "openpatch-agent.exe") (Join-Path $AgentPath "openpatch-agent.exe") -Force
  $svc = Get-Service -Name "OpenPatchAgent" -ErrorAction SilentlyContinue
  if ($null -eq $svc) {
    New-Service -Name "OpenPatchAgent" -DisplayName "OpenPatch Agent" -BinaryPathName "$AgentPath\openpatch-agent.exe" -StartupType Automatic | Out-Null
  }
  Start-Service -Name "OpenPatchAgent"
  Write-Host "OpenPatch agent enrolled as $($result.node_id)"
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
`, serverURL, serverURL)
}
