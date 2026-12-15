package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/openpatch/server/internal/agentrelease"
	"github.com/openpatch/server/internal/store"
)

// resolveAgentReleaseManifest finds the signed manifest placed with the
// cross-built agent binaries and returns the parsed document plus raw bytes.
func (a *API) resolveAgentReleaseManifest() (*agentrelease.Manifest, []byte, string, error) {
	for _, path := range agentBinaryCandidates(a.cfg.AgentDir, agentrelease.ManifestName) {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		manifest, raw, err := agentrelease.Load(path)
		if err != nil {
			return nil, nil, path, err
		}
		return manifest, raw, path, nil
	}
	return nil, nil, "", errors.New("no signed agent release manifest is installed on this server; " +
		"place openpatch-agent-manifest.json next to the agent binaries (see docs/releases.md)")
}

// agentReleaseManifest publishes the signed release manifest unchanged. The
// signature is what agents trust, so the endpoint is safe to leave public.
func (a *API) agentReleaseManifest(w http.ResponseWriter, r *http.Request) {
	_, raw, _, err := a.resolveAgentReleaseManifest()
	if err != nil {
		writeError(w, http.StatusNotFound, "manifest_missing", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// nodeAgentUpdate queues an UPDATE_AGENT task with the manifest entry that
// matches the node's reported OS and architecture.
func (a *API) nodeAgentUpdate(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	var req struct {
		Version string `json:"version"`
		Force   bool   `json:"force"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	manifest, _, _, err := a.resolveAgentReleaseManifest()
	if err != nil {
		writeError(w, http.StatusConflict, "manifest_missing", err.Error())
		return
	}
	node, err := a.store.GetNode(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		a.log.Error("agent update node", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the node")
		return
	}
	entry, err := agentrelease.Select(manifest, node.OSType, node.Arch)
	if err != nil {
		writeError(w, http.StatusConflict, "unsupported_platform", err.Error())
		return
	}
	if requested := strings.TrimSpace(req.Version); requested != "" && requested != entry.Version {
		writeError(w, http.StatusConflict, "version_unavailable",
			fmt.Sprintf("the installed manifest only offers version %s", entry.Version))
		return
	}
	if strings.TrimSpace(node.AgentVersion) == entry.Version && !req.Force {
		writeError(w, http.StatusConflict, "up_to_date",
			fmt.Sprintf("node already reports agent version %s", entry.Version))
		return
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encode_error", "could not encode the release entry")
		return
	}
	actor, _ := a.actor(r)
	taskID, alreadyQueued, err := a.store.EnqueueAgentUpdate(r.Context(), nodeID, payload, entry.Version, actor, clientIP(r))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		a.log.Error("queue agent update", "error", err, "node_id", nodeID)
		writeError(w, http.StatusInternalServerError, "database_error", "could not queue the agent update")
		return
	}
	if !alreadyQueued {
		a.wakeAgent(nodeID)
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"queued":         true,
		"already_queued": alreadyQueued,
		"task_id":        taskID,
		"version":        entry.Version,
		"os":             entry.OS,
		"arch":           entry.Arch,
		"sha256":         entry.SHA256,
		"url":            entry.URL,
	})
}
