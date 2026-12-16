package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openpatch/server/internal/evidence"
	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
	"github.com/openpatch/server/internal/version"
)

func (a *API) evidenceRetentionDays(requested int) int {
	if requested > 0 {
		if requested > 3650 {
			return 3650
		}
		return requested
	}
	if a.cfg.EvidenceRetentionDays > 0 {
		if a.cfg.EvidenceRetentionDays > 3650 {
			return 3650
		}
		return a.cfg.EvidenceRetentionDays
	}
	return 365
}

func (a *API) generateEvidencePack(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	var req struct {
		RetentionDays int    `json:"retention_days"`
		Note          string `json:"note"`
		Framework     string `json:"framework"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	req.Note = strings.TrimSpace(req.Note)
	if len(req.Note) > 300 {
		writeError(w, http.StatusBadRequest, "invalid_fields", "note must be 300 characters or fewer")
		return
	}
	if req.RetentionDays < 0 || req.RetentionDays > 3650 {
		writeError(w, http.StatusBadRequest, "invalid_retention", "retention_days must be between 1 and 3650, or 0 for the server default")
		return
	}
	if a.evidenceSigner == nil {
		writeError(w, http.StatusInternalServerError, "evidence_signer_missing", "evidence signing key is not configured")
		return
	}
	node, err := a.store.GetNode(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the endpoint")
		return
	}
	auditLogs, err := a.store.ListNodeAuditLogs(r.Context(), node.ID, 300)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the audit trail")
		return
	}
	now := time.Now().UTC()
	retention := a.evidenceRetentionDays(req.RetentionDays)
	framework := strings.TrimSpace(strings.ToLower(req.Framework))
	if framework == "" {
		framework = "all"
	}
	slaHours := 24
	if strings.TrimSpace(node.RingID) != "" {
		if ring, ringErr := a.store.GetRing(r.Context(), node.RingID); ringErr == nil && ring.RebootSLAHours > 0 {
			slaHours = ring.RebootSLAHours
		}
	}
	actor, actorType := a.actor(r)
	pack := evidence.BuildPack(evidence.BuildInput{
		Node: node, AuditLogs: auditLogs, GeneratedAt: now,
		ExpiresAt: now.AddDate(0, 0, retention), GeneratedBy: actor, Note: req.Note,
		RetentionDays: retention, ServerVersion: version.Version,
		SignerKeyID: a.evidenceSigner.KeyID, FrameworkFilter: framework,
		RebootSLAHours: slaHours,
	})
	env, body, err := a.evidenceSigner.SignEnvelope(pack)
	if err != nil {
		a.log.Error("sign evidence pack", "error", err)
		writeError(w, http.StatusInternalServerError, "sign_error", "could not sign the evidence pack")
		return
	}
	record, err := a.store.SaveEvidencePack(r.Context(), node.ID, "node", framework, actor, req.Note,
		env.KeyID, env.PayloadSHA256, string(body), now, pack.ExpiresAt)
	if err != nil {
		a.log.Error("save evidence pack", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not store the evidence pack")
		return
	}
	record.NodeHostname = node.Hostname
	_ = a.store.RecordAudit(r.Context(), actor, actorType, "evidence_pack.generated", "evidence_pack", record.ID,
		clientIP(r), map[string]any{
			"node_id": node.ID, "hostname": node.Hostname, "sha256": env.PayloadSHA256,
			"retention_days": retention, "expires_at": pack.ExpiresAt, "framework": framework,
			"key_id": env.KeyID,
		})
	a.publish("nodes.changed", map[string]any{"node_id": node.ID, "action": "evidence_pack_generated", "pack_id": record.ID})
	writeJSON(w, http.StatusCreated, map[string]any{
		"pack":         record,
		"download_url": "/api/v1/evidence-packs/" + record.ID + "/download",
		"report_url":   "/api/v1/evidence-packs/" + record.ID + "/report",
	})
}

func (a *API) listEvidencePacks(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	packs, err := a.store.ListEvidencePacks(r.Context(), nodeID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not list evidence packs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"packs": packs, "total": len(packs)})
}

func (a *API) getEvidencePackMeta(w http.ResponseWriter, r *http.Request) {
	record, err := a.store.GetEvidencePack(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "evidence pack not found or expired")
			return
		}
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the evidence pack")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pack": record})
}

func (a *API) downloadEvidencePack(w http.ResponseWriter, r *http.Request) {
	record, err := a.store.GetEvidencePack(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "evidence pack not found or expired")
			return
		}
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the evidence pack")
		return
	}
	actor, actorType := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, actorType, "evidence_pack.downloaded", "evidence_pack", record.ID,
		clientIP(r), map[string]any{"node_id": record.NodeID, "sha256": record.SHA256})
	attachmentHeader(w, fmt.Sprintf("openpatch-evidence-%s-%s.json", record.NodeHostname, record.ID[:8]), "application/json")
	_, _ = w.Write([]byte(record.PayloadJSON))
}

func (a *API) evidencePackReport(w http.ResponseWriter, r *http.Request) {
	record, err := a.store.GetEvidencePack(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "evidence pack not found or expired")
			return
		}
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the evidence pack")
		return
	}
	var env evidence.Envelope
	if err := json.Unmarshal([]byte(record.PayloadJSON), &env); err != nil {
		writeError(w, http.StatusInternalServerError, "corrupt_pack", "stored evidence pack could not be decoded")
		return
	}
	var pack evidence.Pack
	if err := json.Unmarshal(env.Payload, &pack); err != nil {
		writeError(w, http.StatusInternalServerError, "corrupt_pack", "stored evidence pack payload could not be decoded")
		return
	}
	html := evidence.RenderHTML(pack, env)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(html))
}

func (a *API) evidenceSigningKey(w http.ResponseWriter, r *http.Request) {
	if a.evidenceSigner == nil {
		writeError(w, http.StatusInternalServerError, "evidence_signer_missing", "evidence signing key is not configured")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"algorithm": "ed25519", "key_id": a.evidenceSigner.KeyID,
		"public_key_base64": a.evidenceSigner.PublicBase64,
		"verify_command":    "go run ./cmd/verify-evidence -pack evidence.json -public-key <public_key_base64>",
	})
}

// evidencePackRecord type guard for docs references
var _ = model.EvidencePackRecord{}
