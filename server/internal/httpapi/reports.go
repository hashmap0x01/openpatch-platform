// Air-gap bundle transfer and operator report downloads.
//
// The console never touches the server filesystem: bundles are downloaded over
// the authenticated API and imports are uploaded as an octet-stream. Every
// transfer is recorded in bundle_transfers and in the audit log.

package httpapi

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/openpatch/server/internal/bundle"
	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/report"
	"github.com/openpatch/server/internal/store"
)

const maxBundleUpload = int64(4 << 30) // 4 GiB archive limit

func newTransferID(prefix string) string {
	raw := make([]byte, 4)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	return fmt.Sprintf("%s-%s-%s", prefix, time.Now().UTC().Format("20060102T150405"), hex.EncodeToString(raw))
}

func attachmentHeader(w http.ResponseWriter, filename, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(filename)))
	w.Header().Set("Cache-Control", "no-store")
}

// ---------------------------------------------------------------------------
// Air-gap bundles
// ---------------------------------------------------------------------------

func (a *API) listAirgapBundles(w http.ResponseWriter, r *http.Request) {
	items, err := a.store.ListBundleTransfers(r.Context(), queryInt(r, "limit", 100))
	if err != nil {
		a.log.Error("list bundle transfers", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list bundle transfers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bundles": items, "total": len(items)})
}

func (a *API) exportAirgapBundle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IncludeArtifacts *bool  `json:"include_artifacts"`
		Note             string `json:"note"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	includeArtifacts := req.IncludeArtifacts == nil || *req.IncludeArtifacts

	ctx := r.Context()
	catalog := map[string][]byte{}
	addCatalog := func(name string, value any) error {
		body, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return err
		}
		catalog[name] = body
		return nil
	}

	nodes, err := a.store.ListNodes(ctx, store.NodeFilter{IncludeDetails: true, Limit: 500})
	if err != nil {
		a.log.Error("bundle catalog nodes", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the node inventory")
		return
	}
	patches, err := a.store.ListPatches(ctx, store.PatchFilter{Limit: 1000})
	if err != nil {
		a.log.Error("bundle catalog patches", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the patch catalog")
		return
	}
	vulnerabilities, err := a.store.ListVulnerabilities(ctx, store.VulnFilter{Limit: 1000})
	if err != nil {
		a.log.Error("bundle catalog vulnerabilities", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the vulnerability catalog")
		return
	}
	rings, err := a.store.ListRings(ctx)
	if err != nil {
		a.log.Error("bundle catalog rings", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read patch rings")
		return
	}
	feeds, err := a.store.ListFeedStates(ctx)
	if err != nil {
		a.log.Error("bundle catalog feeds", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read feed state")
		return
	}
	audit, err := a.store.ListAuditLogs(ctx, "", "", 1000)
	if err != nil {
		a.log.Error("bundle catalog audit", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the audit trail")
		return
	}
	for name, value := range map[string]any{
		"nodes.json":           nodes,
		"patches.json":         patches,
		"vulnerabilities.json": vulnerabilities,
		"rings.json":           rings,
		"feeds.json":           feeds,
		"audit.json":           audit,
	} {
		if err := addCatalog(name, value); err != nil {
			writeError(w, http.StatusInternalServerError, "encode_error", "could not encode the bundle catalog")
			return
		}
	}
	if err := addCatalog("meta.json", map[string]any{
		"generated_at": time.Now().UTC(),
		"server_url":   a.publicBaseURL(r),
		"note":         strings.TrimSpace(req.Note),
		"source":       "openpatch control plane",
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "encode_error", "could not encode the bundle metadata")
		return
	}

	artifacts := []bundle.Artifact{}
	if includeArtifacts {
		cached, err := a.store.ListPatchCache(ctx, "cached", "", 1000)
		if err != nil {
			a.log.Error("bundle artifacts", "error", err)
			writeError(w, http.StatusInternalServerError, "database_error", "could not read the patch cache")
			return
		}
		for _, item := range cached {
			if strings.TrimSpace(item.MinioObjectKey) == "" {
				continue
			}
			path, err := a.cache.Path(item.MinioObjectKey)
			if err != nil {
				continue
			}
			if info, err := os.Stat(path); err != nil || info.IsDir() {
				continue
			}
			artifacts = append(artifacts, bundle.Artifact{ObjectKey: item.MinioObjectKey, Path: path})
		}
	}

	id := newTransferID("airgap")
	result, err := bundle.Export(bundle.ExportOptions{
		Dir:       a.bundleDir,
		ID:        id,
		SourceURL: a.publicBaseURL(r),
		Catalog:   catalog,
		Artifacts: artifacts,
		CA:        a.ca,
	})
	actor, actorType := a.actor(r)
	now := time.Now().UTC()
	if err != nil {
		a.log.Error("export bundle", "error", err)
		_ = a.store.CreateBundleTransfer(ctx, model.BundleTransfer{
			ID:        id,
			Filename:  id + ".tar.zst",
			Direction: "export",
			Status:    "failed",
			CreatedBy: actor,
			Error:     err.Error(),
			CreatedAt: now,
		})
		writeError(w, http.StatusInternalServerError, "bundle_export_failed", err.Error())
		return
	}
	item := model.BundleTransfer{
		ID:                id,
		Filename:          result.Filename,
		Direction:         "export",
		SizeBytes:         result.Size,
		SHA256:            result.SHA256,
		Status:            "ready",
		FileCount:         result.FileCount,
		ArtifactCount:     result.ArtifactCount,
		SignerFingerprint: result.SignerFingerprint,
		CreatedBy:         actor,
		CreatedAt:         now,
	}
	if err := a.store.CreateBundleTransfer(ctx, item); err != nil {
		a.log.Error("record bundle", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "bundle was written but could not be recorded")
		return
	}
	_ = a.store.RecordAudit(ctx, actor, actorType, "airgap.bundle.export", "bundle", id, clientIP(r), map[string]any{
		"filename":          result.Filename,
		"size_bytes":        result.Size,
		"sha256":            result.SHA256,
		"artifacts":         result.ArtifactCount,
		"signer":            result.SignerFingerprint,
		"include_artifacts": includeArtifacts,
	})
	a.publish("cache.changed", map[string]any{"action": "bundle_export", "bundle_id": id})
	writeJSON(w, http.StatusCreated, map[string]any{
		"bundle":       item,
		"download_url": "/api/v1/airgap/bundles/" + id + "/download",
	})
}

func (a *API) downloadAirgapBundle(w http.ResponseWriter, r *http.Request) {
	item, err := a.store.GetBundleTransfer(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "bundle not found")
		return
	}
	if item.Direction != "export" || item.Status == "failed" {
		writeError(w, http.StatusNotFound, "not_found", "bundle has no downloadable archive")
		return
	}
	name := filepath.Base(item.Filename)
	if name == "." || name == "/" || name == "" {
		writeError(w, http.StatusInternalServerError, "bad_record", "bundle record has an unsafe filename")
		return
	}
	path := filepath.Join(a.bundleDir, name)
	file, err := os.Open(path)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "bundle archive is no longer on disk")
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read_error", "could not read the bundle archive")
		return
	}
	attachmentHeader(w, name, "application/zstd")
	if item.SHA256 != "" {
		w.Header().Set("X-Bundle-SHA256", item.SHA256)
	}
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	// ServeContent gives Range support so a large archive can be resumed.
	http.ServeContent(w, r, name, info.ModTime(), file)
}

func (a *API) importAirgapBundle(w http.ResponseWriter, r *http.Request) {
	actor, actorType := a.actor(r)
	filename := strings.TrimSpace(r.Header.Get("X-Bundle-Filename"))
	if filename == "" {
		filename = "upload.tar.zst"
	}
	filename = filepath.Base(filename)
	allowUntrusted := r.URL.Query().Get("allow_untrusted") == "1" ||
		r.Header.Get("X-Bundle-Allow-Untrusted") == "1"

	incoming := filepath.Join(a.bundleDir, "incoming")
	if err := os.MkdirAll(incoming, 0o750); err != nil {
		writeError(w, http.StatusInternalServerError, "io_error", "could not create the incoming directory")
		return
	}
	id := newTransferID("import")
	tmp, err := os.CreateTemp(incoming, ".upload-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "io_error", "could not stage the upload")
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	r.Body = http.MaxBytesReader(w, r.Body, maxBundleUpload)
	written, err := io.Copy(tmp, r.Body)
	closeErr := tmp.Close()
	if err != nil || closeErr != nil {
		if err == nil {
			err = closeErr
		}
		_ = a.store.CreateBundleTransfer(r.Context(), model.BundleTransfer{
			ID: id, Filename: filename, Direction: "import", Status: "failed",
			CreatedBy: actor, Error: err.Error(), CreatedAt: time.Now().UTC(),
		})
		writeError(w, http.StatusBadRequest, "upload_failed", err.Error())
		return
	}
	if written == 0 {
		writeError(w, http.StatusBadRequest, "empty_upload", "the uploaded bundle is empty")
		return
	}
	archivePath := filepath.Join(incoming, id+".tar.zst")
	if err := os.Rename(tmpName, archivePath); err != nil {
		writeError(w, http.StatusInternalServerError, "io_error", "could not store the uploaded bundle")
		return
	}

	result, err := bundle.VerifyAndImport(bundle.ImportOptions{
		ArchivePath:         archivePath,
		Cache:               a.cache,
		Dir:                 a.bundleDir,
		TrustedFingerprints: a.bundleTrust,
		AllowUntrusted:      allowUntrusted,
	})
	now := time.Now().UTC()
	if err != nil {
		_ = os.Remove(archivePath)
		_ = a.store.CreateBundleTransfer(r.Context(), model.BundleTransfer{
			ID: id, Filename: filename, Direction: "import", Status: "failed",
			SizeBytes: written, CreatedBy: actor, Error: err.Error(), CreatedAt: now,
		})
		status := http.StatusUnprocessableEntity
		code := "bundle_rejected"
		if errors.Is(err, bundle.ErrUntrusted) {
			status = http.StatusConflict
			code = "untrusted_signer"
		}
		writeError(w, status, code, err.Error())
		return
	}
	status := "imported"
	if !result.Trusted {
		status = "verified"
	}
	item := model.BundleTransfer{
		ID:                id,
		Filename:          filename,
		Direction:         "import",
		SizeBytes:         written,
		Status:            status,
		FileCount:         result.Files,
		ArtifactCount:     result.Artifacts,
		SignerFingerprint: result.SignerFingerprint,
		CreatedBy:         actor,
		CreatedAt:         now,
	}
	if err := a.store.CreateBundleTransfer(r.Context(), item); err != nil {
		a.log.Error("record imported bundle", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "bundle was imported but could not be recorded")
		return
	}
	_ = a.store.RecordAudit(r.Context(), actor, actorType, "airgap.bundle.import", "bundle", id, clientIP(r), map[string]any{
		"filename":   filename,
		"size_bytes": written,
		"trusted":    result.Trusted,
		"signer":     result.SignerFingerprint,
		"artifacts":  result.Artifacts,
		"warnings":   result.Warnings,
	})
	a.publish("cache.changed", map[string]any{"action": "bundle_import", "bundle_id": id})
	writeJSON(w, http.StatusOK, map[string]any{
		"bundle": item,
		"report": result,
	})
}

// ---------------------------------------------------------------------------
// CSV reports and the GPO package
// ---------------------------------------------------------------------------

func (a *API) exportReport(w http.ResponseWriter, r *http.Request) {
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	if kind == "" {
		kind = "nodes"
	}
	header, rows, err := a.reportRows(r, kind)
	if err != nil {
		switch {
		case errors.Is(err, errUnknownReport):
			writeError(w, http.StatusBadRequest, "unknown_report", "kind must be nodes, patches, vulnerabilities, cache or audit")
		default:
			a.log.Error("build report", "kind", kind, "error", err)
			writeError(w, http.StatusInternalServerError, "database_error", "could not read report data")
		}
		return
	}
	var buffer bytes.Buffer
	if err := report.CSV(&buffer, header, rows); err != nil {
		writeError(w, http.StatusInternalServerError, "encode_error", "could not encode the report")
		return
	}
	name := fmt.Sprintf("%s-%s.csv", kind, time.Now().UTC().Format("20060102-150405"))
	attachmentHeader(w, name, "text/csv; charset=utf-8")
	actor, actorType := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, actorType, "report.export", "report", name, clientIP(r), map[string]any{
		"kind": kind,
		"rows": len(rows),
	})
	_, _ = w.Write(buffer.Bytes())
}

var errUnknownReport = errors.New("unknown report kind")

func (a *API) reportRows(r *http.Request, kind string) ([]string, [][]string, error) {
	ctx := r.Context()
	switch kind {
	case "nodes":
		nodes, err := a.store.ListNodes(ctx, store.NodeFilter{Limit: 500})
		if err != nil {
			return nil, nil, err
		}
		header := []string{"id", "hostname", "fqdn", "ad_ou", "os_type", "os_version", "os_build",
			"kernel_version", "kernel_before", "rebooted_at", "boot_id", "arch", "ip_address", "mac_address",
			"agent_version", "network_mode", "ring_id", "status", "pending_reboot", "last_seen",
			"pending_patches", "open_vulnerabilities", "critical_vulnerabilities"}
		rows := make([][]string, 0, len(nodes))
		for _, node := range nodes {
			rows = append(rows, []string{
				node.ID, node.Hostname, node.FQDN, node.ADOU, node.OSType, node.OSVersion, node.OSBuild,
				node.KernelVersion, node.KernelBefore, timeText(node.RebootedAt), node.BootID,
				node.Arch, node.IPAddress, node.MACAddress, node.AgentVersion,
				node.NetworkMode, node.RingID, node.Status, boolText(node.PendingReboot),
				timeText(node.LastSeen), strconv.Itoa(node.PendingPatchesCount),
				strconv.Itoa(node.OpenVulnerabilities), strconv.Itoa(node.CriticalVulnerabilities),
			})
		}
		return header, rows, nil
	case "patches":
		patches, err := a.store.ListPatches(ctx, store.PatchFilter{Limit: 1000})
		if err != nil {
			return nil, nil, err
		}
		header := []string{"id", "node_id", "package_name", "current_version", "target_version",
			"severity", "advisory_id", "is_security", "status", "installed_at", "created_at", "updated_at"}
		rows := make([][]string, 0, len(patches))
		for _, item := range patches {
			rows = append(rows, []string{
				item.ID, item.NodeID, item.PackageName, item.CurrentVersion, item.TargetVersion,
				item.Severity, item.AdvisoryID, boolText(item.IsSecurity), item.Status,
				timeText(item.InstalledAt), item.CreatedAt.UTC().Format(time.RFC3339),
				item.UpdatedAt.UTC().Format(time.RFC3339),
			})
		}
		return header, rows, nil
	case "vulnerabilities":
		vulns, err := a.store.ListVulnerabilities(ctx, store.VulnFilter{Limit: 1000})
		if err != nil {
			return nil, nil, err
		}
		header := []string{"cve_id", "severity", "cvss_v3_score", "epss_score", "cisa_kev",
			"affected_cpe", "fixed_version", "published_at", "description"}
		rows := make([][]string, 0, len(vulns))
		for _, item := range vulns {
			rows = append(rows, []string{
				item.CVEID, item.Severity, strconv.FormatFloat(item.CVSSV3Score, 'f', 1, 64),
				strconv.FormatFloat(item.EPSSScore, 'f', 4, 64), boolText(item.IsCisaKEV),
				item.AffectedCPE, item.FixedVersion, timeText(item.PublishedAt), item.Description,
			})
		}
		return header, rows, nil
	case "cache":
		items, err := a.store.ListPatchCache(ctx, "", "", 1000)
		if err != nil {
			return nil, nil, err
		}
		header := []string{"id", "os_type", "package_name", "version", "advisory_or_kb_id",
			"object_key", "sha256", "file_size_bytes", "download_status", "cached_at", "created_at"}
		rows := make([][]string, 0, len(items))
		for _, item := range items {
			rows = append(rows, []string{
				item.ID, item.OSType, item.PackageName, item.Version, item.AdvisoryOrKBID,
				item.MinioObjectKey, item.SHA256Hash, strconv.FormatInt(item.FileSizeBytes, 10),
				item.DownloadStatus, timeText(item.CachedAt), item.CreatedAt.UTC().Format(time.RFC3339),
			})
		}
		return header, rows, nil
	case "audit":
		logs, err := a.store.ListAuditLogs(ctx, r.URL.Query().Get("search"), r.URL.Query().Get("actor_type"), 1000)
		if err != nil {
			return nil, nil, err
		}
		header := []string{"id", "created_at", "actor_id", "actor_type", "action", "target_type",
			"target_id", "ip_address", "metadata"}
		rows := make([][]string, 0, len(logs))
		for _, item := range logs {
			rows = append(rows, []string{
				strconv.FormatInt(item.ID, 10), item.CreatedAt.UTC().Format(time.RFC3339),
				item.ActorID, item.ActorType, item.Action, item.TargetType, item.TargetID,
				item.IPAddress, string(item.Metadata),
			})
		}
		return header, rows, nil
	default:
		return nil, nil, errUnknownReport
	}
}

func (a *API) exportGPO(w http.ResponseWriter, r *http.Request) {
	ring := strings.TrimSpace(r.URL.Query().Get("ring"))
	if ring == "" {
		ring = "canary"
	}
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		issued, err := a.store.CreateToken(r.Context(), "Windows GPO package export", 24*time.Hour, 1)
		if err != nil {
			a.log.Error("gpo token", "error", err)
			writeError(w, http.StatusInternalServerError, "database_error", "could not create an enrollment token")
			return
		}
		token = issued.Token
	}
	body, err := report.BuildGPO(report.GPOOptions{
		ServerURL:       a.publicBaseURL(r),
		EnrollmentToken: token,
		RootCAPEM:       string(a.ca.RootPEM),
		Ring:            ring,
	})
	if err != nil {
		a.log.Error("build gpo", "error", err)
		writeError(w, http.StatusInternalServerError, "build_error", err.Error())
		return
	}
	name := fmt.Sprintf("openpatch-gpo-%s.zip", time.Now().UTC().Format("20060102-150405"))
	attachmentHeader(w, name, "application/zip")
	actor, actorType := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, actorType, "gpo.package.export", "gpo_package", name, clientIP(r), map[string]any{
		"ring": ring,
		"size": len(body),
	})
	_, _ = w.Write(body)
}

func boolText(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func timeText(value *time.Time) string {
	if value == nil {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}
