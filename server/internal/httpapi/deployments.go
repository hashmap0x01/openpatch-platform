package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/openpatch/server/internal/deployment"
	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/report"
	"github.com/openpatch/server/internal/store"
)

type deploymentCreateRequest struct {
	Method  string                   `json:"method"`
	Ring    string                   `json:"ring"`
	Targets []model.DeploymentTarget `json:"targets"`
}

type deploymentCreateResponse struct {
	Job          *model.DeploymentJob `json:"job"`
	Commands     []deployment.Command `json:"commands"`
	Token        string               `json:"token"`
	ArtifactName string               `json:"artifact_name"`
	ArtifactURL  string               `json:"artifact_url"`
	ExpiresAt    time.Time            `json:"expires_at"`
	Warnings     []string             `json:"warnings,omitempty"`
	Note         string               `json:"note,omitempty"`
}

type deploymentStatusRequest struct {
	Status string `json:"status"`
	Error  string `json:"error"`
}

// enrichDeployments overlays live heartbeat state on one or many jobs with a
// single node query. Discovery rows and deployment targets therefore use the
// same definition of "enrolled" and "online".
func (a *API) enrichDeployments(ctx context.Context, jobs []model.DeploymentJob) {
	if len(jobs) == 0 {
		return
	}
	hosts := make([]string, 0, len(jobs)*4)
	for _, job := range jobs {
		for _, target := range job.Targets {
			if target.Hostname != "" {
				hosts = append(hosts, target.Hostname)
			}
			if target.FQDN != "" {
				hosts = append(hosts, target.FQDN)
			}
		}
	}
	states, err := a.store.NodeEnrollmentStates(ctx, hosts)
	if err != nil {
		if a.log != nil {
			a.log.Warn("deployment progress lookup failed", "error", err)
		}
		states = map[string]model.NodeEnrollmentState{}
	}
	for i := range jobs {
		deployment.ApplyProgress(&jobs[i], states)
	}
}

func (a *API) listDeployments(w http.ResponseWriter, r *http.Request) {
	jobs, err := a.store.ListDeploymentJobs(r.Context(), queryInt(r, "limit", 100))
	if err != nil {
		a.log.Error("list deployments", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read deployment jobs")
		return
	}
	a.enrichDeployments(r.Context(), jobs)
	writeJSON(w, http.StatusOK, map[string]any{
		"deployments": jobs,
		"count":       len(jobs),
		"methods":     []string{"gpo", "winrm", "ssh", "ansible"},
	})
}

func (a *API) createDeployment(w http.ResponseWriter, r *http.Request) {
	var req deploymentCreateRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	method, err := deployment.ParseMethod(req.Method)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_method", err.Error())
		return
	}
	targetsIn := make([]deployment.Target, 0, len(req.Targets))
	for _, target := range req.Targets {
		targetsIn = append(targetsIn, deployment.Target{
			Hostname: target.Hostname, FQDN: target.FQDN, OU: target.OU,
			OS: target.OS, Ring: target.Ring,
		})
	}
	targets, err := deployment.NormaliseTargets(targetsIn)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_targets", err.Error())
		return
	}
	ring := strings.TrimSpace(req.Ring)
	if ring == "" {
		// A remote push is an enrollment, so it follows the same rule as a
		// manual install: begin at the first rollout stage, not in the widest
		// ring.
		ring = a.store.DefaultRingID(r.Context())
	}
	if ring == "" {
		ring = "canary"
	}
	serverURL := a.publicBaseURL(r)
	note := fmt.Sprintf("Remote agent deployment · %s · %d host(s) · ring %s", method.Label(), len(targets), ring)
	ttl := 24 * time.Hour
	issued, err := a.store.CreateToken(r.Context(), note, ttl, len(targets))
	if err != nil {
		a.log.Error("deployment token", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not create an enrollment token")
		return
	}

	plan, err := deployment.Build(deployment.Options{
		Method:          method,
		Ring:            ring,
		ServerURL:       serverURL,
		EnrollmentToken: issued.Token,
		TokenPrefix:     issued.TokenPrefix,
		Targets:         targets,
	})
	if err != nil {
		_ = a.store.RevokeToken(r.Context(), issued.ID)
		writeError(w, http.StatusBadRequest, "plan_failed", err.Error())
		return
	}

	extras := map[string][]byte{
		"install.ps1": []byte(powershellInstaller(serverURL)),
		"install.sh":  []byte(shellInstaller(serverURL)),
	}
	if method == deployment.MethodGPO {
		gpo, err := report.BuildGPO(report.GPOOptions{
			ServerURL:       serverURL,
			EnrollmentToken: issued.Token,
			RootCAPEM:       string(a.ca.RootPEM),
			Ring:            ring,
		})
		if err != nil {
			_ = a.store.RevokeToken(r.Context(), issued.ID)
			a.log.Error("deployment gpo", "error", err)
			writeError(w, http.StatusInternalServerError, "gpo_error", "could not build the GPO package")
			return
		}
		extras["openpatch-gpo.zip"] = gpo
	}
	archive, err := deployment.Archive(plan, extras)
	if err != nil {
		_ = a.store.RevokeToken(r.Context(), issued.ID)
		a.log.Error("deployment archive", "error", err)
		writeError(w, http.StatusInternalServerError, "artifact_error", "could not build the deployment archive")
		return
	}
	artifactName := fmt.Sprintf("openpatch-%s-%d-%s.zip",
		method, time.Now().UTC().UnixNano(), shortHost(plan.Targets[0].Hostname))
	artifactPath := filepath.Join(a.deploymentDir, filepath.Base(artifactName))
	if err := os.WriteFile(artifactPath, archive, 0o600); err != nil {
		_ = a.store.RevokeToken(r.Context(), issued.ID)
		a.log.Error("write deployment artifact", "error", err)
		writeError(w, http.StatusInternalServerError, "artifact_error", "could not store the deployment archive")
		return
	}

	actor, actorType := a.actor(r)
	job, err := a.store.CreateDeploymentJob(r.Context(), string(method), ring, issued.ID,
		issued.TokenPrefix, artifactName, actor, targetsToModel(plan.Targets, ring))
	if err != nil {
		_ = os.Remove(artifactPath)
		_ = a.store.RevokeToken(r.Context(), issued.ID)
		a.log.Error("create deployment job", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not record the deployment job")
		return
	}
	jobs := []model.DeploymentJob{*job}
	a.enrichDeployments(r.Context(), jobs)
	job = &jobs[0]
	_ = a.store.RecordAudit(r.Context(), actor, actorType, "deployment.created", "deployment_job", job.ID,
		clientIP(r), map[string]any{
			"method": method, "ring": ring, "targets": len(targets),
			"artifact": artifactName, "token_prefix": issued.TokenPrefix, "ttl_hours": 24,
		})
	a.publish("deployments.changed", map[string]any{"deployment_id": job.ID, "action": "created"})

	writeJSON(w, http.StatusCreated, deploymentCreateResponse{
		Job:          job,
		Commands:     plan.Commands,
		Token:        issued.Token,
		ArtifactName: artifactName,
		ArtifactURL:  fmt.Sprintf("/api/v1/deployments/%s/artifact", job.ID),
		ExpiresAt:    issued.ExpiresAt,
		Warnings:     plan.Warnings,
		Note:         "The token is shown once. It is also sealed inside the downloaded archive.",
	})
}

func targetsToModel(targets []deployment.Target, ring string) []model.DeploymentTarget {
	out := make([]model.DeploymentTarget, 0, len(targets))
	for _, target := range targets {
		out = append(out, model.DeploymentTarget{
			Hostname: target.Hostname, FQDN: target.FQDN, OU: target.OU,
			OS: target.OS, Ring: ring,
		})
	}
	return out
}

func shortHost(host string) string {
	host = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, host)
	if len(host) > 24 {
		host = host[:24]
	}
	if host == "" {
		host = "fleet"
	}
	return host
}

func (a *API) getDeployment(w http.ResponseWriter, r *http.Request) {
	job, err := a.store.GetDeploymentJob(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "deployment job not found")
		return
	}
	if err != nil {
		a.log.Error("get deployment", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the deployment job")
		return
	}
	jobs := []model.DeploymentJob{*job}
	a.enrichDeployments(r.Context(), jobs)
	job = &jobs[0]
	writeJSON(w, http.StatusOK, map[string]any{
		"deployment":         job,
		"artifact_available": job.ArtifactName != "",
	})
}

func (a *API) updateDeploymentStatus(w http.ResponseWriter, r *http.Request) {
	var req deploymentStatusRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	switch status {
	case "dispatched", "complete", "cancelled", "failed", "ready":
	default:
		writeError(w, http.StatusBadRequest, "invalid_status",
			"status must be dispatched, complete, cancelled, failed or ready")
		return
	}
	job, err := a.store.UpdateDeploymentJobStatus(r.Context(), r.PathValue("id"), status, req.Error)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "deployment job not found")
		return
	}
	if err != nil {
		a.log.Error("update deployment", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not update the deployment job")
		return
	}
	if status == "cancelled" && job.TokenID != "" {
		if err := a.store.RevokeToken(r.Context(), job.TokenID); err != nil && a.log != nil {
			a.log.Warn("revoke cancelled deployment token", "error", err)
		}
	}
	jobs := []model.DeploymentJob{*job}
	a.enrichDeployments(r.Context(), jobs)
	job = &jobs[0]
	actor, actorType := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, actorType, "deployment.status", "deployment_job", job.ID,
		clientIP(r), map[string]any{"status": status, "error": req.Error, "ring": job.RingID})
	a.publish("deployments.changed", map[string]any{"deployment_id": job.ID, "action": status})
	writeJSON(w, http.StatusOK, map[string]any{"deployment": job})
}

func (a *API) downloadDeploymentArtifact(w http.ResponseWriter, r *http.Request) {
	job, err := a.store.GetDeploymentJob(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "deployment job not found")
		return
	}
	if err != nil {
		a.log.Error("download deployment", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the deployment job")
		return
	}
	if job.ArtifactName == "" {
		writeError(w, http.StatusNotFound, "no_artifact", "this deployment has no stored artifact")
		return
	}
	name := filepath.Base(job.ArtifactName)
	body, err := os.ReadFile(filepath.Join(a.deploymentDir, name))
	if errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusNotFound, "artifact_missing", "the deployment archive is no longer on disk")
		return
	}
	if err != nil {
		a.log.Error("read deployment artifact", "error", err)
		writeError(w, http.StatusInternalServerError, "artifact_error", "could not read the deployment archive")
		return
	}
	actor, actorType := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, actorType, "deployment.artifact.downloaded",
		"deployment_job", job.ID, clientIP(r), map[string]any{
			"artifact": name, "method": job.Method, "ring": job.RingID,
		})
	attachmentHeader(w, name, "application/zip")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}

// deploymentMethods is a tiny helper used by tests and future clients.
func deploymentMethods() []string {
	methods := []string{"gpo", "winrm", "ssh", "ansible"}
	sort.Strings(methods)
	return methods
}
