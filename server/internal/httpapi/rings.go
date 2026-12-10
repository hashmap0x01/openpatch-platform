package httpapi

import (
	"errors"
	"net/http"
	"strings"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

func normalizeRingUpdate(update *model.RingUpdate, creating bool) error {
	update.Name = strings.TrimSpace(update.Name)
	update.AutoApproveSeverity = strings.TrimSpace(update.AutoApproveSeverity)
	update.MaintenanceWindowCron = strings.TrimSpace(update.MaintenanceWindowCron)
	update.RebootPolicy = strings.TrimSpace(update.RebootPolicy)

	if creating && update.Name == "" {
		return errors.New("ring name is required")
	}
	if update.AutoApproveSeverity == "" {
		update.AutoApproveSeverity = "critical"
	}
	switch update.AutoApproveSeverity {
	case "critical", "high", "medium", "low", "none":
	default:
		return errors.New("auto approve severity must be critical, high, medium, low or none")
	}
	if update.RebootPolicy == "" {
		update.RebootPolicy = "prompt_user_deferrable"
	}
	switch update.RebootPolicy {
	case "never", "auto_if_required", "prompt_user_deferrable":
	default:
		return errors.New("reboot policy must be never, auto_if_required or prompt_user_deferrable")
	}
	if update.MaintenanceWindowCron == "" {
		update.MaintenanceWindowCron = "0 2 * * 6"
	}
	if fields := strings.Fields(update.MaintenanceWindowCron); len(fields) != 5 {
		return errors.New("maintenance window must be a five-field cron expression, for example 0 2 * * 6")
	}
	if update.MaxFailurePercent < 0 || update.MaxFailurePercent > 100 {
		return errors.New("failure budget must be between 0 and 100 percent")
	}
	if update.PriorityOrder < 0 {
		return errors.New("priority order cannot be negative")
	}
	return nil
}

func (a *API) createRing(w http.ResponseWriter, r *http.Request) {
	var req model.RingUpdate
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := normalizeRingUpdate(&req, true); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_ring", err.Error())
		return
	}
	ring, err := a.store.CreateRing(r.Context(), req)
	if err != nil {
		a.log.Error("create ring", "error", err)
		writeError(w, http.StatusBadRequest, "ring_not_created", err.Error())
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "ring.created", "patch_ring", ring.ID,
		clientIP(r), map[string]any{"name": ring.Name, "priority_order": ring.PriorityOrder})
	writeJSON(w, http.StatusCreated, map[string]any{"ring": ring})
}

func (a *API) updateRing(w http.ResponseWriter, r *http.Request) {
	var req model.RingUpdate
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := normalizeRingUpdate(&req, false); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_ring", err.Error())
		return
	}
	id := r.PathValue("id")
	ring, err := a.store.UpdateRing(r.Context(), id, req)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "ring not found")
			return
		}
		a.log.Error("update ring", "error", err)
		writeError(w, http.StatusBadRequest, "ring_not_updated", err.Error())
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "ring.updated", "patch_ring", ring.ID,
		clientIP(r), map[string]any{"name": ring.Name, "cron": ring.MaintenanceWindowCron, "failure_budget": ring.MaxFailurePercent})
	writeJSON(w, http.StatusOK, map[string]any{"ring": ring})
}
