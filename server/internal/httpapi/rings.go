package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/orchestrator"
	"github.com/openpatch/server/internal/store"
)

func normalizeRingUpdate(update *model.RingUpdate, creating, effectiveTransactional bool) error {
	update.Name = strings.TrimSpace(update.Name)
	update.AutoApproveSeverity = strings.TrimSpace(update.AutoApproveSeverity)
	update.MaintenanceWindowCron = strings.TrimSpace(update.MaintenanceWindowCron)
	update.Timezone = strings.TrimSpace(update.Timezone)
	update.RebootPolicy = strings.TrimSpace(update.RebootPolicy)
	update.RebootWindowCron = strings.TrimSpace(update.RebootWindowCron)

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
	if update.RebootWindowCron != "" {
		if fields := strings.Fields(update.RebootWindowCron); len(fields) != 5 {
			return errors.New("reboot window must be empty (use maintenance window) or a five-field cron expression")
		}
		if _, err := orchestrator.ParseSchedule(update.RebootWindowCron); err != nil {
			return fmt.Errorf("reboot window: %w", err)
		}
	}
	// auto_rollback only has meaning inside a transactional patch. On create the
	// request is the whole state; on update a nil transactional means "keep the
	// stored value", so the handler passes the effective value in via
	// effectiveTransactional before this check runs.
	if update.AutoRollback != nil && *update.AutoRollback {
		if update.Transactional != nil && !*update.Transactional {
			return errors.New("auto_rollback requires transactional to be enabled")
		}
		if update.Transactional == nil && !creating && !effectiveTransactional {
			return errors.New("auto_rollback requires transactional to be enabled")
		}
		if update.Transactional == nil && creating {
			return errors.New("auto_rollback requires transactional to be enabled")
		}
	}
	if update.RebootSLAHours < 0 || update.RebootSLAHours > 168 {
		return errors.New("reboot SLA hours must be between 1 and 168 (0 keeps the default)")
	}
	if creating && update.RebootSLAHours == 0 {
		update.RebootSLAHours = 24
	}
	if fields := strings.Fields(update.MaintenanceWindowCron); len(fields) != 5 {
		return errors.New("maintenance window must be a five-field cron expression, for example 0 2 * * 6")
	}
	if _, err := orchestrator.ParseSchedule(update.MaintenanceWindowCron); err != nil {
		return fmt.Errorf("maintenance window: %w", err)
	}
	// An empty timezone keeps the stored value on PATCH and means the server's
	// local zone on create. A supplied value must be a real IANA zone so
	// "15:00" cannot silently drift with the container clock.
	if update.Timezone != "" && !strings.EqualFold(update.Timezone, "local") {
		if _, err := time.LoadLocation(update.Timezone); err != nil {
			return errors.New("timezone must be an IANA name such as Asia/Kolkata, or local")
		}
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
	if err := normalizeRingUpdate(&req, true, false); err != nil {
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
		clientIP(r), map[string]any{"name": ring.Name, "priority_order": ring.PriorityOrder,
			"cron": ring.MaintenanceWindowCron, "timezone": ring.Timezone})
	a.publish("rings.changed", map[string]any{"ring_id": ring.ID, "action": "created"})
	writeJSON(w, http.StatusCreated, map[string]any{"ring": ring})
}

func (a *API) updateRing(w http.ResponseWriter, r *http.Request) {
	var req model.RingUpdate
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	id := r.PathValue("id")
	stored, err := a.store.GetRing(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "ring not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "database_error", "could not load ring")
		return
	}
	if err := normalizeRingUpdate(&req, false, stored.Transactional); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_ring", err.Error())
		return
	}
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
		clientIP(r), map[string]any{"name": ring.Name, "cron": ring.MaintenanceWindowCron,
			"timezone": ring.Timezone, "failure_budget": ring.MaxFailurePercent})
	a.publish("rings.changed", map[string]any{"ring_id": ring.ID, "action": "updated"})
	writeJSON(w, http.StatusOK, map[string]any{"ring": ring})
}

// listRingActivity is the live rollout ledger behind the Patch rings screen.
// It returns task output (truncated) so an operator can see the agent's own
// error instead of only a failed status.
func (a *API) listRingActivity(w http.ResponseWriter, r *http.Request) {
	limit := 60
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	activity, counts, err := a.store.ListRingActivity(r.Context(), limit)
	if err != nil {
		a.log.Error("list ring activity", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read rollout activity")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"activity": activity, "summary": counts, "total": len(activity),
	})
}
