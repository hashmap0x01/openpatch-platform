package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/openpatch/server/internal/store"
)

// nodeReboot queues an operator-requested REBOOT task for an endpoint that
// reports pending_reboot. The ring's reboot_policy and maintenance window are
// enforced: 'never' rejects the request, and outside a window the task is
// queued for the next opening unless run_now overrides it. The agent reports
// the task result and then restarts the endpoint after a short delay.
func (a *API) nodeReboot(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	var req struct {
		RunNow       bool   `json:"run_now"`
		Reason       string `json:"reason"`
		DelaySeconds int    `json:"delay_seconds"`
		ChangeTicket string `json:"change_ticket"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	if len(strings.TrimSpace(req.Reason)) > 200 {
		writeError(w, http.StatusBadRequest, "invalid_fields", "reason must be 200 characters or fewer")
		return
	}
	if req.DelaySeconds < 0 || (req.DelaySeconds > 0 && (req.DelaySeconds < 5 || req.DelaySeconds > 120)) {
		writeError(w, http.StatusBadRequest, "invalid_delay", "delay_seconds must be between 5 and 120, or 0 for the 10 second default")
		return
	}
	actor, _ := a.actor(r)
	ip := clientIP(r)
	var policy *store.ApprovalPolicy
	if found, err := a.store.GetApprovalPolicy(r.Context(), nodeID); err == nil {
		policy = found
	}
	ticket, ok := a.changeTicketFor(w, policy, req.ChangeTicket)
	if !ok {
		return
	}
	if policy != nil && policy.RequireSecondApproval {
		summary := "Reboot endpoint " + policy.Hostname
		if policy.RingName != "" {
			summary += " (" + policy.RingName + ")"
		}
		if a.gateSecondApproval(w, r, policy, "node.reboot", summary, ticket, req.Reason,
			map[string]any{"run_now": req.RunNow, "delay_seconds": req.DelaySeconds, "reason": req.Reason},
			actor, ip) {
			return
		}
	}
	outcome, err := a.store.EnqueueReboot(r.Context(), nodeID, req.RunNow, req.DelaySeconds, req.Reason, a.cfg.WindowJitter, actor, ip)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "node not found")
		case errors.Is(err, store.ErrRebootNotRequired):
			writeError(w, http.StatusConflict, "reboot_not_required",
				"this endpoint has not reported a pending reboot; refresh if a patch just finished")
		case errors.Is(err, store.ErrRebootPolicyNever):
			writeError(w, http.StatusConflict, "reboot_policy_blocked",
				"the ring's reboot policy is never; change it in Patch rings before requesting a reboot")
		case errors.Is(err, store.ErrRebootContainer):
			writeError(w, http.StatusConflict, "reboot_container_managed",
				"this endpoint runs inside a container; restart it from the host (on Proxmox: pct reboot <vmid>)")
		case errors.Is(err, store.ErrRebootUnsupported):
			writeError(w, http.StatusConflict, "unsupported_os",
				"only enrolled Linux, macOS and Windows endpoints can be rebooted")
		case errors.Is(err, store.ErrRebootRecent):
			writeError(w, http.StatusConflict, "reboot_recent",
				"a reboot was requested for this endpoint in the last few minutes; wait for it to reconnect")
		default:
			a.log.Error("queue reboot", "error", err, "node_id", nodeID)
			writeError(w, http.StatusInternalServerError, "database_error", "could not queue the reboot")
		}
		return
	}

	if ticket != "" {
		a.store.ApprovalAuditTicket(r.Context(), actor, nodeID, "node.reboot", ticket,
			map[string]any{"task_id": outcome.TaskID, "reason": req.Reason}, ip)
	}
	message := fmt.Sprintf("Reboot scheduled in %d seconds; the endpoint will report the task result and then restart.", outcome.DelaySeconds)
	if outcome.AlreadyQueued {
		message = "A reboot task is already queued for this endpoint."
	} else {
		if outcome.NextWindow != nil {
			message = "Reboot queued for the next maintenance window (" + outcome.NextWindow.Format(time.RFC3339) + ")."
		}
		a.wakeAgent(nodeID)
		a.publish("nodes.changed", map[string]any{"node_id": nodeID, "action": "reboot_requested", "task_id": outcome.TaskID})
	}
	payload := map[string]any{
		"queued":         true,
		"already_queued": outcome.AlreadyQueued,
		"task_id":        outcome.TaskID,
		"within_window":  outcome.WithinWindow,
		"delay_seconds":  outcome.DelaySeconds,
		"reason":         outcome.Reason,
		"message":        message,
	}
	if outcome.NextWindow != nil {
		payload["next_window"] = outcome.NextWindow
	}
	if !outcome.ScheduledFor.IsZero() {
		payload["scheduled_for"] = outcome.ScheduledFor
	}
	writeJSON(w, http.StatusAccepted, payload)
}

// nodeRebootDefer records an operator's decision to postpone a pending reboot.
// It does not change the endpoint state; the SLA timer continues and the
// overdue notification is suppressed until reboot_deferred_until.
func (a *API) nodeRebootDefer(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	var req struct {
		Hours  int    `json:"hours"`
		Reason string `json:"reason"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	if req.Hours == 0 {
		req.Hours = 24
	}
	if req.Hours < 1 || req.Hours > 168 {
		writeError(w, http.StatusBadRequest, "invalid_fields", "hours must be between 1 and 168")
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if len(req.Reason) > 200 {
		writeError(w, http.StatusBadRequest, "invalid_fields", "reason must be 200 characters or fewer")
		return
	}
	actor, _ := a.actor(r)
	deferrals, until, err := a.store.DeferReboot(r.Context(), nodeID, req.Hours, req.Reason, actor, clientIP(r))
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "node not found")
		case errors.Is(err, store.ErrRebootNotPending):
			writeError(w, http.StatusConflict, "reboot_not_required", "this endpoint has not reported a pending reboot; refresh if a patch just finished")
		default:
			a.log.Error("defer reboot", "error", err, "node_id", nodeID)
			writeError(w, http.StatusInternalServerError, "database_error", "could not record the reboot deferral")
		}
		return
	}
	a.publish("nodes.changed", map[string]any{"node_id": nodeID, "action": "reboot_deferred"})
	writeJSON(w, http.StatusOK, map[string]any{
		"deferred": true, "deferrals": deferrals, "deferred_until": until, "hours": req.Hours,
		"reason": req.Reason,
	})
}
