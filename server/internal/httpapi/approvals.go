package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

// gateSecondApproval creates a pending four-eyes request and writes the 202
// response. It returns true when a response was written. Callers have already
// enforced change-ticket presence/validation.
func (a *API) gateSecondApproval(w http.ResponseWriter, r *http.Request, policy *store.ApprovalPolicy,
	action, summary, changeTicket, reason string, payload map[string]any, actor, actorIP string) bool {
	if policy == nil || !policy.RequireSecondApproval {
		return false
	}
	req, err := a.store.CreateApprovalRequest(r.Context(), store.ApprovalRequestInput{
		Action: action, TargetID: policy.NodeID, TargetName: policy.Hostname,
		RingID: policy.RingID, Payload: payload, Summary: summary,
		ChangeTicket: changeTicket, Reason: reason, RequestedBy: actor, RequestedIP: actorIP,
	})
	if err != nil {
		a.log.Error("create approval request", "error", err, "action", action, "node_id", policy.NodeID)
		writeError(w, http.StatusInternalServerError, "database_error", "could not create the approval request")
		return true
	}
	a.publish("approvals.changed", map[string]any{"approval_id": req.ID, "action": req.Action, "status": req.Status})
	writeJSON(w, http.StatusAccepted, map[string]any{
		"approval_required": true,
		"approval":          req,
		"queued":            false,
		"already_queued":    false,
		"updated":           0,
		"reason":            "Awaiting approval by a second operator; the action has not been executed.",
		"message":           "Awaiting approval by a second operator; the action has not been executed.",
	})
	return true
}

// changeTicketFor validates and trims an operator-supplied ticket reference and
// enforces the ring's require_change_ticket policy. It writes a 400 response and
// returns ok=false when invalid.
func (a *API) changeTicketFor(w http.ResponseWriter, policy *store.ApprovalPolicy, ticket string) (string, bool) {
	ticket = strings.TrimSpace(ticket)
	if len(ticket) > 500 {
		writeError(w, http.StatusBadRequest, "invalid_fields", "change_ticket must be 500 characters or fewer")
		return "", false
	}
	if policy != nil && policy.RequireChangeTicket && ticket == "" {
		writeError(w, http.StatusBadRequest, "change_ticket_required",
			fmt.Sprintf("the %s ring requires a Jira/ServiceNow change ticket reference (for example CHG-123 or a ticket URL)", policy.RingName))
		return "", false
	}
	return ticket, true
}

func (a *API) listApprovals(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	requests, err := a.store.ListApprovalRequests(r.Context(), status, limit)
	if err != nil {
		a.log.Error("list approvals", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list approval requests")
		return
	}
	pending := 0
	for _, req := range requests {
		if req.Status == "pending" {
			pending++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"requests": requests, "approvals": requests, "pending": pending, "total": len(requests),
	})
}

func (a *API) approveApproval(w http.ResponseWriter, r *http.Request) {
	a.decideApproval(w, r, "approve")
}

func (a *API) rejectApproval(w http.ResponseWriter, r *http.Request) {
	a.decideApproval(w, r, "reject")
}

func (a *API) decideApproval(w http.ResponseWriter, r *http.Request, decision string) {
	approvalID := r.PathValue("id")
	var req struct {
		Note string `json:"note"`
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
	actor, actorType := a.actor(r)
	ip := clientIP(r)
	rec, err := a.store.DecideApproval(r.Context(), approvalID, actor, ip, decision, req.Note)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "approval request not found")
		case errors.Is(err, store.ErrApprovalSelf):
			writeError(w, http.StatusConflict, "self_approval_forbidden",
				"the operator who requested this action cannot approve it; a different operator must approve")
		case errors.Is(err, store.ErrApprovalState):
			writeError(w, http.StatusConflict, "approval_not_pending", "this approval request has already been decided")
		case strings.Contains(err.Error(), "decision must be"):
			writeError(w, http.StatusBadRequest, "invalid_decision", err.Error())
		default:
			a.log.Error("decide approval", "error", err, "approval_id", approvalID)
			writeError(w, http.StatusInternalServerError, "database_error", "could not update the approval request")
		}
		return
	}
	if decision == "reject" {
		a.publish("approvals.changed", map[string]any{"approval_id": rec.ID, "status": rec.Status})
		writeJSON(w, http.StatusOK, map[string]any{"approval": rec, "executed": false, "rejected": true})
		return
	}
	result, execErr := a.executeApprovedAction(r.Context(), rec, actor, ip)
	status := "executed"
	errText := ""
	if execErr != nil {
		status = "failed"
		errText = execErr.Error()
	}
	updated, completeErr := a.store.CompleteApproval(r.Context(), rec.ID, status, result, errText, actor, ip)
	if completeErr != nil {
		a.log.Error("complete approval", "error", completeErr, "approval_id", rec.ID)
		writeError(w, http.StatusInternalServerError, "database_error", "the action was attempted but its approval record could not be finalised")
		return
	}
	_ = actorType
	a.publish("approvals.changed", map[string]any{"approval_id": updated.ID, "status": updated.Status})
	response := map[string]any{
		"approval": updated, "result": result, "executed": execErr == nil,
		"approval_required": false,
	}
	if execErr != nil {
		response["error"] = map[string]any{"code": "approval_execution_failed", "message": execErr.Error()}
		response["message"] = "The request was approved, but execution failed: " + execErr.Error()
	} else {
		response["message"] = "Approved and executed by " + actor
	}
	writeJSON(w, http.StatusOK, response)
}

func (a *API) executeApprovedAction(ctx context.Context, rec *model.ApprovalRequest, actor, actorIP string) (map[string]any, error) {
	switch rec.Action {
	case "patch.push":
		var payload struct {
			PatchID string `json:"patch_id"`
			RunNow  bool   `json:"run_now"`
		}
		_ = json.Unmarshal(rec.Payload, &payload)
		outcome, err := a.store.ApplyPatchAction(ctx, rec.TargetID, store.ActionPush,
			payload.PatchID, payload.RunNow, a.cfg.WindowJitter, actor, actorIP)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, errors.New("node not found")
			}
			return nil, fmt.Errorf("could not apply patch action: %w", err)
		}
		result := map[string]any{
			"action": outcome.Action, "node_id": outcome.NodeID, "updated": outcome.Updated,
			"blocked": outcome.Blocked, "queued": outcome.Queued, "within_window": outcome.WithinWindow,
			"reason": outcome.Reason, "outcome": outcome,
		}
		if outcome.Blocked {
			return result, errors.New("rollout blocked: " + outcome.Reason)
		}
		a.publish("patches.changed", map[string]any{
			"node_id": rec.TargetID, "action": "push", "patch_id": payload.PatchID,
			"approval_id": rec.ID,
		})
		a.wakeAgent(rec.TargetID)
		return result, nil
	case "node.reboot":
		var payload struct {
			RunNow       bool   `json:"run_now"`
			DelaySeconds int    `json:"delay_seconds"`
			Reason       string `json:"reason"`
		}
		_ = json.Unmarshal(rec.Payload, &payload)
		outcome, err := a.store.EnqueueReboot(ctx, rec.TargetID, payload.RunNow, payload.DelaySeconds,
			payload.Reason, a.cfg.WindowJitter, actor, actorIP)
		if err != nil {
			return nil, rebootRequestError(err)
		}
		message := fmt.Sprintf("Reboot scheduled in %d seconds; the endpoint will report the task result and then restart.", outcome.DelaySeconds)
		if outcome.AlreadyQueued {
			message = "A reboot task is already queued for this endpoint."
		} else {
			if outcome.NextWindow != nil {
				message = "Reboot queued for the next maintenance window (" + outcome.NextWindow.Format("2006-01-02T15:04:05Z07:00") + ")."
			}
			a.wakeAgent(rec.TargetID)
			a.publish("nodes.changed", map[string]any{"node_id": rec.TargetID, "action": "reboot_requested", "task_id": outcome.TaskID})
		}
		result := map[string]any{
			"queued": true, "already_queued": outcome.AlreadyQueued, "task_id": outcome.TaskID,
			"within_window": outcome.WithinWindow, "delay_seconds": outcome.DelaySeconds,
			"reason": outcome.Reason, "message": message,
		}
		if outcome.NextWindow != nil {
			result["next_window"] = outcome.NextWindow
		}
		if !outcome.ScheduledFor.IsZero() {
			result["scheduled_for"] = outcome.ScheduledFor
		}
		return result, nil
	case "node.host_reboot":
		var payload struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(rec.Payload, &payload)
		result, status, _, message := a.performHostReboot(ctx, rec.TargetID, payload.Reason, actor, actorIP)
		if status != http.StatusAccepted {
			return nil, errors.New(message)
		}
		return result, nil
	default:
		return nil, fmt.Errorf("unsupported approval action %q", rec.Action)
	}
}

func rebootRequestError(err error) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return errors.New("node not found")
	case errors.Is(err, store.ErrRebootNotRequired):
		return errors.New("this endpoint has not reported a pending reboot; refresh if a patch just finished")
	case errors.Is(err, store.ErrRebootPolicyNever):
		return errors.New("the ring's reboot policy is never; change it in Patch rings before requesting a reboot")
	case errors.Is(err, store.ErrRebootContainer):
		return errors.New("this endpoint runs inside a container; restart it from the host (on Proxmox: pct reboot <vmid>)")
	case errors.Is(err, store.ErrRebootUnsupported):
		return errors.New("only enrolled Linux, macOS and Windows endpoints can be rebooted")
	case errors.Is(err, store.ErrRebootRecent):
		return errors.New("a reboot was requested for this endpoint in the last few minutes; wait for it to reconnect")
	default:
		return err
	}
}
