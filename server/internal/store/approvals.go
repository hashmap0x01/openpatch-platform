package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
)

// ApprovalRequest errors mapped to HTTP 4xx by the handler.
var (
	ErrApprovalSelf  = errors.New("the operator who requested an action cannot approve it; a second operator is required")
	ErrApprovalState = errors.New("approval request is no longer pending")
)

// ApprovalPolicy describes the change-control requirements of the endpoint's
// ring. Endpoints without a ring use the default (no extra approval).
type ApprovalPolicy struct {
	NodeID                string
	Hostname              string
	RingID                string
	RingName              string
	RequireSecondApproval bool
	RequireChangeTicket   bool
}

// ApprovalRequestInput is the server-built request stored for a second
// approver. Payload contains the original action arguments.
type ApprovalRequestInput struct {
	Action       string
	TargetID     string
	TargetName   string
	RingID       string
	Payload      map[string]any
	Summary      string
	ChangeTicket string
	Reason       string
	RequestedBy  string
	RequestedIP  string
}

const approvalColumns = `
	id::text, action, target_type, target_id::text, target_name, COALESCE(ring_id, ''),
	COALESCE(payload, '{}'::jsonb), summary, COALESCE(change_ticket, ''), COALESCE(reason, ''),
	status, requested_by, COALESCE(requested_ip, ''), COALESCE(decided_by, ''),
	COALESCE(decided_ip, ''), COALESCE(decision_note, ''), created_at, decided_at,
	executed_at, result, COALESCE(error, '')`

func scanApproval(row pgx.Row) (*model.ApprovalRequest, error) {
	var req model.ApprovalRequest
	var payload, result []byte
	err := row.Scan(&req.ID, &req.Action, &req.TargetType, &req.TargetID, &req.TargetName,
		&req.RingID, &payload, &req.Summary, &req.ChangeTicket, &req.Reason,
		&req.Status, &req.RequestedBy, &req.RequestedIP, &req.DecidedBy, &req.DecidedIP,
		&req.DecisionNote, &req.CreatedAt, &req.DecidedAt, &req.ExecutedAt, &result, &req.Error)
	if err != nil {
		return nil, err
	}
	if len(payload) > 0 {
		req.Payload = json.RawMessage(payload)
	}
	if len(result) > 0 {
		req.Result = json.RawMessage(result)
	}
	return &req, nil
}

// GetApprovalPolicy loads the ring flags for an endpoint. A node that does not
// exist returns ErrNotFound so callers can preserve their existing 404 path.
func (s *Store) GetApprovalPolicy(ctx context.Context, nodeID string) (*ApprovalPolicy, error) {
	var policy ApprovalPolicy
	err := s.pool.QueryRow(ctx, `
		SELECT n.id::text, n.hostname, COALESCE(n.ring_id, ''), COALESCE(r.name, ''),
		       COALESCE(r.require_second_approval, FALSE), COALESCE(r.require_change_ticket, FALSE)
		FROM nodes n
		LEFT JOIN patch_rings r ON r.id = n.ring_id
		WHERE n.id::text = $1`, nodeID).Scan(&policy.NodeID, &policy.Hostname,
		&policy.RingID, &policy.RingName, &policy.RequireSecondApproval, &policy.RequireChangeTicket)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &policy, nil
}

// CreateApprovalRequest stores a pending four-eyes request. It never executes
// the action; a different operator must approve it.
func (s *Store) CreateApprovalRequest(ctx context.Context, input ApprovalRequestInput) (*model.ApprovalRequest, error) {
	payload, err := json.Marshal(input.Payload)
	if err != nil {
		return nil, err
	}
	if payload == nil || string(payload) == "null" {
		payload = []byte("{}")
	}
	req, err := scanApproval(s.pool.QueryRow(ctx, `
		INSERT INTO approval_requests (
			action, target_type, target_id, target_name, ring_id, payload, summary,
			change_ticket, reason, requested_by, requested_ip
		) VALUES ($1, 'node', $2::uuid, $3, $4, $5::jsonb, $6, $7, $8, $9, $10)
		RETURNING `+approvalColumns,
		input.Action, input.TargetID, input.TargetName, input.RingID, string(payload),
		truncate(input.Summary, 500), truncate(input.ChangeTicket, 500),
		truncate(input.Reason, 1000), input.RequestedBy, input.RequestedIP))
	if err != nil {
		return nil, fmt.Errorf("create approval request: %w", err)
	}
	_ = s.RecordAudit(ctx, input.RequestedBy, "user", "approval.requested", "approval_request", req.ID,
		input.RequestedIP, map[string]any{
			"approval_id": req.ID, "request_action": req.Action, "node_id": req.TargetID,
			"hostname": req.TargetName, "ring_id": req.RingID, "change_ticket": req.ChangeTicket,
			"summary": req.Summary, "requested_by": req.RequestedBy, "status": req.Status,
		})
	return req, nil
}

// ListApprovalRequests returns recent requests, newest first. An empty or
// "all" status returns every status.
func (s *Store) ListApprovalRequests(ctx context.Context, status string, limit int) ([]model.ApprovalRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	status = strings.ToLower(strings.TrimSpace(status))
	if status == "" || status == "all" {
		status = ""
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+approvalColumns+`
		FROM approval_requests
		WHERE ($1 = '' OR status = $1)
		ORDER BY created_at DESC
		LIMIT $2`, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.ApprovalRequest{}
	for rows.Next() {
		req, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *req)
	}
	return out, rows.Err()
}

// GetApprovalRequest reads one approval request by id.
func (s *Store) GetApprovalRequest(ctx context.Context, id string) (*model.ApprovalRequest, error) {
	req, err := scanApproval(s.pool.QueryRow(ctx, `
		SELECT `+approvalColumns+` FROM approval_requests WHERE id::text = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return req, nil
}

// DecideApproval records an approve/reject decision under a row lock. Four-eyes
// is enforced here, not only in the UI: the approver must differ from
// RequestedBy. On approval the status becomes "approved" and the caller
// executes the stored action, then calls CompleteApproval.
func (s *Store) DecideApproval(ctx context.Context, id, approver, approverIP, decision, note string) (*model.ApprovalRequest, error) {
	approver = strings.TrimSpace(approver)
	if approver == "" {
		return nil, errors.New("approver identity is required")
	}
	decision = strings.ToLower(strings.TrimSpace(decision))
	if decision != "approve" && decision != "reject" {
		return nil, errors.New("decision must be approve or reject")
	}
	note = strings.TrimSpace(note)
	if len(note) > 300 {
		note = note[:300]
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	req, err := scanApproval(tx.QueryRow(ctx, `
		SELECT `+approvalColumns+` FROM approval_requests WHERE id::text = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if req.Status != "pending" {
		return nil, ErrApprovalState
	}
	if strings.EqualFold(strings.TrimSpace(req.RequestedBy), approver) {
		_ = s.RecordAudit(ctx, approver, "user", "approval.self_approval_blocked", "approval_request", req.ID,
			approverIP, map[string]any{
				"approval_id": req.ID, "request_action": req.Action, "node_id": req.TargetID,
				"hostname": req.TargetName, "change_ticket": req.ChangeTicket,
				"requested_by": req.RequestedBy, "attempted_approver": approver,
			})
		return nil, ErrApprovalSelf
	}
	newStatus := "approved"
	if decision == "reject" {
		newStatus = "rejected"
	}
	updated, err := scanApproval(tx.QueryRow(ctx, `
		UPDATE approval_requests
		SET status = $2, decided_by = $3, decided_ip = $4, decision_note = $5, decided_at = now()
		WHERE id = $1::uuid
		RETURNING `+approvalColumns, req.ID, newStatus, approver, approverIP, note))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	auditAction := "approval.approved"
	if decision == "reject" {
		auditAction = "approval.rejected"
	}
	_ = s.RecordAudit(ctx, approver, "user", auditAction, "approval_request", updated.ID,
		approverIP, map[string]any{
			"approval_id": updated.ID, "request_action": updated.Action, "node_id": updated.TargetID,
			"hostname": updated.TargetName, "ring_id": updated.RingID,
			"change_ticket": updated.ChangeTicket, "requested_by": updated.RequestedBy,
			"approved_by": approver, "decided_by": approver, "decision": decision,
			"note": note, "status": updated.Status,
		})
	return updated, nil
}

// CompleteApproval records the execution outcome of an approved request and
// writes the audit row that carries both approval identities and the change
// ticket into the evidence pack's change-management slice.
func (s *Store) CompleteApproval(ctx context.Context, id, status string, result map[string]any,
	execErr, actor, actorIP string) (*model.ApprovalRequest, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "executed" && status != "failed" {
		return nil, errors.New("completion status must be executed or failed")
	}
	payload, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	if result == nil {
		payload = []byte("{}")
	}
	req, err := scanApproval(s.pool.QueryRow(ctx, `
		UPDATE approval_requests
		SET status = $2, result = $3::jsonb, error = $4,
		    executed_at = CASE WHEN $2 = 'executed' THEN now() ELSE executed_at END
		WHERE id = $1::uuid AND status = 'approved'
		RETURNING `+approvalColumns, id, status, string(payload), truncate(execErr, 800)))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrApprovalState
	}
	if err != nil {
		return nil, err
	}
	_ = s.RecordAudit(ctx, actor, "user", "approval."+status, "approval_request", req.ID,
		actorIP, map[string]any{
			"approval_id": req.ID, "request_action": req.Action, "node_id": req.TargetID,
			"hostname": req.TargetName, "ring_id": req.RingID,
			"change_ticket": req.ChangeTicket, "requested_by": req.RequestedBy,
			"approved_by": req.DecidedBy, "executed_by": actor, "status": req.Status,
			"success": status == "executed", "error": execErr,
		})
	return req, nil
}

// ApprovalAuditTicket records a supplied change ticket for an action that did
// not need four-eyes but still carries a ticket reference.
func (s *Store) ApprovalAuditTicket(ctx context.Context, actor, nodeID, action, ticket string,
	extra map[string]any, ip string) {
	if strings.TrimSpace(ticket) == "" {
		return
	}
	meta := map[string]any{"change_ticket": ticket, "request_action": action, "node_id": nodeID}
	for key, value := range extra {
		meta[key] = value
	}
	_ = s.RecordAudit(ctx, actor, "user", "change_ticket.linked", "node", nodeID, ip, meta)
}

// ApprovalOutcomePayload converts a stored JSON result into a generic map for
// API responses; nil or invalid JSON yields an empty map.
func ApprovalOutcomePayload(raw json.RawMessage) map[string]any {
	out := map[string]any{}
	if len(raw) == 0 {
		return out
	}
	_ = json.Unmarshal(raw, &out)
	return out
}
