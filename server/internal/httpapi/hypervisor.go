package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/openpatch/server/internal/hypervisor"
	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

const proxmoxProvider = "proxmox"

func (a *API) getProxmox(w http.ResponseWriter, r *http.Request) {
	item, err := a.store.GetHypervisorIntegration(r.Context(), proxmoxProvider)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "database_error", "could not read Proxmox integration")
		return
	}
	links, err := a.store.ListHypervisorLinks(r.Context(), proxmoxProvider)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not read Proxmox mappings")
		return
	}
	var integration any
	if err == nil {
		integration = item
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"integration": integration,
		"links":       links,
		"provider":    proxmoxProvider,
	})
}

func (a *API) putProxmox(w http.ResponseWriter, r *http.Request) {
	var req model.ProxmoxUpdate
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.BaseURL = strings.TrimSpace(req.BaseURL)
	req.TokenID = strings.TrimSpace(req.TokenID)
	if req.BaseURL == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "base_url is required (for example https://192.168.1.10:8006)")
		return
	}
	parsed, err := url.Parse(req.BaseURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		writeError(w, http.StatusBadRequest, "invalid_url", "base_url must be an http(s) URL with a host")
		return
	}
	if req.TokenID == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "token_id is required (for example root@pam!openpatch)")
		return
	}
	if !strings.Contains(req.TokenID, "!") {
		writeError(w, http.StatusBadRequest, "invalid_token_id", "token_id must look like user@realm!tokenname")
		return
	}
	existing, err := a.store.GetHypervisorIntegration(r.Context(), proxmoxProvider)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "database_error", "could not read Proxmox integration")
		return
	}
	encryptedSecret := ""
	if strings.TrimSpace(req.TokenSecret) != "" {
		if a.secrets == nil {
			writeError(w, http.StatusConflict, "master_key_missing", "set OPENPATCH_MASTER_KEY before saving a Proxmox token secret")
			return
		}
		encryptedSecret, err = a.secrets.Encrypt(req.TokenSecret)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encryption_error", "could not encrypt the Proxmox token secret")
			return
		}
	} else if existing == nil || !existing.SecretSet {
		writeError(w, http.StatusBadRequest, "missing_fields", "token_secret is required the first time the integration is saved")
		return
	}
	actor, _ := a.actor(r)
	item, err := a.store.SaveHypervisorIntegration(r.Context(), proxmoxProvider, req, encryptedSecret, actor)
	if err != nil {
		a.log.Error("save Proxmox integration", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not save Proxmox integration")
		return
	}
	_ = a.store.RecordAudit(r.Context(), actor, "user", "integrations.proxmox_saved", "hypervisor_connection", item.ID,
		clientIP(r), map[string]any{
			"base_url": req.BaseURL, "token_id": req.TokenID, "enabled": req.Enabled,
			"tls_insecure": req.TLSInsecure, "secret_rotated": encryptedSecret != "",
		})
	a.publish("integrations.changed", map[string]any{"provider": proxmoxProvider, "action": "saved"})
	writeJSON(w, http.StatusOK, map[string]any{"integration": item})
}

func (a *API) buildProxmoxClient(ctx context.Context, requireEnabled bool) (*hypervisor.Proxmox, error) {
	var creds *store.HypervisorCredentials
	var err error
	if requireEnabled {
		creds, err = a.store.GetHypervisorCredentialsForReboot(ctx, proxmoxProvider)
	} else {
		creds, err = a.store.GetHypervisorCredentials(ctx, proxmoxProvider)
		if errors.Is(err, store.ErrNotFound) {
			return nil, store.ErrHypervisorNotConfigured
		}
		if err == nil && creds.EncryptedTokenSecret == "" {
			return nil, store.ErrHypervisorNotConfigured
		}
	}
	if err != nil {
		return nil, err
	}
	if a.secrets == nil {
		return nil, fmt.Errorf("%w: OPENPATCH_MASTER_KEY is not configured", store.ErrHypervisorNotConfigured)
	}
	secret, err := a.secrets.Decrypt(creds.EncryptedTokenSecret)
	if err != nil {
		return nil, fmt.Errorf("%w: stored token secret could not be decrypted", store.ErrHypervisorNotConfigured)
	}
	return hypervisor.NewProxmox(hypervisor.ProxmoxConfig{
		BaseURL: creds.BaseURL, TokenID: creds.TokenID, TokenSecret: secret,
		CAPEM: creds.TLSCAPEM, TLSInsecure: creds.TLSInsecure,
	})
}

func (a *API) testProxmox(w http.ResponseWriter, r *http.Request) {
	client, err := a.buildProxmoxClient(r.Context(), false)
	if err != nil {
		a.writeProxmoxSetupError(w, err)
		return
	}
	actor, _ := a.actor(r)
	result, err := client.Test(r.Context())
	if err != nil {
		_ = a.store.UpdateHypervisorTestResult(r.Context(), proxmoxProvider, false, err.Error())
		_ = a.store.RecordAudit(r.Context(), actor, "user", "integrations.proxmox_tested", "hypervisor_connection", proxmoxProvider,
			clientIP(r), map[string]any{"ok": false, "error": truncate(err.Error(), 300)})
		writeError(w, http.StatusBadGateway, "hypervisor_error", "Proxmox connection failed: "+truncate(err.Error(), 300))
		return
	}
	_ = a.store.UpdateHypervisorTestResult(r.Context(), proxmoxProvider, true, "")
	_ = a.store.RecordAudit(r.Context(), actor, "user", "integrations.proxmox_tested", "hypervisor_connection", proxmoxProvider,
		clientIP(r), map[string]any{"ok": true, "version": result.Version, "guests": result.Guests})
	integration, _ := a.store.GetHypervisorIntegration(r.Context(), proxmoxProvider)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "version": result.Version, "guests": result.Guests,
		"detail": result.Detail, "integration": integration,
	})
}

func (a *API) discoverProxmox(w http.ResponseWriter, r *http.Request) {
	client, err := a.buildProxmoxClient(r.Context(), false)
	if err != nil {
		a.writeProxmoxSetupError(w, err)
		return
	}
	guests, err := client.ListGuests(r.Context())
	if err != nil {
		_ = a.store.UpdateHypervisorTestResult(r.Context(), proxmoxProvider, false, err.Error())
		writeError(w, http.StatusBadGateway, "hypervisor_error", "Proxmox discovery failed: "+truncate(err.Error(), 300))
		return
	}
	candidates, err := a.store.HypervisorNodeCandidates(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not load endpoints for mapping")
		return
	}
	macToGuest := map[string]hypervisor.Guest{}
	for _, guest := range guests {
		for _, mac := range guest.MACs {
			normalised := hypervisor.NormaliseMAC(mac)
			if normalised == "" {
				continue
			}
			if _, exists := macToGuest[normalised]; !exists {
				macToGuest[normalised] = guest
			}
		}
	}
	links := []model.HypervisorLink{}
	seenGuest := map[string]struct{}{}
	for _, candidate := range candidates {
		mac := hypervisor.NormaliseMAC(candidate.MACAddress)
		guest, ok := macToGuest[mac]
		if mac == "" || !ok {
			continue
		}
		key := fmt.Sprintf("%s:%d", guest.GuestType, guest.VMID)
		if _, exists := seenGuest[key]; exists {
			continue
		}
		seenGuest[key] = struct{}{}
		links = append(links, model.HypervisorLink{
			NodeID: candidate.ID, Hostname: candidate.Hostname, Provider: proxmoxProvider,
			HostNode: guest.HostNode, GuestType: guest.GuestType, VMID: guest.VMID,
			GuestName: guest.Name, MatchedBy: "mac", MACAddress: mac,
		})
	}
	matched, err := a.store.ReplaceHypervisorLinks(r.Context(), proxmoxProvider, links)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not save Proxmox mappings")
		return
	}
	_ = a.store.UpdateHypervisorTestResult(r.Context(), proxmoxProvider, true, "")
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "integrations.proxmox_discovered", "hypervisor_connection", proxmoxProvider,
		clientIP(r), map[string]any{"guests": len(guests), "endpoints": len(candidates), "matched": matched})
	a.publish("nodes.changed", map[string]any{"action": "hypervisor_discovered", "provider": proxmoxProvider, "matched": matched})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "guests": len(guests), "endpoints": len(candidates), "matched": matched, "links": links,
	})
}

func (a *API) writeProxmoxSetupError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrHypervisorNotConfigured):
		writeError(w, http.StatusConflict, "hypervisor_not_configured", "configure and enable the Proxmox integration first, including the API token secret")
	case hypervisor.IsConfigError(err):
		writeError(w, http.StatusConflict, "hypervisor_config_error", err.Error())
	default:
		a.log.Error("build Proxmox client", "error", err)
		writeError(w, http.StatusInternalServerError, "hypervisor_error", "could not build the Proxmox client")
	}
}

// nodeHostReboot restarts a container endpoint by asking its host hypervisor
// (Proxmox v1) to reboot the mapped guest. Ring policy may require a change
// ticket and/or a second approver (four-eyes); otherwise the operator request
// executes immediately and the Proxmox task UPID is recorded in the audit trail.
func (a *API) nodeHostReboot(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	var req struct {
		Reason       string `json:"reason"`
		ChangeTicket string `json:"change_ticket"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if len(req.Reason) > 200 {
		writeError(w, http.StatusBadRequest, "invalid_fields", "reason must be 200 characters or fewer")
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
		summary := "Restart host guest for " + policy.Hostname
		if policy.RingName != "" {
			summary += " (" + policy.RingName + ")"
		}
		if a.gateSecondApproval(w, r, policy, "node.host_reboot", summary, ticket, req.Reason,
			map[string]any{"reason": req.Reason}, actor, ip) {
			return
		}
	}
	payload, status, code, message := a.performHostReboot(r.Context(), nodeID, req.Reason, actor, ip)
	if status != http.StatusAccepted {
		writeError(w, status, code, message)
		return
	}
	if ticket != "" {
		a.store.ApprovalAuditTicket(r.Context(), actor, nodeID, "node.host_reboot", ticket,
			map[string]any{"reason": req.Reason, "task_id": payload["task_id"]}, ip)
	}
	writeJSON(w, http.StatusAccepted, payload)
}

func (a *API) performHostReboot(ctx context.Context, nodeID, reason, actor, ip string) (map[string]any, int, string, string) {
	target, err := a.store.GetHostRebootTarget(ctx, nodeID)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return nil, http.StatusNotFound, "not_found", "node not found"
		case errors.Is(err, store.ErrRebootNotRequired):
			return nil, http.StatusConflict, "reboot_not_required", "this endpoint has not reported a pending reboot; refresh if a patch just finished"
		case errors.Is(err, store.ErrRebootPolicyNever):
			return nil, http.StatusConflict, "reboot_policy_blocked", "the ring's reboot policy is never; change it in Patch rings before requesting a restart"
		case errors.Is(err, store.ErrRebootUnsupported):
			return nil, http.StatusConflict, "unsupported_os", "only Linux container endpoints can be restarted via the hypervisor"
		case errors.Is(err, store.ErrHostRebootNotContainer):
			return nil, http.StatusConflict, "not_container", "this endpoint is not a container; use POST /api/v1/nodes/{id}/reboot for VMs and bare metal"
		case errors.Is(err, store.ErrHostRebootNotMapped):
			return nil, http.StatusConflict, "hypervisor_not_mapped", "this endpoint is not mapped to a Proxmox guest; configure the Proxmox integration and run Discover in Deploy & directory"
		default:
			a.log.Error("load host reboot target", "error", err, "node_id", nodeID)
			return nil, http.StatusInternalServerError, "database_error", "could not load the endpoint"
		}
	}
	client, err := a.buildProxmoxClient(ctx, true)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrHypervisorNotConfigured):
			return nil, http.StatusConflict, "hypervisor_not_configured", "configure and enable the Proxmox integration first, including the API token secret"
		case hypervisor.IsConfigError(err):
			return nil, http.StatusConflict, "hypervisor_config_error", err.Error()
		default:
			a.log.Error("build Proxmox client", "error", err)
			return nil, http.StatusInternalServerError, "hypervisor_error", "could not build the Proxmox client"
		}
	}
	if _, busy := a.hostRebootLocks.LoadOrStore(target.NodeID, true); busy {
		return nil, http.StatusConflict, "reboot_recent", "a host restart request for this endpoint is already in progress"
	}
	defer a.hostRebootLocks.Delete(target.NodeID)
	guest := hypervisor.Guest{
		HostNode: target.Link.HostNode, GuestType: target.Link.GuestType,
		VMID: target.Link.VMID, Name: target.Link.GuestName,
	}
	taskID, err := client.RebootGuest(ctx, guest)
	if err != nil {
		_ = a.store.RecordAudit(ctx, actor, "user", "node.host_reboot_requested", "node", target.NodeID,
			ip, map[string]any{
				"provider": proxmoxProvider, "hostname": target.Hostname, "host_node": guest.HostNode,
				"guest_type": guest.GuestType, "vmid": guest.VMID, "guest_name": guest.Name,
				"reason": reason, "success": false, "error": truncate(err.Error(), 300),
			})
		return nil, http.StatusBadGateway, "hypervisor_error", "Proxmox restart failed: " + truncate(err.Error(), 300)
	}
	if err := a.store.RecordAudit(ctx, actor, "user", "node.host_reboot_requested", "node", target.NodeID,
		ip, map[string]any{
			"provider": proxmoxProvider, "hostname": target.Hostname, "host_node": guest.HostNode,
			"guest_type": guest.GuestType, "vmid": guest.VMID, "guest_name": guest.Name,
			"matched_by": target.Link.MatchedBy, "task_id": taskID, "reason": reason, "success": true,
		}); err != nil {
		a.log.Error("record host reboot audit", "error", err, "node_id", target.NodeID)
	}
	a.publish("nodes.changed", map[string]any{"node_id": target.NodeID, "action": "host_reboot_requested", "task_id": taskID})
	return map[string]any{
		"accepted": true, "provider": proxmoxProvider, "host_node": guest.HostNode,
		"guest_type": guest.GuestType, "vmid": guest.VMID, "guest_name": guest.Name,
		"task_id": taskID,
		"message": fmt.Sprintf("Proxmox restart requested for %s %d on %s (task %s).",
			guest.GuestType, guest.VMID, guest.HostNode, taskID),
	}, http.StatusAccepted, "", ""
}
