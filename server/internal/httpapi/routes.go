package httpapi

import "net/http"

// routeAuth describes how a route authenticates its caller.
type routeAuth string

const (
	routePublic   routeAuth = "public"
	routeAgent    routeAuth = "agent"
	routeOperator routeAuth = "operator"
)

// routeSpec is one HTTP route. routeSpecs is the single source of truth for
// the API surface: Routes mounts every entry and /api/v1/openapi.json is
// generated from the same slice, so a route cannot be registered without
// appearing in the OpenAPI document.
type routeSpec struct {
	Method     string
	Path       string
	Auth       routeAuth
	Permission string // required operator permission; "" means authenticated only
	Handler    http.HandlerFunc
}

func (a *API) routeSpecs() []routeSpec {
	return []routeSpec{
		// Public liveness, readiness and API description.
		{Method: http.MethodGet, Path: "/healthz", Auth: routePublic, Handler: a.healthz},
		{Method: http.MethodGet, Path: "/api/v1/health", Auth: routePublic, Handler: a.health},
		{Method: http.MethodGet, Path: "/api/v1/openapi.json", Auth: routePublic, Handler: a.openapiHandler},

		// Agent-facing endpoints. Every call is authenticated with the node's
		// single-use enrollment secret or its persistent agent bearer token;
		// agents never open an inbound listener.
		{Method: http.MethodPost, Path: "/api/v1/agents/register", Auth: routeAgent, Handler: a.registerAgent},
		{Method: http.MethodPost, Path: "/api/v1/agents/heartbeat", Auth: routeAgent, Handler: a.heartbeat},
		{Method: http.MethodPost, Path: "/api/v1/agents/sync", Auth: routeAgent, Handler: a.agentSync},
		{Method: http.MethodPost, Path: "/api/v1/agents/inventory", Auth: routeAgent, Handler: a.submitInventory},
		{Method: http.MethodGet, Path: "/api/v1/agents/tasks", Auth: routeAgent, Handler: a.listAgentTasks},
		{Method: http.MethodPost, Path: "/api/v1/agents/tasks/{id}/result", Auth: routeAgent, Handler: a.completeAgentTask},
		{Method: http.MethodGet, Path: "/api/v1/agents/patches/{id}", Auth: routeAgent, Handler: a.downloadCachedPatch},
		{Method: http.MethodGet, Path: "/api/v1/agents/releases/manifest", Auth: routeAgent, Handler: a.agentReleaseManifest},
		{Method: http.MethodGet, Path: "/api/v1/agents/install.sh", Auth: routeAgent, Handler: a.installScript},
		{Method: http.MethodGet, Path: "/api/v1/agents/install.ps1", Auth: routeAgent, Handler: a.installScript},
		{Method: http.MethodGet, Path: "/api/v1/agents/{binary}", Auth: routeAgent, Handler: a.downloadAgentBinary},
		{Method: http.MethodPost, Path: "/api/v1/agents/{id}/certificate", Auth: routeAgent, Handler: a.rotateAgentCertificate},

		// Public authentication and certificate revocation surface. The CRL is
		// unsigned data about serials only and is safe for agents to poll.
		{Method: http.MethodGet, Path: "/api/v1/pki/crl.pem", Auth: routePublic, Handler: a.crl},
		{Method: http.MethodPost, Path: "/api/v1/auth/login", Auth: routePublic, Handler: a.login},
		{Method: http.MethodPost, Path: "/api/v1/auth/mfa/verify", Auth: routePublic, Handler: a.verifyMFA},
		// The dashboard served on this machine's loopback address asks for a
		// console token so it opens already connected. A request that arrives
		// through a LAN address or a public host name is refused.
		{Method: http.MethodGet, Path: "/api/v1/auth/local", Auth: routePublic, Handler: a.localConsoleToken},

		// Console/operator endpoints. Every route names the permission it
		// needs, so a patch operator cannot change access control and an
		// auditor cannot deploy.
		{Method: http.MethodGet, Path: "/api/v1/events", Auth: routeOperator, Handler: a.eventsStream},
		// Prometheus scrape endpoint. A read-only API token (or a super-admin
		// session) satisfies metrics:read, so scraping does not need the
		// break-glass admin token.
		{Method: http.MethodGet, Path: "/metrics", Auth: routeOperator, Permission: "metrics:read", Handler: a.metricsPage},

		{Method: http.MethodPost, Path: "/api/v1/auth/logout", Auth: routeOperator, Handler: a.logout},
		{Method: http.MethodGet, Path: "/api/v1/auth/me", Auth: routeOperator, Handler: a.me},
		{Method: http.MethodGet, Path: "/api/v1/auth/mfa", Auth: routeOperator, Handler: a.mfaStatus},
		{Method: http.MethodPost, Path: "/api/v1/auth/mfa/enroll", Auth: routeOperator, Handler: a.enrollMFA},
		{Method: http.MethodPost, Path: "/api/v1/auth/mfa/confirm", Auth: routeOperator, Handler: a.confirmMFA},
		{Method: http.MethodPost, Path: "/api/v1/auth/mfa/disable", Auth: routeOperator, Handler: a.disableMFA},
		{Method: http.MethodGet, Path: "/api/v1/auth/sessions", Auth: routeOperator, Handler: a.listMySessions},

		{Method: http.MethodGet, Path: "/api/v1/users", Auth: routeOperator, Permission: "users:read", Handler: a.listUsers},
		{Method: http.MethodPost, Path: "/api/v1/users", Auth: routeOperator, Permission: "users:write", Handler: a.createUser},
		{Method: http.MethodPatch, Path: "/api/v1/users/{id}", Auth: routeOperator, Permission: "users:write", Handler: a.updateUser},
		{Method: http.MethodGet, Path: "/api/v1/roles", Auth: routeOperator, Permission: "users:read", Handler: a.listRoles},

		// One-use enrollment tokens for agents.
		{Method: http.MethodPost, Path: "/api/v1/tokens", Auth: routeOperator, Permission: "tokens:write", Handler: a.createToken},
		{Method: http.MethodGet, Path: "/api/v1/tokens", Auth: routeOperator, Permission: "tokens:read", Handler: a.listTokens},
		{Method: http.MethodDelete, Path: "/api/v1/tokens/{id}", Auth: routeOperator, Permission: "tokens:write", Handler: a.revokeToken},

		// Scoped API tokens for automation (T0.4). Only super_admin has the
		// api_tokens:* permissions, so a token cannot mint or revoke tokens.
		{Method: http.MethodPost, Path: "/api/v1/api-tokens", Auth: routeOperator, Permission: "api_tokens:write", Handler: a.createAPIToken},
		{Method: http.MethodGet, Path: "/api/v1/api-tokens", Auth: routeOperator, Permission: "api_tokens:read", Handler: a.listAPITokens},
		{Method: http.MethodDelete, Path: "/api/v1/api-tokens/{id}", Auth: routeOperator, Permission: "api_tokens:write", Handler: a.revokeAPIToken},

		{Method: http.MethodGet, Path: "/api/v1/nodes", Auth: routeOperator, Permission: "nodes:read", Handler: a.listNodes},
		{Method: http.MethodPost, Path: "/api/v1/nodes/ring", Auth: routeOperator, Permission: "patches:write", Handler: a.moveNodesToRing},
		{Method: http.MethodGet, Path: "/api/v1/nodes/{id}", Auth: routeOperator, Permission: "nodes:read", Handler: a.getNode},
		{Method: http.MethodGet, Path: "/api/v1/nodes/{id}/apps", Auth: routeOperator, Permission: "nodes:read", Handler: a.nodeApps},
		{Method: http.MethodGet, Path: "/api/v1/nodes/{id}/patches", Auth: routeOperator, Permission: "patches:read", Handler: a.nodePatches},
		{Method: http.MethodPost, Path: "/api/v1/nodes/{id}/pipeline-test", Auth: routeOperator, Permission: "patches:write", Handler: a.pipelineTest},
		{Method: http.MethodPost, Path: "/api/v1/nodes/{id}/agent-update", Auth: routeOperator, Permission: "patches:write", Handler: a.nodeAgentUpdate},
		{Method: http.MethodPost, Path: "/api/v1/nodes/{id}/reboot", Auth: routeOperator, Permission: "patches:write", Handler: a.nodeReboot},
		{Method: http.MethodPost, Path: "/api/v1/nodes/{id}/reboot/defer", Auth: routeOperator, Permission: "patches:write", Handler: a.nodeRebootDefer},
		{Method: http.MethodPost, Path: "/api/v1/nodes/{id}/host-reboot", Auth: routeOperator, Permission: "patches:write", Handler: a.nodeHostReboot},
		{Method: http.MethodGet, Path: "/api/v1/nodes/{id}/vulnerabilities", Auth: routeOperator, Permission: "vulnerabilities:read", Handler: a.nodeVulnerabilities},
		{Method: http.MethodPost, Path: "/api/v1/nodes/{id}/certificate", Auth: routeOperator, Permission: "certificates:write", Handler: a.rotateCertificate},
		{Method: http.MethodPost, Path: "/api/v1/nodes/{id}/certificates/revoke", Auth: routeOperator, Permission: "certificates:write", Handler: a.revokeNodeCertificates},

		{Method: http.MethodGet, Path: "/api/v1/certificates", Auth: routeOperator, Permission: "certificates:read", Handler: a.listCertificates},
		{Method: http.MethodPost, Path: "/api/v1/certificates/{serial}/revoke", Auth: routeOperator, Permission: "certificates:write", Handler: a.revokeCertificate},
		{Method: http.MethodGet, Path: "/api/v1/pki/status", Auth: routeOperator, Permission: "certificates:read", Handler: a.pkiStatus},

		{Method: http.MethodGet, Path: "/api/v1/patches", Auth: routeOperator, Permission: "patches:read", Handler: a.listPatches},
		{Method: http.MethodPost, Path: "/api/v1/patches/{id}/actions", Auth: routeOperator, Permission: "patches:write", Handler: a.patchAction},
		// Four-eyes approvals for gated patch pushes, reboots and host restarts.
		{Method: http.MethodGet, Path: "/api/v1/approvals", Auth: routeOperator, Permission: "patches:read", Handler: a.listApprovals},
		{Method: http.MethodPost, Path: "/api/v1/approvals/{id}/approve", Auth: routeOperator, Permission: "patches:write", Handler: a.approveApproval},
		{Method: http.MethodPost, Path: "/api/v1/approvals/{id}/reject", Auth: routeOperator, Permission: "patches:write", Handler: a.rejectApproval},
		{Method: http.MethodGet, Path: "/api/v1/patch-cache", Auth: routeOperator, Permission: "cache:read", Handler: a.listPatchCache},
		{Method: http.MethodPost, Path: "/api/v1/patch-cache", Auth: routeOperator, Permission: "cache:write", Handler: a.uploadPatchCache},
		{Method: http.MethodGet, Path: "/api/v1/patch-cache/{id}/download", Auth: routeOperator, Permission: "cache:read", Handler: a.adminDownloadPatchCache},
		{Method: http.MethodGet, Path: "/api/v1/vulnerabilities", Auth: routeOperator, Permission: "vulnerabilities:read", Handler: a.listVulnerabilities},
		{Method: http.MethodGet, Path: "/api/v1/rings", Auth: routeOperator, Permission: "rings:read", Handler: a.listRings},
		{Method: http.MethodGet, Path: "/api/v1/rings/activity", Auth: routeOperator, Permission: "rings:read", Handler: a.listRingActivity},
		{Method: http.MethodPost, Path: "/api/v1/rings", Auth: routeOperator, Permission: "rings:write", Handler: a.createRing},
		{Method: http.MethodPatch, Path: "/api/v1/rings/{id}", Auth: routeOperator, Permission: "rings:write", Handler: a.updateRing},
		{Method: http.MethodPost, Path: "/api/v1/rings/{id}/actions", Auth: routeOperator, Permission: "rings:write", Handler: a.ringAction},
		{Method: http.MethodGet, Path: "/api/v1/rings/{id}/probes", Auth: routeOperator, Permission: "rings:read", Handler: a.listRingProbes},
		{Method: http.MethodPost, Path: "/api/v1/rings/{id}/probes", Auth: routeOperator, Permission: "rings:write", Handler: a.createRingProbe},
		{Method: http.MethodDelete, Path: "/api/v1/rings/{id}/probes/{probeId}", Auth: routeOperator, Permission: "rings:write", Handler: a.deleteRingProbe},
		{Method: http.MethodGet, Path: "/api/v1/feeds", Auth: routeOperator, Permission: "feeds:read", Handler: a.listFeeds},
		{Method: http.MethodPost, Path: "/api/v1/feeds/sync", Auth: routeOperator, Permission: "feeds:write", Handler: a.syncFeeds},

		{Method: http.MethodGet, Path: "/api/v1/integrations/directory", Auth: routeOperator, Permission: "directory:read", Handler: a.getDirectory},
		{Method: http.MethodPut, Path: "/api/v1/integrations/directory", Auth: routeOperator, Permission: "directory:write", Handler: a.putDirectory},
		{Method: http.MethodPost, Path: "/api/v1/integrations/directory/test", Auth: routeOperator, Permission: "directory:read", Handler: a.testDirectory},
		{Method: http.MethodPost, Path: "/api/v1/integrations/directory/discover", Auth: routeOperator, Permission: "directory:read", Handler: a.discoverDirectory},
		{Method: http.MethodPost, Path: "/api/v1/integrations/directory/sync", Auth: routeOperator, Permission: "directory:write", Handler: a.syncDirectory},

		{Method: http.MethodGet, Path: "/api/v1/integrations/proxmox", Auth: routeOperator, Permission: "integrations:read", Handler: a.getProxmox},
		{Method: http.MethodPut, Path: "/api/v1/integrations/proxmox", Auth: routeOperator, Permission: "integrations:write", Handler: a.putProxmox},
		{Method: http.MethodPost, Path: "/api/v1/integrations/proxmox/test", Auth: routeOperator, Permission: "integrations:read", Handler: a.testProxmox},
		{Method: http.MethodPost, Path: "/api/v1/integrations/proxmox/discover", Auth: routeOperator, Permission: "integrations:write", Handler: a.discoverProxmox},

		{Method: http.MethodGet, Path: "/api/v1/deployments", Auth: routeOperator, Permission: "deployment:read", Handler: a.listDeployments},
		{Method: http.MethodPost, Path: "/api/v1/deployments", Auth: routeOperator, Permission: "deployment:write", Handler: a.createDeployment},
		{Method: http.MethodGet, Path: "/api/v1/deployments/{id}", Auth: routeOperator, Permission: "deployment:read", Handler: a.getDeployment},
		{Method: http.MethodGet, Path: "/api/v1/deployments/{id}/artifact", Auth: routeOperator, Permission: "deployment:read", Handler: a.downloadDeploymentArtifact},
		{Method: http.MethodPost, Path: "/api/v1/deployments/{id}/status", Auth: routeOperator, Permission: "deployment:write", Handler: a.updateDeploymentStatus},

		{Method: http.MethodPost, Path: "/api/v1/integrations/ollama", Auth: routeOperator, Permission: "patches:read", Handler: a.testOllama},
		{Method: http.MethodGet, Path: "/api/v1/integrations/ai", Auth: routeOperator, Permission: "ai:read", Handler: a.getAISettings},
		{Method: http.MethodPut, Path: "/api/v1/integrations/ai", Auth: routeOperator, Permission: "ai:write", Handler: a.putAISettings},
		{Method: http.MethodPost, Path: "/api/v1/integrations/ai/test", Auth: routeOperator, Permission: "ai:read", Handler: a.testAISettings},
		{Method: http.MethodGet, Path: "/api/v1/integrations/ai/models", Auth: routeOperator, Permission: "ai:read", Handler: a.listAIModels},
		{Method: http.MethodPost, Path: "/api/v1/integrations/ai/models", Auth: routeOperator, Permission: "ai:read", Handler: a.listAIModels},
		{Method: http.MethodPost, Path: "/api/v1/ai/chat", Auth: routeOperator, Permission: "ai:read", Handler: a.aiChat},

		{Method: http.MethodGet, Path: "/api/v1/dashboard/totals", Auth: routeOperator, Permission: "nodes:read", Handler: a.dashboardTotals},
		{Method: http.MethodGet, Path: "/api/v1/dashboard/trend", Auth: routeOperator, Permission: "nodes:read", Handler: a.dashboardTrend},
		{Method: http.MethodGet, Path: "/api/v1/audit-logs", Auth: routeOperator, Permission: "audit:read", Handler: a.listAuditLogs},

		// Air-gap transfer and operator downloads. Exporting and importing touch
		// the patch cache, so they need cache:write; the read-only audit and
		// compliance exports need reports:read.
		{Method: http.MethodGet, Path: "/api/v1/airgap/bundles", Auth: routeOperator, Permission: "cache:read", Handler: a.listAirgapBundles},
		{Method: http.MethodPost, Path: "/api/v1/airgap/bundles", Auth: routeOperator, Permission: "cache:write", Handler: a.exportAirgapBundle},
		{Method: http.MethodPost, Path: "/api/v1/airgap/bundles/import", Auth: routeOperator, Permission: "cache:write", Handler: a.importAirgapBundle},
		{Method: http.MethodGet, Path: "/api/v1/airgap/bundles/{id}/download", Auth: routeOperator, Permission: "cache:read", Handler: a.downloadAirgapBundle},
		{Method: http.MethodGet, Path: "/api/v1/reports/export", Auth: routeOperator, Permission: "reports:read", Handler: a.exportReport},
		{Method: http.MethodPost, Path: "/api/v1/nodes/{id}/evidence-packs", Auth: routeOperator, Permission: "reports:write", Handler: a.generateEvidencePack},
		{Method: http.MethodGet, Path: "/api/v1/evidence-packs", Auth: routeOperator, Permission: "reports:read", Handler: a.listEvidencePacks},
		{Method: http.MethodGet, Path: "/api/v1/evidence-packs/signing-key", Auth: routeOperator, Permission: "reports:read", Handler: a.evidenceSigningKey},
		{Method: http.MethodGet, Path: "/api/v1/evidence-packs/{id}", Auth: routeOperator, Permission: "reports:read", Handler: a.getEvidencePackMeta},
		{Method: http.MethodGet, Path: "/api/v1/evidence-packs/{id}/download", Auth: routeOperator, Permission: "reports:read", Handler: a.downloadEvidencePack},
		{Method: http.MethodGet, Path: "/api/v1/evidence-packs/{id}/report", Auth: routeOperator, Permission: "reports:read", Handler: a.evidencePackReport},
		{Method: http.MethodGet, Path: "/api/v1/reports/gpo", Auth: routeOperator, Permission: "reports:read", Handler: a.exportGPO},

		{Method: http.MethodGet, Path: "/api/v1/app-catalogue", Auth: routeOperator, Permission: "apps:read", Handler: a.listAppCatalogue},
		{Method: http.MethodGet, Path: "/api/v1/app-catalogue/manifest", Auth: routeOperator, Permission: "apps:read", Handler: a.catalogueManifest},
		{Method: http.MethodGet, Path: "/api/v1/app-catalogue/signing-key", Auth: routeOperator, Permission: "apps:read", Handler: a.catalogueSigningKey},
		{Method: http.MethodPost, Path: "/api/v1/app-catalogue/apps", Auth: routeOperator, Permission: "apps:write", Handler: a.createCatalogueApp},
		{Method: http.MethodPost, Path: "/api/v1/app-catalogue/releases", Auth: routeOperator, Permission: "apps:write", Handler: a.createAppRelease},
		{Method: http.MethodPost, Path: "/api/v1/app-catalogue/sync", Auth: routeOperator, Permission: "apps:write", Handler: a.syncAppCatalogue},

		{Method: http.MethodGet, Path: "/api/v1/notifications", Auth: routeOperator, Permission: "*", Handler: a.listNotificationChannels},
		{Method: http.MethodPost, Path: "/api/v1/notifications/channels", Auth: routeOperator, Permission: "*", Handler: a.createNotificationChannel},
		{Method: http.MethodPatch, Path: "/api/v1/notifications/channels/{id}", Auth: routeOperator, Permission: "*", Handler: a.updateNotificationChannel},
		{Method: http.MethodDelete, Path: "/api/v1/notifications/channels/{id}", Auth: routeOperator, Permission: "*", Handler: a.deleteNotificationChannel},
		{Method: http.MethodPost, Path: "/api/v1/notifications/channels/{id}/test", Auth: routeOperator, Permission: "*", Handler: a.testNotificationChannel},
		{Method: http.MethodGet, Path: "/api/v1/notifications/deliveries", Auth: routeOperator, Permission: "*", Handler: a.listNotificationDeliveries},

		{Method: http.MethodGet, Path: "/api/v1/keygen", Auth: routeOperator, Permission: "*", Handler: a.generateKey},
	}
}
