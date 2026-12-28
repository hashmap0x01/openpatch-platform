package httpapi

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/openpatch/server/internal/version"
)

// ---------------------------------------------------------------------------
// OpenAPI 3 document generated from the router (roadmap T0.4)
// ---------------------------------------------------------------------------

var pathParameterPattern = regexp.MustCompile(`\{([^}]+)\}`)

// routeDoc is the OpenAPI metadata attached to a route spec. Summaries and
// examples live in openAPIRouteDocs; everything else (path parameters,
// security, error responses, operations ids) is derived from routeSpecs.
type routeDoc struct {
	Summary     string
	Description string
	Parameters  []map[string]any
	RequestBody map[string]any
	Responses   map[string]any
}

func (a *API) openapiHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(a.openapiDocument())
}

func (a *API) openapiDocument() []byte {
	a.openapiOnce.Do(func() {
		doc := buildOpenAPIDocument(a.routeSpecs())
		data, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			slog.Error("marshal OpenAPI document", "error", err)
			data = []byte(`{"openapi":"3.0.3","info":{"title":"OpenPatch API","version":"unknown"},"paths":{}}`)
		}
		a.openapiJSON = append(data, '\n')
	})
	return a.openapiJSON
}

func buildOpenAPIDocument(routes []routeSpec) map[string]any {
	docs := openAPIRouteDocs()
	paths := map[string]any{}
	tagSet := map[string]bool{}
	for _, rt := range routes {
		key := rt.Method + " " + rt.Path
		doc := docs[key]
		op := buildOperation(rt, doc)
		item, ok := paths[rt.Path].(map[string]any)
		if !ok {
			item = map[string]any{}
			paths[rt.Path] = item
		}
		item[strings.ToLower(rt.Method)] = op
		tag := tagForPath(rt.Path)
		tagSet[tag] = true
	}
	tags := make([]map[string]any, 0, len(tagSet))
	for _, name := range openAPITagOrder {
		if tagSet[name] {
			tags = append(tags, map[string]any{"name": name})
		}
	}
	return map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title":       "OpenPatch API",
			"version":     version.Version,
			"description": "Self-hosted patch management, local patch cache and live vulnerability assessment. Operator endpoints accept a browser session (op_sess_...), a scoped API token (op_api_...) or the break-glass OPENPATCH_ADMIN_TOKEN. Agent endpoints authenticate with the per-endpoint agent secret. This document is generated from the server route table at runtime.",
			"license":     map[string]any{"name": "MIT"},
		},
		"servers":  []map[string]any{{"url": "/", "description": "Same origin as the OpenPatch dashboard and API"}},
		"tags":     tags,
		"security": []any{},
		"paths":    paths,
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{
					"type":        "http",
					"scheme":      "bearer",
					"description": "Operator credential: a browser session token (op_sess_...), a scoped API token (op_api_...) with read-only or patch-operator permissions, or the break-glass OPENPATCH_ADMIN_TOKEN.",
				},
				"agentToken": map[string]any{
					"type":        "apiKey",
					"in":          "header",
					"name":        "X-Agent-Token",
					"description": "Per-endpoint agent secret returned once by /api/v1/agents/register and stored on the endpoint. Authorization: Bearer <agent-secret> is also accepted.",
				},
			},
			"schemas": openAPISchemas(),
		},
	}
}

func buildOperation(rt routeSpec, doc routeDoc) map[string]any {
	summary := doc.Summary
	if summary == "" {
		summary = rt.Method + " " + rt.Path
	}
	op := map[string]any{
		"operationId":      operationID(rt.Method, rt.Path),
		"summary":          summary,
		"tags":             []string{tagForPath(rt.Path)},
		"x-openpatch-auth": string(rt.Auth),
		"responses":        buildResponses(rt, doc),
	}
	if doc.Description != "" {
		op["description"] = doc.Description
	}
	if rt.Auth == routeOperator && rt.Permission != "" {
		op["x-openpatch-permission"] = rt.Permission
	}
	switch rt.Auth {
	case routePublic:
		op["security"] = []any{}
	case routeAgent:
		op["security"] = []map[string][]string{{"agentToken": {}}}
	default:
		op["security"] = []map[string][]string{{"bearerAuth": {}}}
	}
	params := []map[string]any{}
	for _, match := range pathParameterPattern.FindAllStringSubmatch(rt.Path, -1) {
		params = append(params, map[string]any{
			"name": match[1], "in": "path", "required": true,
			"schema": map[string]any{"type": "string"},
		})
	}
	params = append(params, doc.Parameters...)
	if len(params) > 0 {
		op["parameters"] = params
	}
	if len(doc.RequestBody) > 0 {
		op["requestBody"] = doc.RequestBody
	}
	return op
}

func buildResponses(rt routeSpec, doc routeDoc) map[string]any {
	responses := map[string]any{}
	if len(doc.Responses) > 0 {
		for status, response := range doc.Responses {
			responses[status] = response
		}
	} else {
		responses["200"] = jsonResponse("Success", map[string]any{"type": "object"}, nil)
	}
	switch rt.Auth {
	case routeOperator:
		responses["401"] = errorResponse("Missing, expired or revoked credential")
		responses["403"] = errorResponse("The credential lacks the permission named in x-openpatch-permission")
	case routeAgent:
		responses["401"] = errorResponse("The agent secret or enrollment token is invalid")
		responses["429"] = errorResponse("The per-agent rate limit was exceeded")
	}
	responses["default"] = errorResponse("Error response with a machine-readable code and message")
	return responses
}

func operationID(method, path string) string {
	parts := []string{strings.ToLower(method)}
	for _, segment := range strings.Split(strings.Trim(path, "/"), "/") {
		if segment == "" || segment == "api" || segment == "v1" {
			continue
		}
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			parts = append(parts, "By"+titleWord(strings.Trim(segment, "{}")))
			continue
		}
		words := strings.FieldsFunc(segment, func(r rune) bool {
			return r == '-' || r == '_' || r == '.'
		})
		for _, word := range words {
			parts = append(parts, titleWord(word))
		}
	}
	return strings.Join(parts, "")
}

func titleWord(value string) string {
	if value == "" {
		return ""
	}
	return strings.ToUpper(value[:1]) + value[1:]
}

var openAPITagOrder = []string{
	"Health", "Monitoring", "API docs", "Authentication", "Users & roles",
	"API tokens", "Enrollment tokens", "Endpoints", "Patches", "Patch rings",
	"Patch cache", "Vulnerabilities", "Feeds", "Directory", "Deployments",
	"AI copilot", "Air-gap", "Reports", "Alerts", "Certificates", "Audit",
	"Events", "Security", "Agents",
}

func tagForPath(path string) string {
	switch {
	case path == "/healthz" || path == "/api/v1/health":
		return "Health"
	case path == "/metrics":
		return "Monitoring"
	case path == "/api/v1/openapi.json":
		return "API docs"
	case strings.HasPrefix(path, "/api/v1/agents"):
		return "Agents"
	case strings.HasPrefix(path, "/api/v1/auth"):
		return "Authentication"
	case strings.HasPrefix(path, "/api/v1/pki") || strings.HasPrefix(path, "/api/v1/certificates"):
		return "Certificates"
	case strings.HasPrefix(path, "/api/v1/users") || path == "/api/v1/roles":
		return "Users & roles"
	case strings.HasPrefix(path, "/api/v1/api-tokens"):
		return "API tokens"
	case strings.HasPrefix(path, "/api/v1/tokens"):
		return "Enrollment tokens"
	case strings.HasPrefix(path, "/api/v1/nodes"):
		return "Endpoints"
	case strings.HasPrefix(path, "/api/v1/patches"):
		return "Patches"
	case strings.HasPrefix(path, "/api/v1/patch-cache"):
		return "Patch cache"
	case strings.HasPrefix(path, "/api/v1/vulnerabilities"):
		return "Vulnerabilities"
	case strings.HasPrefix(path, "/api/v1/rings"):
		return "Patch rings"
	case strings.HasPrefix(path, "/api/v1/feeds"):
		return "Feeds"
	case strings.HasPrefix(path, "/api/v1/integrations/directory"):
		return "Directory"
	case strings.HasPrefix(path, "/api/v1/integrations/ai"),
		strings.HasPrefix(path, "/api/v1/integrations/ollama"),
		strings.HasPrefix(path, "/api/v1/ai"):
		return "AI copilot"
	case strings.HasPrefix(path, "/api/v1/deployments"):
		return "Deployments"
	case strings.HasPrefix(path, "/api/v1/dashboard"):
		return "Dashboard"
	case strings.HasPrefix(path, "/api/v1/audit-logs"):
		return "Audit"
	case strings.HasPrefix(path, "/api/v1/airgap"):
		return "Air-gap"
	case strings.HasPrefix(path, "/api/v1/reports"):
		return "Reports"
	case strings.HasPrefix(path, "/api/v1/app-catalogue"):
		return "App catalogue"
	case strings.HasPrefix(path, "/api/v1/notifications"):
		return "Alerts"
	case strings.HasPrefix(path, "/api/v1/events"):
		return "Events"
	case strings.HasPrefix(path, "/api/v1/keygen"):
		return "Security"
	default:
		return "Other"
	}
}

// ---------------------------------------------------------------------------
// Schema helpers
// ---------------------------------------------------------------------------

func oasRef(name string) map[string]any {
	return map[string]any{"$ref": "#/components/schemas/" + name}
}

func oasString() map[string]any { return map[string]any{"type": "string"} }

func oasInt() map[string]any { return map[string]any{"type": "integer"} }

func oasBool() map[string]any { return map[string]any{"type": "boolean"} }

func oasTime() map[string]any {
	return map[string]any{"type": "string", "format": "date-time"}
}

func oasNullableTime() map[string]any {
	return map[string]any{"type": "string", "format": "date-time", "nullable": true}
}

func oasArray(items any) map[string]any {
	return map[string]any{"type": "array", "items": items}
}

func oasObject(properties map[string]any, required ...string) map[string]any {
	schema := map[string]any{"type": "object", "properties": properties}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func oasEnum(values ...string) map[string]any {
	return map[string]any{"type": "string", "enum": values}
}

func jsonResponse(description string, schema any, examples map[string]any) map[string]any {
	response := map[string]any{"description": description}
	if schema != nil {
		media := map[string]any{"schema": schema}
		if len(examples) > 0 {
			named := map[string]any{}
			for name, value := range examples {
				named[name] = map[string]any{"value": value}
			}
			media["examples"] = named
		}
		response["content"] = map[string]any{"application/json": media}
	}
	return response
}

func jsonRequestBody(schema any, examples map[string]any, required bool) map[string]any {
	body := map[string]any{
		"content": map[string]any{
			"application/json": map[string]any{"schema": schema},
		},
	}
	if len(examples) > 0 {
		named := map[string]any{}
		for name, value := range examples {
			named[name] = map[string]any{"value": value}
		}
		body["content"].(map[string]any)["application/json"].(map[string]any)["examples"] = named
	}
	if required {
		body["required"] = true
	}
	return body
}

func queryParameter(name, description string, schema any) map[string]any {
	param := map[string]any{"name": name, "in": "query", "required": false, "schema": schema}
	if description != "" {
		param["description"] = description
	}
	return param
}

func errorResponse(description string) map[string]any {
	return map[string]any{
		"description": description,
		"content": map[string]any{
			"application/json": map[string]any{
				"schema": oasRef("Error"),
				"examples": map[string]any{
					"error": map[string]any{"value": map[string]any{
						"error": map[string]any{"code": "forbidden", "message": "role read-only cannot perform patches:write"},
					}},
				},
			},
		},
	}
}

func openAPISchemas() map[string]any {
	errorSchema := oasObject(map[string]any{
		"error": oasObject(map[string]any{
			"code":    oasString(),
			"message": oasString(),
		}, "code", "message"),
	}, "error")

	enrollmentToken := oasObject(map[string]any{
		"id":           oasString(),
		"token_prefix": oasString(),
		"note":         oasString(),
		"max_uses":     oasInt(),
		"uses":         oasInt(),
		"revoked":      oasBool(),
		"expires_at":   oasTime(),
		"used_at":      oasNullableTime(),
		"created_at":   oasTime(),
		"state":        oasEnum("active", "used", "expired", "revoked"),
	}, "id", "token_prefix", "state")

	apiToken := oasObject(map[string]any{
		"id":           oasString(),
		"name":         oasString(),
		"token_prefix": oasString(),
		"scope":        oasEnum("read-only", "patch-operator"),
		"created_by":   oasString(),
		"expires_at":   oasNullableTime(),
		"revoked_at":   oasNullableTime(),
		"revoked_by":   oasString(),
		"last_used_at": oasNullableTime(),
		"last_used_ip": oasString(),
		"created_at":   oasTime(),
		"state":        oasEnum("active", "expired", "revoked"),
	}, "id", "name", "token_prefix", "scope", "state")

	agentTask := oasObject(map[string]any{
		"id":              oasString(),
		"patch_id":        oasString(),
		"kind":            oasEnum("DOWNLOAD_PATCH", "INSTALL_PATCH", "ROLLBACK_PATCH", "UPDATE_AGENT", "REBOOT"),
		"status":          oasString(),
		"package_name":    oasString(),
		"current_version": oasString(),
		"target_version":  oasString(),
		"advisory_id":     oasString(),
		"sha256":          oasString(),
		"file_size_bytes": oasInt(),
		"cache_id":        oasString(),
		"download_url":    oasString(),
		"file_name":       oasString(),
		"payload":         map[string]any{"type": "object"},
		"created_at":      oasTime(),
		"claimed_at":      oasNullableTime(),
	}, "id", "kind", "status")

	return map[string]any{
		"Error": errorSchema,
		"Health": oasObject(map[string]any{
			"status":         oasString(),
			"version":        oasString(),
			"database":       oasString(),
			"redis":          oasString(),
			"cache":          oasString(),
			"mtls_enabled":   oasBool(),
			"uptime_seconds": oasInt(),
			"cache_bytes":    oasInt(),
			"time":           oasTime(),
		}, "status"),
		"LoginRequest": oasObject(map[string]any{
			"email":    oasString(),
			"password": oasString(),
		}, "email", "password"),
		"User": oasObject(map[string]any{
			"id":            oasString(),
			"email":         oasString(),
			"display_name":  oasString(),
			"role":          oasString(),
			"source":        oasEnum("local", "ldap"),
			"disabled":      oasBool(),
			"password_set":  oasBool(),
			"last_login_at": oasNullableTime(),
			"created_at":    oasTime(),
		}, "id", "email", "role"),
		"Role": oasObject(map[string]any{
			"name":        oasString(),
			"description": oasString(),
			"permissions": oasArray(oasString()),
			"user_count":  oasInt(),
		}, "name"),
		"LoginResult": oasObject(map[string]any{
			"token":                oasString(),
			"expires_at":           oasTime(),
			"user":                 oasRef("User"),
			"role":                 oasString(),
			"via":                  oasString(),
			"mfa_required":         oasBool(),
			"challenge":            oasString(),
			"challenge_expires_at": oasTime(),
		}),
		"MeResponse": oasObject(map[string]any{
			"role":        oasString(),
			"via":         oasString(),
			"email":       oasString(),
			"permissions": oasArray(oasString()),
			"session_id":  oasString(),
			"token": oasObject(map[string]any{
				"id":     oasString(),
				"prefix": oasString(),
			}),
		}, "role", "via"),
		"SessionInfo": oasObject(map[string]any{
			"id":           oasString(),
			"ip_address":   oasString(),
			"created_at":   oasTime(),
			"last_seen_at": oasTime(),
			"expires_at":   oasTime(),
			"current":      oasBool(),
		}, "id"),
		"CreateUserRequest": oasObject(map[string]any{
			"email":        oasString(),
			"display_name": oasString(),
			"password":     oasString(),
			"role":         oasEnum("super_admin", "patch_operator", "security_auditor"),
		}, "email", "password", "role"),
		"EnrollmentToken": enrollmentToken,
		"EnrollmentTokenIssued": map[string]any{
			"allOf": []any{
				oasRef("EnrollmentToken"),
				oasObject(map[string]any{"token": oasString()}, "token"),
			},
		},
		"CreateEnrollmentTokenRequest": oasObject(map[string]any{
			"note":             oasString(),
			"expires_in_hours": oasInt(),
			"max_uses":         oasInt(),
		}),
		"APIToken": apiToken,
		"APITokenIssued": map[string]any{
			"allOf": []any{
				oasRef("APIToken"),
				oasObject(map[string]any{"token": oasString()}, "token"),
			},
		},
		"CreateAPITokenRequest": oasObject(map[string]any{
			"name": oasString(),
			"scope": map[string]any{
				"type": "string", "enum": []string{"read-only", "patch-operator"},
				"description": "read-only can inspect the fleet, findings, audit trail and /metrics; patch-operator can also approve, cache, push and roll back patches, manage rings and enrollment tokens.",
			},
			"expires_in_days": map[string]any{
				"type": "integer", "minimum": 0, "maximum": 730,
				"description": "1-730 days, or 0/omitted for a token that does not expire until revoked.",
			},
		}, "name", "scope"),
		"APITokenList": oasObject(map[string]any{
			"api_tokens": oasArray(oasRef("APIToken")),
			"total":      oasInt(),
			"scopes":     oasArray(oasString()),
		}, "api_tokens"),
		"Node": oasObject(map[string]any{
			"id":                             oasString(),
			"hostname":                       oasString(),
			"os_type":                        oasString(),
			"os_version":                     oasString(),
			"os_build":                       oasString(),
			"arch":                           oasString(),
			"agent_version":                  oasString(),
			"agent_privilege":                oasString(),
			"enrolled":                       oasBool(),
			"network_mode":                   oasString(),
			"ring_id":                        oasString(),
			"status":                         oasString(),
			"pending_reboot":                 oasBool(),
			"virtualization":                 oasString(),
			"snapshot_providers":             oasArray(oasString()),
			"kernel_before":                  oasString(),
			"rebooted_at":                    oasNullableTime(),
			"boot_id":                        oasString(),
			"hypervisor":                     map[string]any{"type": "object", "nullable": true},
			"last_seen":                      oasNullableTime(),
			"last_seen_seconds_ago":          map[string]any{"type": "integer", "nullable": true},
			"installed_apps_count":           oasInt(),
			"pending_patches_count":          oasInt(),
			"open_vulnerabilities_count":     oasInt(),
			"critical_vulnerabilities_count": oasInt(),
		}, "id", "hostname", "os_type", "status"),
		"NodeList": oasObject(map[string]any{
			"nodes": oasArray(oasRef("Node")),
			"total": oasInt(),
		}, "nodes", "total"),
		"HypervisorLink": oasObject(map[string]any{
			"node_id":      oasString(),
			"hostname":     oasString(),
			"provider":     oasString(),
			"host_node":    oasString(),
			"guest_type":   oasEnum("lxc", "qemu"),
			"vmid":         oasInt(),
			"guest_name":   oasString(),
			"matched_by":   oasString(),
			"mac_address":  oasString(),
			"last_seen_at": oasTime(),
		}, "provider", "host_node", "guest_type", "vmid"),
		"ProxmoxUpdate": oasObject(map[string]any{
			"base_url":     oasString(),
			"token_id":     oasString(),
			"token_secret": map[string]any{"type": "string", "description": "Write-only Proxmox API token secret; blank preserves the stored sealed secret."},
			"tls_ca_pem":   oasString(),
			"tls_insecure": oasBool(),
			"enabled":      oasBool(),
		}, "base_url", "token_id"),
		"HypervisorIntegration": oasObject(map[string]any{
			"id":              oasString(),
			"provider":        oasString(),
			"base_url":        oasString(),
			"token_id":        oasString(),
			"secret_set":      oasBool(),
			"tls_ca_pem":      oasString(),
			"tls_insecure":    oasBool(),
			"enabled":         oasBool(),
			"last_tested_at":  oasNullableTime(),
			"last_test_ok":    map[string]any{"type": "boolean", "nullable": true},
			"last_test_error": oasString(),
			"updated_at":      oasTime(),
		}, "id", "provider"),
		"EvidencePackRequest": oasObject(map[string]any{
			"retention_days": map[string]any{"type": "integer", "minimum": 1, "maximum": 3650, "description": "Retention in days; 0/omitted uses OPENPATCH_EVIDENCE_RETENTION_DAYS (default 365)."},
			"note":           map[string]any{"type": "string", "maxLength": 300},
			"framework":      oasString(),
		}, ""),
		"EvidencePackRecord": oasObject(map[string]any{
			"id": oasString(), "node_id": oasString(), "node_hostname": oasString(),
			"scope": oasString(), "framework": oasString(), "generated_by": oasString(),
			"note": oasString(), "signer_key_id": oasString(), "sha256": oasString(),
			"generated_at": oasTime(), "expires_at": oasTime(),
		}, "id", "node_id", "sha256"),
		"HostRebootRequest": oasObject(map[string]any{
			"reason": map[string]any{"type": "string", "maxLength": 200, "description": "Optional operator note recorded in the audit trail."},
		}),
		"HostRebootOutcome": oasObject(map[string]any{
			"accepted":   oasBool(),
			"provider":   oasString(),
			"host_node":  oasString(),
			"guest_type": oasEnum("lxc", "qemu"),
			"vmid":       oasInt(),
			"guest_name": oasString(),
			"task_id":    oasString(),
			"message":    oasString(),
		}, "accepted", "provider", "task_id"),
		"NodeIDsRequest": oasObject(map[string]any{
			"node_ids": oasArray(oasString()),
			"ring":     oasString(),
		}, "node_ids", "ring"),
		"PatchActionRequest": oasObject(map[string]any{
			"action":   oasEnum("approve", "cache", "push", "rollback"),
			"node_id":  oasString(),
			"patch_id": oasString(),
			"run_now":  oasBool(),
		}, "action", "node_id"),
		"PatchActionOutcome": oasObject(map[string]any{
			"action":        oasString(),
			"node_id":       oasString(),
			"updated":       oasInt(),
			"blocked":       oasBool(),
			"queued":        oasBool(),
			"within_window": oasBool(),
			"next_window":   oasNullableTime(),
			"reason":        oasString(),
		}, "action", "node_id", "updated"),
		"RebootRequest": oasObject(map[string]any{
			"run_now": oasBool(),
			"reason": map[string]any{
				"type": "string", "maxLength": 200,
				"description": "Optional operator note recorded in the audit trail and task output.",
			},
			"delay_seconds": map[string]any{
				"type": "integer", "minimum": 5, "maximum": 120,
				"description": "Seconds between reporting the task result and restarting; 0 or omitted uses 10.",
			},
		}),
		"RebootOutcome": oasObject(map[string]any{
			"queued":         oasBool(),
			"already_queued": oasBool(),
			"task_id":        oasString(),
			"within_window":  oasBool(),
			"next_window":    oasNullableTime(),
			"scheduled_for":  oasTime(),
			"delay_seconds":  oasInt(),
			"reason":         oasString(),
			"message":        oasString(),
		}, "queued", "task_id", "already_queued"),
		"RingActionRequest": oasObject(map[string]any{
			"action": oasEnum("resume", "pause", "rollback", "retry"),
			"run_now": map[string]any{
				"type":        "boolean",
				"description": "For resume/retry/start: release queued install and rollback tasks immediately instead of waiting for the ring's next maintenance window.",
			},
		}, "action"),
		"RingActionOutcome": oasObject(map[string]any{
			"ring_id": oasString(),
			"name":    oasString(),
			"action":  oasString(),
			"state":   oasString(),
			"updated": oasInt(),
			"reason":  oasString(),
		}, "ring_id", "action", "state"),
		"Ring": oasObject(map[string]any{
			"id":                            oasString(),
			"name":                          oasString(),
			"priority_order":                oasInt(),
			"auto_approve_severity":         oasString(),
			"maintenance_window_cron":       oasString(),
			"timezone":                      oasString(),
			"max_failure_percent_threshold": map[string]any{"type": "number"},
			"reboot_policy":                 oasString(),
			"node_count":                    oasInt(),
			"state":                         oasString(),
			"total_patches":                 oasInt(),
			"completed_patches":             oasInt(),
			"failures":                      oasInt(),
			"progress":                      map[string]any{"type": "number"},
			"within_window":                 oasBool(),
			"next_window":                   oasNullableTime(),
			"pending_tasks":                 oasInt(),
			"running_tasks":                 oasInt(),
			"succeeded_tasks":               oasInt(),
			"failed_tasks":                  oasInt(),
		}, "id", "name"),
		"RegisterRequest": oasObject(map[string]any{
			"token":           oasString(),
			"hostname":        oasString(),
			"fqdn":            oasString(),
			"ad_ou":           oasString(),
			"os_type":         oasEnum("windows", "linux", "macos", "android"),
			"os_version":      oasString(),
			"os_build":        oasString(),
			"kernel_version":  oasString(),
			"arch":            oasString(),
			"ip_address":      oasString(),
			"mac_address":     oasString(),
			"agent_version":   oasString(),
			"agent_privilege": oasString(),
			"network_mode":    oasString(),
			"ring_id":         oasString(),
			"tags":            oasArray(oasString()),
		}, "token", "hostname", "os_type"),
		"RegisterResult": oasObject(map[string]any{
			"node_id":                    oasString(),
			"agent_secret":               oasString(),
			"heartbeat_interval_seconds": oasInt(),
			"server_time":                oasTime(),
			"certificate": oasObject(map[string]any{
				"certificate": oasString(),
				"private_key": oasString(),
				"root_ca":     oasString(),
				"serial":      oasString(),
				"fingerprint": oasString(),
				"expires_at":  oasTime(),
			}),
			"root_ca": oasString(),
		}, "node_id", "agent_secret", "heartbeat_interval_seconds"),
		"HeartbeatRequest": oasObject(map[string]any{
			"node_id":         oasString(),
			"status":          oasString(),
			"pending_reboot":  oasBool(),
			"arch":            oasString(),
			"os_type":         oasString(),
			"ip_address":      oasString(),
			"os_build":        oasString(),
			"agent_version":   oasString(),
			"agent_privilege": oasString(),
			"kernel_version":  oasString(),
			"network_mode":    oasString(),
			"tags":            oasArray(oasString()),
		}),
		"HeartbeatResult": oasObject(map[string]any{
			"node_id":                oasString(),
			"server_time":            oasTime(),
			"pending_patches":        oasInt(),
			"pending_reboot":         oasBool(),
			"next_heartbeat_seconds": oasInt(),
		}, "node_id", "server_time"),
		"InventoryRequest": oasObject(map[string]any{
			"node_id": oasString(),
			"host":    map[string]any{"type": "object"},
			"apps":    oasArray(map[string]any{"type": "object"}),
			"checks":  oasArray(map[string]any{"type": "object"}),
			"updates": oasArray(map[string]any{"type": "object"}),
		}, "apps"),
		"AgentSyncRequest": oasObject(map[string]any{
			"node_id":         oasString(),
			"status":          oasString(),
			"pending_reboot":  oasBool(),
			"arch":            oasString(),
			"os_type":         oasString(),
			"ip_address":      oasString(),
			"os_build":        oasString(),
			"agent_version":   oasString(),
			"kernel_version":  oasString(),
			"agent_privilege": oasString(),
			"network_mode":    oasString(),
			"protocol":        oasString(),
			"long_poll":       oasBool(),
			"results": oasArray(oasObject(map[string]any{
				"task_id":   oasString(),
				"status":    oasString(),
				"exit_code": map[string]any{"type": "integer", "nullable": true},
				"output":    oasString(),
			}, "task_id", "status")),
		}),
		"AgentTask": agentTask,
		"AgentSyncResponse": oasObject(map[string]any{
			"protocol":                   oasString(),
			"server_time":                oasTime(),
			"tasks":                      oasArray(oasRef("AgentTask")),
			"heartbeat_interval_seconds": oasInt(),
			"jitter_seconds":             oasInt(),
			"long_poll_seconds":          oasInt(),
			"results_accepted":           oasInt(),
		}, "protocol", "server_time", "tasks"),
		"TaskResultRequest": oasObject(map[string]any{
			"status":    oasString(),
			"exit_code": map[string]any{"type": "integer", "nullable": true},
			"output":    oasString(),
		}, "status"),
		"TaskResultAccepted": oasObject(map[string]any{
			"accepted": oasBool(),
		}, "accepted"),
		"TaskList": oasObject(map[string]any{
			"tasks":        oasArray(oasRef("AgentTask")),
			"poll_seconds": oasInt(),
		}, "tasks"),
		"AuditLog": oasObject(map[string]any{
			"id":          map[string]any{"type": "integer"},
			"actor_id":    oasString(),
			"actor_type":  oasEnum("user", "system", "llm"),
			"action":      oasString(),
			"target_type": oasString(),
			"target_id":   oasString(),
			"metadata":    map[string]any{"type": "object"},
			"ip_address":  oasString(),
			"created_at":  oasTime(),
		}, "id", "action", "actor_type"),
		"GenericObject": map[string]any{"type": "object", "additionalProperties": true},
	}
}

// ---------------------------------------------------------------------------
// Per-route documentation
// ---------------------------------------------------------------------------

var openAPIRouteSummary = map[string]string{
	"GET /healthz":             "Liveness probe (does not touch PostgreSQL or Redis)",
	"GET /api/v1/health":       "Readiness probe with version and dependency status",
	"GET /api/v1/openapi.json": "OpenAPI 3 document generated from the route table",

	"POST /api/v1/agents/register":          "Register an endpoint with a one-use enrollment token",
	"POST /api/v1/agents/heartbeat":         "Agent v1 heartbeat and presence update",
	"POST /api/v1/agents/sync":              "Agent v2 sync: presence, results and claimed tasks in one request",
	"POST /api/v1/agents/inventory":         "Agent inventory, compliance checks and available updates",
	"GET /api/v1/agents/tasks":              "Agent v1 task poll",
	"POST /api/v1/agents/tasks/{id}/result": "Agent v1 task completion report",
	"GET /api/v1/agents/patches/{id}":       "Download a cached patch artifact for an agent",
	"GET /api/v1/agents/releases/manifest":  "Signed agent release manifest",
	"GET /api/v1/agents/install.sh":         "Shell installer for Linux and macOS",
	"GET /api/v1/agents/install.ps1":        "PowerShell installer for Windows",
	"GET /api/v1/agents/{binary}":           "Download a platform agent binary",
	"POST /api/v1/agents/{id}/certificate":  "Rotate the agent mTLS client certificate",
	"GET /api/v1/pki/crl.pem":               "Certificate revocation list",
	"POST /api/v1/auth/login":               "Sign in with email and password (may return an MFA challenge)",
	"POST /api/v1/auth/mfa/verify":          "Complete a two-step sign-in challenge",
	"GET /api/v1/auth/local":                "Loopback-only console bootstrap token",

	"GET /api/v1/events":                            "Server-sent events stream for dashboard updates",
	"GET /metrics":                                  "Prometheus metrics scrape",
	"POST /api/v1/auth/logout":                      "Sign out the current session",
	"GET /api/v1/auth/me":                           "Current principal, role, permissions and token metadata",
	"GET /api/v1/auth/mfa":                          "Two-step sign-in status for the current user",
	"POST /api/v1/auth/mfa/enroll":                  "Start authenticator enrollment",
	"POST /api/v1/auth/mfa/confirm":                 "Confirm authenticator enrollment and receive recovery codes",
	"POST /api/v1/auth/mfa/disable":                 "Disable two-step sign-in with a current code",
	"GET /api/v1/auth/sessions":                     "List active sessions for the current user",
	"GET /api/v1/users":                             "List users and roles",
	"POST /api/v1/users":                            "Create a local user",
	"PATCH /api/v1/users/{id}":                      "Update a user's role, disabled state or password",
	"GET /api/v1/roles":                             "List roles and permissions",
	"POST /api/v1/tokens":                           "Issue a one-use enrollment token",
	"GET /api/v1/tokens":                            "List enrollment tokens",
	"DELETE /api/v1/tokens/{id}":                    "Revoke an enrollment token",
	"POST /api/v1/api-tokens":                       "Create a scoped API token (plaintext shown once)",
	"GET /api/v1/api-tokens":                        "List scoped API tokens with scope, expiry and last use",
	"DELETE /api/v1/api-tokens/{id}":                "Revoke a scoped API token",
	"GET /api/v1/nodes":                             "List endpoints with summary counts",
	"POST /api/v1/nodes/ring":                       "Move endpoints to a patch ring",
	"GET /api/v1/nodes/{id}":                        "Endpoint detail",
	"GET /api/v1/nodes/{id}/apps":                   "Installed applications for an endpoint",
	"GET /api/v1/nodes/{id}/patches":                "Missing and installed patches for an endpoint",
	"POST /api/v1/nodes/{id}/pipeline-test":         "Queue the harmless patch pipeline self-test",
	"POST /api/v1/nodes/{id}/agent-update":          "Queue a signed agent self-update",
	"POST /api/v1/nodes/{id}/reboot":                "Queue a reboot for an endpoint that reports pending_reboot",
	"POST /api/v1/nodes/{id}/reboot/defer":          "Defer a pending reboot with hours and reason (audited, SLA evidence)",
	"POST /api/v1/nodes/{id}/host-reboot":           "Restart a mapped container endpoint via its host hypervisor",
	"GET /api/v1/nodes/{id}/vulnerabilities":        "Open vulnerability findings for an endpoint",
	"POST /api/v1/nodes/{id}/certificate":           "Rotate the endpoint certificate",
	"POST /api/v1/nodes/{id}/certificates/revoke":   "Revoke every certificate for an endpoint",
	"GET /api/v1/certificates":                      "List issued agent certificates",
	"POST /api/v1/certificates/{serial}/revoke":     "Revoke one certificate",
	"GET /api/v1/pki/status":                        "Internal CA status",
	"GET /api/v1/patches":                           "List patches across the fleet",
	"POST /api/v1/patches/{id}/actions":             "Approve, cache, push or roll back a patch",
	"GET /api/v1/patch-cache":                       "List cached patch artifacts",
	"POST /api/v1/patch-cache":                      "Upload a checksum-verified installer to the local cache",
	"GET /api/v1/patch-cache/{id}/download":         "Download a cached artifact",
	"GET /api/v1/vulnerabilities":                   "List vulnerability findings with CVSS, KEV and EPSS context",
	"GET /api/v1/rings":                             "List patch rings and live rollout state",
	"GET /api/v1/approvals":                         "List four-eyes approval requests (filter by status)",
	"POST /api/v1/approvals/{id}/approve":           "Approve a pending request as a second approver (not the requester)",
	"POST /api/v1/approvals/{id}/reject":            "Reject a pending request with a reason",
	"GET /api/v1/rings/{id}/probes":                 "List operator-defined health probes for a ring",
	"POST /api/v1/rings/{id}/probes":                "Add a typed health probe to a ring (validated, audited)",
	"DELETE /api/v1/rings/{id}/probes/{probeId}":    "Remove a health probe from a ring (audited)",
	"GET /api/v1/rings/activity":                    "Task ledger across rings",
	"POST /api/v1/rings":                            "Create a patch ring",
	"PATCH /api/v1/rings/{id}":                      "Update a patch ring and retime queued tasks",
	"POST /api/v1/rings/{id}/actions":               "Pause, resume, retry or roll back a ring rollout",
	"GET /api/v1/feeds":                             "Feed synchronization status",
	"POST /api/v1/feeds/sync":                       "Refresh OSV, KEV, EPSS and advisory feeds",
	"GET /api/v1/integrations/directory":            "Read AD/LDAP directory integration settings",
	"PUT /api/v1/integrations/directory":            "Save AD/LDAP directory integration settings",
	"POST /api/v1/integrations/directory/test":      "Test the directory bind",
	"POST /api/v1/integrations/directory/discover":  "Discover computers from the directory",
	"POST /api/v1/integrations/directory/sync":      "Sync directory users and computers",
	"GET /api/v1/integrations/proxmox":              "Read Proxmox host power adapter settings and endpoint mappings",
	"PUT /api/v1/integrations/proxmox":              "Save Proxmox host power adapter settings (sealed API token secret)",
	"POST /api/v1/integrations/proxmox/test":        "Test the saved Proxmox connection",
	"POST /api/v1/integrations/proxmox/discover":    "Discover Proxmox guests and map endpoints by MAC address",
	"GET /api/v1/deployments":                       "List remote deployment jobs",
	"POST /api/v1/deployments":                      "Generate a GPO, WinRM, SSH or Ansible deployment archive",
	"GET /api/v1/deployments/{id}":                  "Deployment job detail and enrollment progress",
	"GET /api/v1/deployments/{id}/artifact":         "Download a deployment archive",
	"POST /api/v1/deployments/{id}/status":          "Update deployment job status",
	"POST /api/v1/integrations/ollama":              "Test an Ollama or OpenAI-compatible endpoint",
	"GET /api/v1/integrations/ai":                   "Read AI copilot settings (sealed key is never returned)",
	"PUT /api/v1/integrations/ai":                   "Save AI copilot settings",
	"POST /api/v1/integrations/ai/test":             "Test the configured AI model",
	"GET /api/v1/integrations/ai/models":            "List available AI models",
	"POST /api/v1/integrations/ai/models":           "List available AI models",
	"POST /api/v1/ai/chat":                          "Ask the AI copilot or deterministic local analysis",
	"GET /api/v1/dashboard/totals":                  "Fleet totals for the overview",
	"GET /api/v1/dashboard/trend":                   "Thirty-day fleet trend",
	"GET /api/v1/audit-logs":                        "Search the append-only audit trail",
	"GET /api/v1/airgap/bundles":                    "List signed air-gap transfer bundles",
	"POST /api/v1/airgap/bundles":                   "Export a signed air-gap bundle",
	"POST /api/v1/airgap/bundles/import":            "Import and verify an air-gap bundle",
	"GET /api/v1/airgap/bundles/{id}/download":      "Download an air-gap bundle",
	"GET /api/v1/reports/export":                    "Export fleet reports (CSV/JSON)",
	"POST /api/v1/nodes/{id}/evidence-packs":        "Generate and sign an immutable evidence pack for an endpoint",
	"GET /api/v1/evidence-packs":                    "List retained evidence packs",
	"GET /api/v1/evidence-packs/signing-key":        "Read the evidence pack verification public key",
	"GET /api/v1/evidence-packs/{id}":               "Read evidence pack metadata",
	"GET /api/v1/evidence-packs/{id}/download":      "Download the signed evidence pack JSON",
	"GET /api/v1/evidence-packs/{id}/report":        "Printable evidence pack report (HTML/PDF)",
	"GET /api/v1/reports/gpo":                       "Export a GPO/MSI package",
	"GET /api/v1/app-catalogue":                     "List third-party apps, published releases and recipe metadata",
	"GET /api/v1/app-catalogue/manifest":            "Download the Ed25519-signed third-party application manifest",
	"GET /api/v1/app-catalogue/signing-key":         "Read the catalogue manifest verification public key",
	"POST /api/v1/app-catalogue/apps":               "Add an operator-defined app to the third-party catalogue",
	"POST /api/v1/app-catalogue/releases":           "Publish a cached installer release with silent install and rollback recipe",
	"POST /api/v1/app-catalogue/sync":               "Evaluate endpoints against the catalogue and create pending third-party patches",
	"GET /api/v1/notifications":                     "List alert channels and recent deliveries",
	"POST /api/v1/notifications/channels":           "Create an alert channel",
	"PATCH /api/v1/notifications/channels/{id}":     "Update an alert channel",
	"DELETE /api/v1/notifications/channels/{id}":    "Delete an alert channel",
	"POST /api/v1/notifications/channels/{id}/test": "Send a test alert",
	"GET /api/v1/notifications/deliveries":          "List alert delivery attempts",
	"GET /api/v1/keygen":                            "Generate a random secret",
}

func openAPIRouteDocs() map[string]routeDoc {
	docs := map[string]routeDoc{}
	for key, summary := range openAPIRouteSummary {
		docs[key] = routeDoc{Summary: summary}
	}

	// --- Operator flow: connection, tokens and day-to-day patching ---
	docs["GET /api/v1/health"] = routeDoc{
		Summary: openAPIRouteSummary["GET /api/v1/health"],
		Responses: map[string]any{
			"200": jsonResponse("Dependencies are healthy", oasRef("Health"), map[string]any{
				"healthy": map[string]any{
					"status": "ok", "version": "0.4.1", "database": "ok", "redis": "ok",
					"cache": "ok", "mtls_enabled": true,
				},
			}),
		},
	}
	docs["GET /api/v1/openapi.json"] = routeDoc{
		Summary:     openAPIRouteSummary["GET /api/v1/openapi.json"],
		Description: "Generated at runtime from the route table. Contains every operator, agent and public route with its permission requirement and request/response examples.",
		Responses: map[string]any{
			"200": jsonResponse("OpenAPI 3.0.3 document", map[string]any{"type": "object"}, nil),
		},
	}
	docs["POST /api/v1/auth/login"] = routeDoc{
		Summary: openAPIRouteSummary["POST /api/v1/auth/login"],
		RequestBody: jsonRequestBody(oasRef("LoginRequest"), map[string]any{
			"operator": map[string]any{"email": "ops@example.internal", "password": "correct horse battery staple"},
		}, true),
		Responses: map[string]any{
			"200": jsonResponse("Session issued, or an MFA challenge when two-step sign-in is enabled", oasRef("LoginResult"), map[string]any{
				"session": map[string]any{
					"token": "op_sess_9Q2...redacted", "expires_at": "2026-12-16T06:00:00Z", "role": "super_admin", "via": "local",
					"user": map[string]any{
						"id": "7c5d1c6e-1e2a-4a5c-9d3e-5c9b1a2b3c4d", "email": "ops@example.internal",
						"display_name": "Ops Admin", "role": "super_admin", "source": "local", "disabled": false,
					},
				},
				"mfa_challenge": map[string]any{
					"mfa_required": true, "challenge": "op_mfa_2f8a...", "challenge_expires_at": "2026-12-15T06:05:00Z",
				},
			}),
		},
	}
	docs["GET /api/v1/auth/me"] = routeDoc{
		Summary: openAPIRouteSummary["GET /api/v1/auth/me"],
		Responses: map[string]any{
			"200": jsonResponse("Current principal", oasRef("MeResponse"), map[string]any{
				"api_token": map[string]any{
					"role": "patch-operator", "via": "api_token", "email": "",
					"permissions": []string{"nodes:read", "patches:read", "patches:write", "cache:read", "cache:write", "rings:read", "rings:write", "tokens:read", "tokens:write", "feeds:read", "feeds:write", "reports:read", "directory:read", "certificates:read", "certificates:write"},
					"token":       map[string]any{"id": "a1b2c3d4-0000-4000-8000-000000000001", "prefix": "op_api_ab12cd34"},
				},
			}),
		},
	}
	docs["POST /api/v1/api-tokens"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/api-tokens"],
		Description: "Requires api_tokens:write (super_admin). The plaintext token is returned only in this response; the server stores its SHA-256 hash.",
		RequestBody: jsonRequestBody(oasRef("CreateAPITokenRequest"), map[string]any{
			"patch_operator_token": map[string]any{"name": "nightly-patch-runner", "scope": "patch-operator", "expires_in_days": 90},
			"read_only_token":      map[string]any{"name": "prometheus-scraper", "scope": "read-only", "expires_in_days": 0},
		}, true),
		Responses: map[string]any{
			"201": jsonResponse("Scoped API token created", oasRef("APITokenIssued"), map[string]any{
				"patch_operator_token": map[string]any{
					"id": "a1b2c3d4-0000-4000-8000-000000000001", "name": "nightly-patch-runner",
					"token_prefix": "op_api_ab12cd34", "scope": "patch-operator", "created_by": "ops@example.internal",
					"expires_at": "2027-03-15T06:00:00Z", "revoked_at": nil, "revoked_by": "",
					"last_used_at": nil, "last_used_ip": "", "created_at": "2026-12-15T06:00:00Z", "state": "active",
					"token": "op_api_<43-character-secret-shown-once>",
				},
			}),
		},
	}
	docs["GET /api/v1/api-tokens"] = routeDoc{
		Summary: openAPIRouteSummary["GET /api/v1/api-tokens"],
		Parameters: []map[string]any{
			queryParameter("limit", "Maximum tokens to return (1-500, default 100)", map[string]any{"type": "integer", "default": 100}),
		},
		Responses: map[string]any{
			"200": jsonResponse("Scoped API tokens (no hashes or plaintext)", oasRef("APITokenList"), map[string]any{
				"tokens": map[string]any{
					"api_tokens": []any{
						map[string]any{
							"id": "a1b2c3d4-0000-4000-8000-000000000001", "name": "nightly-patch-runner",
							"token_prefix": "op_api_ab12cd34", "scope": "patch-operator", "created_by": "ops@example.internal",
							"expires_at": "2027-03-15T06:00:00Z", "revoked_at": nil, "revoked_by": "",
							"last_used_at": "2026-12-15T05:30:00Z", "last_used_ip": "10.0.0.12",
							"created_at": "2026-12-15T06:00:00Z", "state": "active",
						},
					},
					"total": 1, "scopes": []string{"read-only", "patch-operator"},
				},
			}),
		},
	}
	docs["DELETE /api/v1/api-tokens/{id}"] = routeDoc{
		Summary: openAPIRouteSummary["DELETE /api/v1/api-tokens/{id}"],
		Responses: map[string]any{
			"200": jsonResponse("Token revoked; subsequent requests fail with 401", oasObject(map[string]any{
				"id": oasString(), "revoked": oasBool(),
			}, "id", "revoked"), map[string]any{
				"revoked": map[string]any{"id": "a1b2c3d4-0000-4000-8000-000000000001", "revoked": true},
			}),
		},
	}
	docs["POST /api/v1/tokens"] = routeDoc{
		Summary: openAPIRouteSummary["POST /api/v1/tokens"],
		RequestBody: jsonRequestBody(oasRef("CreateEnrollmentTokenRequest"), map[string]any{
			"one_use": map[string]any{"note": "linux canary", "expires_in_hours": 24, "max_uses": 1},
		}, true),
		Responses: map[string]any{
			"201": jsonResponse("Enrollment token issued", oasRef("EnrollmentTokenIssued"), map[string]any{
				"issued": map[string]any{
					"id": "b2c3d4e5-0000-4000-8000-000000000002", "token_prefix": "op_enroll_ab12",
					"note": "linux canary", "max_uses": 1, "uses": 0, "revoked": false,
					"expires_at": "2026-12-16T06:00:00Z", "used_at": nil,
					"created_at": "2026-12-15T06:00:00Z", "state": "active",
					"token": "op_enroll_<one-use-secret>",
				},
			}),
		},
	}
	docs["GET /api/v1/nodes"] = routeDoc{
		Summary: openAPIRouteSummary["GET /api/v1/nodes"],
		Parameters: []map[string]any{
			queryParameter("limit", "Maximum endpoints to return", map[string]any{"type": "integer"}),
			queryParameter("offset", "Pagination offset", map[string]any{"type": "integer"}),
			queryParameter("include", "Use details to include nested inventory summaries", oasString()),
		},
		Responses: map[string]any{
			"200": jsonResponse("Endpoints", oasRef("NodeList"), map[string]any{
				"nodes": map[string]any{
					"nodes": []any{
						map[string]any{
							"id": "c3d4e5f6-0000-4000-8000-000000000003", "hostname": "lab-debian-13",
							"os_type": "linux", "os_version": "Debian 13", "arch": "amd64",
							"agent_version": "0.4.1", "agent_privilege": "root", "enrolled": true,
							"network_mode": "online", "ring_id": "canary", "status": "online",
							"pending_reboot": false, "last_seen": "2026-12-15T06:00:00Z",
							"installed_apps_count": 412, "pending_patches_count": 3,
							"open_vulnerabilities_count": 1, "critical_vulnerabilities_count": 0,
						},
					},
					"total": 1,
				},
			}),
		},
	}
	docs["POST /api/v1/nodes/ring"] = routeDoc{
		Summary: openAPIRouteSummary["POST /api/v1/nodes/ring"],
		RequestBody: jsonRequestBody(oasRef("NodeIDsRequest"), map[string]any{
			"promote": map[string]any{"node_ids": []string{"c3d4e5f6-0000-4000-8000-000000000003"}, "ring": "pilot"},
		}, true),
	}
	docs["GET /api/v1/approvals"] = routeDoc{
		Summary:     openAPIRouteSummary["GET /api/v1/approvals"],
		Description: "Requires patches:read. Gated actions (patch pushes, node reboots, host restarts in rings that require four-eyes) appear here as pending requests. Requires an operator other than the requester to approve. Self-approval is refused even for super_admin (409 self_approval_forbidden).",
	}
	docs["POST /api/v1/approvals/{id}/approve"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/approvals/{id}/approve"],
		Description: "Requires patches:write. Approving executes the queued action, records approval.approved in the audit log, and links any change ticket. Returns 409 self_approval_forbidden when the approver is the requester.",
	}
	docs["POST /api/v1/approvals/{id}/reject"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/approvals/{id}/reject"],
		Description: "Requires patches:write. Rejecting closes the request without executing it and records approval.rejected in the audit log.",
	}
	docs["POST /api/v1/nodes/{id}/reboot"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/nodes/{id}/reboot"],
		Description: "Only valid while the endpoint reports pending_reboot. The ring's reboot_policy must not be never (409 reboot_policy_blocked). Containers (lxc, docker, podman, systemd-nspawn, ...) are rejected with 409 reboot_container_managed: restart them from the host (Proxmox: pct reboot <vmid>). Outside the maintenance window the task is queued for the next opening unless run_now is true. One active REBOOT task per endpoint; the agent reports the task result and then restarts after delay_seconds.",
		RequestBody: jsonRequestBody(oasRef("RebootRequest"), map[string]any{
			"next_window": map[string]any{"reason": "kernel update finished", "run_now": false},
			"reboot_now":  map[string]any{"reason": "kernel update finished", "run_now": true, "delay_seconds": 10},
		}, false),
		Responses: map[string]any{
			"202": jsonResponse("Reboot task queued or scheduled for the next maintenance window", oasRef("RebootOutcome"), map[string]any{
				"queued": map[string]any{
					"queued": true, "already_queued": false, "task_id": "b7c8d9e0-0000-4000-8000-000000000007",
					"within_window": true, "scheduled_for": "2026-12-15T08:30:00Z", "delay_seconds": 10,
					"reason":  "immediate reboot requested by the operator",
					"message": "Reboot scheduled in 10 seconds; the endpoint will report the task result and then restart.",
				},
			}),
		},
	}
	docs["POST /api/v1/patches/{id}/actions"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/patches/{id}/actions"],
		Description: "The path id is the patch or node id accepted by the server; patch_id in the body selects one patch on the node. Requires patches:write.",
		RequestBody: jsonRequestBody(oasRef("PatchActionRequest"), map[string]any{
			"push_now": map[string]any{"action": "push", "node_id": "c3d4e5f6-0000-4000-8000-000000000003", "run_now": true},
		}, true),
		Responses: map[string]any{
			"200": jsonResponse("Action applied or queued", oasRef("PatchActionOutcome"), map[string]any{
				"queued": map[string]any{
					"action": "push", "node_id": "c3d4e5f6-0000-4000-8000-000000000003",
					"updated": 1, "blocked": false, "queued": true, "within_window": true,
				},
			}),
		},
	}
	docs["POST /api/v1/rings/{id}/actions"] = routeDoc{
		Summary: openAPIRouteSummary["POST /api/v1/rings/{id}/actions"],
		RequestBody: jsonRequestBody(oasRef("RingActionRequest"), map[string]any{
			"pause":      map[string]any{"action": "pause"},
			"resume_now": map[string]any{"action": "resume", "run_now": true},
		}, true),
		Responses: map[string]any{
			"200": jsonResponse("Ring action applied", oasRef("RingActionOutcome"), map[string]any{
				"paused": map[string]any{
					"ring_id": "canary", "name": "Canary", "action": "pause",
					"state": "paused", "updated": 2,
				},
			}),
		},
	}
	docs["GET /api/v1/audit-logs"] = routeDoc{
		Summary: openAPIRouteSummary["GET /api/v1/audit-logs"],
		Parameters: []map[string]any{
			queryParameter("limit", "Maximum rows to return (default 200)", map[string]any{"type": "integer"}),
			queryParameter("search", "Case-insensitive match on action, actor or target", oasString()),
			queryParameter("actor_type", "Filter by actor type (user, system, llm)", oasString()),
		},
	}
	docs["GET /api/v1/patch-cache"] = routeDoc{
		Summary: openAPIRouteSummary["GET /api/v1/patch-cache"],
		Parameters: []map[string]any{
			queryParameter("limit", "Maximum artifacts to return", map[string]any{"type": "integer"}),
		},
	}
	docs["POST /api/v1/patch-cache"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/patch-cache"],
		Description: "Multipart upload: file (installer), os_type, package_name, version, optional advisory_or_kb_id and note. The SHA-256 is computed and stored.",
		RequestBody: map[string]any{
			"required": true,
			"content": map[string]any{
				"multipart/form-data": map[string]any{
					"schema": oasObject(map[string]any{
						"file":              map[string]any{"type": "string", "format": "binary"},
						"os_type":           oasEnum("linux", "windows", "macos", "android"),
						"package_name":      oasString(),
						"version":           oasString(),
						"advisory_or_kb_id": oasString(),
					}, "file", "os_type", "package_name", "version"),
				},
			},
		},
	}
	docs["GET /api/v1/integrations/proxmox"] = routeDoc{
		Summary:     openAPIRouteSummary["GET /api/v1/integrations/proxmox"],
		Description: "Returns the non-secret Proxmox settings, whether a token secret is stored, and the endpoint-to-guest links created by Discover. The token secret is never returned.",
		Responses: map[string]any{
			"200": jsonResponse("Proxmox integration and endpoint mappings", map[string]any{
				"type": "object",
				"properties": map[string]any{
					"integration": map[string]any{"type": "object", "nullable": true},
					"links":       oasArray(oasRef("HypervisorLink")),
					"provider":    oasString(),
				},
			}, map[string]any{
				"provider": "proxmox",
				"integration": map[string]any{
					"id": "f0a1b2c3-0000-4000-8000-000000000010", "provider": "proxmox",
					"base_url": "https://192.168.1.10:8006", "token_id": "root@pam!openpatch",
					"secret_set": true, "tls_insecure": false, "enabled": true,
					"last_test_ok": true, "last_test_error": "",
				},
				"links": []any{map[string]any{
					"node_id": "c3d4e5f6-0000-4000-8000-000000000003", "hostname": "web-1.lan",
					"provider": "proxmox", "host_node": "pve", "guest_type": "lxc",
					"vmid": 101, "guest_name": "web-1", "matched_by": "mac",
				}},
			}),
		},
	}
	docs["PUT /api/v1/integrations/proxmox"] = routeDoc{
		Summary:     openAPIRouteSummary["PUT /api/v1/integrations/proxmox"],
		Description: "Saves Proxmox connection settings. token_secret is sealed with OPENPATCH_MASTER_KEY and never returned; leave it blank to keep the existing secret. Requires integrations:write.",
		RequestBody: jsonRequestBody(oasRef("ProxmoxUpdate"), map[string]any{
			"save": map[string]any{
				"base_url": "https://192.168.1.10:8006", "token_id": "root@pam!openpatch",
				"token_secret": "Proxmox API token secret", "tls_ca_pem": "",
				"tls_insecure": false, "enabled": true,
			},
		}, true),
		Responses: map[string]any{
			"200": jsonResponse("Saved Proxmox integration", map[string]any{
				"type": "object", "properties": map[string]any{"integration": oasRef("HypervisorIntegration")},
			}, map[string]any{
				"integration": map[string]any{
					"id": "f0a1b2c3-0000-4000-8000-000000000010", "provider": "proxmox",
					"base_url": "https://192.168.1.10:8006", "token_id": "root@pam!openpatch",
					"secret_set": true, "tls_ca_pem": "", "tls_insecure": false, "enabled": true,
					"last_test_ok": nil, "last_test_error": "", "updated_at": "2026-12-15T20:30:00Z",
				},
			}),
		},
	}
	docs["POST /api/v1/integrations/proxmox/test"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/integrations/proxmox/test"],
		Description: "Calls Proxmox /version and /cluster/resources with the saved token. A 502 hypervisor_error means the remote call failed; 409 hypervisor_not_configured means credentials are missing.",
		Responses: map[string]any{
			"200": jsonResponse("Proxmox connection works", map[string]any{
				"type": "object", "properties": map[string]any{
					"ok": oasBool(), "version": oasString(), "guests": oasInt(), "detail": oasString(),
				},
			}, map[string]any{
				"ok": true, "version": "8.2.4", "guests": 12, "detail": "8.2.4/8.2/abc",
			}),
		},
	}
	docs["POST /api/v1/integrations/proxmox/discover"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/integrations/proxmox/discover"],
		Description: "Lists Proxmox LXC and QEMU guests, reads their NIC MAC addresses, and replaces endpoint mappings for enrolled nodes with matching MACs. Requires integrations:write.",
		Responses: map[string]any{
			"200": jsonResponse("Discovery and mapping result", map[string]any{
				"type": "object", "properties": map[string]any{
					"ok": oasBool(), "guests": oasInt(), "endpoints": oasInt(), "matched": oasInt(),
					"links": oasArray(oasRef("HypervisorLink")),
				},
			}, map[string]any{
				"ok": true, "guests": 12, "endpoints": 10, "matched": 7,
				"links": []any{map[string]any{
					"node_id": "c3d4e5f6-0000-4000-8000-000000000003", "hostname": "web-1.lan",
					"provider": "proxmox", "host_node": "pve", "guest_type": "lxc",
					"vmid": 101, "guest_name": "web-1", "matched_by": "mac",
				}},
			}),
		},
	}
	docs["POST /api/v1/nodes/{id}/host-reboot"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/nodes/{id}/host-reboot"],
		Description: "Restarts a mapped container endpoint by calling the configured Proxmox adapter. Requires patches:write, pending_reboot, a container virtualization type, ring reboot_policy not never, and an existing node_hypervisor_links mapping from Discover. Records audit node.host_reboot_requested with the Proxmox task UPID. Returns 409 hypervisor_not_mapped/not_container/reboot_policy_blocked/reboot_not_required or 502 hypervisor_error.",
		RequestBody: jsonRequestBody(oasRef("HostRebootRequest"), map[string]any{
			"reason": map[string]any{"reason": "kernel update finished in LXC"},
		}, false),
		Responses: map[string]any{
			"202": jsonResponse("Proxmox restart requested", oasRef("HostRebootOutcome"), map[string]any{
				"restarted": map[string]any{
					"accepted": true, "provider": "proxmox", "host_node": "pve",
					"guest_type": "lxc", "vmid": 101, "guest_name": "web-1",
					"task_id": "UPID:pve:00001234:00000000:00000000:reboot:101:root@pam:",
					"message": "Proxmox restart requested for lxc 101 on pve (task UPID:pve:...).",
				},
			}),
		},
	}
	docs["POST /api/v1/nodes/{id}/evidence-packs"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/nodes/{id}/evidence-packs"],
		Description: "Builds a signed evidence pack from the endpoint snapshot: patch ledger with before/after verification, pending-reboot and completed-reboot proof, open CVE/KEV/EPSS posture, hardening checks, audit excerpt, framework mappings (RBI CSF, ISO 27001:2022, PCI DSS 4.0) and change-management section. Requires reports:write. Packs expire after retention_days and are pruned hourly.",
		RequestBody: jsonRequestBody(oasRef("EvidencePackRequest"), map[string]any{
			"default": map[string]any{"retention_days": 365, "note": "Q4 audit sample", "framework": "all"},
		}, false),
		Responses: map[string]any{
			"201": jsonResponse("Signed evidence pack generated", map[string]any{
				"type": "object", "properties": map[string]any{
					"pack": oasRef("EvidencePackRecord"), "download_url": oasString(), "report_url": oasString(),
				},
			}, map[string]any{
				"pack": map[string]any{
					"id": "e1f2a3b4-0000-4000-8000-000000000011", "node_id": "c3d4e5f6-0000-4000-8000-000000000003",
					"node_hostname": "web-1.lan", "scope": "node", "framework": "all",
					"generated_by": "admin@openpatch.local", "signer_key_id": "ed25519:0123456789abcdef",
					"sha256":       "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
					"generated_at": "2026-12-15T21:00:00Z", "expires_at": "2027-12-15T21:00:00Z",
				},
				"download_url": "/api/v1/evidence-packs/e1f2a3b4-0000-4000-8000-000000000011/download",
				"report_url":   "/api/v1/evidence-packs/e1f2a3b4-0000-4000-8000-000000000011/report",
			}),
		},
	}
	docs["GET /api/v1/evidence-packs"] = routeDoc{
		Summary:     openAPIRouteSummary["GET /api/v1/evidence-packs"],
		Description: "Lists non-expired evidence packs with metadata only. Optional node_id and limit filters.",
		Parameters: []map[string]any{
			queryParameter("node_id", "Filter by endpoint id", map[string]any{"type": "string"}),
			queryParameter("limit", "Maximum packs to return (default 50, max 200)", map[string]any{"type": "integer"}),
		},
	}
	docs["GET /api/v1/evidence-packs/signing-key"] = routeDoc{
		Summary:     openAPIRouteSummary["GET /api/v1/evidence-packs/signing-key"],
		Description: "Returns the Ed25519 public key, key id and offline verification command for downloaded evidence packs.",
	}
	docs["GET /api/v1/evidence-packs/{id}"] = routeDoc{
		Summary: openAPIRouteSummary["GET /api/v1/evidence-packs/{id}"],
	}
	docs["GET /api/v1/evidence-packs/{id}/download"] = routeDoc{
		Summary:     openAPIRouteSummary["GET /api/v1/evidence-packs/{id}/download"],
		Description: "Returns the immutable signed JSON envelope with payload, public key, signature and payload SHA-256. Audited as evidence_pack.downloaded.",
	}
	docs["GET /api/v1/evidence-packs/{id}/report"] = routeDoc{
		Summary:     openAPIRouteSummary["GET /api/v1/evidence-packs/{id}/report"],
		Description: "Returns a self-contained printable HTML report of the evidence pack for browser print/PDF.",
	}
	docs["GET /api/v1/vulnerabilities"] = routeDoc{
		Summary: openAPIRouteSummary["GET /api/v1/vulnerabilities"],
		Parameters: []map[string]any{
			queryParameter("limit", "Maximum findings to return", map[string]any{"type": "integer"}),
		},
	}

	// --- Agent flow: enroll, sync, report results and fetch artifacts ---
	docs["POST /api/v1/agents/register"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/agents/register"],
		Description: "Public enrollment call. The body carries the one-use enrollment token; the response returns the persistent agent secret and (when the CA is enabled) an mTLS client certificate exactly once.",
		RequestBody: jsonRequestBody(oasRef("RegisterRequest"), map[string]any{
			"linux": map[string]any{
				"token": "op_enroll_<one-use-token>", "hostname": "lab-debian-13",
				"os_type": "linux", "os_version": "Debian 13", "arch": "amd64",
				"agent_version": "0.4.1", "agent_privilege": "root", "ring_id": "canary",
			},
		}, true),
		Responses: map[string]any{
			"201": jsonResponse("Endpoint registered", oasRef("RegisterResult"), map[string]any{
				"enrolled": map[string]any{
					"node_id":                    "c3d4e5f6-0000-4000-8000-000000000003",
					"agent_secret":               "op_agent_<54-character-secret>",
					"heartbeat_interval_seconds": 60,
					"server_time":                "2026-12-15T06:00:00Z",
					"certificate": map[string]any{
						"certificate": "PEM client certificate (issued once)",
						"private_key": "PEM private key (issued once)",
						"root_ca":     "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
						"serial":      "4a:7c:9e:11", "fingerprint": "SHA256:...", "expires_at": "2027-03-15T06:00:00Z",
					},
				},
			}),
		},
	}
	docs["POST /api/v1/agents/sync"] = routeDoc{
		Summary:     openAPIRouteSummary["POST /api/v1/agents/sync"],
		Description: "Protocol v2. Send presence, metadata and finished task results in one request; receive claimed tasks. Set long_poll=true to wait up to long_poll_seconds for new work. Gzip/deflate request bodies are accepted.",
		RequestBody: jsonRequestBody(oasRef("AgentSyncRequest"), map[string]any{
			"linux": map[string]any{
				"node_id": "c3d4e5f6-0000-4000-8000-000000000003", "status": "online",
				"arch": "amd64", "os_type": "linux", "agent_version": "0.4.1",
				"agent_privilege": "root", "protocol": "v2", "long_poll": true,
				"results": []any{
					map[string]any{
						"task_id": "d4e5f6a7-0000-4000-8000-000000000004",
						"status":  "succeeded", "exit_code": 0,
						"output": "Setting up openssl (3.5.1-1) ...\nVerifying installed version: openssl 3.5.1-1",
					},
				},
			},
		}, true),
		Responses: map[string]any{
			"200": jsonResponse("Presence recorded, results accepted and newly claimed tasks", oasRef("AgentSyncResponse"), map[string]any{
				"linux": map[string]any{
					"protocol": "v2", "server_time": "2026-12-15T06:00:01Z",
					"tasks": []any{
						map[string]any{
							"id":       "e5f6a7b8-0000-4000-8000-000000000005",
							"patch_id": "f6a7b8c9-0000-4000-8000-000000000006",
							"kind":     "INSTALL_PATCH", "status": "claimed",
							"package_name": "openssl", "current_version": "3.5.0-2", "target_version": "3.5.1-1",
							"advisory_id": "DSA-6000-1", "created_at": "2026-12-15T06:00:00Z",
						},
					},
					"heartbeat_interval_seconds": 60, "jitter_seconds": 15,
					"long_poll_seconds": 25, "results_accepted": 1,
				},
			}),
		},
	}
	docs["POST /api/v1/agents/heartbeat"] = routeDoc{
		Summary: openAPIRouteSummary["POST /api/v1/agents/heartbeat"],
		RequestBody: jsonRequestBody(oasRef("HeartbeatRequest"), map[string]any{
			"linux": map[string]any{
				"node_id": "c3d4e5f6-0000-4000-8000-000000000003", "status": "online",
				"arch": "amd64", "os_type": "linux", "agent_version": "0.4.1",
			},
		}, false),
		Responses: map[string]any{
			"200": jsonResponse("Heartbeat accepted", oasRef("HeartbeatResult"), map[string]any{
				"linux": map[string]any{
					"node_id":     "c3d4e5f6-0000-4000-8000-000000000003",
					"server_time": "2026-12-15T06:00:00Z", "pending_patches": 3,
					"pending_reboot": false, "next_heartbeat_seconds": 60,
				},
			}),
		},
	}
	docs["POST /api/v1/agents/inventory"] = routeDoc{
		Summary: openAPIRouteSummary["POST /api/v1/agents/inventory"],
		RequestBody: jsonRequestBody(oasRef("InventoryRequest"), map[string]any{
			"minimal": map[string]any{
				"host":   map[string]any{"hostname": "lab-debian-13", "os_type": "linux", "os_version": "Debian 13"},
				"apps":   []any{map[string]any{"name": "openssl", "version": "3.5.0-2", "source_manager": "apt"}},
				"checks": []any{map[string]any{"check_id": "firewall", "status": "pass", "evidence": "nftables active"}},
				"updates": []any{map[string]any{
					"package_name": "openssl", "current_version": "3.5.0-2",
					"target_version": "3.5.1-1", "severity": "high", "advisory_id": "OS-UPDATE:apt",
				}},
			},
		}, true),
	}
	docs["GET /api/v1/agents/tasks"] = routeDoc{
		Summary: openAPIRouteSummary["GET /api/v1/agents/tasks"],
		Responses: map[string]any{
			"200": jsonResponse("Claimed tasks", oasRef("TaskList"), map[string]any{
				"task": map[string]any{
					"tasks": []any{map[string]any{
						"id": "e5f6a7b8-0000-4000-8000-000000000005", "kind": "INSTALL_PATCH",
						"status": "claimed", "package_name": "openssl", "target_version": "3.5.1-1",
					}},
					"poll_seconds": 60,
				},
			}),
		},
	}
	docs["POST /api/v1/agents/tasks/{id}/result"] = routeDoc{
		Summary: openAPIRouteSummary["POST /api/v1/agents/tasks/{id}/result"],
		RequestBody: jsonRequestBody(oasRef("TaskResultRequest"), map[string]any{
			"succeeded": map[string]any{"status": "succeeded", "exit_code": 0, "output": "openssl is already the newest version (3.5.1-1)."},
		}, true),
		Responses: map[string]any{
			"200": jsonResponse("Result recorded", oasRef("TaskResultAccepted"), map[string]any{
				"accepted": map[string]any{"accepted": true},
			}),
		},
	}
	docs["GET /api/v1/agents/releases/manifest"] = routeDoc{
		Summary:     openAPIRouteSummary["GET /api/v1/agents/releases/manifest"],
		Description: "Ed25519-signed manifest of agent binaries. The public key is embedded in released agents; the manifest is cached and served from OPENPATCH_AGENT_DIR.",
		Responses: map[string]any{
			"200": jsonResponse("Signed agent release manifest", map[string]any{"type": "object"}, map[string]any{
				"manifest": map[string]any{
					"version": "0.4.1", "published_at": "2026-12-15T00:00:00Z",
					"assets": []any{map[string]any{
						"os": "linux", "arch": "amd64", "file": "openpatch-agent-linux-amd64",
						"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
					}},
				},
			}),
		},
	}
	return docs
}
