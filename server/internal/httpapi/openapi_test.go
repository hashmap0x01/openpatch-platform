package httpapi

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openpatch/server/internal/config"
)

func testAPI() *API {
	return &API{cfg: config.Config{}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestOpenAPIDocumentCoversEveryRoute(t *testing.T) {
	api := testAPI()
	specs := api.routeSpecs()
	doc := buildOpenAPIDocument(specs)
	if doc["openapi"] != "3.0.3" {
		t.Fatalf("openapi version = %v", doc["openapi"])
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatal("paths missing from document")
	}
	operationIDs := map[string]string{}
	operations := 0
	for _, rt := range specs {
		item, ok := paths[rt.Path].(map[string]any)
		if !ok {
			t.Fatalf("route %s %s missing from OpenAPI paths", rt.Method, rt.Path)
		}
		op, ok := item[strings.ToLower(rt.Method)].(map[string]any)
		if !ok {
			t.Fatalf("operation %s %s missing from OpenAPI document", rt.Method, rt.Path)
		}
		operations++
		id, _ := op["operationId"].(string)
		if id == "" {
			t.Fatalf("%s %s has no operationId", rt.Method, rt.Path)
		}
		if previous, dup := operationIDs[id]; dup {
			t.Fatalf("duplicate operationId %q for %s and %s %s", id, previous, rt.Method, rt.Path)
		}
		operationIDs[id] = rt.Method + " " + rt.Path
		if _, ok := op["responses"].(map[string]any); !ok {
			t.Fatalf("%s %s has no responses", rt.Method, rt.Path)
		}
		if _, ok := op["security"]; !ok {
			t.Fatalf("%s %s has no security field", rt.Method, rt.Path)
		}
		// Every {param} in the route path must be declared as a path parameter.
		declared := map[string]bool{}
		if params, ok := op["parameters"].([]map[string]any); ok {
			for _, p := range params {
				if name, _ := p["name"].(string); p["in"] == "path" {
					declared[name] = true
				}
			}
		}
		for _, match := range pathParameterPattern.FindAllStringSubmatch(rt.Path, -1) {
			if !declared[match[1]] {
				t.Fatalf("%s %s does not declare path parameter %q", rt.Method, rt.Path, match[1])
			}
		}
		if rt.Auth == routeOperator && rt.Permission != "" {
			if got := op["x-openpatch-permission"]; got != rt.Permission {
				t.Fatalf("%s %s permission = %v, want %q", rt.Method, rt.Path, got, rt.Permission)
			}
		}
	}
	total := 0
	for _, item := range paths {
		total += len(item.(map[string]any))
	}
	if total != operations {
		t.Fatalf("document has %d operations, route table has %d", total, operations)
	}
}

func TestOpenAPIDocumentHasFlowsAndExamples(t *testing.T) {
	doc := buildOpenAPIDocument(testAPI().routeSpecs())
	components := doc["components"].(map[string]any)
	schemes := components["securitySchemes"].(map[string]any)
	bearer := schemes["bearerAuth"].(map[string]any)["description"].(string)
	if !strings.Contains(bearer, "op_api_") || !strings.Contains(bearer, "OPENPATCH_ADMIN_TOKEN") {
		t.Fatalf("bearerAuth description does not explain admin token and scoped API tokens: %q", bearer)
	}
	if _, ok := schemes["agentToken"]; !ok {
		t.Fatal("agentToken security scheme missing")
	}
	schemas := components["schemas"].(map[string]any)
	for _, name := range []string{"APIToken", "APITokenIssued", "CreateAPITokenRequest", "AgentSyncRequest", "AgentSyncResponse", "RegisterRequest", "RegisterResult", "Error", "Health"} {
		if _, ok := schemas[name]; !ok {
			t.Fatalf("schema %q missing from components", name)
		}
	}

	paths := doc["paths"].(map[string]any)
	hasExamples := func(path, method, where string) bool {
		item := paths[path].(map[string]any)[method].(map[string]any)
		switch where {
		case "request":
			body, ok := item["requestBody"].(map[string]any)
			if !ok {
				return false
			}
			media := body["content"].(map[string]any)["application/json"].(map[string]any)
			examples, ok := media["examples"].(map[string]any)
			return ok && len(examples) > 0
		case "response":
			responses := item["responses"].(map[string]any)
			for _, raw := range responses {
				response := raw.(map[string]any)
				content, ok := response["content"].(map[string]any)
				if !ok {
					continue
				}
				media, ok := content["application/json"].(map[string]any)
				if !ok {
					continue
				}
				examples, ok := media["examples"].(map[string]any)
				if ok && len(examples) > 0 {
					return true
				}
			}
			return false
		}
		return false
	}

	// Operator flow: sign in, create a scoped API token, list endpoints, act on a patch.
	for _, check := range []struct {
		path, method, where string
	}{
		{"/api/v1/auth/login", "post", "request"},
		{"/api/v1/auth/login", "post", "response"},
		{"/api/v1/api-tokens", "post", "request"},
		{"/api/v1/api-tokens", "post", "response"},
		{"/api/v1/api-tokens", "get", "response"},
		{"/api/v1/api-tokens/{id}", "delete", "response"},
		{"/api/v1/nodes", "get", "response"},
		{"/api/v1/patches/{id}/actions", "post", "request"},
		{"/api/v1/patches/{id}/actions", "post", "response"},
		{"/api/v1/nodes/{id}/reboot", "post", "request"},
		{"/api/v1/nodes/{id}/reboot", "post", "response"},
		{"/api/v1/tokens", "post", "request"},
	} {
		if !hasExamples(check.path, check.method, check.where) {
			t.Fatalf("operator flow example missing: %s %s %s", check.method, check.path, check.where)
		}
	}
	// Agent flow: enroll, sync, report a task result, poll legacy tasks.
	for _, check := range []struct {
		path, method, where string
	}{
		{"/api/v1/agents/register", "post", "request"},
		{"/api/v1/agents/register", "post", "response"},
		{"/api/v1/agents/sync", "post", "request"},
		{"/api/v1/agents/sync", "post", "response"},
		{"/api/v1/agents/heartbeat", "post", "response"},
		{"/api/v1/agents/inventory", "post", "request"},
		{"/api/v1/agents/tasks/{id}/result", "post", "request"},
		{"/api/v1/agents/tasks", "get", "response"},
	} {
		if !hasExamples(check.path, check.method, check.where) {
			t.Fatalf("agent flow example missing: %s %s %s", check.method, check.path, check.where)
		}
	}
}

func TestOpenAPIEndpointServesGeneratedJSON(t *testing.T) {
	api := testAPI()
	handler := api.Routes()

	// The document is public so client generators can fetch it without a token.
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if ct := recorder.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type = %q", ct)
	}
	var doc map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	paths := doc["paths"].(map[string]any)
	apiTokens := paths["/api/v1/api-tokens"].(map[string]any)
	post := apiTokens["post"].(map[string]any)
	if post["x-openpatch-permission"] != "api_tokens:write" {
		t.Fatalf("POST /api/v1/api-tokens permission = %v", post["x-openpatch-permission"])
	}
	security := post["security"].([]any)
	if len(security) != 1 || security[0].(map[string]any)["bearerAuth"] == nil {
		t.Fatalf("POST /api/v1/api-tokens security = %#v", security)
	}

	// Scoped token routes are covered and the metrics route names its permission.
	metrics := paths["/metrics"].(map[string]any)["get"].(map[string]any)
	if metrics["x-openpatch-permission"] != "metrics:read" {
		t.Fatalf("GET /metrics permission = %v", metrics["x-openpatch-permission"])
	}
}

func TestAPITokenPrincipalActor(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil)
	req = withPrincipal(req, &Principal{Role: "patch-operator", Via: "api_token", TokenPrefix: "op_api_ab12cd34"})
	actor, actorType := testAPI().actor(req)
	if actor != "api_token:op_api_ab12cd34" || actorType != "user" {
		t.Fatalf("actor = %q/%q, want api_token:op_api_ab12cd34/user", actor, actorType)
	}
}
