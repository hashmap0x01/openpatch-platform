package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/openpatch/server/internal/ai"
	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

const aiSystemPrompt = `You are OpenPatch Copilot, a defensive security operations assistant inside a self-hosted patch management and vulnerability assessment platform.

Rules:
- Use only the FLEET CONTEXT provided by the server. Do not invent hosts, CVE IDs, versions or patch results.
- If the context is insufficient, say exactly what is missing instead of guessing.
- Prefer CISA KEV findings, then EPSS, then CVSS and business ring impact.
- Never claim that a patch was approved, cached, pushed, installed or rolled back. Those actions require an operator.
- Write plain text with short headings or numbered steps. Keep the answer under 400 words.`

type resolvedAI struct {
	settings  ai.Settings
	source    string
	apiKeySet bool
	update    *store.AISettingsRecord
}

// resolveAI prefers saved database settings, then the environment, then a
// disabled state. A database row is authoritative even when it disables AI.
func (a *API) resolveAI(ctx context.Context) (*resolvedAI, error) {
	record, err := a.store.GetAISettings(ctx)
	switch {
	case err == nil:
		key := ""
		if record.APIKeyEncrypted != "" {
			if a.secrets == nil {
				return nil, errors.New("a saved API key exists but OPENPATCH_MASTER_KEY is not configured")
			}
			key, err = a.secrets.Decrypt(record.APIKeyEncrypted)
			if err != nil {
				return nil, fmt.Errorf("could not decrypt the saved API key: %w", err)
			}
		}
		return &resolvedAI{
			settings: ai.Settings{
				Enabled: record.Enabled,
				BaseURL: record.BaseURL,
				Model:   record.Model,
				APIKey:  key,
			},
			source:    "database",
			apiKeySet: record.APIKeyEncrypted != "",
			update:    record,
		}, nil
	case errors.Is(err, store.ErrNotFound):
		if strings.TrimSpace(a.cfg.OllamaEndpoint) != "" {
			return &resolvedAI{
				settings: ai.Settings{
					Enabled: true,
					BaseURL: a.cfg.OllamaEndpoint,
					Model:   a.cfg.OllamaModel,
					APIKey:  a.cfg.OllamaAPIKey,
				},
				source:    "environment",
				apiKeySet: a.cfg.OllamaAPIKey != "",
			}, nil
		}
		return &resolvedAI{
			settings: ai.Settings{Enabled: false, Model: a.cfg.OllamaModel},
			source:   "disabled",
		}, nil
	default:
		return nil, err
	}
}

func (a *API) aiSettingsView(resolved *resolvedAI) model.AISettings {
	view := model.AISettings{
		Enabled:   resolved.settings.Enabled,
		BaseURL:   resolved.settings.BaseURL,
		Model:     resolved.settings.Model,
		APIKeySet: resolved.apiKeySet,
		Source:    resolved.source,
	}
	if resolved.update != nil {
		view.UpdatedBy = resolved.update.UpdatedBy
		updated := resolved.update.UpdatedAt
		view.UpdatedAt = &updated
	}
	return view
}

func (a *API) getAISettings(w http.ResponseWriter, r *http.Request) {
	resolved, err := a.resolveAI(r.Context())
	if err != nil {
		writeError(w, http.StatusConflict, "ai_settings_unreadable", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":   a.aiSettingsView(resolved),
		"configured": resolved.settings.Enabled && resolved.settings.BaseURL != "" && resolved.settings.Model != "",
	})
}

func (a *API) putAISettings(w http.ResponseWriter, r *http.Request) {
	var req model.AIUpdate
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Model = strings.TrimSpace(req.Model)
	if req.BaseURL != "" {
		normalized, err := ai.NormalizeBaseURL(req.BaseURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_endpoint", err.Error())
			return
		}
		req.BaseURL = normalized
	}
	if req.Enabled && (req.BaseURL == "" || req.Model == "") {
		writeError(w, http.StatusBadRequest, "missing_model", "base URL and model are required to enable the copilot")
		return
	}

	existing, err := a.store.GetAISettings(r.Context())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the current AI settings")
		return
	}
	encryptedKey := ""
	if existing != nil {
		encryptedKey = existing.APIKeyEncrypted
	}
	switch {
	case req.ClearAPIKey:
		encryptedKey = ""
	case req.APIKey != "":
		if a.secrets == nil {
			writeError(w, http.StatusConflict, "master_key_missing", "set OPENPATCH_MASTER_KEY before saving an API key")
			return
		}
		encryptedKey, err = a.secrets.Encrypt(req.APIKey)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encryption_error", "could not encrypt the API key")
			return
		}
	}
	if req.BaseURL == "" {
		req.BaseURL = a.cfg.OllamaEndpoint
	}
	if req.Model == "" {
		req.Model = a.cfg.OllamaModel
	}
	if req.BaseURL == "" || req.Model == "" {
		writeError(w, http.StatusBadRequest, "missing_model", "base URL and model are required")
		return
	}

	actor, _ := a.actor(r)
	record, err := a.store.SaveAISettings(r.Context(), req, encryptedKey, actor)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_settings", err.Error())
		return
	}
	_ = a.store.RecordAudit(r.Context(), actor, "user", "integrations.ai_saved", "ai_settings", "default",
		clientIP(r), map[string]any{
			"enabled":     record.Enabled,
			"base_url":    record.BaseURL,
			"model":       record.Model,
			"api_key_set": record.APIKeyEncrypted != "",
		})
	resolved, err := a.resolveAI(r.Context())
	if err != nil {
		writeError(w, http.StatusConflict, "ai_settings_unreadable", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":   a.aiSettingsView(resolved),
		"configured": resolved.settings.Enabled && resolved.settings.BaseURL != "" && resolved.settings.Model != "",
	})
}

type aiOverride struct {
	BaseURL string `json:"base_url"`
	Model   string `json:"model"`
	APIKey  string `json:"api_key"`
}

// aiSettingsForTest overlays values typed in the form over the saved settings.
// This lets Test connection work before Save, and lets an operator try a key
// without storing it. A blank key reuses the sealed key when one exists.
func (a *API) aiSettingsForTest(w http.ResponseWriter, r *http.Request) (ai.Settings, bool, bool) {
	resolved, err := a.resolveAI(r.Context())
	if err != nil {
		writeError(w, http.StatusConflict, "ai_settings_unreadable", err.Error())
		return ai.Settings{}, false, false
	}
	var req aiOverride
	if r.Method == http.MethodPost && r.Body != nil {
		_ = decodeJSON(w, r, &req)
	}
	settings := resolved.settings
	overridden := false
	if strings.TrimSpace(req.BaseURL) != "" {
		normalized, err := ai.NormalizeBaseURL(req.BaseURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_endpoint", err.Error())
			return ai.Settings{}, false, false
		}
		settings.BaseURL = normalized
		overridden = true
	}
	if strings.TrimSpace(req.Model) != "" {
		settings.Model = strings.TrimSpace(req.Model)
		overridden = true
	}
	if strings.TrimSpace(req.APIKey) != "" {
		settings.APIKey = strings.TrimSpace(req.APIKey)
		overridden = true
	}
	// A test is an explicit request to contact the endpoint, even if the saved
	// configuration was left disabled.
	settings.Enabled = true
	if strings.TrimSpace(settings.BaseURL) == "" || strings.TrimSpace(settings.Model) == "" {
		writeError(w, http.StatusConflict, "ai_not_configured", "enter a base URL and model, or save them first")
		return ai.Settings{}, false, false
	}
	return settings, overridden, true
}

func (a *API) testAISettings(w http.ResponseWriter, r *http.Request) {
	settings, overridden, ok := a.aiSettingsForTest(w, r)
	if !ok {
		return
	}
	client := ai.New(settings)
	started := time.Now()
	body, err := client.Ping(r.Context())
	latency := time.Since(started).Milliseconds()
	actor, _ := a.actor(r)
	if err != nil {
		_ = a.store.RecordAudit(r.Context(), actor, "user", "integrations.ai_test_failed", "ai_settings", "default",
			clientIP(r), map[string]any{"model": client.Model(), "error": truncate(err.Error(), 300)})
		writeError(w, http.StatusBadGateway, "ai_unreachable", err.Error())
		return
	}
	_ = a.store.RecordAudit(r.Context(), actor, "user", "integrations.ai_tested", "ai_settings", "default",
		clientIP(r), map[string]any{"model": client.Model(), "latency_ms": latency})
	source := "saved"
	if overridden {
		source = "form"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"model":      client.Model(),
		"response":   truncate(body, 300),
		"latency_ms": latency,
		"source":     source,
	})
}

func (a *API) listAIModels(w http.ResponseWriter, r *http.Request) {
	settings, _, ok := a.aiSettingsForTest(w, r)
	if !ok {
		return
	}
	client := ai.New(settings)
	models, err := client.Models(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "ai_models_unavailable", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": models, "total": len(models)})
}

// aiChat is the single copilot entry point. It always answers: a configured
// model gets a real completion, and an unavailable model falls back to the
// deterministic analysis below with the failure stated in context_note.
func (a *API) aiChat(w http.ResponseWriter, r *http.Request) {
	var req model.AIChatRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Mode = strings.TrimSpace(req.Mode)
	if req.Mode == "" {
		req.Mode = "chat"
	}
	if req.NodeID == "" && req.Mode == "node" {
		writeError(w, http.StatusBadRequest, "missing_node", "node_id is required for a node brief")
		return
	}
	if strings.TrimSpace(req.Prompt) == "" && req.Mode != "node" && req.Mode != "fleet" {
		writeError(w, http.StatusBadRequest, "missing_prompt", "write a question first")
		return
	}

	started := time.Now()
	contextText, contextNote := a.aiContext(r.Context(), req)
	local := a.localAIAnswer(r.Context(), req)
	resolved, resolveErr := a.resolveAI(r.Context())

	response := model.AIChatResponse{
		Answer:     local,
		Model:      "local-rules",
		Source:     "local",
		Configured: false,
		Mode:       req.Mode,
	}
	if contextNote != "" {
		response.ContextNote = contextNote
	}

	if resolveErr != nil {
		response.ContextNote = strings.TrimSpace(response.ContextNote + " " + resolveErr.Error())
	} else if resolved.settings.Enabled && resolved.settings.BaseURL != "" && resolved.settings.Model != "" {
		response.Configured = true
		client := ai.New(resolved.settings)
		messages := []ai.Message{{Role: "system", Content: aiSystemPrompt}}
		if contextText != "" {
			messages = append(messages, ai.Message{Role: "system", Content: "FLEET CONTEXT (server-generated):\n" + contextText})
		}
		for _, turn := range trimHistory(req.History) {
			messages = append(messages, ai.Message{Role: turn.Role, Content: turn.Content})
		}
		messages = append(messages, ai.Message{Role: "user", Content: aiUserPrompt(req)})
		maxTokens := 1200
		if req.Mode == "recipe" || req.Mode == "root_cause" {
			maxTokens = 900
		}
		answer, err := client.Complete(r.Context(), messages, maxTokens)
		if err != nil {
			response.ContextNote = truncate("The model call failed, so this is the built-in local analysis. "+err.Error(), 500)
		} else {
			response.Answer = answer
			response.Model = client.Model()
			response.Source = "model"
			response.ContextNote = ""
		}
	} else {
		response.ContextNote = truncate(strings.TrimSpace(
			"No model endpoint is saved, so this is the built-in local analysis. Add a base URL, model and key on this page to use a real model. "+response.ContextNote), 500)
	}

	response.LatencyMS = time.Since(started).Milliseconds()
	actor, _ := a.actor(r)
	actorType := "system"
	if response.Source == "model" {
		actorType = "llm"
	}
	_ = a.store.RecordAudit(r.Context(), actor, actorType, "ai.chat", "copilot", req.Mode,
		clientIP(r), map[string]any{
			"mode":         req.Mode,
			"model":        response.Model,
			"source":       response.Source,
			"latency_ms":   response.LatencyMS,
			"prompt_chars": len(req.Prompt),
			"node_id":      req.NodeID,
			"used_context": contextText != "",
		})
	writeJSON(w, http.StatusOK, response)
}

func trimHistory(history []model.AIHistoryMessage) []model.AIHistoryMessage {
	if len(history) > 10 {
		history = history[len(history)-10:]
	}
	out := make([]model.AIHistoryMessage, 0, len(history))
	for _, turn := range history {
		role := strings.ToLower(strings.TrimSpace(turn.Role))
		if role != "user" && role != "assistant" {
			continue
		}
		content := strings.TrimSpace(turn.Content)
		if content == "" {
			continue
		}
		out = append(out, model.AIHistoryMessage{Role: role, Content: truncate(content, 2000)})
	}
	return out
}

func aiUserPrompt(req model.AIChatRequest) string {
	switch req.Mode {
	case "fleet":
		return "Write a fleet risk brief. Rank what to patch first and name the ring order. Use the supplied fleet context only."
	case "node":
		return "Write a risk and patch-priority brief for the endpoint named in the fleet context. Explain what to do first and what to verify."
	case "root_cause":
		if strings.TrimSpace(req.Prompt) != "" {
			return "Analyse this failed patch and give a root-cause checklist. Log or error text:\n" + truncate(req.Prompt, 8000)
		}
		return "Analyse this failed patch and give a root-cause checklist. Log or error text:\n" + truncate(req.Stderr, 8000)
	case "recipe":
		name := strings.TrimSpace(req.AppName)
		if name == "" {
			name = "the application"
		}
		installer := strings.TrimSpace(req.Installer)
		if installer == "" {
			installer = "msi"
		}
		return fmt.Sprintf("Write a silent install, silent uninstall and detection recipe for %s on %s using a %s installer. Include the exact commands and what to verify before running them.", name, firstNonEmpty(req.AppOS, "windows"), installer)
	default:
		return truncate(strings.TrimSpace(req.Prompt), 8000)
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max] + "…"
}

// aiContext builds a bounded, server-side snapshot of the fields the model is
// allowed to see. Nothing is uploaded by the browser beyond the question.
func (a *API) aiContext(ctx context.Context, req model.AIChatRequest) (string, string) {
	switch req.Mode {
	case "node":
		return a.nodeAIContext(ctx, req.NodeID)
	case "root_cause":
		return "", "The log text you pasted is the only context used."
	case "recipe":
		return "", "No fleet data is needed for a recipe."
	default:
		return a.fleetAIContext(ctx)
	}
}

func (a *API) fleetAIContext(ctx context.Context) (string, string) {
	totals, err := a.store.Totals(ctx, 0)
	if err != nil {
		return "", "The fleet summary could not be read."
	}
	nodes, err := a.store.ListNodes(ctx, store.NodeFilter{IncludeDetails: true, Limit: 500})
	if err != nil {
		return "", "The endpoint list could not be read."
	}
	rings, _ := a.store.ListRings(ctx)
	kev := true
	kevVulns, _ := a.store.ListVulnerabilities(ctx, store.VulnFilter{KEV: &kev, Limit: 15})
	allVulns, _ := a.store.ListVulnerabilities(ctx, store.VulnFilter{Limit: 200})

	var b strings.Builder
	fmt.Fprintf(&b, "Totals: %d endpoints, %d online, %d open findings, %d CISA KEV, %d missing patches.\n",
		totals.Nodes, totals.Online, totals.OpenVulns, totals.KEVVulns, countMissingPatches(nodes))
	for _, ring := range rings {
		fmt.Fprintf(&b, "Ring %s: %d endpoints, %d/%d patches installed, %d failures, failure budget %.1f%%, state %s, window %s.\n",
			ring.Name, ring.NodeCount, ring.Completed, ring.Total, ring.Failures,
			ring.MaxFailurePercent, ring.State, openWindow(ring.WithinWindow))
	}

	type exposure struct {
		node     model.Node
		critical int
		patches  int
	}
	ranked := make([]exposure, 0, len(nodes))
	for _, node := range nodes {
		ranked = append(ranked, exposure{
			node:     node,
			critical: node.CriticalVulnerabilities,
			patches:  node.PendingPatchesCount,
		})
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].critical != ranked[j].critical {
			return ranked[i].critical > ranked[j].critical
		}
		return ranked[i].patches > ranked[j].patches
	})
	b.WriteString("Highest-exposure endpoints:\n")
	for index, item := range ranked {
		if index >= 8 {
			break
		}
		fmt.Fprintf(&b, "- %s (%s, ring %s, status %s): %d open findings, %d missing patches, reboot pending %t.\n",
			item.node.Hostname, firstNonEmpty(item.node.OSVersion, item.node.OSType, "unknown OS"),
			firstNonEmpty(item.node.RingID, "unassigned"), item.node.Status, item.node.OpenVulnerabilities,
			item.patches, item.node.PendingReboot)
	}
	if len(kevVulns) > 0 {
		b.WriteString("Known-exploited findings in the local feed:\n")
		for _, vuln := range kevVulns {
			fmt.Fprintf(&b, "- %s (CVSS %.1f, EPSS %.3f): %s\n",
				vuln.CVEID, vuln.CVSSV3Score, vuln.EPSSScore, truncate(vuln.Description, 160))
		}
	}
	if len(allVulns) > 0 {
		b.WriteString("Other high findings:\n")
		for index, vuln := range allVulns {
			if index >= 8 {
				break
			}
			if vuln.IsCisaKEV {
				continue
			}
			fmt.Fprintf(&b, "- %s (CVSS %.1f, EPSS %.3f, severity %s)\n",
				vuln.CVEID, vuln.CVSSV3Score, vuln.EPSSScore, vuln.Severity)
		}
	}
	return truncate(b.String(), 9000), ""
}

func (a *API) nodeAIContext(ctx context.Context, nodeID string) (string, string) {
	node, err := a.store.GetNode(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", "That endpoint no longer exists."
		}
		return "", "That endpoint could not be read."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Endpoint %s (%s), OS %s build %s kernel %s, ring %s, status %s, enrolled %t, pending reboot %t.\n",
		node.Hostname, node.FQDN, node.OSVersion, node.OSBuild, node.KernelVersion,
		firstNonEmpty(node.RingID, "unassigned"), node.Status, node.Enrolled, node.PendingReboot)
	fmt.Fprintf(&b, "Counts: %d installed apps, %d missing patches, %d open findings, %d critical.\n",
		node.InstalledAppsCount, node.PendingPatchesCount, node.OpenVulnerabilities, node.CriticalVulnerabilities)
	if len(node.Patches) > 0 {
		b.WriteString("Missing patches:\n")
		for index, patch := range node.Patches {
			if index >= 12 {
				break
			}
			fmt.Fprintf(&b, "- %s %s -> %s (%s, %s, security %t)\n",
				patch.PackageName, patch.CurrentVersion, patch.TargetVersion, patch.Severity, patch.Status, patch.IsSecurity)
		}
	}
	if len(node.Vulnerabilities) > 0 {
		b.WriteString("Open findings:\n")
		for index, vuln := range node.Vulnerabilities {
			if index >= 12 {
				break
			}
			fmt.Fprintf(&b, "- %s CVSS %.1f EPSS %.3f KEV %t: %s\n",
				vuln.CVEID, vuln.CVSSV3Score, vuln.EPSSScore, vuln.IsCisaKEV, truncate(vuln.Description, 140))
		}
	}
	if len(node.ComplianceChecks) > 0 {
		b.WriteString("Hardening checks:\n")
		for index, check := range node.ComplianceChecks {
			if index >= 12 {
				break
			}
			fmt.Fprintf(&b, "- [%s] %s (%s): %s\n", check.Status, check.Title, check.Category, truncate(check.Evidence, 120))
		}
	}
	return truncate(b.String(), 9000), ""
}

func countMissingPatches(nodes []model.Node) int {
	total := 0
	for _, node := range nodes {
		total += node.PendingPatchesCount
	}
	return total
}

func openWindow(within bool) string {
	if within {
		return "open now"
	}
	return "closed"
}

// localAIAnswer is the deterministic fallback. It uses the same stored data as
// the dashboard, so the copilot never answers from sample text in live mode.
func (a *API) localAIAnswer(ctx context.Context, req model.AIChatRequest) string {
	switch req.Mode {
	case "node":
		return a.localNodeBrief(ctx, req.NodeID)
	case "root_cause":
		return localRootCause(firstNonEmpty(req.Prompt, req.Stderr))
	case "recipe":
		return localRecipe(req.AppName, req.AppOS, req.Installer)
	case "fleet":
		return a.localFleetBrief(ctx)
	default:
		lower := strings.ToLower(req.Prompt)
		switch {
		case strings.Contains(lower, "1603") || strings.Contains(lower, "root cause") || strings.Contains(lower, "fail"):
			return localRootCause(req.Prompt)
		case strings.Contains(lower, "recipe") || strings.Contains(lower, "silent") || strings.Contains(lower, "install"):
			return localRecipe(req.AppName, req.AppOS, req.Installer)
		default:
			return a.localFleetBrief(ctx)
		}
	}
}

func (a *API) localFleetBrief(ctx context.Context) string {
	totals, err := a.store.Totals(ctx, 0)
	if err != nil {
		return "The fleet summary could not be read. Check that the database is healthy, then try again."
	}
	nodes, _ := a.store.ListNodes(ctx, store.NodeFilter{IncludeDetails: true, Limit: 500})
	rings, _ := a.store.ListRings(ctx)
	kev := true
	kevVulns, _ := a.store.ListVulnerabilities(ctx, store.VulnFilter{KEV: &kev, Limit: 10})
	kevData := make([]string, 0, len(kevVulns))
	for _, vuln := range kevVulns {
		kevData = append(kevData, fmt.Sprintf("%s (CVSS %.1f, EPSS %.3f)", vuln.CVEID, vuln.CVSSV3Score, vuln.EPSSScore))
	}
	ranked := append([]model.Node(nil), nodes...)
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].CriticalVulnerabilities != ranked[j].CriticalVulnerabilities {
			return ranked[i].CriticalVulnerabilities > ranked[j].CriticalVulnerabilities
		}
		return ranked[i].PendingPatchesCount > ranked[j].PendingPatchesCount
	})
	lines := []string{
		fmt.Sprintf("Fleet snapshot: %d endpoints (%d online), %d open findings, %d known-exploited, %d missing patches.",
			totals.Nodes, totals.Online, totals.OpenVulns, totals.KEVVulns, countMissingPatches(nodes)),
	}
	if len(kevData) > 0 {
		lines = append(lines, "Start with the known-exploited items: "+strings.Join(kevData, ", ")+".")
	} else {
		lines = append(lines, "No CISA KEV findings are in the local feed yet. Rank the rest by EPSS, CVSS and ring impact.")
	}
	if len(ranked) > 0 {
		top := ranked[0]
		lines = append(lines, fmt.Sprintf("Most exposed endpoint: %s in ring %s with %d critical findings and %d missing patches.",
			top.Hostname, firstNonEmpty(top.RingID, "unassigned"), top.CriticalVulnerabilities, top.PendingPatchesCount))
	}
	if len(rings) > 0 {
		order := make([]string, 0, len(rings))
		for _, ring := range rings {
			status := ring.State
			if ring.Failures > 0 {
				status += fmt.Sprintf(", %d failures", ring.Failures)
			}
			if !ring.WithinWindow {
				status += ", window closed"
			}
			order = append(order, fmt.Sprintf("%s (%s)", ring.Name, status))
		}
		lines = append(lines, "Ring order: "+strings.Join(order, " → ")+". Approve to canary, verify the failure budget, then promote.")
	}
	lines = append(lines, "Verify the CVE-to-package match and test on the canary ring before approving production. This brief is local analysis; no model was called.")
	return strings.Join(lines, "\n\n")
}

func (a *API) localNodeBrief(ctx context.Context, nodeID string) string {
	node, err := a.store.GetNode(ctx, nodeID)
	if err != nil {
		return "That endpoint could not be read. Refresh the fleet and try again."
	}
	vulns := node.Vulnerabilities
	patches := make([]model.Patch, 0, len(node.Patches))
	for _, patch := range node.Patches {
		if patch.Status != "installed" {
			patches = append(patches, patch)
		}
	}
	kev := make([]string, 0)
	for _, vuln := range vulns {
		if vuln.IsCisaKEV {
			kev = append(kev, vuln.CVEID)
		}
	}
	top := model.NodeVuln{}
	for _, vuln := range vulns {
		if vuln.CVSSV3Score > top.CVSSV3Score {
			top = vuln
		}
	}
	failing := 0
	for _, check := range node.ComplianceChecks {
		if check.Status != "pass" {
			failing++
		}
	}
	lines := []string{
		fmt.Sprintf("Prioritise %s in the %s ring: %d open findings, %d missing patches, %d failing hardening checks%s.",
			node.Hostname, firstNonEmpty(node.RingID, "unassigned"), len(vulns), len(patches), failing,
			map[bool]string{true: ", and a pending reboot", false: ""}[node.PendingReboot]),
	}
	if len(kev) > 0 {
		lines = append(lines, "Known-exploited first: "+strings.Join(kev, ", ")+". CISA KEV membership outweighs raw CVSS.")
	} else {
		lines = append(lines, "No known-exploited findings on this endpoint; rank the rest by EPSS and business ring.")
	}
	if top.CVEID != "" {
		lines = append(lines, fmt.Sprintf("Highest CVSS item: %s at %.1f. Confirm the fixed version is cached before the next maintenance window.", top.CVEID, top.CVSSV3Score))
	}
	if node.PendingReboot {
		lines = append(lines, "Clear the pending reboot before the next install; 1603 failures often start with an unreconciled rename operation.")
	}
	lines = append(lines, "Verify the CVE-to-package match, then test the same patch on the canary ring. This brief is local analysis; no model was called.")
	return strings.Join(lines, "\n\n")
}

func localRootCause(text string) string {
	lower := strings.ToLower(text)
	lines := []string{"Likely causes to check, in order:"}
	switch {
	case strings.Contains(lower, "1603"):
		lines = append(lines,
			"1. A reboot is already pending. Clear the pending file-rename key, reboot and retry.",
			"2. The service account lacks local admin or write access to the installer cache.",
			"3. The package does not match the OS build or architecture.",
			"4. Antivirus or another MSI transaction locked the installer cache.")
	case strings.Contains(lower, "1618"):
		lines = append(lines,
			"1. Another Windows Installer transaction is already running; wait for it or stop the conflicting install.",
			"2. Group Policy software installation may be holding the mutex during logon.")
	case strings.Contains(lower, "0x80070005") || strings.Contains(lower, "access is denied"):
		lines = append(lines,
			"1. The agent or installer is not running with the required local administrator rights.",
			"2. File-system or registry ACLs deny the service account.",
			"3. Endpoint protection blocked the package; check its quarantine log.")
	case strings.Contains(lower, "0x800f0922") || strings.Contains(lower, "cbs"):
		lines = append(lines,
			"1. The system reserved partition may be full or the component store is corrupt.",
			"2. Check CBS.log for the failing component and run DISM component-store repair.",
			"3. Confirm the update matches the installed Windows build.")
	case strings.Contains(lower, "dpkg") || strings.Contains(lower, "apt") || strings.Contains(lower, "unmet dependencies"):
		lines = append(lines,
			"1. An earlier package left a half-configured state; run dpkg --configure -a and apt --fix-broken install.",
			"2. Check for held packages and a full /boot or /var partition.",
			"3. Confirm the local repository override points at this server and its GPG key is trusted.")
	default:
		lines = append(lines,
			"1. Confirm the exit code and the exact package version from the agent task result.",
			"2. Check free disk space, pending reboots and whether the installer is already running.",
			"3. Confirm the cached checksum matches the approved package and that the agent can reach it.",
			"4. Re-run on the canary endpoint with verbose logging, then compare with a successful host.")
	}
	lines = append(lines, "Collect the installer log (CBS, WindowsUpdate.log on Windows; apt/dpkg logs on Linux), then retry on the canary ring. This is local guidance, not a model diagnosis.")
	return strings.Join(lines, "\n")
}

func localRecipe(name, osName, installer string) string {
	app := strings.TrimSpace(name)
	if app == "" {
		app = "Application"
	}
	osName = strings.ToLower(strings.TrimSpace(osName))
	installer = strings.ToLower(strings.TrimSpace(installer))
	switch {
	case osName == "linux" && (installer == "deb" || installer == "rpm"):
		return fmt.Sprintf("Suggested recipe for %s (%s):\n\nInstall: dpkg -i %s.deb  (or rpm -Uvh %s.rpm)\nUninstall: dpkg -r %s  (or rpm -e %s)\nDetect: dpkg-query -W -f='${Version}' %s  (or rpm -q %s)\n\nVerify the SHA-256 against the approved cache row, test on canary, and keep the previous package for rollback.",
			app, strings.ToUpper(installer), app, app, app, app, app, app)
	case osName == "macos":
		return fmt.Sprintf("Suggested recipe for %s (pkg or dmg):\n\nInstall: installer -pkg %s.pkg -target /\nUninstall: remove the receipt with pkgutil --forget <receipt-id> and delete the app bundle\nDetect: pkgutil --pkg-info <receipt-id> or read the bundle's CFBundleShortVersionString\n\nConfirm the package signature, test on canary, and keep the previous version for rollback.",
			app, app)
	default:
		if installer == "exe" {
			return fmt.Sprintf("Suggested recipe for %s (EXE):\n\nInstall: %s-setup.exe /S /allusers\nUninstall: use the vendor uninstall string from the Uninstall registry key\nDetect: reg query \"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\" /s /f \"%s\"\n\nMany EXE installers use a different silent switch; confirm it with the vendor documentation. Test on canary and keep a rollback copy.",
				app, app, app)
		}
		return fmt.Sprintf("Suggested recipe for %s (MSI):\n\nInstall: msiexec /i %s.msi /qn /norestart ALLUSERS=1\nUninstall: msiexec /x {PRODUCT-GUID} /qn /norestart\nDetect: reg query \"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\" /s /f \"%s\" /v DisplayVersion\n\nStore the SHA-256, test on canary, and keep the previous installer for rollback. A model can refine this recipe but an operator must review it.",
			app, app, app)
	}
}

func (a *API) dashboardTrend(w http.ResponseWriter, r *http.Request) {
	days := queryInt(r, "days", 30)
	points, err := a.store.ExposureTrend(r.Context(), days)
	if err != nil {
		a.log.Error("exposure trend", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the exposure trend")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"points": points, "days": len(points)})
}
