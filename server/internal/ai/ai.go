// Package ai is the optional OpenAI-compatible model client used by the
// copilot. It speaks the /v1/chat/completions shape used by Ollama, vLLM,
// LocalAI and hosted OpenAI-compatible gateways.
//
// The package never logs or returns the API key. A missing endpoint is not an
// error at the call site: the HTTP layer falls back to deterministic local
// analysis, so every copilot action still answers.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var (
	ErrNotConfigured = errors.New("no model endpoint is configured")
	ErrBadEndpoint   = errors.New("model endpoint must be an http or https URL")
)

type Settings struct {
	Enabled bool
	BaseURL string
	Model   string
	APIKey  string
}

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type Client struct {
	settings Settings
	http     *http.Client
}

func New(settings Settings) *Client {
	return &Client{
		settings: settings,
		http: &http.Client{
			Timeout: 90 * time.Second,
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				MaxIdleConns:          10,
				IdleConnTimeout:       60 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ResponseHeaderTimeout: 75 * time.Second,
			},
		},
	}
}

func (c *Client) Configured() bool {
	return c.settings.Enabled && strings.TrimSpace(c.settings.BaseURL) != "" && strings.TrimSpace(c.settings.Model) != ""
}

func (c *Client) Model() string { return strings.TrimSpace(c.settings.Model) }

// NormalizeBaseURL accepts a host, a host with /v1, or a full
// /v1/chat/completions URL and returns a canonical /v1 base.
func NormalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ErrNotConfigured
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "", ErrBadEndpoint
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", ErrBadEndpoint
	}
	if parsed.User != nil {
		return "", errors.New("model endpoint must not contain credentials in the URL; use the API key field")
	}
	path := strings.TrimRight(parsed.Path, "/")
	path = strings.TrimSuffix(path, "/chat/completions")
	if !strings.HasSuffix(path, "/v1") {
		path += "/v1"
	}
	parsed.Path = path
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return strings.TrimRight(parsed.String(), "/"), nil
}

func (c *Client) endpoint(suffix string) (string, error) {
	base, err := NormalizeBaseURL(c.settings.BaseURL)
	if err != nil {
		return "", err
	}
	return base + suffix, nil
}

type completionRequest struct {
	Model       string    `json:"model"`
	Messages    []Message `json:"messages"`
	Stream      bool      `json:"stream"`
	Temperature float64   `json:"temperature,omitempty"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
}

type completionResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

// Complete sends a chat completion and returns the assistant text. The error
// text is bounded and never includes the key.
func (c *Client) Complete(ctx context.Context, messages []Message, maxTokens int) (string, error) {
	if !c.Configured() {
		return "", ErrNotConfigured
	}
	endpoint, err := c.endpoint("/chat/completions")
	if err != nil {
		return "", err
	}
	payload := completionRequest{
		Model:       c.Model(),
		Messages:    messages,
		Stream:      false,
		Temperature: 0.2,
		MaxTokens:   maxTokens,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 85*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "OpenPatch/1.0")
	if c.settings.APIKey != "" {
		request.Header.Set("Authorization", "Bearer "+c.settings.APIKey)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return "", fmt.Errorf("could not reach the model endpoint: %w", sanitize(err))
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		detail := strings.TrimSpace(string(body))
		// Some providers (e.g. OpenCode) include rate-limit/quota messages in 200/4xx bodies; surface clearly.
		if len(detail) > 500 {
			detail = detail[:500] + "…"
		}
		if response.StatusCode == 429 {
			return "", fmt.Errorf("model endpoint rate limited (429): %s", detail)
		}
		return "", fmt.Errorf("model endpoint returned %d: %s", response.StatusCode, detail)
	}
	var decoded completionResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return "", fmt.Errorf("model endpoint returned an unreadable response: %w", err)
	}
	if decoded.Error != nil && decoded.Error.Message != "" {
		return "", fmt.Errorf("model endpoint error: %s", decoded.Error.Message)
	}
	if len(decoded.Choices) == 0 || strings.TrimSpace(decoded.Choices[0].Message.Content) == "" {
		return "", errors.New("model returned an empty completion")
	}
	return strings.TrimSpace(decoded.Choices[0].Message.Content), nil
}

// Ping asks the model for a tiny completion because many gateways do not
// expose a meaningful /models route.
func (c *Client) Ping(ctx context.Context) (string, error) {
	return c.Complete(ctx, []Message{
		{Role: "system", Content: "Reply with exactly: OPENPATCH_OK"},
		{Role: "user", Content: "Connection test."},
	}, 24)
}

// Models lists model ids when the endpoint implements the OpenAI /models
// route. An unsupported route is reported, not treated as a connection test.
func (c *Client) Models(ctx context.Context) ([]string, error) {
	endpoint, err := c.endpoint("/models")
	if err != nil {
		return nil, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "OpenPatch/1.0")
	if c.settings.APIKey != "" {
		request.Header.Set("Authorization", "Bearer "+c.settings.APIKey)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("could not reach the model endpoint: %w", sanitize(err))
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		detail := strings.TrimSpace(string(body))
		if len(detail) > 300 { detail = detail[:300] + "…" }
		if response.StatusCode == 429 {
			return nil, fmt.Errorf("model endpoint rate limited (429) listing models: %s", detail)
		}
		return nil, fmt.Errorf("model endpoint returned %d for /models: %s", response.StatusCode, detail)
	}
	var decoded struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("unreadable /models response: %w", err)
	}
	out := make([]string, 0, len(decoded.Data)+len(decoded.Models))
	for _, item := range decoded.Data {
		if item.ID != "" {
			out = append(out, item.ID)
		}
	}
	for _, item := range decoded.Models {
		if item.Name != "" {
			out = append(out, item.Name)
		}
	}
	return out, nil
}

func sanitize(err error) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	if len(text) > 300 {
		text = text[:300] + "…"
	}
	return errors.New(text)
}
