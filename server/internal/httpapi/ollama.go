package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/openpatch/server/internal/config"
)

// ollamaCompletion calls an OpenAI-compatible endpoint. It is deliberately
// optional: a missing local model never blocks patch operations.
func ollamaCompletion(ctx context.Context, cfg config.Config, prompt string) (string, error) {
	payload := map[string]any{
		"model": cfg.OllamaModel,
		"messages": []map[string]string{
			{"role": "system", "content": "You are a concise security operations analyst. Do not invent facts."},
			{"role": "user", "content": prompt},
		},
		"stream": false,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost,
		strings.TrimRight(cfg.OllamaEndpoint, "/")+"/v1/chat/completions", bytes.NewReader(encoded))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	if cfg.OllamaAPIKey != "" {
		request.Header.Set("Authorization", "Bearer "+cfg.OllamaAPIKey)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return "", fmt.Errorf("Ollama returned %d: %s", response.StatusCode, strings.TrimSpace(string(message)))
	}
	var decoded struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&decoded); err != nil {
		return "", err
	}
	if len(decoded.Choices) == 0 || strings.TrimSpace(decoded.Choices[0].Message.Content) == "" {
		return "", fmt.Errorf("Ollama returned an empty completion")
	}
	return strings.TrimSpace(decoded.Choices[0].Message.Content), nil
}
