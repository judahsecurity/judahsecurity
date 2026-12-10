// Package llm provides the LLM provider abstraction and concrete
// implementations for Anthropic (Claude) and OpenAI (GPT).
//
// Both implementations enforce structured JSON output via the provider's
// native schema enforcement (Anthropic tool_use, OpenAI response_format).
// The module.LLMProvider interface is deliberately minimal so callers
// never import provider SDKs directly — only this package does.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/your-org/aegis-oracle/pkg/module"
)

// disabledProvider is an LLMProvider used when no API keys are configured.
// The HTTP server still listens so /health succeeds and operators get a clear
// signal; analysis endpoints return the wrapped error from CompleteJSON.
type disabledProvider struct{ err error }

// Disabled returns a provider that always fails CompleteJSON with err.
// Callers should wrap err with context before passing.
func Disabled(err error) module.LLMProvider {
	if err == nil {
		err = fmt.Errorf("no API key configured")
	}
	return disabledProvider{err: err}
}

func (d disabledProvider) CompleteJSON(ctx context.Context, req module.JSONRequest) (module.JSONResponse, error) {
	_ = ctx
	_ = req
	return module.JSONResponse{}, fmt.Errorf("llm: %w", d.err)
}

// Config selects and configures the active provider(s).
type Config struct {
	Provider  string          `yaml:"provider"` // "anthropic" | "openai" | "deepseek" | "ollama" | "auto"
	Anthropic AnthropicConfig `yaml:"anthropic"`
	OpenAI    OpenAIConfig    `yaml:"openai"`
	// OpenAI-compatible fallbacks, tried after Anthropic and OpenAI in "auto".
	DeepSeek OpenAIConfig `yaml:"deepseek"` // or set DEEPSEEK_API_KEY
	Ollama   OpenAIConfig `yaml:"ollama"`   // enabled when base_url is set (OLLAMA_FALLBACK_ENABLED)
}

type AnthropicConfig struct {
	APIKey  string `yaml:"api_key"`  // or set ANTHROPIC_API_KEY
	Model   string `yaml:"model"`    // default: "claude-sonnet-4-6"
	BaseURL string `yaml:"base_url"` // override for testing
}

type OpenAIConfig struct {
	APIKey  string `yaml:"api_key"` // or set OPENAI_API_KEY
	Model   string `yaml:"model"`   // default: "gpt-4o"
	BaseURL string `yaml:"base_url"`
	// JSONMode is "schema" (OpenAI structured outputs, the default) or
	// "object": plain JSON mode with the schema given in the system prompt,
	// for OpenAI-compatible APIs without json_schema (DeepSeek, Ollama).
	JSONMode string `yaml:"json_mode"`
	// FixedModel ignores per-request model names, which belong to the
	// primary provider (a "claude-..." name means nothing to DeepSeek).
	FixedModel bool `yaml:"-"`
}

// newDeepSeek is DeepSeek's OpenAI-compatible chat API in plain JSON mode.
func newDeepSeek(cfg OpenAIConfig) (*openAIProvider, error) {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://api.deepseek.com"
	}
	if cfg.Model == "" {
		cfg.Model = "deepseek-chat"
	}
	cfg.JSONMode = "object"
	cfg.FixedModel = true
	return newOpenAI(cfg)
}

// newOllama is a local Ollama daemon's OpenAI-compatible API in plain JSON mode.
func newOllama(cfg OpenAIConfig) (*openAIProvider, error) {
	if cfg.BaseURL == "" {
		return nil, fmt.Errorf("ollama: base_url is required")
	}
	// The backend's OLLAMA_BASE_URL ends in /v1; this client adds /v1 itself.
	cfg.BaseURL = strings.TrimSuffix(strings.TrimRight(cfg.BaseURL, "/"), "/v1")
	if cfg.Model == "" {
		cfg.Model = "qwen2.5:14b"
	}
	if cfg.APIKey == "" {
		cfg.APIKey = "ollama" // Ollama ignores the key; the client requires one.
	}
	cfg.JSONMode = "object"
	cfg.FixedModel = true
	return newOpenAI(cfg)
}

// New returns a provider from config. If provider == "auto" it builds a
// request-scoped fallback chain in preference order, rather than permanently
// selecting one provider at startup.
func New(cfg Config) (module.LLMProvider, error) {
	switch strings.ToLower(cfg.Provider) {
	case "anthropic":
		return newAnthropic(cfg.Anthropic)
	case "openai":
		return newOpenAI(cfg.OpenAI)
	case "deepseek":
		return newDeepSeek(cfg.DeepSeek)
	case "ollama":
		return newOllama(cfg.Ollama)
	case "auto", "":
		var providers []namedProvider
		if cfg.Anthropic.APIKey != "" {
			p, err := newAnthropic(cfg.Anthropic)
			if err != nil {
				return nil, err
			}
			providers = append(providers, namedProvider{name: "anthropic", provider: p})
		}
		if cfg.OpenAI.APIKey != "" {
			p, err := newOpenAI(cfg.OpenAI)
			if err != nil {
				return nil, err
			}
			providers = append(providers, namedProvider{name: "openai", provider: p})
		}
		if cfg.DeepSeek.APIKey != "" {
			p, err := newDeepSeek(cfg.DeepSeek)
			if err != nil {
				return nil, err
			}
			providers = append(providers, namedProvider{name: "deepseek", provider: p})
		}
		if cfg.Ollama.BaseURL != "" {
			p, err := newOllama(cfg.Ollama)
			if err != nil {
				return nil, err
			}
			providers = append(providers, namedProvider{name: "ollama", provider: p})
		}
		switch len(providers) {
		case 0:
			return nil, fmt.Errorf("llm: no provider configured (set ANTHROPIC_API_KEY, OPENAI_API_KEY or DEEPSEEK_API_KEY, or enable Ollama)")
		case 1:
			return providers[0].provider, nil
		default:
			return &fallbackProvider{providers: providers}, nil
		}
	default:
		return nil, fmt.Errorf("llm: unknown provider %q", cfg.Provider)
	}
}

type namedProvider struct {
	name     string
	provider module.LLMProvider
}

type fallbackProvider struct {
	providers []namedProvider
}

func (f *fallbackProvider) CompleteJSON(ctx context.Context, req module.JSONRequest) (module.JSONResponse, error) {
	var errs []string
	for _, p := range f.providers {
		resp, err := p.provider.CompleteJSON(ctx, req)
		if err == nil {
			return resp, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", p.name, err))
		if !shouldTryNextProvider(err) {
			break
		}
	}
	return module.JSONResponse{}, fmt.Errorf(
		"LLM analysis could not be completed: all configured providers failed. Check provider credentials or billing (Anthropic, OpenAI, DeepSeek) or the Ollama fallback. Details: %s",
		strings.Join(errs, " | "),
	)
}

func shouldTryNextProvider(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "credit balance"),
		strings.Contains(s, "insufficient_quota"),
		strings.Contains(s, "billing"),
		strings.Contains(s, "quota"),
		strings.Contains(s, "rate limit"),
		strings.Contains(s, "rate_limit"),
		strings.Contains(s, "overloaded"),
		strings.Contains(s, "temporarily"),
		strings.Contains(s, "timeout"),
		strings.Contains(s, "http 400"),
		strings.Contains(s, "http 401"),
		strings.Contains(s, "http 403"),
		strings.Contains(s, "http 429"),
		strings.Contains(s, "http 500"),
		strings.Contains(s, "http 502"),
		strings.Contains(s, "http 503"),
		strings.Contains(s, "http 504"):
		return true
	default:
		return false
	}
}

// ─────────────────────────── Anthropic ─────────────────────────────────

type anthropicProvider struct {
	apiKey  string
	model   string
	baseURL string
	client  *http.Client
}

func newAnthropic(cfg AnthropicConfig) (*anthropicProvider, error) {
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("anthropic: api_key is required")
	}
	model := cfg.Model
	if model == "" {
		model = "claude-sonnet-4-6"
	}
	base := cfg.BaseURL
	if base == "" {
		base = "https://api.anthropic.com"
	}
	return &anthropicProvider{
		apiKey:  cfg.APIKey,
		model:   model,
		baseURL: strings.TrimRight(base, "/"),
		client:  &http.Client{Timeout: 120 * time.Second},
	}, nil
}

// CompleteJSON sends a structured-output request to Anthropic using
// tool_use to enforce the JSON schema. The response content is always
// the raw JSON matching the provided schema.
func (a *anthropicProvider) CompleteJSON(ctx context.Context, req module.JSONRequest) (module.JSONResponse, error) {
	model := req.Model
	if model == "" {
		model = a.model
	}
	maxTok := req.MaxTokens
	if maxTok == 0 {
		maxTok = 4096
	}

	// Wrap the caller's schema as an Anthropic tool definition.
	// By asking the model to call "produce_analysis", the response is
	// always structured JSON — no prose escapes.
	tool := map[string]any{
		"name":         "produce_analysis",
		"description":  "Produce the structured analysis as defined by the input_schema.",
		"input_schema": req.Schema,
	}

	body := map[string]any{
		"model":      model,
		"max_tokens": maxTok,
		"system":     req.System,
		"messages": []map[string]any{
			{"role": "user", "content": req.User},
		},
		"tools":       []any{tool},
		"tool_choice": map[string]string{"type": "tool", "name": "produce_analysis"},
	}

	respBody, err := a.post(ctx, "/v1/messages", body)
	if err != nil {
		return module.JSONResponse{}, err
	}

	// Parse Anthropic response.
	var ar struct {
		Model      string `json:"model"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
		Content []struct {
			Type  string          `json:"type"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
	}
	if err := json.Unmarshal(respBody, &ar); err != nil {
		return module.JSONResponse{}, fmt.Errorf("decode anthropic response: %w", err)
	}

	var content string
	for _, block := range ar.Content {
		if block.Type == "tool_use" && len(block.Input) > 0 {
			content = string(block.Input)
			break
		}
	}
	if content == "" {
		return module.JSONResponse{}, fmt.Errorf("anthropic: no tool_use block in response (stop=%s)", ar.StopReason)
	}

	return module.JSONResponse{
		Content:    content,
		Model:      ar.Model,
		StopReason: ar.StopReason,
		TokenUsage: module.TokenUsage{
			Input:  ar.Usage.InputTokens,
			Output: ar.Usage.OutputTokens,
		},
	}, nil
}

func (a *anthropicProvider) post(ctx context.Context, path string, body any) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.baseURL+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", a.apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("anthropic: HTTP %d: %s", resp.StatusCode, rb)
	}
	return rb, nil
}

// ─────────────────────────── OpenAI ────────────────────────────────────

type openAIProvider struct {
	apiKey     string
	model      string
	baseURL    string
	client     *http.Client
	jsonObject bool // plain JSON mode with the schema in the prompt
	fixedModel bool // ignore per-request model names
}

func newOpenAI(cfg OpenAIConfig) (*openAIProvider, error) {
	if cfg.APIKey == "" {
		return nil, fmt.Errorf("openai: api_key is required")
	}
	model := cfg.Model
	if model == "" {
		model = "gpt-4o"
	}
	base := cfg.BaseURL
	if base == "" {
		base = "https://api.openai.com"
	}
	return &openAIProvider{
		apiKey:     cfg.APIKey,
		model:      model,
		baseURL:    strings.TrimRight(base, "/"),
		client:     &http.Client{Timeout: 120 * time.Second},
		jsonObject: strings.EqualFold(cfg.JSONMode, "object"),
		fixedModel: cfg.FixedModel,
	}, nil
}

// CompleteJSON sends a structured-output request to OpenAI using
// response_format: json_schema to enforce the schema.
func (o *openAIProvider) CompleteJSON(ctx context.Context, req module.JSONRequest) (module.JSONResponse, error) {
	model := req.Model
	if model == "" || o.fixedModel {
		model = o.model
	}
	maxTok := req.MaxTokens
	if maxTok == 0 {
		maxTok = 4096
	}

	system := req.System
	var responseFormat map[string]any
	if o.jsonObject {
		// No json_schema support: state the schema in the prompt and ask for
		// a JSON object. (DeepSeek's JSON mode also requires the word "json".)
		encoded, err := json.Marshal(req.Schema)
		if err != nil {
			return module.JSONResponse{}, fmt.Errorf("marshal schema: %w", err)
		}
		system = strings.TrimSpace(system + "\n\nReturn only a single JSON object that conforms to this JSON Schema, with no prose or code fences:\n" + string(encoded))
		responseFormat = map[string]any{"type": "json_object"}
	} else {
		schema, strict := openAISchema(req.Schema)
		responseFormat = map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name":   "analysis",
				"strict": strict,
				"schema": schema,
			},
		}
	}

	messages := []map[string]any{}
	if system != "" {
		messages = append(messages, map[string]any{"role": "system", "content": system})
	}
	messages = append(messages, map[string]any{"role": "user", "content": req.User})

	body := map[string]any{
		"model":           model,
		"max_tokens":      maxTok,
		"messages":        messages,
		"response_format": responseFormat,
	}

	respBody, err := o.post(ctx, "/v1/chat/completions", body)
	if err != nil {
		return module.JSONResponse{}, err
	}

	var or struct {
		Model   string `json:"model"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(respBody, &or); err != nil {
		return module.JSONResponse{}, fmt.Errorf("decode openai response: %w", err)
	}
	if len(or.Choices) == 0 {
		return module.JSONResponse{}, fmt.Errorf("openai: no choices in response")
	}

	return module.JSONResponse{
		Content:    or.Choices[0].Message.Content,
		Model:      or.Model,
		StopReason: or.Choices[0].FinishReason,
		TokenUsage: module.TokenUsage{
			Input:  or.Usage.PromptTokens,
			Output: or.Usage.CompletionTokens,
		},
	}, nil
}

// openAISchema adapts a closed JSON Schema to OpenAI's strict structured-output
// subset without changing the schema used by other providers. OpenAI requires
// every property to appear in required; formerly optional properties accept
// null so the model need not invent a value. Schemas with open objects (such as
// the agent's tool_args) cannot be represented strictly and use non-strict mode.
func openAISchema(original any) (any, bool) {
	encoded, err := json.Marshal(original)
	if err != nil {
		return original, false
	}
	var schema any
	if err := json.Unmarshal(encoded, &schema); err != nil {
		return original, false
	}
	if root, ok := schema.(map[string]any); ok {
		delete(root, "$schema")
	}
	if !normalizeOpenAISchema(schema) {
		return original, false
	}
	return schema, true
}

func normalizeOpenAISchema(value any) bool {
	node, ok := value.(map[string]any)
	if !ok {
		return true
	}
	typeName, _ := node["type"].(string)
	if typeName == "object" {
		properties, ok := node["properties"].(map[string]any)
		if !ok || len(properties) == 0 {
			return false
		}
		required := make(map[string]bool)
		if entries, ok := node["required"].([]any); ok {
			for _, entry := range entries {
				if name, ok := entry.(string); ok {
					required[name] = true
				}
			}
		}
		keys := make([]string, 0, len(properties))
		for key := range properties {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			property, ok := properties[key].(map[string]any)
			if !ok || !normalizeOpenAISchema(property) {
				return false
			}
			if !required[key] && !makeOpenAINullable(property) {
				return false
			}
		}
		node["required"] = keys
		node["additionalProperties"] = false
	}
	if items, exists := node["items"]; exists && !normalizeOpenAISchema(items) {
		return false
	}
	return true
}

func makeOpenAINullable(property map[string]any) bool {
	typeName, ok := property["type"].(string)
	if !ok {
		return false
	}
	property["type"] = []string{typeName, "null"}
	if entries, ok := property["enum"].([]any); ok {
		property["enum"] = append(entries, nil)
	}
	return true
}

func (o *openAIProvider) post(ctx context.Context, path string, body any) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.baseURL+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+o.apiKey)

	resp, err := o.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("openai: HTTP %d: %s", resp.StatusCode, rb)
	}
	return rb, nil
}
