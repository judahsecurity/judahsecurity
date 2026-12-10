package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/your-org/aegis-oracle/pkg/module"
)

// captureServer records the chat-completions request and returns a fixed answer.
func captureServer(t *testing.T, got *map[string]any, path *string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*path = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, got); err != nil {
			t.Fatalf("bad request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"deepseek-chat","choices":[{"finish_reason":"stop","message":{"content":"{\"ok\":true}"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`))
	}))
}

func TestDeepSeekUsesJSONObjectModeWithSchemaInPrompt(t *testing.T) {
	var got map[string]any
	var path string
	srv := captureServer(t, &got, &path)
	defer srv.Close()

	p, err := newDeepSeek(OpenAIConfig{APIKey: "k", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := p.CompleteJSON(context.Background(), module.JSONRequest{
		Model:  "claude-sonnet-4-6", // the primary's model must not leak through
		System: "You are an analyst.",
		User:   "Analyze CVE-2021-22205",
		Schema: map[string]any{"type": "object", "properties": map[string]any{"ok": map[string]any{"type": "boolean"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Content != `{"ok":true}` {
		t.Fatalf("content = %q", resp.Content)
	}
	if path != "/v1/chat/completions" {
		t.Fatalf("path = %q", path)
	}
	if got["model"] != "deepseek-chat" {
		t.Fatalf("model = %v, want deepseek-chat", got["model"])
	}
	rf, _ := got["response_format"].(map[string]any)
	if rf["type"] != "json_object" {
		t.Fatalf("response_format = %v, want json_object", rf)
	}
	msgs, _ := got["messages"].([]any)
	system, _ := msgs[0].(map[string]any)["content"].(string)
	if !strings.Contains(system, "You are an analyst.") || !strings.Contains(system, `"properties"`) || !strings.Contains(strings.ToLower(system), "json") {
		t.Fatalf("system prompt missing instructions or schema: %q", system)
	}
}

func TestOpenAIKeepsStrictSchemaMode(t *testing.T) {
	var got map[string]any
	var path string
	srv := captureServer(t, &got, &path)
	defer srv.Close()

	p, err := newOpenAI(OpenAIConfig{APIKey: "k", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CompleteJSON(context.Background(), module.JSONRequest{
		User:   "x",
		Schema: map[string]any{"type": "object", "properties": map[string]any{"ok": map[string]any{"type": "boolean"}}, "required": []any{"ok"}},
	}); err != nil {
		t.Fatal(err)
	}
	rf, _ := got["response_format"].(map[string]any)
	if rf["type"] != "json_schema" {
		t.Fatalf("response_format = %v, want json_schema", rf)
	}
}

func TestOllamaStripsTrailingV1(t *testing.T) {
	var got map[string]any
	var path string
	srv := captureServer(t, &got, &path)
	defer srv.Close()

	p, err := newOllama(OpenAIConfig{BaseURL: srv.URL + "/v1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.CompleteJSON(context.Background(), module.JSONRequest{User: "x", Schema: map[string]any{"type": "object"}}); err != nil {
		t.Fatal(err)
	}
	if path != "/v1/chat/completions" {
		t.Fatalf("path = %q, want /v1/chat/completions (no double /v1)", path)
	}
	if got["model"] != "qwen2.5:14b" {
		t.Fatalf("model = %v", got["model"])
	}
}

func TestAutoChainOrderIncludesFallbacks(t *testing.T) {
	prov, err := New(Config{
		Provider:  "auto",
		Anthropic: AnthropicConfig{APIKey: "a"},
		OpenAI:    OpenAIConfig{APIKey: "o"},
		DeepSeek:  OpenAIConfig{APIKey: "d"},
		Ollama:    OpenAIConfig{BaseURL: "http://ollama:11434/v1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	fb, ok := prov.(*fallbackProvider)
	if !ok {
		t.Fatalf("auto with several providers should build a fallback chain, got %T", prov)
	}
	var names []string
	for _, p := range fb.providers {
		names = append(names, p.name)
	}
	if strings.Join(names, ",") != "anthropic,openai,deepseek,ollama" {
		t.Fatalf("chain = %v", names)
	}
}

func TestAutoWithOnlyDeepSeek(t *testing.T) {
	prov, err := New(Config{Provider: "auto", DeepSeek: OpenAIConfig{APIKey: "d"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := prov.(*openAIProvider); !ok {
		t.Fatalf("got %T, want a single DeepSeek provider", prov)
	}
}
