//! OpenAI, DeepSeek and Ollama models behind the Anthropic SDK.
//!
//! David's model layer speaks the Messages API through the Anthropic SDK:
//! tool calls, retries, failover between profiles, budgets and costs all sit
//! on it. For an OpenAI-compatible provider (OpenAI itself, Ollama, or any
//! server with `/v1/chat/completions`), this transport sits under the SDK
//! instead of HTTP: it turns each Messages request into a Chat Completions
//! request and the answer back into a Message, so nothing above it changes.
//!
//! - System prompt, text, tool definitions, tool calls and tool results,
//!   tool choice, structured output (`response_format` with the JSON
//!   schema), the token limit, and effort as `reasoning_effort` (only for
//!   profiles marked as reasoning models) are translated. Thinking blocks
//!   and Anthropic-only settings (prompt caching, server-side fallbacks) are
//!   dropped.
//! - Context clearing: Anthropic clears old tool results server-side
//!   (`clear_tool_uses`). Other providers do not, so the same edit is applied
//!   here, with the same trigger, kept tool uses and excluded tools.
//! - Errors keep their HTTP status and `Retry-After`, with the body in the
//!   Messages API's error shape, so retries and failover treat a 429 or 503
//!   from OpenAI like one from Anthropic.
//! - Usage: prompt tokens (cached ones as cache reads) and completion tokens.

use std::time::Duration;

use anthropic::transport::{AttemptOptions, Body, HttpClient, TransportError, http};
use serde_json::{Map, Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    OpenAi,
    DeepSeek,
    Ollama,
}

impl Flavor {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "openai" => Some(Self::OpenAi),
            "deepseek" => Some(Self::DeepSeek),
            "ollama" => Some(Self::Ollama),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::DeepSeek => "deepseek",
            Self::Ollama => "ollama",
        }
    }
}

#[derive(Clone)]
pub struct ChatTransport {
    flavor: Flavor,
    /// Up to and including `/v1`, such as https://api.openai.com/v1.
    base_url: String,
    api_key: Option<String>,
    /// Sends `reasoning_effort` (only reasoning models accept it).
    reasoning: bool,
    /// Set once the provider refused `reasoning_effort` with tools (newer
    /// OpenAI models allow reasoning with tools only in the Responses API):
    /// from then on the profile sends requests without it.
    reasoning_refused: std::sync::Arc<std::sync::atomic::AtomicBool>,
    http: reqwest::Client,
}

/// Whether an error says `reasoning_effort` cannot go with the request's tools.
fn refuses_reasoning(status: u16, text: &str) -> bool {
    status == 400 && text.contains("reasoning_effort") && text.contains("tools")
}

impl ChatTransport {
    pub fn new(
        flavor: Flavor,
        base_url: Option<String>,
        api_key: Option<String>,
        reasoning: bool,
    ) -> anyhow::Result<Self> {
        let base_url = base_url
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| match flavor {
                Flavor::OpenAi => "https://api.openai.com/v1".into(),
                Flavor::DeepSeek => "https://api.deepseek.com/v1".into(),
                Flavor::Ollama => "http://localhost:11434/v1".into(),
            })
            .trim_end_matches('/')
            .to_string();
        if flavor != Flavor::Ollama && api_key.as_deref().is_none_or(|k| k.trim().is_empty()) {
            anyhow::bail!("a {} profile needs an API key", flavor.name());
        }
        Ok(Self {
            flavor,
            base_url,
            api_key: api_key.filter(|k| !k.trim().is_empty()),
            reasoning,
            reasoning_refused: Default::default(),
            http: reqwest::Client::builder().build()?,
        })
    }
}

/// An Anthropic SDK client whose requests go to this provider instead.
pub fn client(transport: ChatTransport) -> anyhow::Result<anthropic::Client> {
    Ok(anthropic::Client::builder()
        // Never sent: the transport talks to the provider with its own key.
        .api_key("unused-by-the-translating-transport")
        .http_client(transport)
        .max_retries(1)
        .build()?)
}

/// Approximate tokens of a request, for the context-clearing trigger.
fn estimate_tokens(req: &Value) -> u64 {
    (req.get("messages")
        .map(|m| m.to_string().len())
        .unwrap_or(0)
        + req.get("system").map(|m| m.to_string().len()).unwrap_or(0)) as u64
        / 4
}

const CLEARED: &str =
    "[cleared to keep the context small; the request ids in it still work with read_response]";

/// Applies a `clear_tool_uses_20250919` edit the way the API would: past the
/// trigger, the oldest tool results (except excluded tools and the newest
/// `keep`) are replaced by a placeholder until enough is cleared.
pub fn clear_tool_uses(req: &mut Value) {
    let Some(edit) = req
        .pointer("/context_management/edits")
        .and_then(Value::as_array)
        .and_then(|e| {
            e.iter()
                .find(|x| x["type"] == "clear_tool_uses_20250919")
                .cloned()
        })
    else {
        return;
    };
    let trigger = edit
        .pointer("/trigger/value")
        .and_then(Value::as_u64)
        .unwrap_or(100_000);
    let keep = edit
        .pointer("/keep/value")
        .and_then(Value::as_u64)
        .unwrap_or(3) as usize;
    let at_least = edit
        .pointer("/clear_at_least/value")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let excluded: Vec<String> = edit["exclude_tools"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let before = estimate_tokens(req);
    if before <= trigger {
        return;
    }
    // Tool use id -> tool name.
    let mut names = std::collections::HashMap::new();
    let Some(messages) = req.get_mut("messages").and_then(Value::as_array_mut) else {
        return;
    };
    for m in messages.iter() {
        for b in m["content"].as_array().into_iter().flatten() {
            if b["type"] == "tool_use" {
                names.insert(
                    b["id"].as_str().unwrap_or("").to_string(),
                    b["name"].as_str().unwrap_or("").to_string(),
                );
            }
        }
    }
    // Positions of clearable tool results, oldest first.
    let mut spots = Vec::new();
    for (mi, m) in messages.iter().enumerate() {
        for (bi, b) in m["content"].as_array().into_iter().flatten().enumerate() {
            if b["type"] == "tool_result" {
                let name = names
                    .get(b["tool_use_id"].as_str().unwrap_or(""))
                    .cloned()
                    .unwrap_or_default();
                if !excluded.contains(&name) {
                    spots.push((mi, bi));
                }
            }
        }
    }
    let clearable = spots.len().saturating_sub(keep);
    let mut cleared = 0u64;
    for &(mi, bi) in spots.iter().take(clearable) {
        let block = &mut messages[mi]["content"][bi];
        let size = block["content"].to_string().len() as u64 / 4;
        if block["content"] == CLEARED {
            continue;
        }
        block["content"] = Value::String(CLEARED.into());
        cleared += size;
        if cleared >= at_least && before - cleared <= trigger {
            break;
        }
    }
}

fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(blocks) => blocks
            .iter()
            .filter(|b| b["type"] == "text")
            .filter_map(|b| b["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// A Messages API request as a Chat Completions request.
pub fn to_chat(req: &Value, flavor: Flavor, reasoning: bool) -> Value {
    let mut messages = Vec::new();
    let system = text_of(&req["system"]);
    if !system.is_empty() {
        messages.push(json!({ "role": "system", "content": system }));
    }
    for m in req["messages"].as_array().into_iter().flatten() {
        let role = m["role"].as_str().unwrap_or("user");
        let blocks: Vec<Value> = match &m["content"] {
            Value::String(s) => vec![json!({ "type": "text", "text": s })],
            Value::Array(a) => a.clone(),
            _ => vec![],
        };
        if role == "assistant" {
            let text = text_of(&Value::Array(blocks.clone()));
            let calls: Vec<Value> = blocks
                .iter()
                .filter(|b| b["type"] == "tool_use")
                .map(|b| {
                    json!({
                        "id": b["id"],
                        "type": "function",
                        "function": { "name": b["name"], "arguments": b["input"].to_string() },
                    })
                })
                .collect();
            let mut msg = json!({ "role": "assistant", "content": if text.is_empty() { Value::Null } else { Value::String(text) } });
            if !calls.is_empty() {
                msg["tool_calls"] = Value::Array(calls);
            }
            messages.push(msg);
        } else {
            // Tool results answer the previous assistant turn's calls, so
            // they come first; then any text.
            for b in blocks.iter().filter(|b| b["type"] == "tool_result") {
                let mut content = text_of(&b["content"]);
                if b["is_error"] == true {
                    content = format!("Error: {content}");
                }
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": b["tool_use_id"],
                    "content": content,
                }));
            }
            let text = text_of(&Value::Array(blocks.clone()));
            if !text.is_empty() {
                messages.push(json!({ "role": "user", "content": text }));
            }
        }
    }
    let mut out = Map::new();
    out.insert("model".into(), req["model"].clone());
    out.insert("messages".into(), Value::Array(messages));
    let limit = match flavor {
        Flavor::OpenAi => "max_completion_tokens",
        Flavor::DeepSeek | Flavor::Ollama => "max_tokens",
    };
    if let Some(n) = req["max_tokens"].as_u64() {
        out.insert(limit.into(), json!(n));
    }
    if let Some(tools) = req["tools"].as_array().filter(|t| !t.is_empty()) {
        out.insert(
            "tools".into(),
            Value::Array(
                tools
                    .iter()
                    .filter(|t| t.get("input_schema").is_some())
                    .map(|t| {
                        json!({
                            "type": "function",
                            "function": {
                                "name": t["name"],
                                "description": t["description"],
                                "parameters": t["input_schema"],
                            }
                        })
                    })
                    .collect(),
            ),
        );
    }
    match req["tool_choice"]["type"].as_str() {
        Some("any") => {
            out.insert("tool_choice".into(), json!("required"));
        }
        Some("none") => {
            out.insert("tool_choice".into(), json!("none"));
        }
        Some("tool") => {
            out.insert(
                "tool_choice".into(),
                json!({ "type": "function", "function": { "name": req["tool_choice"]["name"] } }),
            );
        }
        _ => {}
    }
    if let Some(schema) = req.pointer("/output_config/format/schema") {
        out.insert(
            "response_format".into(),
            json!({ "type": "json_schema", "json_schema": { "name": "output", "schema": schema } }),
        );
    }
    if reasoning && let Some(effort) = req.pointer("/output_config/effort").and_then(Value::as_str)
    {
        let e = match effort {
            "low" => "low",
            "medium" => "medium",
            _ => "high",
        };
        out.insert("reasoning_effort".into(), json!(e));
    }
    if let Some(t) = req.get("temperature").filter(|t| t.is_number()) {
        out.insert("temperature".into(), t.clone());
    }
    if let Some(s) = req.get("stop_sequences").filter(|s| s.is_array()) {
        out.insert("stop".into(), s.clone());
    }
    Value::Object(out)
}

/// A Chat Completions answer as a Messages API message.
pub fn from_chat(resp: &Value, model: &str) -> Value {
    let choice = &resp["choices"][0];
    let msg = &choice["message"];
    let mut content = Vec::new();
    if let Some(t) = msg["content"].as_str().filter(|t| !t.trim().is_empty()) {
        content.push(json!({ "type": "text", "text": t }));
    }
    let mut called = false;
    for (i, c) in msg["tool_calls"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        called = true;
        let args = c["function"]["arguments"].clone();
        let input = match &args {
            Value::String(s) => serde_json::from_str::<Value>(s)
                .ok()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({ "_unparsed_arguments": s })),
            Value::Object(_) => args.clone(),
            _ => json!({}),
        };
        let id = c["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("call_{i}_{:08x}", rand::random::<u32>()));
        content.push(json!({
            "type": "tool_use",
            "id": id,
            "name": c["function"]["name"],
            "input": input,
        }));
    }
    let stop = if called {
        "tool_use"
    } else if choice["finish_reason"] == "length" {
        "max_tokens"
    } else {
        "end_turn"
    };
    let prompt = resp
        .pointer("/usage/prompt_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cached = resp
        .pointer("/usage/prompt_tokens_details/cached_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(prompt);
    let output = resp
        .pointer("/usage/completion_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    json!({
        "id": format!("msg_{}", resp["id"].as_str().unwrap_or("chat")),
        "type": "message",
        "role": "assistant",
        "model": resp["model"].as_str().unwrap_or(model),
        "content": content,
        "stop_reason": stop,
        "stop_sequence": null,
        "usage": {
            "input_tokens": prompt - cached,
            "output_tokens": output,
            "cache_read_input_tokens": cached,
            "cache_creation_input_tokens": 0,
        },
    })
}

/// A provider error in the Messages API's error shape.
pub fn error_body(status: u16, body: &str) -> Value {
    let message = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.pointer("/error/message")
                .or_else(|| v.get("error"))
                .and_then(|m| m.as_str().map(str::to_string))
        })
        .unwrap_or_else(|| body.chars().take(500).collect());
    let kind = match status {
        400 | 422 => "invalid_request_error",
        401 => "authentication_error",
        403 => "permission_error",
        404 => "not_found_error",
        408 => "timeout_error",
        413 => "request_too_large",
        429 => "rate_limit_error",
        _ => "api_error",
    };
    json!({ "type": "error", "error": { "type": kind, "message": message } })
}

fn reply(status: u16, body: Value, retry_after: Option<String>) -> http::Response<Body> {
    let mut b = http::Response::builder()
        .status(status)
        .header("content-type", "application/json");
    if let Some(r) = retry_after {
        b = b.header("retry-after", r);
    }
    b.body(Body::from(body.to_string()))
        .expect("valid response")
}

impl ChatTransport {
    /// Posts one Chat Completions request: status, Retry-After, body.
    async fn post(
        &self,
        chat: &Value,
        options: &AttemptOptions,
    ) -> Result<(u16, Option<String>, String), TransportError> {
        let mut call = self
            .http
            .post(format!("{}/chat/completions", self.base_url))
            .json(chat);
        if let Some(k) = &self.api_key {
            call = call.bearer_auth(k);
        }
        call = call.timeout(options.timeout.unwrap_or(Duration::from_secs(600)));
        let resp = call.send().await.map_err(|e| {
            if e.is_timeout() {
                TransportError::timeout(e)
            } else if e.is_connect() {
                TransportError::connect(e)
            } else {
                TransportError::other(e)
            }
        })?;
        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let text = resp.text().await.map_err(TransportError::other)?;
        Ok((status, retry_after, text))
    }
}

impl HttpClient for ChatTransport {
    async fn send(
        &self,
        request: http::Request<Body>,
        options: AttemptOptions,
    ) -> Result<http::Response<Body>, TransportError> {
        if !request.uri().path().ends_with("/v1/messages") {
            return Ok(reply(
                404,
                error_body(404, "only the Messages API is translated for this provider"),
                None,
            ));
        }
        let bytes = request
            .into_body()
            .bytes()
            .await
            .map_err(TransportError::other)?;
        let mut req: Value = serde_json::from_slice(&bytes).map_err(TransportError::other)?;
        if req["stream"] == true {
            return Ok(reply(
                400,
                error_body(400, "streaming is not supported for this provider"),
                None,
            ));
        }
        clear_tool_uses(&mut req);
        let model = req["model"].as_str().unwrap_or("").to_string();
        use std::sync::atomic::Ordering;
        let mut reasoning = self.reasoning && !self.reasoning_refused.load(Ordering::Relaxed);
        let (status, retry_after, text) = loop {
            let chat = to_chat(&req, self.flavor, reasoning);
            let (status, retry_after, text) = self.post(&chat, &options).await?;
            if reasoning
                && chat.get("reasoning_effort").is_some()
                && refuses_reasoning(status, &text)
            {
                if !self.reasoning_refused.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        model,
                        "the provider refuses reasoning_effort with tools; this profile goes on \
                         without reasoning"
                    );
                }
                reasoning = false;
                continue;
            }
            break (status, retry_after, text);
        };
        if !(200..300).contains(&status) {
            return Ok(reply(status, error_body(status, &text), retry_after));
        }
        let answer: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => {
                return Ok(reply(
                    502,
                    error_body(502, "the provider's answer was not JSON"),
                    None,
                ));
            }
        };
        Ok(reply(200, from_chat(&answer, &model), None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conversation() -> Value {
        json!({
            "model": "gpt-test",
            "max_tokens": 4000,
            "system": [{ "type": "text", "text": "You are a worker.", "cache_control": { "type": "ephemeral" } }],
            "messages": [
                { "role": "user", "content": "Your intent [n1]: test /item" },
                { "role": "assistant", "content": [
                    { "type": "thinking", "thinking": "hmm", "signature": "x" },
                    { "type": "text", "text": "Sending a request." },
                    { "type": "tool_use", "id": "toolu_1", "name": "http_request", "input": { "method": "GET", "url": "http://a/item" } }
                ]},
                { "role": "user", "content": [
                    { "type": "tool_result", "tool_use_id": "toolu_1", "content": "request r1: 500" },
                    { "type": "text", "text": "Operator note: go on." }
                ]},
                { "role": "assistant", "content": [
                    { "type": "tool_use", "id": "toolu_2", "name": "record_finding", "input": {} }
                ]},
                { "role": "user", "content": [
                    { "type": "tool_result", "tool_use_id": "toolu_2", "content": [{ "type": "text", "text": "bad quote" }], "is_error": true }
                ]}
            ],
            "tools": [{ "name": "http_request", "description": "Send one request", "input_schema": { "type": "object" } }],
            "tool_choice": { "type": "any" },
            "output_config": { "effort": "xhigh" },
            "thinking": { "type": "adaptive" },
            "fallbacks": "default"
        })
    }

    #[test]
    fn requests_translate_to_chat_completions() {
        let c = to_chat(&conversation(), Flavor::OpenAi, true);
        let m = c["messages"].as_array().unwrap();
        assert_eq!(
            m[0],
            json!({ "role": "system", "content": "You are a worker." })
        );
        assert_eq!(
            m[1],
            json!({ "role": "user", "content": "Your intent [n1]: test /item" })
        );
        assert_eq!(m[2]["content"], "Sending a request.", "thinking is dropped");
        assert_eq!(m[2]["tool_calls"][0]["function"]["name"], "http_request");
        assert_eq!(
            m[2]["tool_calls"][0]["function"]["arguments"],
            json!({ "method": "GET", "url": "http://a/item" }).to_string()
        );
        assert_eq!(
            m[3],
            json!({ "role": "tool", "tool_call_id": "toolu_1", "content": "request r1: 500" })
        );
        assert_eq!(
            m[4],
            json!({ "role": "user", "content": "Operator note: go on." })
        );
        assert_eq!(m[5]["content"], Value::Null);
        assert_eq!(m[6]["content"], "Error: bad quote");
        assert_eq!(c["max_completion_tokens"], 4000);
        assert_eq!(
            c["tools"][0]["function"]["parameters"],
            json!({ "type": "object" })
        );
        assert_eq!(c["tool_choice"], "required");
        assert_eq!(c["reasoning_effort"], "high");
        for gone in [
            "thinking",
            "fallbacks",
            "system",
            "output_config",
            "max_tokens",
        ] {
            assert!(c.get(gone).is_none(), "{gone}");
        }
        let d = to_chat(&conversation(), Flavor::DeepSeek, false);
        assert_eq!(d["max_tokens"], 4000);
        assert!(d.get("reasoning_effort").is_none());
        let o = to_chat(&conversation(), Flavor::Ollama, false);
        assert_eq!(o["max_tokens"], 4000);
        assert!(o.get("reasoning_effort").is_none());
    }

    #[test]
    fn structured_output_becomes_a_response_format() {
        let mut r = conversation();
        r["output_config"] = json!({ "format": { "type": "json_schema", "schema": { "type": "object", "properties": { "same": { "type": "boolean" } } } } });
        let c = to_chat(&r, Flavor::OpenAi, false);
        assert_eq!(c["response_format"]["type"], "json_schema");
        assert_eq!(
            c["response_format"]["json_schema"]["schema"]["properties"]["same"]["type"],
            "boolean"
        );
    }

    #[test]
    fn answers_translate_to_messages() {
        let m = from_chat(
            &json!({
                "id": "chatcmpl-1", "model": "gpt-test",
                "choices": [{ "finish_reason": "tool_calls", "message": {
                    "content": "Checking.",
                    "tool_calls": [
                        { "id": "call_a", "type": "function", "function": { "name": "http_request", "arguments": "{\"method\":\"GET\",\"url\":\"http://a/\"}" } },
                        { "id": "call_b", "type": "function", "function": { "name": "finish_intent", "arguments": "not json" } }
                    ]
                }}],
                "usage": { "prompt_tokens": 1200, "completion_tokens": 80, "prompt_tokens_details": { "cached_tokens": 1000 } }
            }),
            "gpt-test",
        );
        assert_eq!(m["stop_reason"], "tool_use");
        assert_eq!(
            m["content"][0],
            json!({ "type": "text", "text": "Checking." })
        );
        assert_eq!(m["content"][1]["input"]["url"], "http://a/");
        assert_eq!(m["content"][2]["input"]["_unparsed_arguments"], "not json");
        assert_eq!(m["usage"]["input_tokens"], 200);
        assert_eq!(m["usage"]["cache_read_input_tokens"], 1000);
        assert_eq!(m["usage"]["output_tokens"], 80);
        let end = from_chat(
            &json!({ "id": "x", "choices": [{ "finish_reason": "length", "message": { "content": "..." } }] }),
            "m",
        );
        assert_eq!(end["stop_reason"], "max_tokens");
    }

    #[test]
    fn errors_keep_status_in_the_messages_shape() {
        let e = error_body(
            429,
            r#"{"error": {"message": "Rate limit reached", "type": "tokens"}}"#,
        );
        assert_eq!(e["error"]["type"], "rate_limit_error");
        assert_eq!(e["error"]["message"], "Rate limit reached");
        assert_eq!(
            error_body(503, "upstream down")["error"]["message"],
            "upstream down"
        );
    }

    #[test]
    fn old_tool_results_are_cleared_past_the_trigger() {
        let big = "x".repeat(4_000);
        let mut messages = vec![json!({ "role": "user", "content": "intent" })];
        for i in 0..8 {
            let name = if i == 1 {
                "record_finding"
            } else {
                "http_request"
            };
            messages.push(json!({ "role": "assistant", "content": [{ "type": "tool_use", "id": format!("t{i}"), "name": name, "input": {} }] }));
            messages.push(json!({ "role": "user", "content": [{ "type": "tool_result", "tool_use_id": format!("t{i}"), "content": big }] }));
        }
        let mut req = json!({
            "messages": messages,
            "context_management": { "edits": [{
                "type": "clear_tool_uses_20250919",
                "trigger": { "type": "input_tokens", "value": 4_000 },
                "keep": { "type": "tool_uses", "value": 2 },
                "clear_at_least": { "type": "input_tokens", "value": 1_000 },
                "exclude_tools": ["record_finding"]
            }]}
        });
        clear_tool_uses(&mut req);
        let results: Vec<String> = req["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["content"][0]["content"].as_str().map(str::to_string))
            .collect();
        assert_eq!(results.len(), 8);
        assert_ne!(results[1], CLEARED, "an excluded tool's result is kept");
        assert_ne!(results[6], CLEARED, "the newest are kept");
        assert_ne!(results[7], CLEARED);
        assert_eq!(results[0], CLEARED);
        assert!(estimate_tokens(&req) <= 4_000 + 1_100);
        // Under the trigger nothing changes.
        let mut small = json!({ "messages": [{ "role": "user", "content": "hi" }],
            "context_management": { "edits": [{ "type": "clear_tool_uses_20250919", "trigger": { "value": 4_000 } }] } });
        let before = small.clone();
        clear_tool_uses(&mut small);
        assert_eq!(small, before);
    }
}
