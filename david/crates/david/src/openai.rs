//! Claude's Messages API spoken to a server that knows only OpenAI's chat
//! completions: OpenAI itself, Ollama, and gateways that copy its interface.
//!
//! This is the SDK's HTTP transport for such a profile. The rest of David
//! builds and reads the same requests and replies whatever model answers, so
//! a conversation can move between Claude and another model in the middle.
//!
//! What has no counterpart is dropped: thinking, cache marks, beta features
//! and Claude's refusal fallbacks. Two things are done here instead. Old tool
//! results are cleared as Claude's servers would do it. And a conversation
//! that is too long for the model is answered as "unavailable", so that a
//! profile with a longer context takes it over.

use std::collections::HashSet;

use anthropic::transport::{AttemptOptions, Body, HttpClient, TransportError, http};
use serde_json::{Value, json};

/// Characters per token, for deciding when to clear old tool results.
const CHARS_PER_TOKEN: usize = 4;
const CLEARED: &str = "[old tool result cleared; read_response shows a recorded answer again]";

pub struct OpenAi {
    http: reqwest::Client,
    url: String,
    key: Option<String>,
    model: String,
    /// OpenAI's own service: newer names for some fields.
    own: bool,
    /// The model takes `reasoning_effort`.
    reasoning: bool,
}

impl OpenAi {
    pub fn new(base: &str, key: Option<String>, model: &str, own: bool, reasoning: bool) -> Self {
        Self {
            http: reqwest::Client::new(),
            url: format!("{}/chat/completions", base.trim_end_matches('/')),
            key,
            model: model.to_string(),
            own,
            reasoning,
        }
    }
}

impl HttpClient for OpenAi {
    async fn send(
        &self,
        request: http::Request<Body>,
        options: AttemptOptions,
    ) -> Result<http::Response<Body>, TransportError> {
        // The SDK's own address and headers, its key included, are not used.
        let Some(asked) = request.body().as_bytes() else {
            return Err(TransportError::other("the request body is a stream"));
        };
        let asked: Value = serde_json::from_slice(asked).map_err(TransportError::other)?;
        let body = to_openai(&asked, &self.model, self.own, self.reasoning);
        let mut req = self.http.post(&self.url).json(&body);
        if let Some(key) = &self.key {
            req = req.bearer_auth(key);
        }
        if let Some(t) = options.timeout {
            req = req.timeout(t);
        }
        let resp = req.send().await.map_err(failed)?;
        let status = resp.status().as_u16();
        let retry_after = resp.headers().get("retry-after").cloned();
        let text = resp.text().await.map_err(failed)?;
        let (status, reply) = match serde_json::from_str::<Value>(&text) {
            Ok(v) if status < 300 && v["choices"][0]["message"].is_object() => {
                (200, from_openai(&v, &self.model))
            }
            v => error(status, &v.unwrap_or(Value::Null), &text),
        };
        let mut out = http::Response::builder()
            .status(status)
            .header("content-type", "application/json");
        if let Some(v) = retry_after {
            out = out.header("retry-after", v.as_bytes());
        }
        out.body(Body::from(reply.to_string()))
            .map_err(TransportError::other)
    }
}

fn failed(e: reqwest::Error) -> TransportError {
    match (e.is_connect(), e.is_timeout()) {
        (true, _) => TransportError::connect(e),
        (_, true) => TransportError::timeout(e),
        _ => TransportError::io(e),
    }
}

/// Text of a string or of a list of text blocks.
fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(blocks) => {
            let texts = blocks.iter().filter_map(|b| b["text"].as_str());
            texts.collect::<Vec<_>>().join("\n")
        }
        _ => String::new(),
    }
}

/// Ids of tool results to leave out, by the request's own clearing rule.
fn cleared(asked: &Value) -> HashSet<String> {
    let edits = asked["context_management"]["edits"].as_array();
    let Some(rule) = edits.and_then(|e| {
        e.iter().find(|e| {
            e["type"]
                .as_str()
                .is_some_and(|t| t.starts_with("clear_tool_uses"))
        })
    }) else {
        return HashSet::new();
    };
    let messages = asked["messages"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let blocks = || {
        messages
            .iter()
            .filter_map(|m| m["content"].as_array())
            .flatten()
    };
    let spared = rule["exclude_tools"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let spared: HashSet<&str> = blocks()
        .filter(|b| b["type"] == "tool_use" && spared.contains(&b["name"]))
        .filter_map(|b| b["id"].as_str())
        .collect();
    let results: Vec<&Value> = blocks().filter(|b| b["type"] == "tool_result").collect();
    let number = |v: &Value, default: u64| v["value"].as_u64().unwrap_or(default) as usize;
    let keep = number(&rule["keep"], 3);
    let trigger = number(&rule["trigger"], 100_000) * CHARS_PER_TOKEN;
    let size = |b: &Value| text_of(&b["content"]).len();
    let mut total: usize = asked["messages"].to_string().len();
    let mut out = HashSet::new();
    for b in &results[..results.len().saturating_sub(keep)] {
        if total <= trigger {
            break;
        }
        let id = b["tool_use_id"].as_str().unwrap_or_default();
        if !spared.contains(id) {
            total = total.saturating_sub(size(b));
            out.insert(id.to_string());
        }
    }
    out
}

fn to_openai(asked: &Value, model: &str, own: bool, reasoning: bool) -> Value {
    let mut messages = Vec::new();
    let system = text_of(&asked["system"]);
    if !system.is_empty() {
        messages.push(json!({ "role": "system", "content": system }));
    }
    let cleared = cleared(asked);
    for m in asked["messages"].as_array().into_iter().flatten() {
        let Some(blocks) = m["content"].as_array() else {
            messages.push(json!({ "role": m["role"], "content": m["content"] }));
            continue;
        };
        let text = text_of(&m["content"]);
        if m["role"] == "assistant" {
            let calls: Vec<Value> = blocks
                .iter()
                .filter(|b| b["type"] == "tool_use")
                .map(|b| {
                    json!({ "id": b["id"], "type": "function", "function": {
                        "name": b["name"], "arguments": b["input"].to_string() } })
                })
                .collect();
            // A turn of thinking alone leaves nothing to show.
            let mut out = json!({ "role": "assistant", "content": text });
            if !calls.is_empty() {
                out["tool_calls"] = json!(calls);
            }
            messages.push(out);
            continue;
        }
        for b in blocks.iter().filter(|b| b["type"] == "tool_result") {
            let id = b["tool_use_id"].as_str().unwrap_or_default();
            let mut said = match cleared.contains(id) {
                true => CLEARED.to_string(),
                false => text_of(&b["content"]),
            };
            if b["is_error"] == true {
                said.insert_str(0, "Error: ");
            }
            messages.push(json!({ "role": "tool", "tool_call_id": id, "content": said }));
        }
        if !text.is_empty() {
            messages.push(json!({ "role": "user", "content": text }));
        }
    }
    let limit = if own {
        "max_completion_tokens"
    } else {
        "max_tokens"
    };
    let mut out = json!({ "model": model, "messages": messages });
    out[limit] = asked["max_tokens"].clone();
    let tools: Vec<Value> = asked["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|t| t["input_schema"].is_object())
        .map(|t| {
            json!({ "type": "function", "function": { "name": t["name"],
                "description": t["description"], "parameters": t["input_schema"] } })
        })
        .collect();
    if !tools.is_empty() {
        out["tools"] = json!(tools);
    }
    let config = &asked["output_config"];
    if reasoning && let Some(e) = config["effort"].as_str() {
        out["reasoning_effort"] = json!(if matches!(e, "xhigh" | "max") {
            "high"
        } else {
            e
        });
    }
    if config["format"]["type"] == "json_schema" {
        out["response_format"] = json!({ "type": "json_schema", "json_schema": {
            "name": "answer", "schema": config["format"]["schema"] } });
    }
    out
}

fn from_openai(v: &Value, model: &str) -> Value {
    let choice = &v["choices"][0];
    let message = &choice["message"];
    let mut content = Vec::new();
    let text = text_of(&message["content"]);
    if !text.trim().is_empty() {
        content.push(json!({ "type": "text", "text": text }));
    }
    let id = v["id"].as_str().unwrap_or("chat");
    let calls = message["tool_calls"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    for (i, c) in calls.iter().enumerate() {
        // Claude takes only these characters in an id, and the conversation
        // may go on with Claude. Some servers give none.
        let given = c["id"].as_str().filter(|s| !s.is_empty());
        let given = given.map_or_else(|| format!("call_{id}_{i}"), str::to_string);
        let safe = |c: char| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        };
        let args = &c["function"]["arguments"];
        let input = match args {
            Value::String(s) if s.trim().is_empty() => json!({}),
            Value::String(s) => serde_json::from_str(s).unwrap_or(Value::Null),
            other => other.clone(),
        };
        let input = match input.is_object() {
            true => input,
            // Not JSON: the tool refuses this and the model hears why.
            false => json!({ "invalid_arguments": args }),
        };
        content.push(
            json!({ "type": "tool_use", "id": given.chars().map(safe).collect::<String>(),
            "name": c["function"]["name"], "input": input }),
        );
    }
    let refused = message["refusal"].is_string();
    let stop = match choice["finish_reason"].as_str() {
        Some("length") => "max_tokens",
        Some("content_filter") => "refusal",
        _ if refused => "refusal",
        // Some servers say "stop" although they call a tool.
        _ if !calls.is_empty() => "tool_use",
        _ => "end_turn",
    };
    let usage = &v["usage"];
    let input = usage["prompt_tokens"].as_i64().unwrap_or(0);
    let cached = usage["prompt_tokens_details"]["cached_tokens"]
        .as_i64()
        .unwrap_or(0);
    json!({
        "id": id, "type": "message", "role": "assistant", "content": content,
        "model": v["model"].as_str().unwrap_or(model),
        "stop_reason": stop, "stop_sequence": null,
        "usage": { "input_tokens": (input - cached).max(0),
            "output_tokens": usage["completion_tokens"].as_i64().unwrap_or(0),
            "cache_read_input_tokens": cached, "cache_creation_input_tokens": 0 }
    })
}

fn error(status: u16, v: &Value, text: &str) -> (u16, Value) {
    let e = &v["error"];
    let said = e["message"].as_str().or(e.as_str()).unwrap_or(text);
    let said: String = said.chars().take(400).collect();
    let code = e["code"].as_str().unwrap_or_default();
    let too_long = code == "context_length_exceeded"
        || (status == 400 && said.contains("context") && said.contains("length"));
    let status = match status {
        // An answer that is no completion.
        0..=299 => 502,
        _ if too_long => 503,
        s => s,
    };
    let message = match too_long {
        true => format!("the conversation is too long for this model: {said}"),
        false => said,
    };
    let body = json!({ "type": "error", "error": { "type": "api_error", "message": message } });
    (status, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_conversation_is_translated_and_its_old_results_cleared() {
        let long = "x".repeat(900);
        let result = |id: &str, body: &str| {
            json!({ "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": id, "content": [{ "type": "text", "text": body }] },
                { "type": "text", "text": "go on" } ] })
        };
        let call = |id: &str| {
            json!({ "role": "assistant", "content": [
                { "type": "thinking", "thinking": "secret plan", "signature": "s" },
                { "type": "tool_use", "id": id, "name": "http_request", "input": { "url": "u" } } ] })
        };
        let mut asked = json!({
            "model": "claude", "max_tokens": 100, "fallbacks": "default",
            "system": [{ "type": "text", "text": "rules", "cache_control": { "type": "ephemeral" } }],
            "messages": [ { "role": "user", "content": "start" }, call("a"), result("a", &long),
                call("b"), result("b", &long), call("c"), result("c", "short") ],
            "tools": [{ "name": "http_request", "description": "d", "input_schema": { "type": "object" } }],
            "output_config": { "effort": "xhigh" },
            "context_management": { "edits": [{ "type": "clear_tool_uses_20250919",
                "trigger": { "type": "input_tokens", "value": 500 },
                "keep": { "type": "tool_uses", "value": 1 } }] }
        });
        asked["messages"][6]["content"][0]["is_error"] = json!(true);
        let v = to_openai(&asked, "m", false, true);
        let text = v.to_string();
        assert!(
            !text.contains("secret plan")
                && !text.contains("ephemeral")
                && !text.contains("fallbacks")
        );
        assert_eq!((&v["model"], &v["max_tokens"]), (&json!("m"), &json!(100)));
        assert_eq!(v["reasoning_effort"], "high");
        let m = v["messages"].as_array().unwrap();
        let roles: Vec<&str> = m.iter().map(|m| m["role"].as_str().unwrap()).collect();
        let turn = ["assistant", "tool", "user"];
        assert_eq!(
            roles,
            [&["system", "user"][..], &turn, &turn, &turn].concat()
        );
        assert_eq!(
            m[2]["tool_calls"][0]["function"]["arguments"],
            r#"{"url":"u"}"#
        );
        assert_eq!(m[3]["content"], CLEARED, "the oldest goes first");
        assert_eq!(m[6]["content"], long.as_str(), "no more than needed");
        assert_eq!(m[9]["content"], "Error: short");
        asked["context_management"]["edits"][0]["exclude_tools"] = json!(["http_request"]);
        assert_eq!(cleared(&asked).len(), 0);
        let own = to_openai(&asked, "m", true, false);
        assert_eq!(own["max_completion_tokens"], 100);
        assert!(own["max_tokens"].is_null() && own["reasoning_effort"].is_null());
    }

    #[test]
    fn answers_and_errors_are_translated_back() {
        let v = json!({ "id": "c1", "model": "m-1", "choices": [{ "finish_reason": "stop", "message": {
            "content": null, "tool_calls": [
                { "id": "call.1", "function": { "name": "read_graph", "arguments": "" } },
                { "function": { "name": "x", "arguments": "{broken" } } ] } }],
            "usage": { "prompt_tokens": 50, "completion_tokens": 7,
                "prompt_tokens_details": { "cached_tokens": 20 } } });
        let r = from_openai(&v, "m");
        assert_eq!(r["stop_reason"], "tool_use");
        assert_eq!(r["content"][0]["id"], "call_1");
        assert_eq!(r["content"][0]["input"], json!({}));
        assert_eq!(r["content"][1]["id"], "call_c1_1");
        assert_eq!(r["content"][1]["input"]["invalid_arguments"], "{broken");
        assert_eq!(r["usage"]["input_tokens"], 30);
        assert_eq!(r["usage"]["cache_read_input_tokens"], 20);

        let long = json!({ "error": { "code": "context_length_exceeded", "message": "too long" } });
        assert_eq!(error(400, &long, "").0, 503, "another profile takes over");
        assert_eq!(
            error(401, &json!({ "error": { "message": "bad key" } }), "").0,
            401
        );
        assert_eq!(error(200, &Value::Null, "<html>").0, 502);
    }
}
