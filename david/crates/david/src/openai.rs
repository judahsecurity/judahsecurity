//! Models behind an API in the style of OpenAI's chat completions: OpenAI
//! itself, and servers such as vLLM, llama-server, LM Studio and Ollama.
//!
//! Works underneath the Anthropic client, as its transport: requests and
//! replies are translated on the way, so that conversations, failover, budget
//! and saved runs are the same whichever model answers.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anthropic::Client;
use anthropic::transport::{Body, TransportError, client_fn, http};
use anyhow::{Context, Result};
use serde_json::{Value, json};

pub const DEFAULT_URL: &str = "https://api.openai.com/v1";
const CLEARED: &str = "[cleared to keep this conversation short; read_response still has it]";
const REPLY_MAX: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Settings {
    pub base_url: String,
    pub key: Option<String>,
    pub model: String,
    /// What the server accepts in one conversation, in tokens.
    pub context_tokens: Option<u64>,
    pub max_output_tokens: Option<u64>,
    /// Sent as it is; most servers do not know it.
    pub reasoning_effort: Option<String>,
}

pub fn client(s: Settings) -> Result<Client> {
    url::Url::parse(&s.base_url).context("the base URL is not valid")?;
    // No redirects: the key would go along.
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let transport = client_fn(move |req: http::Request<Body>, _| {
        let (s, http) = (s.clone(), http.clone());
        async move { exchange(&s, &http, req).await }
    });
    Ok(Client::builder()
        .api_key("unused")
        .base_url("http://translated.invalid")
        .max_retries(1)
        .http_client(transport)
        .build()?)
}

async fn exchange(
    s: &Settings,
    http: &reqwest::Client,
    req: http::Request<Body>,
) -> Result<http::Response<Body>, TransportError> {
    let sent = req
        .into_body()
        .bytes()
        .await
        .map_err(TransportError::other)?;
    let asked: Value = serde_json::from_slice(&sent).map_err(TransportError::other)?;
    let mut call = http
        .post(format!(
            "{}/chat/completions",
            s.base_url.trim_end_matches('/')
        ))
        .json(&request(&asked, s));
    if let Some(k) = &s.key {
        call = call.bearer_auth(k);
    }
    let lost = |e: reqwest::Error| {
        let e = e.without_url();
        if e.is_timeout() {
            TransportError::timeout(e)
        } else if e.is_connect() {
            TransportError::connect(e)
        } else {
            TransportError::io(e)
        }
    };
    let mut resp = call.send().await.map_err(lost)?;
    let status = resp.status().as_u16();
    let wait = resp.headers().get("retry-after").cloned();
    let mut text = Vec::new();
    while let Some(c) = resp.chunk().await.map_err(lost)? {
        if text.len() + c.len() > REPLY_MAX {
            return Err(TransportError::other("the model's answer is too large"));
        }
        text.extend_from_slice(&c);
    }
    let got: Value = serde_json::from_slice(&text).unwrap_or(Value::Null);
    let (status, body) = if (200..300).contains(&status) {
        match reply(&got) {
            Ok(v) => (200, v),
            Err(e) => (502, failure(502, &e)),
        }
    } else {
        let said = got["error"]["message"]
            .as_str()
            .or(got["error"].as_str())
            .or(got["message"].as_str())
            .map(str::to_string)
            .unwrap_or_else(|| String::from_utf8_lossy(&text).chars().take(300).collect());
        // A redirect is a wrong base URL, and no reason to ask again.
        let status = if status < 400 { 400 } else { status };
        (status, failure(status, &said))
    };
    let mut out = http::Response::builder()
        .status(status)
        .header("content-type", "application/json");
    if let Some(w) = wait {
        out = out.header("retry-after", w);
    }
    out.body(Body::from(body)).map_err(TransportError::other)
}

fn failure(status: u16, message: &str) -> Value {
    let kind = match status {
        400 | 413 | 422 => "invalid_request_error",
        401 => "authentication_error",
        402 => "billing_error",
        403 => "permission_error",
        404 => "not_found_error",
        429 => "rate_limit_error",
        503 | 529 => "overloaded_error",
        _ => "api_error",
    };
    json!({"type": "error", "error": {"type": kind, "message": message}})
}

fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .filter_map(|b| b["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Anthropic's request as a chat completions request.
pub fn request(a: &Value, s: &Settings) -> Value {
    let mut messages = Vec::new();
    let system = text_of(&a["system"]);
    if !system.is_empty() {
        messages.push(json!({"role": "system", "content": system}));
    }
    let cleared = to_clear(a, s);
    for m in a["messages"].as_array().into_iter().flatten() {
        let one;
        let blocks = match &m["content"] {
            Value::String(t) => {
                one = vec![json!({"type": "text", "text": t})];
                &one
            }
            Value::Array(b) => b,
            _ => continue,
        };
        let (mut text, mut calls) = (Vec::new(), Vec::new());
        for b in blocks {
            match b["type"].as_str().unwrap_or_default() {
                "text" => text.push(b["text"].as_str().unwrap_or_default().to_string()),
                "tool_use" => calls.push(json!({
                    "id": b["id"], "type": "function",
                    "function": {"name": b["name"], "arguments": b["input"].to_string()},
                })),
                "tool_result" => {
                    let id = b["tool_use_id"].as_str().unwrap_or_default();
                    let mut said = text_of(&b["content"]);
                    if cleared.contains(id) {
                        said = CLEARED.into();
                    } else if b["is_error"] == true {
                        said = format!("ERROR: {said}");
                    }
                    // Results have to follow the calls, before any other text.
                    messages.push(json!({"role": "tool", "tool_call_id": id, "content": said}));
                }
                // Another model's thinking is of no use to this one.
                _ => {}
            }
        }
        let text = text.join("\n\n");
        if m["role"] == "assistant" {
            if text.is_empty() && calls.is_empty() {
                continue;
            }
            let mut out = json!({"role": "assistant", "content": text});
            if !calls.is_empty() {
                out["tool_calls"] = json!(calls);
            }
            messages.push(out);
        } else if !text.is_empty() {
            messages.push(json!({"role": "user", "content": text}));
        }
    }
    let mut out = json!({"model": s.model, "messages": messages});
    let asked = a["max_tokens"].as_u64().unwrap_or(4096);
    let most = s.max_output_tokens.map_or(asked, |m| m.min(asked));
    // OpenAI's newer models refuse the old name, and other servers may not
    // know the new one.
    let name = if s.base_url.contains("://api.openai.com") {
        "max_completion_tokens"
    } else {
        "max_tokens"
    };
    out[name] = json!(most);
    if let Some(e) = &s.reasoning_effort {
        out["reasoning_effort"] = json!(e);
    }
    let tools: Vec<Value> = a["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| {
            json!({"type": "function", "function": {
                "name": t["name"], "description": t["description"],
                "parameters": t["input_schema"],
            }})
        })
        .collect();
    if !tools.is_empty() {
        out["tools"] = json!(tools);
    }
    out
}

/// Old tool results to leave out. Anthropic's servers do this themselves, by
/// the rule that stands in the request.
fn to_clear(a: &Value, s: &Settings) -> BTreeSet<String> {
    let rule = &a["context_management"]["edits"][0];
    let trigger = rule["trigger"]["value"].as_u64();
    let room = s.context_tokens.map(|c| c * 6 / 10);
    let Some(most) = trigger.into_iter().chain(room).min() else {
        return BTreeSet::new();
    };
    // Four characters are about one token.
    if a["messages"].to_string().len() as u64 / 4 < most {
        return BTreeSet::new();
    }
    let keep = rule["keep"]["value"].as_u64().unwrap_or(6) as usize;
    let never: BTreeSet<&str> = rule["exclude_tools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let blocks = || {
        a["messages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| m["content"].as_array())
            .flatten()
    };
    let names: HashMap<&str, &str> = blocks()
        .filter(|b| b["type"] == "tool_use")
        .filter_map(|b| Some((b["id"].as_str()?, b["name"].as_str()?)))
        .collect();
    let results: Vec<&str> = blocks()
        .filter(|b| b["type"] == "tool_result")
        .filter_map(|b| b["tool_use_id"].as_str())
        .filter(|id| names.get(id).is_none_or(|n| !never.contains(n)))
        .collect();
    // In steps, so that the start of the conversation stays the same for a
    // while and the server can reuse what it kept of it.
    let old = results.len().saturating_sub(keep) / 8 * 8;
    results[..old].iter().map(|s| s.to_string()).collect()
}

/// A chat completion as Anthropic's message.
pub fn reply(v: &Value) -> Result<Value, String> {
    let choice = &v["choices"][0];
    let m = &choice["message"];
    if !m.is_object() {
        return Err("the model server's answer holds no message".into());
    }
    let mut content = Vec::new();
    let text = text_of(&m["content"]);
    let refusal = m["refusal"].as_str().filter(|r| !r.is_empty());
    if !text.is_empty() {
        content.push(json!({"type": "text", "text": text}));
    }
    if let Some(r) = refusal {
        content.push(json!({"type": "text", "text": r}));
    }
    let mut seen = BTreeMap::new();
    for (n, c) in m["tool_calls"].as_array().into_iter().flatten().enumerate() {
        let f = &c["function"];
        // Some servers send the object itself.
        let input = match &f["arguments"] {
            Value::String(s) if s.trim().is_empty() => json!({}),
            Value::String(s) => serde_json::from_str(s).unwrap_or(Value::Null),
            other => other.clone(),
        };
        let input = if input.is_object() {
            input
        } else {
            // No tool takes this, so the model is told that its call was wrong.
            json!({"arguments_were_not_valid_json": f["arguments"]})
        };
        let mut id: String = c["id"]
            .as_str()
            .unwrap_or_default()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if id.is_empty() || seen.insert(id.clone(), ()).is_some() {
            id = format!("call_{:016x}_{n}", rand::random::<u64>());
        }
        content.push(json!({
            "type": "tool_use", "id": id, "name": f["name"].as_str().unwrap_or_default(),
            "input": input,
        }));
    }
    let called = content.iter().any(|b| b["type"] == "tool_use");
    let stop = match choice["finish_reason"].as_str() {
        _ if refusal.is_some() => "refusal",
        Some("content_filter") => "refusal",
        Some("length") => "max_tokens",
        _ if called => "tool_use",
        _ => "end_turn",
    };
    let u = &v["usage"];
    let cached = u["prompt_tokens_details"]["cached_tokens"]
        .as_u64()
        .unwrap_or(0);
    let input = u["prompt_tokens"].as_u64().unwrap_or(0);
    Ok(json!({
        "id": v["id"].as_str().unwrap_or("msg"), "type": "message", "role": "assistant",
        "model": v["model"].as_str().unwrap_or("unknown"), "content": content,
        "stop_reason": stop, "stop_sequence": null, "container": null,
        "context_management": null,
        "usage": {
            "input_tokens": input.saturating_sub(cached),
            "output_tokens": u["completion_tokens"].as_u64().unwrap_or(0),
            "cache_read_input_tokens": cached, "cache_creation_input_tokens": 0,
        },
    }))
}
