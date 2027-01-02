//! Conversations in the shape of Claude's Messages API, written for OpenAI's
//! Responses API and Ollama's chat API, and their answers read back.
//!
//! The planner and the workers know one shape only. Everything here works on
//! JSON and sends nothing.
//!
//! What another provider needs to get back unchanged in the next turn (OpenAI's
//! encrypted reasoning, Ollama's thinking) travels in a thinking block whose
//! signature names the profile it came from. Every other profile leaves such a
//! block out, so a conversation can move between providers.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

const MARK: &str = "david:";
const CLEARED: &str = "[old tool result cleared; read_response still shows recorded responses]";

/// Clears old tool results, as Claude's API does by itself when asked to.
#[derive(Debug, Clone)]
pub struct Clearing {
    /// Size of a conversation, in tokens, from which results are cleared.
    pub trigger: usize,
    pub keep: usize,
    pub at_least: usize,
    pub never: BTreeSet<String>,
    /// The most the model can read. Zero for no limit.
    pub limit: usize,
    pub chars_per_token: usize,
}

impl Clearing {
    /// What the request asks Claude's API to do, or nothing.
    pub fn asked(params: &Value, chars_per_token: usize) -> Self {
        let edit = &params["context_management"]["edits"][0];
        let n = |v: &Value| v["value"].as_u64().map(|n| n as usize);
        let never = edit["exclude_tools"].as_array().into_iter().flatten();
        Self {
            trigger: n(&edit["trigger"]).unwrap_or(usize::MAX),
            keep: n(&edit["keep"]).unwrap_or(6),
            at_least: n(&edit["clear_at_least"]).unwrap_or_default(),
            never: never
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            limit: 0,
            chars_per_token,
        }
    }

    /// For a model that reads at most `limit` tokens.
    pub fn within(mut self, limit: usize) -> Self {
        self.limit = limit;
        self.trigger = self.trigger.min(limit * 3 / 4);
        self.at_least = self.at_least.min(limit / 8);
        self
    }
}

fn size(v: &Value) -> usize {
    v.to_string().len()
}

fn blocks(message: &Value) -> Vec<Value> {
    match &message["content"] {
        Value::String(s) => vec![json!({ "type": "text", "text": s })],
        Value::Array(a) => a.clone(),
        _ => Vec::new(),
    }
}

/// The text of a tool result or a system prompt.
fn text_of(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(a) => {
            let texts: Vec<&str> = a.iter().filter_map(|b| b["text"].as_str()).collect();
            texts.join("\n")
        }
        _ => String::new(),
    }
}

/// Names of the tools behind the calls of a conversation, by call id.
fn call_names(messages: &[Value]) -> BTreeMap<String, String> {
    let calls = messages.iter().flat_map(blocks);
    calls
        .filter(|b| b["type"] == "tool_use")
        .filter_map(|b| Some((b["id"].as_str()?.into(), b["name"].as_str()?.into())))
        .collect()
}

/// The messages with old tool results cleared. What was cleared in one turn is
/// cleared in the next as well, in steps, so that prompt caches stay useful.
pub fn cleared(params: &Value, how: &Clearing) -> Vec<Value> {
    let mut messages = params["messages"].as_array().cloned().unwrap_or_default();
    let names = call_names(&messages);
    let tokens = |chars: usize| chars / how.chars_per_token.max(1);
    let base = size(&params["system"]) + size(&params["tools"]);
    let mut total = base;
    // Where results that may be cleared are, oldest first.
    let mut open: Vec<(usize, usize)> = Vec::new();
    let clear = |messages: &mut Vec<Value>, open: &mut Vec<(usize, usize)>, keep: usize| {
        let old: Vec<_> = open.drain(..open.len().saturating_sub(keep)).collect();
        let mut saved = 0;
        for (m, b) in old {
            let content = &mut messages[m]["content"][b]["content"];
            saved += size(content).saturating_sub(CLEARED.len() + 2);
            *content = CLEARED.into();
        }
        saved
    };
    for m in 0..messages.len() {
        total += size(&messages[m]);
        for (b, block) in blocks(&messages[m]).iter().enumerate() {
            let name = names.get(block["tool_use_id"].as_str().unwrap_or_default());
            let small = size(&block["content"]) <= CLEARED.len() + 2;
            if block["type"] == "tool_result"
                && !small
                && !name.is_some_and(|n| how.never.contains(n))
            {
                open.push((m, b));
            }
        }
        if messages[m]["role"] != "user" || tokens(total) <= how.trigger {
            continue;
        }
        let old = &open[..open.len().saturating_sub(how.keep)];
        let gain: usize = old
            .iter()
            .map(|(m, b)| size(&messages[*m]["content"][*b]["content"]))
            .sum();
        if tokens(gain) >= how.at_least.max(1) {
            total -= clear(&mut messages, &mut open, how.keep);
        }
    }
    // Still too much for the model: give up more, and shorten what is left.
    for keep in [3, 1] {
        if how.limit > 0 && tokens(total) > how.limit {
            total -= clear(&mut messages, &mut open, keep);
        }
    }
    for max in [6_000, 1_500] {
        if how.limit == 0 || tokens(total) <= how.limit {
            break;
        }
        for message in &mut messages {
            let Some(parts) = message["content"].as_array_mut() else {
                continue;
            };
            for block in parts.iter_mut().filter(|b| b["type"] == "tool_result") {
                let text = text_of(&block["content"]);
                if text.len() > max + 100 {
                    let before = size(&block["content"]);
                    let start: String = text.chars().take(max).collect();
                    block["content"] = format!("{start}\n[shortened to fit the model]").into();
                    total = (total + size(&block["content"])).saturating_sub(before);
                }
            }
        }
    }
    messages
}

/// What a profile put into a thinking block for itself.
fn own<'a>(block: &'a Value, profile: &str) -> Option<&'a str> {
    let signature = block["signature"].as_str()?.strip_prefix(MARK)?;
    signature.strip_prefix(profile)?.strip_prefix(':')
}

/// True for a thinking block that Claude did not write.
pub fn is_foreign(signature: &str) -> bool {
    signature.starts_with(MARK)
}

fn carrier(profile: &str, thinking: &str, payload: &str) -> Value {
    json!({
        "type": "thinking", "thinking": thinking,
        "signature": format!("{MARK}{profile}:{payload}")
    })
}

/// The conversation as one turn's answer in Claude's shape.
fn reply(id: &Value, model: &str, content: Vec<Value>, stop: &str, usage: [u64; 4]) -> Value {
    let [input, output, read, write] = usage;
    json!({
        "id": id.as_str().unwrap_or("msg"), "type": "message", "role": "assistant",
        "model": model, "content": content, "stop_reason": stop, "stop_sequence": null,
        "stop_details": null, "container": null, "context_management": null,
        "usage": {
            "input_tokens": input, "output_tokens": output,
            "cache_read_input_tokens": read, "cache_creation_input_tokens": write
        }
    })
}

/// The arguments of a call. Broken JSON becomes an input no tool accepts, so
/// the model is told what was wrong with it.
fn arguments(v: &Value) -> Value {
    let parsed = match v {
        Value::String(s) if s.trim().is_empty() => json!({}),
        Value::String(s) => serde_json::from_str(s).unwrap_or(Value::Null),
        Value::Null => json!({}),
        v => v.clone(),
    };
    match parsed {
        Value::Object(_) => parsed,
        _ => json!({ "not_a_json_object": v }),
    }
}

/// The answer format's schema, if the request has one.
fn format(params: &Value) -> Option<&Value> {
    params["output_config"]["format"].get("schema")
}

fn effort(params: &Value) -> Option<&str> {
    params["output_config"]["effort"].as_str()
}

/// The schema of a tool's input. Both providers want `properties`.
fn input_schema(tool: &Value) -> Value {
    let mut schema = tool["input_schema"].clone();
    if let Some(o) = schema.as_object_mut() {
        o.remove("$schema");
        o.remove("title");
        o.entry("properties").or_insert_with(|| json!({}));
    }
    schema
}

// ---------- OpenAI: POST /v1/responses ----------

pub fn to_openai(params: &Value, profile: &str, model: &str) -> Value {
    let messages = cleared(params, &Clearing::asked(params, 4));
    let mut input = Vec::new();
    for message in &messages {
        let blocks = blocks(message);
        if message["role"] == "assistant" {
            // Everything this profile said in that turn, as it came.
            let said = blocks.iter().find_map(|b| own(b, profile));
            if let Some(Value::Array(items)) = said.and_then(|s| serde_json::from_str(s).ok()) {
                input.extend(items);
                continue;
            }
        }
        for b in &blocks {
            match b["type"].as_str().unwrap_or_default() {
                "text" => input.push(json!({ "role": message["role"], "content": b["text"] })),
                "tool_use" => input.push(json!({
                    "type": "function_call", "call_id": b["id"], "name": b["name"],
                    "arguments": b["input"].to_string()
                })),
                "tool_result" => {
                    let text = text_of(&b["content"]);
                    let output = match b["is_error"] == true {
                        true => format!("ERROR: {text}"),
                        false => text,
                    };
                    input.push(json!({
                        "type": "function_call_output", "call_id": b["tool_use_id"],
                        "output": output
                    }));
                }
                _ => {}
            }
        }
    }
    let tools = params["tools"].as_array().into_iter().flatten();
    let tools: Vec<Value> = tools
        .map(|t| {
            json!({
                "type": "function", "name": t["name"], "description": t["description"],
                "parameters": input_schema(t), "strict": false
            })
        })
        .collect();
    // Reasoning counts as output here, also for a yes or no.
    let max = params["max_tokens"].as_u64().unwrap_or(16_000);
    let mut out = json!({
        "model": model,
        "instructions": text_of(&params["system"]),
        "input": input,
        "max_output_tokens": (max * 2).max(8_000),
        "store": false,
        "include": ["reasoning.encrypted_content"],
    });
    if !tools.is_empty() {
        out["tools"] = tools.into();
        // Requests of one conversation should meet the same cache.
        out["prompt_cache_key"] = format!("david-{:016x}", fingerprint(params)).into();
    }
    // The older GPT-4 models do not reason and refuse the setting.
    if let Some(e) = effort(params).filter(|_| !model.starts_with("gpt-4")) {
        out["reasoning"] = json!({ "effort": e });
    } else {
        out.as_object_mut().expect("an object").remove("include");
    }
    if let Some(schema) = format(params) {
        out["text"] = json!({ "format": {
            "type": "json_schema", "name": "answer", "schema": schema, "strict": false
        }});
    }
    out
}

fn fingerprint(params: &Value) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::hash::DefaultHasher::new();
    text_of(&params["system"]).hash(&mut h);
    params["messages"][0].to_string().hash(&mut h);
    h.finish()
}

/// Reads an answer. `Err` holds the code and the message of a failed one.
pub fn from_openai(v: &Value, profile: &str) -> Result<Value, (String, String)> {
    let status = v["status"].as_str().unwrap_or("completed");
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    if !matches!(status, "completed" | "incomplete") {
        let e = &v["error"];
        let message = format!("the answer is {status}: {}", text(&e["message"]));
        return Err((text(&e["code"]), message));
    }
    let items = v["output"].as_array().cloned().unwrap_or_default();
    let (mut content, mut refused, mut calls) = (Vec::new(), false, false);
    for item in &items {
        match item["type"].as_str().unwrap_or_default() {
            "message" => {
                for part in item["content"].as_array().into_iter().flatten() {
                    let refusal = part["type"] == "refusal";
                    refused |= refusal;
                    let said = text(&part[if refusal { "refusal" } else { "text" }]);
                    if !said.is_empty() {
                        content.push(json!({ "type": "text", "text": said }));
                    }
                }
            }
            "function_call" => {
                calls = true;
                content.push(json!({
                    "type": "tool_use", "id": item["call_id"], "name": item["name"],
                    "input": arguments(&item["arguments"])
                }));
            }
            _ => {}
        }
    }
    let stop = match status {
        "incomplete" if v["incomplete_details"]["reason"] == "content_filter" => "refusal",
        "incomplete" => "max_tokens",
        _ if calls => "tool_use",
        _ if refused => "refusal",
        _ => "end_turn",
    };
    content.insert(0, carrier(profile, "", &Value::from(items).to_string()));
    let u = &v["usage"];
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let read = n(&u["input_tokens_details"]["cached_tokens"]);
    let write = n(&u["input_tokens_details"]["cache_write_tokens"]);
    let input = n(&u["input_tokens"]).saturating_sub(read + write);
    let model = v["model"].as_str().unwrap_or("openai");
    let usage = [input, n(&u["output_tokens"]), read, write];
    Ok(reply(&v["id"], model, content, stop, usage))
}

// ---------- Ollama: POST /api/chat ----------

/// A schema without references, which not every model's template can follow.
fn inlined(schema: &Value, defs: &Value, depth: usize) -> Value {
    if let Some(name) = schema["$ref"].as_str().and_then(|r| r.rsplit('/').next())
        && depth < 8
    {
        let mut out = inlined(&defs[name], defs, depth + 1);
        if let (Some(o), Some(d)) = (out.as_object_mut(), schema.get("description")) {
            o.insert("description".into(), d.clone());
        }
        return out;
    }
    match schema {
        Value::Object(o) => {
            let rest = o.iter().filter(|(k, _)| *k != "$defs");
            let rest = rest.map(|(k, v)| (k.clone(), inlined(v, defs, depth)));
            Value::Object(rest.collect())
        }
        Value::Array(a) => a.iter().map(|v| inlined(v, defs, depth)).collect(),
        v => v.clone(),
    }
}

/// `context` is the model's window in tokens; `think` a level it knows.
pub fn to_ollama(
    params: &Value,
    profile: &str,
    model: &str,
    context: usize,
    think: Option<&str>,
) -> Value {
    let asked = params["max_tokens"].as_u64().unwrap_or(16_000) as usize;
    let answer = asked.max(4_096).min(context / 4);
    // Fewer characters per token than usual, so that the estimate errs on the
    // safe side: Ollama refuses a conversation that is too long.
    let how = Clearing::asked(params, 3).within(context - answer);
    let history = cleared(params, &how);
    let names = call_names(&history);
    let mut messages = vec![json!({ "role": "system", "content": text_of(&params["system"]) })];
    for message in &history {
        let blocks = blocks(message);
        let texts: Vec<&str> = blocks
            .iter()
            .filter(|b| b["type"] == "text")
            .filter_map(|b| b["text"].as_str())
            .collect();
        let text = texts.join("\n");
        if message["role"] == "assistant" {
            let mut out = json!({ "role": "assistant", "content": text });
            let own = blocks.iter().find(|b| own(b, profile).is_some());
            if let Some(t) = own.and_then(|b| b["thinking"].as_str())
                && !t.is_empty()
            {
                out["thinking"] = t.into();
            }
            let calls: Vec<Value> = blocks
                .iter()
                .filter(|b| b["type"] == "tool_use")
                .map(|b| {
                    json!({ "id": b["id"],
                            "function": { "name": b["name"], "arguments": b["input"] } })
                })
                .collect();
            if !calls.is_empty() {
                out["tool_calls"] = calls.into();
            }
            messages.push(out);
            continue;
        }
        for b in blocks.iter().filter(|b| b["type"] == "tool_result") {
            let text = text_of(&b["content"]);
            let id = b["tool_use_id"].as_str().unwrap_or_default();
            messages.push(json!({
                "role": "tool", "tool_call_id": id, "tool_name": names.get(id),
                "content": if b["is_error"] == true { format!("ERROR: {text}") } else { text }
            }));
        }
        if !text.is_empty() {
            messages.push(json!({ "role": "user", "content": text }));
        }
    }
    let mut out = json!({
        "model": model, "messages": messages, "stream": false,
        // Otherwise the oldest messages, the intent among them, are dropped
        // without a word.
        "truncate": false, "shift": false,
        "options": { "num_ctx": context, "num_predict": answer }
    });
    let tools = params["tools"].as_array().into_iter().flatten();
    let tools: Vec<Value> = tools
        .map(|t| {
            let schema = input_schema(t);
            json!({ "type": "function", "function": {
                "name": t["name"], "description": t["description"],
                "parameters": inlined(&schema, &schema["$defs"], 0)
            }})
        })
        .collect();
    if !tools.is_empty() {
        out["tools"] = tools.into();
    }
    if let Some(schema) = format(params) {
        out["format"] = inlined(schema, &schema["$defs"], 0);
    }
    if let Some(level) = think {
        out["think"] = level.into();
    }
    out
}

/// Reads an answer. `new_id` makes the ids of the calls: Ollama's own may come
/// twice in a conversation, or not at all.
pub fn from_ollama(
    v: &Value,
    profile: &str,
    model: &str,
    mut new_id: impl FnMut() -> String,
) -> Result<Value, (String, String)> {
    if let Some(e) = v["error"].as_str() {
        return Err((String::new(), e.to_string()));
    }
    let message = &v["message"];
    let mut content = Vec::new();
    if let Some(t) = message["thinking"].as_str().filter(|t| !t.is_empty()) {
        content.push(carrier(profile, t, ""));
    }
    if let Some(t) = message["content"].as_str().filter(|t| !t.trim().is_empty()) {
        content.push(json!({ "type": "text", "text": t }));
    }
    let calls = message["tool_calls"].as_array().into_iter().flatten();
    let mut called = false;
    for call in calls {
        called = true;
        content.push(json!({
            "type": "tool_use", "id": new_id(),
            "name": call["function"]["name"], "input": arguments(&call["function"]["arguments"])
        }));
    }
    let stop = match (v["done_reason"].as_str(), called) {
        (Some("length"), _) => "max_tokens",
        (_, true) => "tool_use",
        _ => "end_turn",
    };
    let n = |k: &str| v[k].as_u64().unwrap_or(0);
    let read = n("prompt_eval_cached_count");
    let input = n("prompt_eval_count").saturating_sub(read);
    // Named so that the report knows it cost nothing. Cloud models do.
    let local = !model.ends_with("cloud");
    let name = format!("{}{model}", if local { "ollama/" } else { "" });
    Ok(reply(
        &Value::Null,
        &name,
        content,
        stop,
        [input, n("eval_count"), read, 0],
    ))
}

/// The window and the thinking level of a model, from `/api/show`.
pub fn ollama_model(show: &Value, effort: Option<&str>) -> (Option<usize>, Option<String>) {
    let info = show["model_info"].as_object();
    let window = info.into_iter().flatten().find_map(|(k, v)| {
        k.ends_with(".context_length")
            .then(|| v.as_u64().map(|n| n as usize))?
    });
    let levels = show["thinking"]["values"].as_array().into_iter().flatten();
    let known: Vec<&str> = levels.filter_map(Value::as_str).collect();
    let level = effort.map(|e| {
        if e == "xhigh" && !known.contains(&e) {
            "max"
        } else {
            e
        }
    });
    let level = level.map(|e| {
        if e == "max" && !known.contains(&e) {
            "high"
        } else {
            e
        }
    });
    (
        window,
        level.filter(|e| known.contains(e)).map(str::to_string),
    )
}

#[cfg(test)]
#[path = "translate_tests.rs"]
mod tests;
