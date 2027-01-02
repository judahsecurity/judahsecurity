use super::*;

fn params(messages: Value) -> Value {
    json!({
        "model": "m", "max_tokens": 16000, "messages": messages,
        "system": [{ "type": "text", "text": "You are David" }],
        "thinking": { "type": "adaptive" }, "output_config": { "effort": "high" },
        "tools": [{ "name": "get", "description": "d", "input_schema": {
            "$schema": "x", "title": "Get", "type": "object",
            "properties": { "headers": { "type": "array", "items": { "$ref": "#/$defs/H" } },
                            "one": { "$ref": "#/$defs/H", "description": "just one" } },
            "$defs": { "H": { "type": "object", "properties": { "name": { "type": "string" } } } }
        } }, { "name": "end", "input_schema": { "type": "object" } }],
        "context_management": { "edits": [{
            "trigger": { "type": "input_tokens", "value": 2000 },
            "keep": { "type": "tool_uses", "value": 2 },
            "clear_at_least": { "type": "input_tokens", "value": 500 },
            "exclude_tools": ["note"]
        }] }
    })
}

fn turn(id: usize, tool: &str, result: &str) -> [Value; 2] {
    [
        json!({ "role": "assistant", "content": [
            { "type": "tool_use", "id": format!("c{id}"), "name": tool, "input": { "n": id } }] }),
        json!({ "role": "user", "content": [
            { "type": "tool_result", "tool_use_id": format!("c{id}"), "content": result }] }),
    ]
}

fn long(turns: usize) -> Value {
    let mut all = vec![json!({ "role": "user", "content": "go" })];
    for i in 0..turns {
        let tool = if i == 1 { "note" } else { "get" };
        all.extend(turn(i, tool, &"x".repeat(1000)));
    }
    params(all.into())
}

fn kept(messages: &[Value]) -> Vec<usize> {
    let results = messages
        .iter()
        .filter(|m| m["content"][0]["type"] == "tool_result");
    let kept = results
        .enumerate()
        .filter(|(_, m)| m["content"][0]["content"] != CLEARED);
    kept.map(|(i, _)| i).collect()
}

#[test]
fn old_results_are_cleared_in_steps_that_later_turns_repeat() {
    let how = |p: &Value| Clearing::asked(p, 4);
    let at = |n| {
        let p = long(n);
        cleared(&p, &how(&p))
    };
    assert_eq!(kept(&at(5)).len(), 5, "small enough");
    let steps: Vec<Vec<usize>> = (5..16).map(|n| kept(&at(n))).collect();
    for (now, next) in steps.iter().zip(&steps[1..]) {
        assert!(now.contains(&1) && next.contains(&1), "a note stays");
        // Nothing comes back, and the cleared part does not move every turn.
        assert!(
            next.iter()
                .all(|i| now.contains(i) || *i == next[next.len() - 1])
        );
        assert!(next.len() >= 3);
    }
    let changes = steps
        .windows(2)
        .filter(|w| w[1].len() <= w[0].len())
        .count();
    assert!((2..=4).contains(&changes), "{steps:?}");
}

#[test]
fn a_conversation_is_made_to_fit_a_small_window() {
    let p = long(12);
    let whole = |v: &[Value]| v.iter().map(size).sum::<usize>() / 3;
    let fits = cleared(&p, &Clearing::asked(&p, 3).within(1_900));
    assert!(whole(&fits) < 1_900, "{}", whole(&fits));
    assert_eq!(
        fits.len(),
        p["messages"].as_array().unwrap().len(),
        "no message is dropped"
    );
    // One huge result alone is shortened.
    let mut all = vec![json!({ "role": "user", "content": "go" })];
    all.extend(turn(1, "note", &"é".repeat(40_000)));
    let p = params(all.into());
    let fits = cleared(&p, &Clearing::asked(&p, 3).within(3_000));
    assert!(whole(&fits) < 3_000);
    assert!(fits[2].to_string().contains("shortened to fit"));
}

#[test]
fn openai_gets_its_own_answer_back_word_for_word() {
    let answer = json!({
        "id": "resp_1", "status": "completed", "model": "gpt-6.2-sol", "output": [
            { "type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "SECRET" },
            { "type": "message", "id": "msg_1", "role": "assistant", "phase": "commentary",
              "content": [{ "type": "output_text", "text": "Looking." }] },
            { "type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "get",
              "arguments": "{\"n\":1}" },
            { "type": "function_call", "id": "fc_2", "call_id": "call_2", "name": "get",
              "arguments": "{\"n\":" }],
        "usage": { "input_tokens": 100, "output_tokens": 7,
                   "input_tokens_details": { "cached_tokens": 60, "cache_write_tokens": 30 } }
    });
    let r = from_openai(&answer, "o").unwrap();
    assert_eq!(r["stop_reason"], "tool_use");
    assert_eq!(r["usage"]["input_tokens"], 10);
    assert_eq!(r["usage"]["cache_read_input_tokens"], 60);
    assert_eq!(r["content"][1]["text"], "Looking.");
    assert_eq!(r["content"][2]["input"], json!({ "n": 1 }));
    assert_eq!(
        r["content"][3]["input"],
        json!({ "not_a_json_object": "{\"n\":" })
    );

    let p = params(json!([
        { "role": "user", "content": "go" },
        { "role": "assistant", "content": r["content"] },
        { "role": "user", "content": [
            { "type": "tool_result", "tool_use_id": "call_1", "content": "ok" },
            { "type": "tool_result", "tool_use_id": "call_2", "is_error": true,
              "content": [{ "type": "text", "text": "bad" }, { "type": "text", "text": "input" }] },
            { "type": "text", "text": "hurry" }] }
    ]));
    let sent = to_openai(&p, "o", "gpt-6.2-sol");
    let input = sent["input"].as_array().unwrap();
    assert_eq!(input[1..5], answer["output"].as_array().unwrap()[..]);
    assert_eq!(
        input[5],
        json!({ "type": "function_call_output", "call_id": "call_1",
                                 "output": "ok" })
    );
    assert_eq!(input[6]["output"], "ERROR: bad\ninput");
    assert_eq!(input[7], json!({ "role": "user", "content": "hurry" }));
    assert_eq!(sent["store"], false);
    assert_eq!(sent["instructions"], "You are David");
    assert_eq!(sent["reasoning"]["effort"], "high");
    assert_eq!(sent["tools"][0]["strict"], false);
    assert_eq!(sent["tools"][1]["parameters"]["properties"], json!({}));
    assert!(sent["tools"][0]["parameters"].get("$schema").is_none());

    // Another profile gets the calls, never the sealed reasoning.
    let other = to_openai(&p, "o2", "gpt-6.2-sol");
    assert!(!other.to_string().contains("SECRET"));
    assert_eq!(other["input"][2]["call_id"], "call_1");
    assert_eq!(other["prompt_cache_key"], sent["prompt_cache_key"]);
    assert!(to_openai(&p, "o", "gpt-4.1").get("reasoning").is_none());
}

#[test]
fn openai_endings_are_told_apart() {
    let stop = |status: &str, reason: &str, part: Value| {
        let v = json!({ "status": status, "incomplete_details": { "reason": reason },
                        "output": [{ "type": "message", "content": [part] }] });
        from_openai(&v, "o").unwrap()["stop_reason"].clone()
    };
    let text = json!({ "type": "output_text", "text": "x" });
    assert_eq!(stop("completed", "", text.clone()), "end_turn");
    assert_eq!(
        stop("incomplete", "max_output_tokens", text.clone()),
        "max_tokens"
    );
    assert_eq!(stop("incomplete", "content_filter", text), "refusal");
    let no = json!({ "type": "refusal", "refusal": "I can't" });
    assert_eq!(stop("completed", "", no), "refusal");
    let failed = json!({ "status": "failed", "error": { "code": "server_error", "message": "m" } });
    let e = from_openai(&failed, "o").unwrap_err();
    assert_eq!(
        (e.0.as_str(), e.1.as_str()),
        ("server_error", "the answer is failed: m")
    );
}

#[test]
fn ollama_requests_and_answers() {
    let answer = json!({
        "message": { "role": "assistant", "thinking": "hmm", "content": "", "tool_calls": [
            { "function": { "name": "get", "arguments": { "n": 1 } } },
            { "id": "0", "function": { "name": "end", "arguments": {} } }] },
        "done": true, "done_reason": "stop", "prompt_eval_count": 50,
        "prompt_eval_cached_count": 20, "eval_count": 9
    });
    let mut n = 0;
    let mut id = || {
        n += 1;
        format!("call_{n}")
    };
    let r = from_ollama(&answer, "l", "qwen3:8b", &mut id).unwrap();
    assert_eq!(r["stop_reason"], "tool_use");
    assert_eq!(r["model"], "ollama/qwen3:8b");
    assert_eq!(r["usage"]["input_tokens"], 30);
    let cloud = from_ollama(&answer, "l", "big:cloud", &mut id).unwrap();
    assert_eq!(cloud["model"], "big:cloud");

    let mut p = params(json!([
        { "role": "user", "content": "go" },
        { "role": "assistant", "content": r["content"] },
        { "role": "user", "content": [
            { "type": "tool_result", "tool_use_id": "call_1", "content": "ok" },
            { "type": "tool_result", "tool_use_id": "call_2", "content": "no", "is_error": true },
            { "type": "text", "text": "hurry" }] }
    ]));
    p["output_config"]["format"] = json!({ "type": "json_schema",
                                           "schema": { "type": "object" } });
    let sent = to_ollama(&p, "l", "qwen3:8b", 32_000, None);
    let m = sent["messages"].as_array().unwrap();
    assert_eq!(
        m[0],
        json!({ "role": "system", "content": "You are David" })
    );
    assert_eq!(m[2]["thinking"], "hmm");
    assert_eq!(
        m[2]["tool_calls"][0]["function"],
        json!({ "name": "get", "arguments": { "n": 1 } })
    );
    assert_eq!(
        m[3],
        json!({ "role": "tool", "tool_call_id": "call_1", "tool_name": "get",
                             "content": "ok" })
    );
    assert_eq!(m[4]["content"], "ERROR: no");
    assert_eq!(m[5]["content"], "hurry");
    assert_eq!(
        sent["options"],
        json!({ "num_ctx": 32_000, "num_predict": 8_000 })
    );
    assert_eq!(
        (&sent["truncate"], &sent["shift"]),
        (&json!(false), &json!(false))
    );
    assert_eq!(sent["format"], json!({ "type": "object" }));
    assert!(sent.get("think").is_none());
    // References are written out.
    let schema = &sent["tools"][0]["function"]["parameters"]["properties"];
    assert_eq!(
        schema["headers"]["items"]["properties"]["name"]["type"],
        "string"
    );
    assert_eq!(schema["one"]["description"], "just one");
    assert!(!sent.to_string().contains("$ref") && !sent.to_string().contains("$defs"));
    let other = to_ollama(&p, "l2", "x", 32_000, Some("high"));
    assert!(other["messages"][2].get("thinking").is_none());
    assert_eq!(other["think"], "high");

    let cut = json!({ "message": { "content": "x" }, "done_reason": "length" });
    assert_eq!(
        from_ollama(&cut, "l", "m", &mut id).unwrap()["stop_reason"],
        "max_tokens"
    );
    assert!(from_ollama(&json!({ "error": "broke" }), "l", "m", &mut id).is_err());
}

#[test]
fn ollama_models_say_what_they_can() {
    let show = json!({
        "model_info": { "general.architecture": "qwen3", "qwen3.context_length": 40960,
                        "qwen3.embedding_length": 4096 },
        "thinking": { "values": ["low", "medium", "high"], "default": "medium" }
    });
    assert_eq!(
        ollama_model(&show, Some("max")),
        (Some(40960), Some("high".into()))
    );
    let plain = json!({ "model_info": {}, "thinking": { "values": [true, false] } });
    assert_eq!(ollama_model(&plain, Some("high")), (None, None));
}
