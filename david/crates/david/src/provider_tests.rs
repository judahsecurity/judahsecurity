//! Whole runs on OpenAI and Ollama, played by a small server.

use super::*;
use crate::llm::Affinity;
use crate::provider::{Kind, Provider};
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;

type Script = Arc<Mutex<(Vec<(u16, Value)>, Vec<(String, Value)>)>>;

/// Answers the scripted answers in turn and keeps what was asked.
async fn server(script: Vec<(u16, Value)>) -> (String, Script) {
    let state: Script = Arc::new(Mutex::new((script, Vec::new())));
    let app =
        Router::new()
            .fallback(
                |State(s): State<Script>,
                 uri: axum::http::Uri,
                 headers: HeaderMap,
                 body: String| async move {
                    let mut v: Value = serde_json::from_str(&body).unwrap();
                    v["auth"] = headers
                        .get("authorization")
                        .map_or(Value::Null, |h| h.to_str().unwrap().into());
                    let mut s = s.lock().unwrap();
                    s.1.push((uri.path().to_string(), v));
                    if uri.path() == "/api/show" {
                        let info = json!({ "model_info": { "x.context_length": 40000 } });
                        return (StatusCode::OK, axum::Json(info));
                    }
                    // The planner and a worker talk at the same time.
                    let planner = |v: &Value| {
                        v.to_string().contains("dispatch_intent")
                            || v.to_string().contains("prove_goal")
                            || v["planner"] == true
                    };
                    let mine = body.contains("You are the planner");
                    let next = s.0.iter().position(|(_, v)| planner(v) == mine);
                    let (status, v) = s.0.remove(next.expect("the script ran out"));
                    (StatusCode::from_u16(status).unwrap(), axum::Json(v))
                },
            )
            .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, state)
}

fn openai(call: Option<(&str, Value)>) -> (u16, Value) {
    let item = match call {
        Some((name, args)) => json!({ "type": "function_call", "id": "fc", "name": name,
            "call_id": format!("call_{}", rand::random::<u32>()), "arguments": args.to_string() }),
        None => json!({ "type": "message", "role": "assistant",
                        "content": [{ "type": "output_text", "text": "ok" }] }),
    };
    let sealed =
        json!({ "type": "reasoning", "id": "rs", "summary": [], "encrypted_content": "E" });
    (
        200,
        json!({ "id": "r", "status": "completed", "model": "gpt-6.2-sol",
        "output": [sealed, item], "usage": { "input_tokens": 1000, "output_tokens": 100 } }),
    )
}

fn ollama(call: Option<(&str, Value)>) -> (u16, Value) {
    let mut m = json!({ "role": "assistant", "content": "ok" });
    if let Some((name, args)) = call {
        m["tool_calls"] = json!([{ "function": { "name": name, "arguments": args } }]);
    }
    (
        200,
        json!({ "message": m, "done": true, "done_reason": "stop",
                  "prompt_eval_count": 1000, "eval_count": 100 }),
    )
}

type Answer = fn(Option<(&str, Value)>) -> (u16, Value);

/// One intent that finds the injection of the test site.
fn play(site: &str, say: Answer) -> Vec<(u16, Value)> {
    let get = |id: &str| json!({ "method": "GET", "url": format!("{site}/item?id={id}") });
    vec![
        say(Some((
            "dispatch_intent",
            json!({ "title": "Test id", "from_node": 0, "rationale": "r",
                                             "host": "127.0.0.1", "priority": "high" }),
        ))),
        {
            let mut end = say(None);
            end.1["planner"] = true.into();
            end
        },
        say(Some(("http_request", get("1")))),
        say(Some(("http_request", get("1%27")))),
        say(Some((
            "record_finding",
            json!({
                "title": "SQL injection in id", "severity": "high", "vuln_type": "sqli",
                "host": "127.0.0.1", "description": "d", "reproduction": "r",
                "request_ids": ["r2"], "quotes": ["error in your SQL syntax"],
                "control_request_id": "r1"
            }),
        ))),
        say(Some((
            "finish_intent",
            json!({ "status": "done", "summary": "found" }),
        ))),
        say(Some((
            "prove_goal",
            json!({ "summary": "done", "leave_open": "the rest is not part of this test" }),
        ))),
    ]
}

/// A page with an SQL error for a quote.
async fn shop() -> String {
    let app = Router::new().route(
        "/item",
        get(
            |axum::extract::RawQuery(q): axum::extract::RawQuery| async move {
                match q.unwrap_or_default().contains("%27") {
                    true => (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "You have an error in your SQL syntax",
                    ),
                    false => (StatusCode::OK, "a lamp"),
                }
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

fn run_on(llm: Llm) -> Arc<Run> {
    let mut run = make_run(Setup::new(MockHttpClient::new().client()));
    Arc::get_mut(&mut run).unwrap().llm = llm;
    run
}

fn on(kind: Kind, url: &str, model: &str) -> Llm {
    let p = Provider::new(kind, url, Some("sk-test".into())).unwrap();
    Llm::new(model, vec![Profile::other("x", p, None)]).unwrap()
}

fn asked(script: &Script, path: &str) -> Vec<Value> {
    let s = script.lock().unwrap();
    let all = s.1.iter().filter(|(p, _)| p == path);
    all.map(|(_, v)| v.clone()).collect()
}

#[tokio::test]
async fn a_whole_run_on_openai() {
    let site = shop().await;
    let (url, script) = server(play(&site, openai)).await;
    let run = run_on(on(Kind::OpenAi, &format!("{url}/v1/"), "gpt-6.2-sol"));
    crate::engine::execute(run.clone()).await.unwrap();
    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, david_core::Verification::Verified);
    let sent = asked(&script, "/v1/responses");
    assert_eq!(sent.len(), 7);
    assert_eq!(sent[0]["auth"], "Bearer sk-test");
    assert_eq!(sent[0]["model"], "gpt-6.2-sol");
    // The third worker turn repeats both earlier answers with their reasoning.
    let input = sent[4]["input"].as_array().unwrap();
    let of = |t: &str| input.iter().filter(|i| i["type"] == t).count();
    assert_eq!(
        (
            of("reasoning"),
            of("function_call"),
            of("function_call_output")
        ),
        (2, 2, 2)
    );
    let costs = run.llm.costs.lock().unwrap();
    let usd = costs.total_usd().unwrap();
    assert!(
        (usd - 7.0 * (1000.0 * 2.0 + 100.0 * 10.0) / 1e6).abs() < 1e-9,
        "{usd}"
    );
}

#[tokio::test]
async fn a_whole_run_on_ollama() {
    let site = shop().await;
    let (url, script) = server(play(&site, ollama)).await;
    // Judah's OLLAMA_BASE_URL ends in /v1.
    let run = run_on(on(
        Kind::Ollama { context: 64_000 },
        &format!("{url}/v1"),
        "qwen3:8b",
    ));
    crate::engine::execute(run.clone()).await.unwrap();
    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, david_core::Verification::Verified);
    assert_eq!(asked(&script, "/api/show").len(), 1, "asked once");
    let sent = asked(&script, "/api/chat");
    assert_eq!(sent.len(), 7);
    assert_eq!(
        sent[0]["options"]["num_ctx"], 40000,
        "no more than the model has"
    );
    let messages = sent[4]["messages"].as_array().unwrap();
    assert_eq!(messages.last().unwrap()["tool_name"], "http_request");
    assert_eq!(run.llm.costs.lock().unwrap().total_usd(), Some(0.0));
    // Instructions and tools leave room for the work.
    let size = |v: &Value| v["tools"].to_string().len() + v["messages"][0].to_string().len();
    let fixed = sent.iter().map(size).max().unwrap();
    println!("a worker starts with about {} tokens", fixed / 4);
    assert!(fixed / 3 < 24_000, "{fixed}");
}

/// A conversation begun on OpenAI goes on at Claude, then at Ollama.
#[tokio::test]
async fn a_conversation_moves_between_providers() {
    let quota = json!({ "error": { "message": "You exceeded your current quota",
                                   "code": "insufficient_quota" } });
    let (o_url, _) = server(vec![openai(Some(("get", json!({})))), (429, quota)]).await;
    let (l_url, l_script) = server(vec![ollama(None)]).await;
    let mock = MockHttpClient::new();
    script_routes(
        &mock,
        vec![("", vec![reply(tool_use("c1", "get", json!({})))])],
    );
    let provider = |k, u: &str| Provider::new(k, u, None).unwrap();
    let llm = Llm::new(
        "claude-opus-5-5",
        vec![
            Profile::other(
                "o",
                provider(Kind::OpenAi, &o_url),
                Some("gpt-6.2-sol".into()),
            ),
            Profile::new("c", mock.client(), None),
            Profile::other(
                "l",
                provider(Kind::Ollama { context: 40_000 }, &l_url),
                Some("qwen3:8b".into()),
            ),
        ],
    )
    .unwrap();
    let budget = Budget::new(BudgetLimits::default());
    let effort = effort_from_str("high").unwrap();
    let mut params = llm.start("system", crate::tools::planner_tools(), "go".into(), effort);
    let mut at = Affinity(Some(0));
    for expected in [0, 1] {
        let (reply, _) = llm.turn(&params, &budget, &mut at).await.unwrap();
        assert_eq!(at.0, Some(expected));
        let id = reply.tool_uses().next().unwrap().id.clone();
        let result = anthropic::types::beta::messages::BetaToolResultBlockParam::new(id);
        params = params.add_message(reply).add_message(
            anthropic::types::beta::messages::BetaMessageParam::user(vec![result]),
        );
    }
    let to_claude = requests_of(&mock, "")[0].to_string();
    assert!(
        to_claude.contains("\"call_") && !to_claude.contains("david:"),
        "{to_claude}"
    );
    at.0 = Some(2);
    let (reply, _) = llm.turn(&params, &budget, &mut at).await.unwrap();
    assert_eq!(reply.text(), "ok");
    let sent = asked(&l_script, "/api/chat")[0].to_string();
    assert!(sent.contains("\"model\":\"qwen3:8b\"") && !sent.contains("encrypted_content"));
    assert_eq!(llm.paused_profiles(), ["o"]);
}

#[tokio::test]
async fn failures_are_told_in_the_providers_words() {
    let (url, script) = server(vec![
        (400, json!({ "error": "\"tiny\" does not support tools" })),
        (
            404,
            json!({ "error": { "message": "The model does not exist" } }),
        ),
    ])
    .await;
    let budget = Budget::new(BudgetLimits::default());
    for (kind, words) in [
        (Kind::Ollama { context: 30_000 }, "does not support tools"),
        (Kind::OpenAi, "The model does not exist"),
    ] {
        let llm = on(kind, &url, "tiny");
        let effort = effort_from_str("low").unwrap();
        let params = llm.start("s", vec![], "go".into(), effort);
        let mut at = Affinity::default();
        let e = llm.turn(&params, &budget, &mut at).await.unwrap_err();
        assert!(format!("{e:#}").contains(words), "{e:#}");
        assert!(llm.paused_profiles().is_empty());
    }
    assert_eq!(script.lock().unwrap().1.len(), 3, "asked once each");
    assert!(Provider::new(Kind::Ollama { context: 4096 }, &url, None).is_err());
}

#[test]
fn shipped_profiles_can_be_read() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
    let read = |f: &str, model: &str| Llm::from_config(model, &dir.join(f));
    let llm = read("ollama.json", "qwen3:8b").unwrap();
    assert_eq!(llm.profile_names(), ["ollama"]);
    let e = format!(
        "{:#}",
        read("ollama.json", "claude-opus-5-5").err().unwrap()
    );
    assert!(e.contains("is a Claude model"), "{e}");
    if std::env::var("OPENAI_API_KEY").is_err() {
        let e = format!("{:#}", read("openai.json", "gpt-6.2-sol").err().unwrap());
        assert!(e.contains("OPENAI_API_KEY is not set"), "{e}");
    }
}

/// Against a real server: `DAVID_LIVE_KIND` is `ollama` or `openai`,
/// `DAVID_LIVE_URL` its address and `DAVID_LIVE_MODEL` a model with tools.
#[tokio::test]
#[ignore = "needs a model"]
async fn against_a_real_model() {
    use anthropic::types::beta::messages::{BetaMessageParam, BetaToolUseBlock};
    let var = |n: &str| std::env::var(n).unwrap();
    let kind = match var("DAVID_LIVE_KIND").as_str() {
        "openai" => Kind::OpenAi,
        _ => Kind::Ollama { context: 24_000 },
    };
    let (url, model) = (var("DAVID_LIVE_URL"), var("DAVID_LIVE_MODEL"));
    let llm = on(kind, &url, &model);
    let budget = Budget::new(BudgetLimits::default());
    // On a CPU reading all tools takes minutes; DAVID_LIVE_ALL sends them.
    let mut tools = crate::tools::worker_tools(true, true, true, true, true);
    if std::env::var("DAVID_LIVE_ALL").is_err() {
        let few = ["http_request", "read_response", "finish_intent"];
        tools.retain(|t| few.contains(&t.name.as_str()));
    }
    let system = "You test a web shop you are allowed to test. Use the tools. Be brief.";
    let ask = "Request http://shop.test/item?id=1 with http_request, once. Then call \
               finish_intent with the price of the item in the summary.";
    let effort = || effort_from_str("low").unwrap();
    let mut params = llm.start(system, tools, ask.into(), effort());
    let mut at = Affinity::default();
    let mut names = Vec::new();
    for _ in 0..4 {
        let t0 = std::time::Instant::now();
        let (reply, tokens) = llm.turn(&params, &budget, &mut at).await.unwrap();
        let calls: Vec<_> = reply.tool_uses().cloned().collect();
        println!(
            "{tokens} tokens, {:?}: {:?} {:?}",
            t0.elapsed(),
            reply.text(),
            calls
                .iter()
                .map(|c| (&c.name, c.input.to_string()))
                .collect::<Vec<_>>()
        );
        params = params.add_message(reply);
        // A small model may finish before it has seen the page.
        let price = |c: &BetaToolUseBlock| c.input.to_string().contains("47");
        let done = calls.iter().any(|c| c.name == "finish_intent" && price(c));
        let results: Vec<_> = calls
            .iter()
            .map(|c| match c.name.as_str() {
                "finish_intent" => c.error_result("not yet: read the price in r1 first"),
                _ => c.result("request r1: 200\nA red lamp. Price: 47 euro."),
            })
            .collect();
        names.extend(
            calls
                .into_iter()
                .map(|c| (c.name.clone(), c.input.to_string())),
        );
        if results.is_empty() || done {
            break;
        }
        params = params.add_message(BetaMessageParam::user(results));
    }
    assert_eq!(names[0].0, "http_request", "{names:?}");
    assert!(names[0].1.contains("shop.test/item?id=1"));
    assert!(names.last().unwrap().1.contains("47"), "{names:?}");

    let decider = crate::decide::Decider::new(model.as_str());
    let same = decider
        .same_work(
            &llm,
            &budget,
            ("SQL injection in id of /item", "r"),
            ("Test /item?id= for SQL injection", "r"),
            Some("shop.test"),
        )
        .await;
    println!("decision: {same:?}");
    assert!(same.is_some(), "the answer was a verdict");
    println!("{:?}", llm.costs.lock().unwrap().by_model);
}
