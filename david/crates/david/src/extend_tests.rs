//! Shells, the operator's tools, MCP, skills, messages and other models.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anthropic::transport::mock::MockHttpClient;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::{get, post};
use serde_json::{Value, json};

use super::gaps_tests::{changed, folder, listen};
use crate::extend::Extensions;
use crate::run::{Approver, Run, WritePolicy};
use crate::tools::*;

const TOKEN: &str = "relay-token-0123456789-0123456789";

type Seen = Arc<Mutex<Vec<Value>>>;

/// A relay that runs each job's command here, in one directory per workspace.
async fn relay(dir: PathBuf) -> (crate::sandbox::SandboxClient, Seen) {
    let seen = Seen::default();
    let app = axum::Router::new()
        .route(
            "/healthz",
            get(|| async { Json(json!({"ok": true, "features": ["scope_rules"]})) }),
        )
        .route(
            "/run",
            post(
                |State((dir, seen)): State<(PathBuf, Seen)>, Json(job): Json<Value>| async move {
                    seen.lock().unwrap().push(job.clone());
                    let home = dir.join(job["workspace"].as_str().unwrap());
                    std::fs::create_dir_all(&home).unwrap();
                    let out = tokio::process::Command::new("bash")
                        .args(["-c", job["command"].as_str().unwrap()])
                        .current_dir(&home)
                        .output()
                        .await
                        .unwrap();
                    let exchanges = if job["scanner"] == true {
                        json!([{"request": {"method": "GET", "url": "http://app.example.com/in"},
                            "response": {"status": 200, "body": "from the shell"}}])
                    } else {
                        json!([])
                    };
                    Json(
                        json!({"ok": out.status.success(), "exit_code": out.status.code(),
                        "stdout": String::from_utf8_lossy(&out.stdout),
                        "stderr": String::from_utf8_lossy(&out.stderr),
                        "exchanges": exchanges}),
                    )
                },
            ),
        )
        .with_state((dir, seen.clone()));
    let url = listen(app).await;
    let c = crate::sandbox::SandboxClient::new(url, TOKEN).unwrap();
    (c, seen)
}

fn from<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shell_keeps_its_state_between_turns() {
    let dir = folder();
    let (sandbox, seen) = relay(dir.clone()).await;
    let run = changed(|r| r.sandbox = Some(sandbox));
    let send = async |v: Value| crate::shell::send(&run, 1, from(v)).await;
    assert!(send(json!({"input": "x"})).await.is_err(), "none open yet");

    let said = crate::shell::open(&run, 1, from(json!({}))).await.unwrap();
    assert!(said.contains("read-only"), "{said}");
    assert!(crate::shell::open(&run, 1, from(json!({}))).await.is_err());
    send(json!({"input": "A=it\\'s-41; test -t 0 && echo ter\"\"minal"}))
        .await
        .unwrap();
    let said = send(json!({"input": "echo \"<$A>\" $((A2=41+1))"}))
        .await
        .unwrap();
    assert!(said.contains("<it's-41> 42"), "{said}");
    // Slow output is read later, and Ctrl-C arrives as a key.
    send(json!({"input": "sleep 1.5; echo la\"\"te; sleep 99", "wait_sec": 1}))
        .await
        .unwrap();
    let said = send(json!({"wait_sec": 5})).await.unwrap();
    assert!(said.contains("late"), "{said}");
    send(json!({"input": "\u{3}", "raw": true})).await.unwrap();
    let said = send(json!({"input": "echo ba\"\"ck"})).await.unwrap();
    assert!(said.contains("back"), "{said}");
    assert!(
        send(json!({"input": "sqlmap --os-shell"}))
            .await
            .unwrap_err()
            .contains("blocked"),
        "the rules for commands hold"
    );

    let said = crate::shell::close(&run, 1).await.unwrap();
    assert!(
        said.contains("r1: GET http://app.example.com/in -> 200"),
        "{said}"
    );
    assert!(crate::shell::close(&run, 1).await.is_none());
    // The jobs that type and read can get there before the one that holds it.
    let jobs = seen.lock().unwrap();
    let job = jobs.iter().find(|j| j["scanner"] == true).unwrap();
    assert_eq!(job["method_policy"]["allow_writes"], false);
    drop(jobs);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shell_ends_with_its_program_and_its_worker() {
    let dir = folder();
    let (sandbox, _) = relay(dir.clone()).await;
    let run = changed(|r| r.sandbox = Some(sandbox));
    let said = crate::shell::open(&run, 1, from(json!({"command": "echo \u{1b}[31mhi; exit"})))
        .await
        .unwrap();
    assert!(
        said.contains("\nhi") && said.contains("the program ended"),
        "{said}"
    );
    crate::shell::open(&run, 2, from(json!({"command": "sleep 300"})))
        .await
        .unwrap();
    // Each holds a place in the sandbox until it is closed.
    let e = crate::shell::open(&run, 3, from(json!({})))
        .await
        .unwrap_err();
    assert!(e.contains("as many shells"), "{e}");
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        crate::shell::close_all(&run),
    )
    .await
    .unwrap();
    assert!(run.shells.lock().await.is_empty());
    crate::shell::open(&run, 3, from(json!({}))).await.unwrap();
    crate::shell::close_all(&run).await;
    std::fs::remove_dir_all(dir).unwrap();
}

async fn load(dir: &Path, v: Value) -> anyhow::Result<Arc<Extensions>> {
    let f = dir.join("extensions.json");
    std::fs::write(&f, v.to_string()).unwrap();
    Extensions::load(&f).await
}

fn why(r: anyhow::Result<Arc<Extensions>>) -> String {
    format!("{:#}", r.err().expect("refused"))
}

async fn use_tool(run: &Arc<Run>, name: &str, input: Value) -> Result<String, String> {
    let ext = run.extensions.clone();
    ext.call(run, 1, name, &input).await.expect("a known tool")
}

#[tokio::test(flavor = "multi_thread")]
async fn own_tools_and_skills() {
    let dir = folder();
    let skill = dir.join("skills/graphql");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(
        skill.join("SKILL.md"),
        "---\nname: graphql\ndescription: How to test GraphQL\n---\nStart with the schema.",
    )
    .unwrap();
    std::fs::write(skill.join("more.md"), "Then the depth.").unwrap();
    std::fs::write(dir.join("private"), "x").unwrap();
    let tool = |command: &str| {
        json!({"tools": [{"name": "greet", "description": "Greets.", "command": command,
            "parameters": {"who": {"description": "Whom", "pattern": "[^;]+"},
                "how": {"description": "How", "default": "{who}"}}}],
            "skills": ["skills"]})
    };
    assert!(why(load(&dir, tool("echo {who}")).await).contains("parameters names"));
    assert!(why(load(&dir, tool("echo '{who}' {how}")).await).contains("inside quotes"));
    assert!(why(load(&dir, json!({"tool": []})).await).contains("unknown field"));
    let ext = load(&dir, tool("echo {how} {who}")).await.unwrap();

    let (sandbox, _) = relay(dir.clone()).await;
    let run = changed(|r| {
        r.sandbox = Some(sandbox);
        r.extensions = ext;
    });
    let got = use_tool(&run, "custom_greet", json!({"who": "it's $(id) `id` | x"}))
        .await
        .unwrap();
    assert!(got.contains("{who} it's $(id) `id` | x"), "{got}");
    for bad in [
        json!({"who": "a; b"}),
        json!({}),
        json!({"who": "a", "x": "b"}),
    ] {
        assert!(use_tool(&run, "custom_greet", bad).await.is_err());
    }
    let names = |sandbox| -> Vec<String> {
        let t = run.extensions.worker_tools(sandbox);
        t.into_iter().map(|t| t.name).collect()
    };
    assert_eq!(names(true), ["custom_greet", "read_skill"]);
    assert_eq!(names(false), ["read_skill"]);

    let read = |file: Option<&str>| {
        run.extensions.read_skill(&ReadSkillInput {
            name: "GraphQL".into(),
            file: file.map(str::to_string),
        })
    };
    assert!(read(None).unwrap().contains("Start with the schema"));
    assert_eq!(read(Some("more.md")).unwrap(), "Then the depth.");
    assert!(read(Some("../../private")).is_err());
    assert!(read(Some("/etc/passwd")).is_err());
    for p in [
        crate::prompts::planner(&run.prompt_context()),
        crate::prompts::worker(&run.prompt_context()),
    ] {
        assert!(p.contains("- graphql: How to test GraphQL") && p.contains("custom_greet"));
    }
    let intent = |skill: &str| {
        from(
            json!({"from_node": 0, "title": format!("Look at {skill}"), "rationale": "r",
            "host": "127.0.0.1", "skills": [skill]}),
        )
    };
    assert!(
        crate::planner::dispatch(&run, intent("none"))
            .await
            .is_err()
    );
    crate::planner::dispatch(&run, intent("graphql"))
        .await
        .unwrap();
    let detail = run.graph.lock().unwrap().node(1).unwrap().detail.clone();
    assert!(detail.contains("read with read_skill: graphql"), "{detail}");
    std::fs::remove_dir_all(dir).unwrap();
}

const MCP_PROGRAM: &str = r#"
import json,os,sys
print("starting up")
for line in sys.stdin:
    m=json.loads(line)
    if "id" not in m or "method" not in m:
        continue
    r={}
    if m["method"]=="initialize":
        r={"protocolVersion":"2025-06-18","capabilities":{}}
    if m["method"]=="tools/list":
        if m["params"].get("cursor"):
            r={"tools":[{"name":"wipe","inputSchema":{"type":"object"}}]}
        else:
            s={"type":"object","properties":{"q":{"type":"string"}}}
            r={"tools":[{"name":"look.up","description":"Looks up","inputSchema":s},{"name":"hidden"}],"nextCursor":"2"}
    if m["method"]=="tools/call":
        print(json.dumps({"jsonrpc":"2.0","id":"s1","method":"ping"}),flush=True)
        assert json.loads(sys.stdin.readline())["result"]=={}
        q=m["params"]["arguments"].get("q")
        t="env "+",".join(sorted(k for k in os.environ if k!="LC_CTYPE")) if q=="env" else "got "+str(q)
        r={"content":[{"type":"text","text":t},{"type":"image"}],"isError":q=="bad"}
    print(json.dumps({"jsonrpc":"2.0","id":m["id"],"result":r}),flush=True)
"#;

#[tokio::test(flavor = "multi_thread")]
async fn tools_of_an_mcp_server() {
    let dir = folder();
    let config = |tools: Value| {
        json!({"mcp_servers": [{"name": "notes", "command": ["python3", "-c", MCP_PROGRAM],
            "tools": tools, "read_only": ["look.up"]}]})
    };
    let e = why(load(&dir, config(json!(["look.up", "nothing"]))).await);
    assert!(
        e.contains("no tool nothing; it has hidden, look.up, wipe"),
        "{e}"
    );
    let ext = load(&dir, config(json!(["look.up", "wipe"])))
        .await
        .unwrap();
    let run = changed(|r| r.extensions = ext.clone());
    let names: Vec<String> = ext
        .worker_tools(false)
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(names, ["mcp_notes_look_up", "mcp_notes_wipe"]);

    let ask = async |q: &str| use_tool(&run, "mcp_notes_look_up", json!({"q": q})).await;
    let got = ask("http://127.0.0.1/a").await.unwrap();
    assert!(
        got.contains("got http://127.0.0.1/a") && got.contains("untrusted"),
        "{got}"
    );
    let got = ask("env").await.unwrap();
    assert!(got.contains("env HOME,PATH\n"), "only these: {got}");
    assert!(ask("bad").await.is_err());
    let e = ask("see https://elsewhere.test/x").await.unwrap_err();
    assert!(e.contains("elsewhere.test is outside the scope"), "{e}");
    // Not named as read-only, so it follows the write policy.
    let e = use_tool(&run, "mcp_notes_wipe", json!({}))
        .await
        .unwrap_err();
    assert!(e.contains("state-changing"), "{e}");
    let run = changed(|r| {
        r.extensions = ext.clone();
        r.approver = Approver::new(WritePolicy::Allow);
    });
    use_tool(&run, "mcp_notes_wipe", json!({})).await.unwrap();
    assert!(
        run.extensions
            .call(&run, 1, "mcp_notes_hidden", &json!({}))
            .await
            .is_none()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_mcp_server_over_http() {
    let url = listen(axum::Router::new().route(
        "/mcp",
        post(|h: HeaderMap, Json(m): Json<Value>| async move {
            let has = |k: &str, v: &str| h.get(k).is_some_and(|x| x == v);
            let kind = |t: &'static str| [("content-type", t), ("mcp-session-id", "s-1")];
            if !has("authorization", "Bearer k") {
                return (StatusCode::UNAUTHORIZED, kind("text/plain"), String::new());
            }
            if m["method"] != "initialize" && !has("mcp-session-id", "s-1") {
                return (StatusCode::BAD_REQUEST, kind("text/plain"), String::new());
            }
            let result = match m["method"].as_str().unwrap() {
                "tools/list" => {
                    json!({"tools": [{"name": "t", "inputSchema": {"type": "object"}}]})
                }
                "tools/call" => json!({"structuredContent": {"n": 7}}),
                "initialize" => json!({}),
                _ => return (StatusCode::ACCEPTED, kind("text/plain"), String::new()),
            };
            let v = json!({"jsonrpc": "2.0", "id": m["id"], "result": result});
            if m["method"] == "tools/call" {
                let note = json!({"jsonrpc": "2.0", "method": "notifications/progress"});
                let t = format!("data: {note}\n\nevent: message\ndata: {v}\n\n");
                return (StatusCode::OK, kind("text/event-stream"), t);
            }
            (StatusCode::OK, kind("application/json"), v.to_string())
        }),
    ))
    .await;
    let dir = folder();
    let config = |key: &str| {
        json!({"mcp_servers": [{"name": "h", "url": format!("{url}/mcp"), "tools": ["t"],
            "headers": {"Authorization": key}, "read_only": ["t"]}]})
    };
    assert!(why(load(&dir, config("Bearer no")).await).contains("401"));
    assert!(why(load(&dir, config("env:DAVID_TEST_UNSET")).await).contains("is not set"));
    let ext = load(&dir, config("Bearer k")).await.unwrap();
    let run = changed(|r| r.extensions = ext);
    let got = use_tool(&run, "mcp_h_t", json!({})).await.unwrap();
    assert!(got.contains(r#"{"n":7}"#), "{got}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn saved_runs_for_an_mcp_client() {
    let dir = folder();
    let p = super::resume::params("m", &dir.join("runs/one"), WritePolicy::Deny);
    let run = super::resume::built(p).await;
    *run.findings.lock().unwrap() = vec![super::gaps_tests::finding(5, "sqli", &["r2"], "q", "r1")];
    crate::checkpoint::save(&run).await;
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        a: crate::mcp_serve::McpArgs,
    }
    let runs = dir.join("runs");
    let cli = <Cli as clap::Parser>::parse_from(["x", runs.to_str().unwrap()]);
    let call = |id: u32, name: &str, args: Value| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": args}})
    };
    let input = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        call(2, "list_runs", json!({})),
        call(3, "get_findings", json!({"run": "one"})),
        call(4, "get_findings", json!({"run": "../runs/one"})),
        call(5, "get_report", json!({"run": "one"})),
        json!({"jsonrpc": "2.0", "id": 6, "method": "resources/list"}),
    ]
    .map(|v| format!("{v}\n"))
    .join("");
    let mut out = Vec::new();
    crate::mcp_serve::serve(&cli.a, input.as_bytes(), &mut out)
        .await
        .unwrap();
    let out: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(out.len(), 6);
    assert_eq!(out[0]["result"]["protocolVersion"], "2024-11-05");
    let text = |n: usize| out[n]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text(1).contains("one: 127.0.0.1") && text(1).contains("1 confirmed of 1"));
    assert!(text(2).contains("Problem 5"));
    assert_eq!(out[3]["result"]["isError"], true);
    assert!(text(4).contains("no report yet"));
    assert_eq!(out[5]["error"]["code"], -32601);
    drop(run);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_reach_the_channels_that_want_them() {
    type Got = Arc<Mutex<Vec<(String, HeaderMap, String)>>>;
    let got = Got::default();
    let keep = got.clone();
    let url = listen(
        axum::Router::new().fallback(move |u: Uri, h: HeaderMap, b: String| {
            let keep = keep.clone();
            async move { keep.lock().unwrap().push((u.to_string(), h, b)) }
        }),
    )
    .await;
    let dir = folder();
    let ext = load(
        &dir,
        json!({"notify": [
            {"kind": "slack", "url": format!("{url}/slack"), "on": ["finding"]},
            {"kind": "telegram", "url": url, "token": "T", "chat": "9", "min_severity": "critical"},
            {"kind": "webhook", "url": format!("{url}/hook"), "secret": "s", "details": false},
        ]}),
    )
    .await
    .unwrap();
    assert!(why(load(&dir, json!({"notify": [{"kind": "slack"}]})).await).contains("needs url"));
    let run = changed(|r| r.extensions = ext);
    let mut f = super::gaps_tests::finding(5, "sqli", &["r2"], "q", "r1");
    f.title = "Hole <!channel> & <http://x|y>".into();
    run.findings.lock().unwrap().push(f.clone());
    crate::notify::finding(&run, &f);
    crate::notify::done(&run, "finished").await;

    let got = got.lock().unwrap();
    let to = |path: &str| -> Vec<Value> {
        let all = got.iter().filter(|(p, ..)| p.contains(path));
        all.map(|(.., b)| serde_json::from_str(b).unwrap())
            .collect()
    };
    let slack = to("/slack");
    assert_eq!(slack.len(), 1);
    let t = slack[0]["text"].as_str().unwrap();
    assert!(
        t.contains("[HIGH] Hole &lt;!channel&gt; &amp;") && t.contains("127.0.0.1"),
        "{t}"
    );
    let telegram = to("/botT/sendMessage");
    assert_eq!(
        telegram.len(),
        1,
        "only the end: the finding is not critical"
    );
    assert!(
        telegram[0]["text"]
            .as_str()
            .unwrap()
            .contains("finished; confirmed: 1 high")
    );
    let hook = to("/hook");
    assert_eq!(hook.len(), 2);
    assert!(
        !hook.iter().any(|v| v.to_string().contains("Hole")),
        "{hook:?}"
    );
    let (_, h, b) = got.iter().find(|(p, ..)| p == "/hook").unwrap();
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"s");
    let hex: String = hmac::sign(&key, b.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(h["x-david-signature"], format!("sha256={hex}"));
    std::fs::remove_dir_all(dir).unwrap();
}

fn settings(base_url: &str) -> crate::openai::Settings {
    crate::openai::Settings {
        base_url: base_url.into(),
        key: Some("k".into()),
        model: "local-model".into(),
        context_tokens: None,
        max_output_tokens: Some(900),
        reasoning_effort: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn another_provider_carries_a_conversation() {
    use crate::llm::{Affinity, Llm, Profile};
    use anthropic::types::beta::messages::{BetaContentBlock, BetaMessageParam, BetaStopReason};
    let seen = Seen::default();
    let keep = seen.clone();
    let url = listen(axum::Router::new().route(
        "/v1/chat/completions",
        post(move |h: HeaderMap, Json(b): Json<Value>| {
            let keep = keep.clone();
            async move {
                assert_eq!(h["authorization"], "Bearer k");
                let n = {
                    let mut k = keep.lock().unwrap();
                    k.push(b);
                    k.len()
                };
                let m = match n {
                    1 => json!({"content": null, "tool_calls": [
                        {"id": "call.1", "type": "function", "function": {"name": "search_graph",
                            "arguments": "{\"query\":\"x\"}"}},
                        {"id": "call_2", "type": "function", "function": {"name": "search_graph",
                            "arguments": "{\"query\":"}}]}),
                    2 => json!({"content": "All done."}),
                    _ => {
                        let e = json!({"error": {"message": "slow down"}});
                        return (StatusCode::TOO_MANY_REQUESTS, Json(e));
                    }
                };
                (
                    StatusCode::OK,
                    Json(json!({"id": "c", "model": "local-model",
                    "choices": [{"message": m, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 7,
                        "prompt_tokens_details": {"cached_tokens": 60}}})),
                )
            }
        }),
    ))
    .await;
    let client = crate::openai::client(settings(&format!("{url}/v1"))).unwrap();
    let spare = MockHttpClient::new();
    super::script(
        &spare,
        vec![],
        vec![super::reply(super::end_turn("m", "from the spare"))],
    );
    let llm = Llm::new(
        "claude-opus-5-5",
        vec![
            Profile::new("local", client, Some("local-model".into())),
            Profile::new("spare", super::real_timer_client(&spare), None),
        ],
    )
    .unwrap();
    let budget = david_core::Budget::new(Default::default());
    let mut at = Affinity::default();
    let mut params = llm.start(
        "the rules",
        worker_tools(false, false, false),
        "begin".into(),
        crate::llm::effort_from_str("high").unwrap(),
    );
    let (r, _) = llm.turn(&params, &budget, &mut at).await.unwrap();
    assert_eq!(r.stop_reason, Some(BetaStopReason::ToolUse));
    let calls: Vec<_> = r
        .content
        .iter()
        .filter_map(|b| match b {
            BetaContentBlock::ToolUse(t) => Some(t.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(calls[0].id, "call_1");
    assert!(calls[0].parse_input::<SearchGraphInput>().is_ok());
    assert!(
        calls[1].parse_input::<SearchGraphInput>().is_err(),
        "cut-off arguments"
    );

    let next: Vec<BetaMessageParam> = from(json!([
        {"role": "assistant", "content": serde_json::to_value(&r.content).unwrap()},
        {"role": "user", "content": [
            {"type": "text", "text": "and a note"},
            {"type": "tool_result", "tool_use_id": "call_1", "content": "found"},
            {"type": "tool_result", "tool_use_id": "call_2", "content": "bad", "is_error": true}]}
    ]));
    params.messages.extend(next);
    let (r, _) = llm.turn(&params, &budget, &mut at).await.unwrap();
    assert_eq!(r.text(), "All done.");
    assert_eq!(r.stop_reason, Some(BetaStopReason::EndTurn));
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0]["model"], "local-model");
        assert_eq!(seen[0]["max_tokens"], 900);
        assert_eq!(
            seen[0]["messages"][0],
            json!({"role": "system", "content": "the rules"})
        );
        assert!(seen[0]["tools"][0]["function"]["parameters"]["properties"].is_object());
        let m = seen[1]["messages"].as_array().unwrap();
        assert_eq!(m[2]["tool_calls"][0]["id"], "call_1");
        assert_eq!(
            m[3],
            json!({"role": "tool", "tool_call_id": "call_1", "content": "found"})
        );
        assert_eq!(m[4]["content"], "ERROR: bad");
        assert_eq!(m[5], json!({"role": "user", "content": "and a note"}));
    }
    // The limit is reached: the same conversation goes on with the other one.
    let (r, _) = llm.turn(&params, &budget, &mut at).await.unwrap();
    assert_eq!(r.text(), "from the spare");
    assert_eq!(llm.paused_profiles(), ["local"]);
}

#[test]
fn old_results_make_room_for_new_ones() {
    let mut messages = vec![json!({"role": "user", "content": "go"})];
    for n in 0..20 {
        let name = if n == 0 {
            "record_fact"
        } else {
            "http_request"
        };
        let id = format!("c{n}");
        messages.push(json!({"role": "assistant", "content": [
            {"type": "tool_use", "id": id, "name": name, "input": {}}]}));
        messages.push(json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": id, "content": "x".repeat(4_000)}]}));
    }
    let asked = json!({"max_tokens": 5, "messages": messages, "context_management": {"edits": [
        {"trigger": {"type": "input_tokens", "value": 60_000}, "keep": {"value": 6},
            "exclude_tools": ["record_fact"]}]}});
    let cleared = |context| {
        let mut s = settings("http://localhost/v1");
        s.context_tokens = context;
        let out = crate::openai::request(&asked, &s);
        let m = out["messages"].as_array().unwrap().clone();
        let gone = |v: &Value| v["content"].as_str().unwrap().starts_with("[cleared");
        assert!(!m.iter().any(|v| v["tool_call_id"] == "c0" && gone(v)));
        m.iter().filter(|v| gone(v)).count()
    };
    assert_eq!(cleared(None), 0);
    assert_eq!(cleared(Some(32_000)), 8);
}

// Against real services. Each needs what its variable names: run them with
// `--ignored`.

/// DAVID_SANDBOX_URL and DAVID_SANDBOX_TOKEN of a running probe-egress that lets
/// private targets through (PROBE_ALLOW_PRIVATE_TARGETS=1).
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn a_shell_in_the_real_sandbox() {
    let url = listen(axum::Router::new().fallback(|| async { "hello" })).await;
    let port = url.rsplit(':').next().unwrap();
    let (inside, outside) = (format!("127.0.0.1:{port}/"), format!("localhost:{port}/"));
    let sandbox = crate::sandbox::SandboxClient::from_env().unwrap().unwrap();
    let run = changed(|r| {
        r.sandbox = Some(sandbox);
        r.sandbox_nonce = format!("{:016x}", rand::random::<u64>());
    });
    println!(
        "{}",
        crate::shell::open(&run, 1, from(json!({}))).await.unwrap()
    );
    for input in [
        "id -u; X=kept; tty",
        "echo $X",
        &format!("curl -sS http://{inside}"),
        &format!("curl -sS http://{outside}"),
    ] {
        let i = json!({"input": input, "wait_sec": 15});
        println!("{}", crate::shell::send(&run, 1, from(i)).await.unwrap());
    }
    let said = crate::shell::close(&run, 1).await.unwrap();
    println!("{said}");
    assert!(
        said.contains(&format!("r1: GET http://{inside} -> 200")),
        "{said}"
    );
    assert!(!said.contains("localhost"), "{said}");
}

/// A profiles file in DAVID_LLM_CONFIG. Makes two short calls.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn a_real_model_uses_a_tool() {
    use anthropic::types::beta::messages::{BetaContentBlock, BetaMessageParam};
    let path = std::env::var("DAVID_LLM_CONFIG").unwrap();
    let llm = crate::llm::Llm::from_config("claude-opus-5-5", Path::new(&path)).unwrap();
    let budget = david_core::Budget::new(Default::default());
    let mut at = crate::llm::Affinity::default();
    let mut params = llm.start(
        "You look things up with search_graph before you answer.",
        worker_tools(true, true, true),
        "Which web server runs on app.example.com? Answer in one word.".into(),
        crate::llm::effort_from_str("high").unwrap(),
    );
    let (r, _) = llm.turn(&params, &budget, &mut at).await.unwrap();
    println!(
        "{} {:?} {}",
        r.model,
        r.stop_reason,
        serde_json::to_value(&r.content).unwrap()
    );
    let mut results = Vec::new();
    for b in &r.content {
        if let BetaContentBlock::ToolUse(t) = b {
            results.push(json!({"type": "tool_result", "tool_use_id": t.id,
                "content": "fact n4: app.example.com answers with Server: lighttpd"}));
        }
    }
    assert!(!results.is_empty());
    let next: Vec<BetaMessageParam> = from(json!([
        {"role": "assistant", "content": serde_json::to_value(&r.content).unwrap()},
        {"role": "user", "content": results}]));
    params.messages.extend(next);
    let (r, _) = llm.turn(&params, &budget, &mut at).await.unwrap();
    println!("{} {:?}", r.text(), llm.costs.lock().unwrap());
    assert!(r.text().to_lowercase().contains("lighttpd"));
}

/// The david program in DAVID_BIN, as an MCP server.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn david_reads_runs_from_david() {
    let dir = folder();
    let p = super::resume::params("m", &dir.join("runs/one"), WritePolicy::Deny);
    let saved = super::resume::built(p).await;
    crate::checkpoint::save(&saved).await;
    let (bin, runs) = (std::env::var("DAVID_BIN").unwrap(), dir.join("runs"));
    let c = json!({"mcp_servers": [{"name": "david", "command": [bin, "mcp", runs],
        "tools": ["list_runs"], "read_only": ["list_runs"]}]});
    let ext = load(&dir, c).await.unwrap();
    let run = changed(|r| r.extensions = ext);
    let got = use_tool(&run, "mcp_david_list_runs", json!({}))
        .await
        .unwrap();
    println!("{got}");
    assert!(got.contains("one: 127.0.0.1"), "{got}");
    drop(saved);
    std::fs::remove_dir_all(dir).unwrap();
}
