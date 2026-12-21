//! End-to-end run with a scripted model, a local target and a stand-in Judah.
//!
//! The model is the SDK's mock transport replaying fixed replies, so the test
//! checks David's plumbing, not the model's judgement: that the planner's
//! intent reaches a worker, the worker's request goes to the target and is
//! recorded, the finding is verified against that traffic, the planner can
//! conclude, and Judah receives the finding with its evidence.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anthropic::transport::mock::MockHttpClient;
use david_core::{
    Boundary, Budget, BudgetLimits, ExplorationGraph, IntentStatus, Scope, TrafficLedger,
    Verification,
};
use david_judah::{JudahClient, JudahConfig};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::llm::{Llm, effort_from_str};
use crate::net::Net;
use crate::run::{Approver, Run, RunConfig, WritePolicy};

/// Serves HTTP/1.1 on 127.0.0.1. Every request body is saved; every reply is `reply(path)`.
async fn serve(
    reply: fn(&str) -> (u16, &'static str, String),
) -> (String, Arc<Mutex<Vec<(String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let seen = seen2.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let head_end = loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let len = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while buf.len() < head_end + len {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = String::from_utf8_lossy(&buf[head_end..]).to_string();
                seen.lock().unwrap().push((path.clone(), body));
                let (status, ctype, out) = reply(&path);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}",
                    out.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), seen)
}

fn tool_use(id: &str, name: &str, input: Value) -> Value {
    json!({
        "id": format!("msg_{id}"),
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": [{ "type": "tool_use", "id": format!("toolu_{id}"), "name": name, "input": input }],
        "stop_reason": "tool_use",
        "stop_sequence": null,
        "usage": { "input_tokens": 1000, "output_tokens": 100 }
    })
}

fn end_turn(id: &str, text: &str) -> Value {
    json!({
        "id": format!("msg_{id}"),
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": [{ "type": "text", "text": text }],
        "stop_reason": "end_turn",
        "stop_sequence": null,
        "usage": { "input_tokens": 1000, "output_tokens": 50 }
    })
}

#[tokio::test]
async fn planner_worker_evidence_and_report() {
    let (target_url, target_seen) = serve(|path| {
        if path.starts_with("/item") {
            (
                500,
                "text/html",
                "<h1>Error</h1> You have an error in your SQL syntax near ''1''' at line 1"
                    .to_string(),
            )
        } else {
            (200, "text/html", "<a href=\"/item?id=1\">item</a>".into())
        }
    })
    .await;
    let (judah_url, judah_seen) = serve(|_| {
        (
            200,
            "application/json",
            r#"{"batch_id":"b1","total_submitted":1,"created":1,"updated":0,"duplicates":0,"errors":0,"results":[],"processing_time_ms":1.0}"#.into(),
        )
    })
    .await;

    let mock = MockHttpClient::new();
    // Planner round 1: one intent, then the round ends.
    mock.push_json(
        200,
        tool_use(
            "p1",
            "dispatch_intent",
            json!({
                "from_node": 0,
                "title": "Test the id parameter of /item for SQL injection",
                "rationale": "The index links to /item?id=1",
                "host": "127.0.0.1"
            }),
        ),
    );
    mock.push_json(200, end_turn("p2", "Dispatched one intent."));
    // Worker: probe, record the finding, finish.
    mock.push_json(
        200,
        tool_use(
            "w1",
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{target_url}/item?id=1'")
            }),
        ),
    );
    mock.push_json(
        200,
        tool_use(
            "w2",
            "record_finding",
            json!({
                "title": "SQL injection in /item id parameter",
                "severity": "high",
                "vuln_type": "sqli",
                "cwe_id": "CWE-89",
                "host": "127.0.0.1",
                "url": format!("{target_url}/item?id=1"),
                "description": "A single quote in id produces a database syntax error.",
                "reproduction": "Request r1: GET /item?id=1'",
                "request_ids": ["r1"],
                "quotes": ["error in your SQL syntax"]
            }),
        ),
    );
    mock.push_json(
        200,
        tool_use(
            "w3",
            "finish_intent",
            json!({
                "summary": "Confirmed error-based SQL injection in id.",
                "status": "done"
            }),
        ),
    );
    // Planner round 2: conclude.
    mock.push_json(
        200,
        tool_use(
            "p3",
            "prove_goal",
            json!({
                "summary": "One confirmed SQL injection."
            }),
        ),
    );

    let scope = Arc::new(Scope::new(["127.0.0.1"], [""; 0]).unwrap());
    let boundary = Boundary::new();
    let out_dir: PathBuf = std::env::temp_dir().join(format!("david-e2e-{}", std::process::id()));
    let mut graph = ExplorationGraph::new("Find SQL injection");
    graph.discover_asset("127.0.0.1");

    let run = Arc::new(Run {
        id: "test".into(),
        target: "127.0.0.1".into(),
        authorized_by: "unit test".into(),
        scope_text: scope.describe(),
        boundary_text: boundary.instruction(),
        boundary,
        budget: Budget::new(BudgetLimits::default()),
        graph: Mutex::new(graph),
        ledger: TrafficLedger::new(),
        findings: Mutex::new(Vec::new()),
        outbox: Mutex::new(Vec::new()),
        net: Net::new(scope.clone(), true, Duration::ZERO).unwrap(),
        llm: Llm::from_client(mock.client(), "claude-opus-5-5"),
        judah: JudahClient::new(JudahConfig {
            base_url: Some(judah_url),
            api_key: Some("tfasm_test".into()),
            agent_id: "david-test".into(),
            sink: None,
        })
        .unwrap(),
        approver: Approver::new(WritePolicy::Deny),
        cfg: RunConfig {
            max_workers: 1,
            max_planner_rounds: 5,
            planner_effort: effort_from_str("high").unwrap(),
            worker_effort: effort_from_str("medium").unwrap(),
            out_dir: out_dir.clone(),
        },
        scope,
    });

    crate::engine::execute(run.clone()).await.unwrap();
    crate::engine::write_artifacts(&run).await.unwrap();

    // Every scripted reply was used.
    assert_eq!(mock.remaining(), 0);

    // The worker reached the target, once, at the path it asked for.
    let hits = target_seen.lock().unwrap().clone();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0, "/item?id=1%27");

    // The finding was checked against the recorded response.
    let findings = run.findings.lock().unwrap().clone();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].verification, Verification::Verified);

    // The graph has the intent done, and the planner's conclusion.
    {
        let g = run.graph.lock().unwrap();
        assert_eq!(g.count_status(IntentStatus::Done), 1);
        assert_eq!(
            g.goal_proved.as_deref(),
            Some("One confirmed SQL injection.")
        );
        assert!(g.assets["127.0.0.1"].requests >= 1);
    }

    // Judah got the finding with its evidence, from agent type "david".
    let posts = judah_seen.lock().unwrap().clone();
    let ingest: Vec<_> = posts
        .iter()
        .filter(|(p, _)| p == "/api/v1/ingest/findings")
        .collect();
    assert_eq!(ingest.len(), 1);
    let body: Value = serde_json::from_str(&ingest[0].1).unwrap();
    assert_eq!(body["agent_type"], "david");
    let f = &body["findings"][0];
    assert_eq!(f["confidence"], "confirmed");
    assert_eq!(f["severity"], "high");
    assert!(
        f["raw_data"]["poc"]["response_snippet"]
            .as_str()
            .unwrap()
            .contains("SQL syntax")
    );

    // What the model was sent.
    let reqs = mock.requests();
    let first = reqs[0].json();
    assert_eq!(first["model"], "claude-opus-5-5");
    assert_eq!(first["thinking"]["type"], "adaptive");
    assert_eq!(first["output_config"]["effort"], "high");
    assert_eq!(first["fallbacks"], "default");
    assert!(
        reqs[0]
            .header("anthropic-beta")
            .unwrap_or_default()
            .contains("server-side-fallback")
    );
    let worker_first = reqs[2].json();
    assert!(
        worker_first["system"]
            .to_string()
            .contains("You are a worker")
    );
    assert_eq!(worker_first["output_config"]["effort"], "medium");
    // The target's response came back framed as untrusted data.
    let worker_second = reqs[3].json().to_string();
    assert!(worker_second.contains(&format!("untrusted-{}", run.boundary.nonce())));
    assert!(worker_second.contains("error in your SQL syntax"));

    // Artifacts were written.
    let report = std::fs::read_to_string(out_dir.join("report.md")).unwrap();
    assert!(report.contains("[HIGH] SQL injection in /item id parameter"));
    assert!(out_dir.join("traffic.jsonl").exists());
    let _ = std::fs::remove_dir_all(out_dir);
}

#[tokio::test]
async fn worker_cannot_leave_scope_or_write_when_denied() {
    let (target_url, target_seen) = serve(|_| (200, "text/plain", "ok".into())).await;
    let mock = MockHttpClient::new();
    mock.push_json(
        200,
        tool_use(
            "p1",
            "dispatch_intent",
            json!({
                "from_node": 0, "title": "probe", "rationale": "", "host": "127.0.0.1"
            }),
        ),
    );
    mock.push_json(200, end_turn("p2", "ok"));
    mock.push_json(
        200,
        tool_use(
            "w1",
            "http_request",
            json!({
                "method": "GET", "url": "http://169.254.169.254/latest/meta-data/"
            }),
        ),
    );
    mock.push_json(
        200,
        tool_use(
            "w2",
            "http_request",
            json!({
                "method": "DELETE", "url": format!("{target_url}/users/1")
            }),
        ),
    );
    mock.push_json(
        200,
        tool_use(
            "w3",
            "finish_intent",
            json!({
                "summary": "blocked", "status": "failed"
            }),
        ),
    );
    mock.push_json(
        200,
        tool_use("p3", "prove_goal", json!({ "summary": "nothing" })),
    );

    let scope = Arc::new(Scope::new(["127.0.0.1"], [""; 0]).unwrap());
    let boundary = Boundary::new();
    let run = Arc::new(Run {
        id: "test2".into(),
        target: "127.0.0.1".into(),
        authorized_by: "unit test".into(),
        scope_text: scope.describe(),
        boundary_text: boundary.instruction(),
        boundary,
        budget: Budget::new(BudgetLimits::default()),
        graph: Mutex::new(ExplorationGraph::new("probe")),
        ledger: TrafficLedger::new(),
        findings: Mutex::new(Vec::new()),
        outbox: Mutex::new(Vec::new()),
        net: Net::new(scope.clone(), true, Duration::ZERO).unwrap(),
        llm: Llm::from_client(mock.client(), "claude-opus-5-5"),
        judah: JudahClient::new(JudahConfig {
            base_url: None,
            api_key: None,
            agent_id: "t".into(),
            sink: None,
        })
        .unwrap(),
        approver: Approver::new(WritePolicy::Deny),
        cfg: RunConfig {
            max_workers: 1,
            max_planner_rounds: 5,
            planner_effort: effort_from_str("high").unwrap(),
            worker_effort: effort_from_str("high").unwrap(),
            out_dir: std::env::temp_dir(),
        },
        scope,
    });
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(mock.remaining(), 0);
    assert!(
        target_seen.lock().unwrap().is_empty(),
        "nothing may reach the target"
    );
    assert!(run.ledger.is_empty());

    let reqs = mock.requests();
    let after_metadata = reqs[3].json().to_string();
    assert!(after_metadata.contains("out of scope"));
    let after_delete = reqs[4].json().to_string();
    assert!(after_delete.contains("state-changing requests are disabled"));
}
