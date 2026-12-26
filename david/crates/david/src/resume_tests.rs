//! Runs that are cut off and resumed, end to end, with scripted models.

use super::*;
use crate::checkpoint::{self, Checkpoint, Status};
use crate::setup::{self, RunParams, build_run};
use tokio::sync::mpsc;

pub(super) fn params(id: &str, dir: &std::path::Path, writes: WritePolicy) -> RunParams {
    RunParams {
        id: id.into(),
        target: "127.0.0.1".into(),
        scope: vec!["127.0.0.1".into()],
        exclude: vec![],
        authorized_by: "unit test".into(),
        goal: Some("Test the shop".into()),
        writes,
        noise: crate::governor::NoiseProfile::Aggressive,
        allow_internal: true,
        max_workers: 1,
        max_planner_rounds: 5,
        planner_debounce: Duration::from_millis(10),
        lease_wait: Duration::from_millis(50),
        get_cache_ttl: Duration::from_secs(15),
        planner_effort: effort_from_str("high").unwrap(),
        worker_effort: effort_from_str("high").unwrap(),
        limits: BudgetLimits::default(),
        out_dir: dir.to_path_buf(),
        sandbox: None,
        backend: None,
        identities: Default::default(),
        specialists: crate::specialists::Specialists::builtin_arc(),
        write_limits: Default::default(),
        coverage_gate: false,
        password_checks: false,
    }
}

pub(super) fn llm(mock: &MockHttpClient) -> Llm {
    let p = Profile::new("t", real_timer_client(mock), None);
    Llm::new("claude-opus-5-5", vec![p]).unwrap()
}

pub(super) fn dry() -> JudahClient {
    JudahClient::new(JudahConfig {
        api_key: None,
        base_url: None,
        agent_id: "t".into(),
        sink: None,
    })
    .unwrap()
}

pub(super) fn fresh_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("david-resume-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Answers GET at once; reports a POST and then never answers it.
async fn hanging_target() -> (String, mpsc::UnboundedReceiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if buf[..n].starts_with(b"POST") {
                    let _ = tx.send(());
                    std::future::pending::<()>().await;
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\nconnection: close\r\n\r\nbalance",
                    )
                    .await;
            });
        }
    });
    (url, rx)
}

pub(super) fn dispatch(id: &str, title: &str, host: &str) -> Reply {
    reply(tool_use(
        id,
        "dispatch_intent",
        json!({ "from_node": 0, "title": title, "rationale": "r", "host": host }),
    ))
}

fn conclude(id: &str) -> Reply {
    reply(tool_use(
        id,
        "prove_goal",
        json!({ "summary": "Concluded." }),
    ))
}

pub(super) fn finish_worker(id: &str) -> Reply {
    reply(tool_use(
        id,
        "finish_intent",
        json!({ "summary": "ok", "status": "done" }),
    ))
}

/// The process dies while a state-changing request is on the wire.
#[tokio::test]
async fn a_cut_off_worker_goes_on_without_repeating_its_request() {
    let (target, mut posted) = hanging_target().await;
    let dir = fresh_dir("cut-off");
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            dispatch("p1", "Test the transfer", "127.0.0.1"),
            reply(end_turn("p2", "ok")),
        ],
        vec![
            reply(tool_use(
                "w1",
                "http_request",
                json!({ "method": "GET", "url": format!("{target}/account") }),
            )),
            reply(tool_use(
                "w2",
                "record_fact",
                json!({ "title": "Account page shows the balance", "detail": "r1" }),
            )),
            reply(tool_use(
                "w3",
                "http_request",
                json!({ "method": "POST", "url": format!("{target}/transfer"), "body": "amount=1" }),
            )),
        ],
    );
    let run = build_run(
        params("cut-off", &dir, WritePolicy::Allow),
        llm(&mock),
        None,
        dry(),
        crate::events::Events::none(),
    )
    .await
    .unwrap();
    let (tokens, nonce) = {
        let engine = tokio::spawn(crate::engine::execute(run.clone()));
        tokio::time::timeout(Duration::from_secs(20), posted.recv())
            .await
            .expect("the transfer was sent");
        assert!(
            Checkpoint::open(&dir).is_err(),
            "a run in progress cannot be taken over"
        );
        engine.abort();
        let _ = engine.await;
        (run.budget.tokens_used(), run.boundary.nonce().to_string())
    };
    drop(run);

    let (cp, saved) = Checkpoint::open(&dir).unwrap();
    assert_eq!(
        saved.exchanges.len(),
        1,
        "the unanswered POST was not recorded"
    );
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            // The planner looks at the graph at once, then after the worker.
            reply(end_turn("p3", "waiting")),
            conclude("p4"),
        ],
        vec![finish_worker("w4")],
    );
    let run = setup::resume_run(
        cp,
        saved,
        "tester",
        None,
        Default::default(),
        crate::specialists::Specialists::builtin_arc(),
        None,
        llm(&mock),
        None,
        dry(),
        crate::events::Events::none(),
    )
    .unwrap();
    assert_eq!(run.approver.policy(), WritePolicy::Allow);
    // Each role's latest turn may be missing: it is saved with its results.
    let restored = run.budget.tokens_used();
    assert!(restored > 0 && restored <= tokens && tokens - restored <= 2_200);
    assert_eq!(run.leases.lock().unwrap().holder("127.0.0.1"), Some(1));
    run_to_end(&run).await;

    assert!(
        posted.try_recv().is_err(),
        "the transfer was not sent again"
    );
    let first = &requests_of(&mock, "You are a worker")[0];
    assert!(first["system"].to_string().contains(&nonce));
    let messages = first["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 7, "brief, two whole turns, the cut-off one");
    let last = &messages[6]["content"][0];
    assert_eq!(last["type"], "tool_result");
    assert_eq!(last["is_error"], true);
    assert_eq!(
        last["tool_use_id"], messages[5]["content"][0]["id"],
        "it answers the interrupted call"
    );
    assert!(last.to_string().contains("whether it already took effect"));

    let g = run.graph.lock().unwrap().clone();
    let facts = g
        .nodes
        .iter()
        .filter(|n| n.title == "Account page shows the balance");
    assert_eq!(facts.count(), 1);
    assert_eq!(g.goal_proved.as_deref(), Some("Concluded."));
    let state = checkpoint::peek(&dir).unwrap().unwrap();
    assert_eq!(state.progress.status, Status::Finished);
    assert_eq!(state.progress.resumes[0].by, "tester");
    assert!(!dir.join("workers/n1.json").exists());
    drop(run);
    assert!(Checkpoint::open(&dir).is_err(), "it finished");
    std::fs::remove_dir_all(dir).unwrap();
}

/// The process dies after a call took effect but before its result was saved.
#[tokio::test]
async fn work_recorded_before_the_cut_is_shown_to_the_worker() {
    let (target, _) = serve(|_| (200, "text/plain", "hello".into())).await;
    let dir = fresh_dir("recorded");
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            dispatch("p1", "Look around", "127.0.0.1"),
            reply(end_turn("p2", "ok")),
        ],
        vec![
            reply(tool_use(
                "w1",
                "http_request",
                json!({ "method": "GET", "url": format!("{target}/one") }),
            )),
            Reply {
                body: end_turn("w2", "never"),
                signal: None,
                wait_for: Some(Arc::new(Notify::new())),
            },
        ],
    );
    let p = params("recorded", &dir, WritePolicy::Deny);
    let none = crate::events::Events::none;
    let run = build_run(p, llm(&mock), None, dry(), none()).await.unwrap();
    let engine = tokio::spawn(crate::engine::execute(run.clone()));
    for _ in 0..400 {
        if requests_of(&mock, "You are a worker").len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    engine.abort();
    let _ = engine.await;
    drop(run);

    // Put the conversation back to just before the results were saved.
    let path = dir.join("workers/n1.json");
    let mut w: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let results = w["messages"].as_array_mut().unwrap().pop().unwrap();
    let id = results["content"][0]["tool_use_id"].clone();
    w["pending"] = json!([{ "id": id, "name": "http_request" }]);
    std::fs::write(&path, w.to_string()).unwrap();

    let (cp, saved) = Checkpoint::open(&dir).unwrap();
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![reply(end_turn("p3", "waiting")), conclude("p4")],
        vec![finish_worker("w3")],
    );
    let run = setup::resume_run(
        cp,
        saved,
        "t",
        None,
        Default::default(),
        crate::specialists::Specialists::builtin_arc(),
        None,
        llm(&mock),
        None,
        dry(),
        none(),
    )
    .unwrap();
    run_to_end(&run).await;
    let first = &requests_of(&mock, "You are a worker")[0];
    let last = first["messages"].as_array().unwrap().last().unwrap();
    assert!(last.to_string().contains("r1: GET"), "{last}");
    assert_eq!(run.net.governor().all_stats()[0].1.sent, 1);
    drop(run);

    std::fs::remove_dir_all(dir).unwrap();
}

async fn post(svc: &str, path: &str, body: Value) -> (u16, Value) {
    let r = reqwest::Client::new()
        .post(format!("{svc}{path}"))
        .bearer_auth(SERVICE_TOKEN)
        .json(&body)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or_default())
}

async fn status(svc: &str, id: &str) -> Value {
    reqwest::Client::new()
        .get(format!("{svc}/v1/runs/{id}"))
        .bearer_auth(SERVICE_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn wait_for_status(svc: &str, id: &str, want: &str) -> Value {
    for _ in 0..400 {
        let s = status(svc, id).await;
        if s["status"] == want {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{id} never became {want}: {}", status(svc, id).await);
}

fn resume_body() -> Value {
    json!({ "resumed_by": "Judah user 9 (org 3)", "callback_token": "a-second-callback-token" })
}

/// The start of each worker's brief, as JSON. By title, not number: a finding
/// recorded in between takes the next number.
const FIRST: &str = r"]: First\nRationale";
const SECOND: &str = r"]: Second\nRationale";

/// The backend forgot the run (404), which stops it. Another service process
/// on the same directory resumes it, and the finding is delivered then.
#[tokio::test]
async fn service_resumes_a_stopped_run_and_resends_its_finding() {
    let (gone, _) = serve_full(404).await;
    let id = "resume-1";
    let out = std::env::temp_dir().join(format!("david-svc-{}", std::process::id()));
    let mock = MockHttpClient::new();
    script_routes(
        &mock,
        vec![
            (
                "You are the planner",
                vec![
                    dispatch("p1", "First", "app.example.com"),
                    dispatch("p2", "Second", "app.example.com"),
                    reply(end_turn("p3", "ok")),
                    reply(end_turn("p4", "ok")),
                ],
            ),
            (
                FIRST,
                vec![
                    reply(tool_use(
                        "w1",
                        "record_finding",
                        json!({
                            "title": "Directory listing", "severity": "low", "vuln_type": "misconfig",
                            "host": "app.example.com", "description": "d", "reproduction": "r",
                            "request_ids": [], "quotes": []
                        }),
                    )),
                    finish_worker("w2"),
                ],
            ),
            (
                SECOND,
                vec![Reply {
                    body: end_turn("w3", "never"),
                    signal: None,
                    wait_for: Some(Arc::new(Notify::new())),
                }],
            ),
        ],
    );
    let svc = start_service(&mock, &gone).await;
    let (code, _) = post(&svc, "/v1/runs", start_body(id, "app.example.com")).await;
    assert_eq!(code, 202);
    let s = wait_for_status(&svc, id, "stopped").await;
    assert_eq!(s["resumable"], true);
    assert_eq!(s["done"]["stopped"], true);

    let (backend, seen) = serve_full(200).await;
    let mock = MockHttpClient::new();
    script_routes(
        &mock,
        vec![
            (
                "You are the planner",
                vec![reply(end_turn("q1", "waiting")), conclude("q2")],
            ),
            (SECOND, vec![finish_worker("x1")]),
        ],
    );
    let svc = start_service(&mock, &backend).await;
    let path = format!("/v1/runs/{id}/resume");
    let (code, _) = post(
        &svc,
        &path,
        json!({ "resumed_by": "", "callback_token": "a-second-callback-token" }),
    )
    .await;
    assert_eq!(code, 409, "who resumed it must be known");
    let (code, _) = post(&svc, &path, resume_body()).await;
    assert_eq!(code, 202);
    wait_for_event(&seen, "done").await;
    let sent: Vec<Value> = posted_events(&seen)
        .into_iter()
        .filter(|e| e["type"] == "findings")
        .collect();
    assert_eq!(sent.len(), 1, "sent once: {sent:?}");
    assert!(
        sent[0]["findings"][0]["title"]
            .as_str()
            .unwrap()
            .contains("Directory listing")
    );
    assert!(
        seen.lock().unwrap()[0]
            .1
            .contains("a-second-callback-token")
    );

    let s = wait_for_status(&svc, id, "finished").await;
    assert_eq!(s["resumable"], false);
    assert_eq!(s["done"]["task_complete"], true);
    let (code, _) = post(&svc, &path, resume_body()).await;
    assert_eq!(code, 409, "a finished run is not resumed");
    let state = checkpoint::peek(&out.join(id)).unwrap().unwrap();
    assert!(state.unsent.is_empty());
    let text = std::fs::read_to_string(out.join(id).join("state.json")).unwrap();
    assert!(!text.contains("callback-token"), "the token is not saved");

    // A new run in the same session keeps the old one's files.
    let mock = MockHttpClient::new();
    script(&mock, vec![conclude("z1")], vec![]);
    let svc = start_service(&mock, &backend).await;
    let (code, _) = post(&svc, "/v1/runs", start_body(id, "app.example.com")).await;
    assert_eq!(code, 202);
    wait_for_status(&svc, id, "finished").await;
    let old = checkpoint::peek(&out.join(format!("{id}.1")));
    assert_eq!(old.unwrap().unwrap().findings.len(), 1);
    std::fs::remove_dir_all(out.join(id)).unwrap();
    std::fs::remove_dir_all(out.join(format!("{id}.1"))).unwrap();
}

#[tokio::test]
async fn service_refuses_unknown_and_command_line_runs() {
    let (backend, _) = serve_full(200).await;
    let svc = start_service(&MockHttpClient::new(), &backend).await;
    let (code, _) = post(&svc, "/v1/runs/no-such-run/resume", resume_body()).await;
    assert_eq!(code, 404);
    let (code, _) = post(&svc, "/v1/runs/a%2F..%2Fb/resume", resume_body()).await;
    assert_eq!(code, 404);

    // A saved run that may reach internal addresses is not run as a service.
    let out = std::env::temp_dir().join(format!("david-svc-{}", std::process::id()));
    let dir = out.join("cli-run");
    let run = build_run(
        params("cli-run", &dir, WritePolicy::Deny),
        llm(&MockHttpClient::new()),
        None,
        dry(),
        crate::events::Events::none(),
    )
    .await
    .unwrap();
    checkpoint::save(&run).await;
    drop(run);
    assert_eq!(status(&svc, "cli-run").await["status"], "interrupted");
    let (code, _) = post(&svc, "/v1/runs/cli-run/resume", resume_body()).await;
    assert_eq!(code, 409);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn only_findings_not_yet_accepted_are_sent_again() {
    let dir = fresh_dir("unsent");
    let none = crate::events::Events::none;
    let mock = MockHttpClient::new();
    let p = params("unsent", &dir, WritePolicy::Deny);
    let run = build_run(p, llm(&mock), None, dry(), none()).await.unwrap();
    let finding = |node| david_core::Finding {
        node,
        intent: None,
        title: format!("Finding {node}"),
        severity: david_core::Severity::Low,
        vuln_type: "misconfig".into(),
        cwe_id: None,
        host: "127.0.0.1".into(),
        url: None,
        description: "d".into(),
        reproduction: "r".into(),
        remediation: None,
        request_ids: vec![],
        quotes: vec![],
        control_id: None,
        baseline_ids: Vec::new(),
        verification: Verification::Verified,
        proof: None,
        retests: Vec::new(),
        at: chrono::Utc::now(),
    };
    *run.findings.lock().unwrap() = vec![finding(1), finding(2)];
    *run.outbox.lock().unwrap() = vec![finding(2)];
    checkpoint::save(&run).await;
    drop(run);
    let (cp, saved) = Checkpoint::open(&dir).unwrap();
    let run = setup::resume_run(
        cp,
        saved,
        "t",
        None,
        Default::default(),
        crate::specialists::Specialists::builtin_arc(),
        None,
        llm(&mock),
        None,
        dry(),
        none(),
    )
    .unwrap();
    assert_eq!(run.findings.lock().unwrap().len(), 2);
    let outbox: Vec<_> = run.outbox.lock().unwrap().iter().map(|f| f.node).collect();
    assert_eq!(outbox, [2]);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Test accounts' sessions are not on disk, so a resume needs them again.
#[tokio::test]
async fn test_accounts_are_not_saved_and_must_be_given_again() {
    let (target, _) = serve(|_| (200, "text/plain", "hello".into())).await;
    let dir = fresh_dir("accounts");
    let none = crate::events::Events::none;
    let accounts = |names: &[(&str, &str)]| {
        let specs = names.iter().map(|(n, t)| account(n, t)).collect();
        crate::identities::Identities::from_specs(specs, false).unwrap()
    };
    let both = [("alice", ALICE_TOKEN), ("bob", BOB_TOKEN)];
    let get = |id: &str, who: &str| {
        reply(tool_use(
            id,
            "http_request",
            json!({ "method": "GET", "url": format!("{target}/{id}"), "as_identity": who }),
        ))
    };
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            dispatch("p1", "Look around", "127.0.0.1"),
            reply(end_turn("p2", "ok")),
        ],
        vec![
            get("w1", "alice"),
            Reply {
                body: end_turn("w2", "never"),
                signal: None,
                wait_for: Some(Arc::new(Notify::new())),
            },
        ],
    );
    let mut p = params("accounts", &dir, WritePolicy::Deny);
    p.identities = accounts(&both);
    let run = build_run(p, llm(&mock), None, dry(), none()).await.unwrap();
    let engine = tokio::spawn(crate::engine::execute(run.clone()));
    for _ in 0..400 {
        if requests_of(&mock, "You are a worker").len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    engine.abort();
    let _ = engine.await;
    assert_eq!(run.ledger.len(), 1);
    drop(run);

    let files = [
        dir.join("state.json"),
        dir.join("traffic.jsonl"),
        dir.join("workers/n1.json"),
    ];
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            !text.contains(ALICE_TOKEN) && !text.contains(BOB_TOKEN),
            "{f:?}"
        );
    }

    let extra = [both[0], both[1], ("carol", "carol-token-xyz-0003")];
    for given in [&both[..0], &both[..1], &extra[..]] {
        let (cp, saved) = Checkpoint::open(&dir).unwrap();
        let r = setup::resume_run(
            cp,
            saved,
            "t",
            None,
            accounts(given),
            crate::specialists::Specialists::builtin_arc(),
            None,
            llm(&mock),
            None,
            dry(),
            none(),
        );
        let e = r.err().expect("other accounts are refused").to_string();
        assert!(e.contains("alice, bob"), "{e}");
    }

    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![reply(end_turn("p3", "waiting")), conclude("p4")],
        vec![get("w3", "bob"), finish_worker("w4")],
    );
    let (cp, saved) = Checkpoint::open(&dir).unwrap();
    let ids = accounts(&both);
    let run = setup::resume_run(
        cp,
        saved,
        "t",
        None,
        ids,
        crate::specialists::Specialists::builtin_arc(),
        None,
        llm(&mock),
        None,
        dry(),
        none(),
    );
    let run = run.unwrap();
    run_to_end(&run).await;
    let who: Vec<_> = run
        .ledger
        .all()
        .iter()
        .map(|e| e.identity.clone())
        .collect();
    assert_eq!(who, [Some("alice".into()), Some("bob".into())]);
    drop(run);
    std::fs::remove_dir_all(dir).unwrap();
}

/// The page retests a saved run's findings through the service: who asked is
/// required, an unknown finding is refused, and the findings come back as
/// Judah receives them, with the retest.
#[tokio::test]
async fn service_retests_a_saved_runs_findings() {
    let (gone, _) = serve_full(404).await;
    let id = "retest-1";
    let mock = MockHttpClient::new();
    script_routes(
        &mock,
        vec![
            (
                "You are the planner",
                vec![
                    dispatch("p1", "First", "app.example.com"),
                    dispatch("p2", "Second", "app.example.com"),
                    reply(end_turn("p3", "ok")),
                    reply(end_turn("p4", "ok")),
                ],
            ),
            (
                FIRST,
                vec![
                    reply(tool_use(
                        "w1",
                        "record_finding",
                        json!({
                            "title": "Directory listing", "severity": "low", "vuln_type": "misconfig",
                            "host": "app.example.com", "description": "d", "reproduction": "r",
                            "request_ids": [], "quotes": []
                        }),
                    )),
                    finish_worker("w2"),
                ],
            ),
            (
                SECOND,
                vec![Reply {
                    body: end_turn("w3", "never"),
                    signal: None,
                    wait_for: Some(Arc::new(Notify::new())),
                }],
            ),
        ],
    );
    let svc = start_service(&mock, &gone).await;
    let path = format!("/v1/runs/{id}/retest");
    let (code, _) = post(&svc, "/v1/runs", start_body(id, "app.example.com")).await;
    assert_eq!(code, 202);
    let (code, body) = post(&svc, &path, json!({ "by": "alice" })).await;
    assert_eq!(code, 409, "not while it runs: {body}");
    let s = wait_for_status(&svc, id, "stopped").await;
    assert_eq!(s["retestable"], true);

    let (code, _) = post(&svc, &path, json!({ "by": " " })).await;
    assert_eq!(code, 409, "who asked must be known");
    let (code, body) = post(&svc, &path, json!({ "by": "alice", "findings": ["n99"] })).await;
    assert_eq!(code, 409);
    assert!(body.to_string().contains("no finding n99"), "{body}");

    let (code, body) = post(&svc, &path, json!({ "by": "alice@example.com" })).await;
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["results"][0]["title"], "Directory listing");
    // It never cited a request, so nothing can be sent again.
    assert_eq!(body["results"][0]["verdict"], "inconclusive");
    let retest = &body["findings"][0]["raw_data"]["retest"];
    assert_eq!(retest["verdict"], "inconclusive");
    assert_eq!(retest["by"], "alice@example.com");
    assert_eq!(body["findings"][0]["source"], "david");
}

/// A run started from the page with writes=ask (the page answers the
/// approvals) can be resumed from the page; only internal-address runs are
/// the command line's.
#[tokio::test]
async fn service_resumes_a_run_whose_writes_are_asked() {
    let (gone, _) = serve_full(404).await;
    let id = "resume-ask-1";
    let mock = MockHttpClient::new();
    script_routes(
        &mock,
        vec![
            (
                "You are the planner",
                vec![
                    dispatch("p1", "First", "app.example.com"),
                    reply(end_turn("p2", "ok")),
                ],
            ),
            (
                FIRST,
                vec![Reply {
                    body: end_turn("w1", "never"),
                    signal: None,
                    wait_for: Some(Arc::new(Notify::new())),
                }],
            ),
        ],
    );
    let svc = start_service(&mock, &gone).await;
    let mut body = start_body(id, "app.example.com");
    body["writes"] = json!("ask");
    let (code, reply_body) = post(&svc, "/v1/runs", body).await;
    assert_eq!(code, 202, "{reply_body}");
    wait_for_status(&svc, id, "stopped").await;

    let (backend, seen) = serve_full(200).await;
    let mock = MockHttpClient::new();
    script_routes(
        &mock,
        vec![
            (
                "You are the planner",
                vec![reply(end_turn("q1", "waiting")), conclude("q2")],
            ),
            (FIRST, vec![finish_worker("x1")]),
        ],
    );
    let svc = start_service(&mock, &backend).await;
    let (code, reply_body) = post(&svc, &format!("/v1/runs/{id}/resume"), resume_body()).await;
    assert_eq!(code, 202, "{reply_body}");
    wait_for_event(&seen, "done").await;
}
