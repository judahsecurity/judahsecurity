//! A run that is read-only but for a list of permitted requests.

use super::resume::{dry, fresh_dir, llm, params};
use super::*;
use crate::run::{Approver, Write};
use crate::setup::build_run;
use david_core::coverage::Cause;
use david_core::{PermittedWrites, Verification};

const QUOTE: &str = "error in your SQL syntax";

/// The body is how the test target's log tells a write from a read.
fn send(id: &str, method: &str, url: String, headers: Value) -> Reply {
    let body = (method != "GET").then_some("a=1");
    reply(tool_use(
        id,
        "http_request",
        json!({ "method": method, "url": url, "headers": headers, "body": body }),
    ))
}

fn finish(id: &str) -> Reply {
    reply(tool_use(
        id,
        "finish_intent",
        json!({ "summary": "ok", "status": "done" }),
    ))
}

fn plan() -> Vec<Reply> {
    vec![
        reply(tool_use(
            "p1",
            "dispatch_intent",
            json!({ "from_node": 0, "title": "Test it", "rationale": "", "host": "127.0.0.1" }),
        )),
        reply(end_turn("p2", "ok")),
        reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
    ]
}

#[tokio::test]
async fn only_listed_writes_reach_the_target() {
    let (url, seen) = serve(|path| {
        if path.contains('\'') || path.contains("%27") {
            (500, "text/plain", format!("You have an {QUOTE}"))
        } else if path == "/" {
            let form = "<form action='/subscribe' method='POST'><input name='email'></form>\
                        <form action='/item' method='POST'><input name='id'></form>";
            (200, "text/html", form.into())
        } else {
            (200, "text/plain", "a lamp".into())
        }
    })
    .await;
    let dir = fresh_dir("listed");
    let mock = MockHttpClient::new();
    script(
        &mock,
        plan(),
        vec![
            send("w1", "POST", format!("{url}/item?id='"), json!([])), // r1
            send("w2", "GET", format!("{url}/item?id=1"), json!([])),  // r2
            send("w3", "GET", format!("{url}/"), json!([])),           // r3
            send("w4", "POST", format!("{url}/subscribe"), json!([])),
            send("w5", "DELETE", format!("{url}/item"), json!([])),
            send(
                "w6",
                "POST",
                format!("{url}/item"),
                json!([{ "name": "X-HTTP-Method-Override", "value": "DELETE" }]),
            ),
            reply(tool_use(
                "w7",
                "race_requests",
                json!({ "method": "POST", "url": format!("{url}/redeem"), "copies": 2, "body": "a=1" }),
            )),
            reply(tool_use(
                "w8",
                "record_finding",
                json!({
                    "title": "SQL injection in id", "severity": "high", "vuln_type": "sqli",
                    "host": "127.0.0.1", "description": "d", "reproduction": "r",
                    "request_ids": ["r1"], "quotes": [QUOTE], "control_request_id": "r2"
                }),
            )),
            finish("w9"),
        ],
    );
    let mut p = params("listed", &dir, WritePolicy::Listed);
    p.permitted_writes = vec!["POST /item".into()];
    let run = build_run(p, llm(&mock), None, dry(), crate::events::Events::none())
        .await
        .unwrap();
    run_to_end(&run).await;
    crate::engine::write_artifacts(&run).await.unwrap();
    assert_eq!(mock.remaining(), 0);

    // The proof is the listed request, sent once more to confirm it.
    assert_eq!(
        run.findings.lock().unwrap()[0].verification,
        Verification::Verified
    );
    let writes = || -> Vec<String> {
        let seen = seen.lock().unwrap();
        let sent = seen.iter().filter(|(_, body)| !body.is_empty());
        sent.map(|(p, _)| p.split('?').next().unwrap().to_string())
            .collect()
    };
    assert_eq!(writes(), ["/item", "/item"]);

    let asked = requests_of(&mock, "You are a worker");
    assert!(asked[0].to_string().contains("POST 127.0.0.1/item"));
    let told = asked.last().unwrap().to_string();
    assert!(told.contains("POST 127.0.0.1/subscribe is not on this run's list"));
    assert!(told.contains("DELETE 127.0.0.1/item is not on this run's list"));
    assert!(told.contains("X-HTTP-Method-Override header could turn"));
    assert!(told.contains("POST 127.0.0.1/redeem is not on this run's list"));

    // What the list left out is blocked in the report; what it permits is not.
    let blocked: Vec<String> = crate::report::coverage(&run, &run.graph.lock().unwrap())
        .into_iter()
        .filter(|r| r.cause == Some(Cause::WritePolicy))
        .map(|r| r.title)
        .collect();
    assert_eq!(
        blocked,
        [
            "Anything reached by DELETE /item",
            "Anything reached by POST /redeem",
            "Anything reached by POST /subscribe",
        ]
    );
    let report = std::fs::read_to_string(dir.join("report.md")).unwrap();
    assert!(report.contains("POST 127.0.0.1/item"));

    drop(run); // It holds the lock on its directory.

    // A retest keeps to the list saved with the run.
    let retest = || crate::retest::Request {
        dir: dir.clone(),
        findings: vec![],
        by: "tester".into(),
        race_values: vec![],
        identities: Default::default(),
        judah: dry(),
        sandbox: None,
        callbacks: None,
    };
    let done = crate::retest::retest(retest()).await.unwrap();
    assert_eq!(done[0].1.verdict, david_core::proof::Verdict::Reproduced);
    assert_eq!(writes().len(), 3);
    let file = dir.join("state.json");
    let state = std::fs::read_to_string(&file).unwrap();
    assert!(state.contains("POST /item"));
    std::fs::write(&file, state.replace("POST /item", "POST /other")).unwrap();
    let done = crate::retest::retest(retest()).await.unwrap();
    assert!(
        done[0].1.reason.contains("not on this run's list"),
        "{}",
        done[0].1.reason
    );
    assert_eq!(writes().len(), 3);
}

/// The relay cannot hold a command or a page to the list, so neither writes.
#[tokio::test]
async fn commands_and_visits_stay_read_only() {
    let (relay, seen) = serve_full_with(
        200,
        json!({ "ok": true, "exit_code": 0, "stdout": "", "exchanges": [] }).to_string(),
    )
    .await;
    let mock = MockHttpClient::new();
    script(
        &mock,
        plan(),
        vec![
            reply(tool_use(
                "w1",
                "run_command",
                json!({ "command": "curl -s -X POST http://127.0.0.1/login" }),
            )),
            reply(tool_use(
                "w2",
                "open_in_browser",
                json!({ "url": "http://127.0.0.1/login", "changes_data": true }),
            )),
            finish("w3"),
        ],
    );
    let mut setup = Setup::new(mock.client());
    setup.writes = WritePolicy::Listed;
    setup.permitted = PermittedWrites::parse(&["POST /login"], "127.0.0.1").unwrap();
    setup.sandbox = Some(crate::sandbox::SandboxClient::new(relay, RELAY_TOKEN).unwrap());
    let run = make_run(setup);
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(mock.remaining(), 0);
    let jobs: Vec<Value> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, _, _)| p == "/run")
        .map(|(_, _, b)| serde_json::from_str(b).unwrap())
        .collect();
    assert_eq!(jobs.len(), 1, "the visit was not sent");
    assert_eq!(jobs[0]["method_policy"]["allow_writes"], false);
    assert_eq!(jobs[0]["method_policy"]["approved_post_paths"], json!([]));
    let asked = requests_of(&mock, "You are a worker");
    assert!(
        asked[2]
            .to_string()
            .contains("permits only listed requests")
    );
}

/// A list names exact requests. Tools that vary what they send could turn a
/// permitted one into another, so they stay read-only even on a listed path.
#[tokio::test]
async fn tools_that_vary_a_request_are_not_permitted_by_a_list() {
    let (url, seen) = serve(|_| (200, "text/plain", "ok".into())).await;
    let dir = fresh_dir("listed-varied");
    let mock = MockHttpClient::new();
    let call = |id: &str, tool: &str, input: Value| reply(tool_use(id, tool, input));
    let item = format!("{url}/item");
    let host = item
        .trim_start_matches("http://")
        .trim_end_matches("/item")
        .to_string();
    script(
        &mock,
        plan(),
        vec![
            call(
                "w1",
                "test_injection",
                json!({ "method": "POST", "url": item, "body": "id={{value}}", "normal": "1" }),
            ),
            call(
                "w2",
                "test_delay",
                json!({ "method": "POST", "url": item, "body": "id=1;sleep({{seconds}})" }),
            ),
            call(
                "w3",
                "raw_request",
                json!({ "url": item, "request": format!("POST /item HTTP/1.1\nHost: {host}\n\nid=1") }),
            ),
            call("w4", "test_smuggling", json!({ "url": item })),
            call(
                "w5",
                "confirm_race",
                json!({ "method": "POST", "url": item, "copies": 2, "success": "ok",
                        "prepare": [{ "method": "GET", "url": item }] }),
            ),
            finish("w6"),
        ],
    );
    let mut p = params("listed-varied", &dir, WritePolicy::Listed);
    p.permitted_writes = vec!["POST /item".into()];
    let run = build_run(p, llm(&mock), None, dry(), crate::events::Events::none())
        .await
        .unwrap();
    run_to_end(&run).await;
    assert_eq!(mock.remaining(), 0);
    let told = requests_of(&mock, "You are a worker")
        .last()
        .unwrap()
        .to_string();
    assert_eq!(
        told.matches("permits only listed requests").count(),
        5,
        "{told}"
    );
    let seen = seen.lock().unwrap();
    assert!(seen.iter().all(|(_, body)| body.is_empty()));
}

#[tokio::test]
async fn a_list_counts_only_under_its_own_policy() {
    let list = PermittedWrites::parse(&["POST /login"], "h.test").unwrap();
    let write = Write {
        method: "POST",
        url: "https://h.test/login",
        headers: &[],
        body: None,
    };
    let denied = Approver::new(WritePolicy::Deny, list.clone());
    assert!(denied.approve("x".into(), Some(&write)).await.is_err());
    let listed = Approver::new(WritePolicy::Listed, list);
    assert!(listed.approve("x".into(), Some(&write)).await.is_ok());
    assert!(listed.approve("x".into(), None).await.is_err());
}

/// With every write allowed, each method arrives as it was asked for.
#[tokio::test]
async fn every_method_is_sent_when_all_are_allowed() {
    const METHODS: [&str; 9] = [
        "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE", "PROPFIND",
    ];
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = seen.clone();
    let app = axum::Router::new().fallback(move |method: axum::http::Method| async move {
        log.lock().unwrap().push(method.to_string());
        "ok"
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/x", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mock = MockHttpClient::new();
    let mut steps: Vec<Reply> = METHODS
        .iter()
        .map(|m| send(&format!("w{m}"), m, format!("{url}/{m}"), json!([])))
        .collect();
    steps.push(finish("wend"));
    script(&mock, plan(), steps);
    let mut setup = Setup::new(mock.client());
    setup.writes = WritePolicy::Allow;
    let run = make_run(setup);
    crate::engine::execute(run).await.unwrap();
    assert_eq!(mock.remaining(), 0);
    assert_eq!(*seen.lock().unwrap(), METHODS);
}
