//! Every case ends in the coverage report, whatever happened to its worker.

use super::*;
use david_core::coverage::{Cause, Outcome, Row};

fn dispatch(id: &str, title: &str, class: &str, endpoint: &str) -> Reply {
    reply(tool_use(
        id,
        "dispatch_intent",
        json!({
            "from_node": 0, "title": title, "rationale": "", "host": "127.0.0.1",
            "vuln_class": class, "endpoint": endpoint
        }),
    ))
}

fn rows(run: &Run) -> Vec<Row> {
    crate::report::coverage(run, &run.graph.lock().unwrap())
}

fn row(run: &Run, class: &str) -> Row {
    rows(run)
        .into_iter()
        .find(|r| r.class.as_deref() == Some(class))
        .unwrap_or_else(|| panic!("no {class} case"))
}

/// Accepts connections and never answers.
async fn silent_target() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            open.push(sock);
        }
    });
    url
}

/// A read-only run of a shop whose stock check, login and version banner are
/// each about something else.
#[tokio::test]
async fn a_read_only_run_accounts_for_every_case() {
    let (url, _) = serve(|path| match path {
        "/" => (
            200,
            "text/html",
            "<form action='/subscribe' method='POST'><input name='email'></form>".into(),
        ),
        "/js/angular.js" => (
            200,
            "application/javascript",
            "/* AngularJS v1.7.7 (c) Google */".into(),
        ),
        "/admin" => (403, "text/html", "Forbidden".into()),
        _ => (404, "text/html", "Not found".into()),
    })
    .await;
    let get = |id: &str, path: &str| {
        reply(tool_use(
            id,
            "http_request",
            json!({ "method": "GET", "url": format!("{url}{path}") }),
        ))
    };
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            dispatch(
                "p1",
                "XXE in the stock check",
                "xxe",
                "/catalog/product/stock",
            ),
            reply(end_turn("p2", "ok")),
            reply(tool_use(
                "p3",
                "prove_goal",
                json!({ "summary": "Read-only." }),
            )),
        ],
        vec![
            reply(tool_use(
                "w1",
                "http_request",
                json!({ "method": "POST", "url": format!("{url}/catalog/product/stock"), "body": "<a/>" }),
            )),
            get("w2", "/"),              // r1
            get("w3", "/js/angular.js"), // r2
            get("w4", "/js/none.js"),    // r3
            get("w5", "/admin"),         // r4
            reply(tool_use(
                "w6",
                "record_finding",
                json!({
                    "title": "Vulnerable AngularJS 1.7.7", "severity": "low",
                    "vuln_type": "vulnerable-component", "host": "127.0.0.1",
                    "url": format!("{url}/js/angular.js"), "description": "d",
                    "reproduction": "r2", "request_ids": ["r2"],
                    "quotes": ["AngularJS v1.7.7"], "control_request_id": "r3"
                }),
            )),
            // Turned away is not disproved.
            reply(tool_use(
                "w7",
                "record_dead_end",
                json!({
                    "claim": "forged JWTs are refused", "vuln_class": "jwt", "host": "127.0.0.1",
                    "endpoint": "/admin", "request_ids": ["r4"], "reason": "403"
                }),
            )),
            reply(tool_use(
                "w8",
                "record_case",
                json!({
                    "title": "JWT forgery at /admin", "vuln_class": "jwt", "host": "127.0.0.1",
                    "endpoint": "/admin", "blocked_reason": "needs a valid session to compare with"
                }),
            )),
            reply(tool_use(
                "w9",
                "finish_intent",
                json!({ "summary": "needs POST", "status": "done" }),
            )),
        ],
    );
    let run = make_run(Setup::new(mock.client()));
    run_to_end(&run).await;
    assert_eq!(mock.remaining(), 0);

    let xxe = row(&run, "xxe");
    assert_eq!(xxe.cause, Some(Cause::WritePolicy));
    assert_eq!(
        row(&run, "vulnerable-component").outcome,
        Outcome::Demonstrated
    );
    let jwt = row(&run, "jwt");
    assert_eq!(
        (jwt.outcome, jwt.cause),
        (Outcome::Blocked, Some(Cause::Missing))
    );
    assert!(
        requests_of(&mock, "You are a worker")[7]
            .to_string()
            .contains("was not tested")
    );
    // The form nobody could send is there as well, the stock check only once.
    let all = rows(&run);
    let posts: Vec<_> = all
        .iter()
        .filter(|r| r.cause == Some(Cause::WritePolicy))
        .filter_map(|r| r.endpoint.as_deref())
        .collect();
    assert_eq!(posts, ["/catalog/product/stock", "/subscribe"]);
    assert!(all.iter().all(|r| r.outcome != Outcome::Open));

    let answer = crate::setup::final_answer(&run);
    assert!(
        answer.contains("1 demonstrated, 0 ruled out, 3 blocked"),
        "{answer}"
    );
    assert!(answer.contains("does not mean the weakness is absent"));
}

#[tokio::test]
async fn a_tool_that_hangs_is_given_up_and_the_run_concludes() {
    let url = silent_target().await;
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            dispatch("p1", "Template injection in /catalog", "csti", "/catalog"),
            reply(end_turn("p2", "ok")),
            reply(tool_use(
                "p3",
                "prove_goal",
                json!({ "summary": "Partial." }),
            )),
            reply(tool_use(
                "p4",
                "prove_goal",
                json!({ "summary": "Partial." }),
            )),
        ],
        vec![
            reply(tool_use(
                "w1",
                "http_request",
                json!({ "method": "GET", "url": format!("{url}/catalog") }),
            )),
            reply(tool_use(
                "w2",
                "finish_intent",
                json!({ "summary": "the page never answered", "status": "failed" }),
            )),
        ],
    );
    let run = make_run(Setup {
        tool_time: Duration::from_millis(100),
        ..Setup::new(mock.client())
    });
    run_to_end(&run).await;
    assert_eq!(mock.remaining(), 0);
    assert!(
        requests_of(&mock, "You are a worker")[1]
            .to_string()
            .contains("was abandoned")
    );
    let r = row(&run, "csti");
    assert_eq!(
        (r.outcome, r.cause),
        (Outcome::Blocked, Some(Cause::Unfinished))
    );
    assert!(r.reason.contains("the page never answered"), "{}", r.reason);
}

#[tokio::test]
async fn a_run_stopped_while_a_worker_hangs_still_reports() {
    let url = silent_target().await;
    let mock = MockHttpClient::new();
    let asked = Arc::new(Notify::new());
    script(
        &mock,
        vec![
            dispatch("p1", "XSS at /login", "xss", "/login"),
            dispatch("p2", "Template injection in /catalog", "csti", "/catalog"),
            reply(end_turn("p3", "ok")),
        ],
        vec![Reply {
            body: tool_use(
                "w1",
                "http_request",
                json!({ "method": "GET", "url": format!("{url}/login") }),
            ),
            signal: Some(asked.clone()),
            wait_for: None,
        }],
    );
    let dir = std::env::temp_dir().join(format!("david-coverage-{}", std::process::id()));
    let run = make_run(Setup {
        out_dir: dir.clone(),
        ..Setup::new(mock.client())
    });
    let engine = tokio::spawn(crate::engine::execute(run.clone()));
    asked.notified().await;
    while mock.remaining() > 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    run.control.request_stop();
    tokio::time::timeout(Duration::from_secs(5), engine)
        .await
        .expect("a hung worker does not hold up the stop")
        .unwrap()
        .unwrap();
    crate::engine::write_artifacts(&run).await.unwrap();

    let report = std::fs::read_to_string(dir.join("report.md")).unwrap();
    assert!(
        report.contains("0 demonstrated, 0 ruled out, 2 blocked"),
        "{report}"
    );
    assert!(report.contains("a worker was still on it when the run ended"));
    assert!(report.contains("a test was queued, but the run ended before it began"));
    let saved: Vec<Row> =
        serde_json::from_slice(&std::fs::read(dir.join("coverage.json")).unwrap()).unwrap();
    assert_eq!(saved.len(), 2);
    // Still open for a resume.
    assert_eq!(run.graph.lock().unwrap().open_cases().len(), 2);
    let _ = std::fs::remove_dir_all(dir);
}
