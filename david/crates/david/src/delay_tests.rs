//! `test_delay` from the first test to the retest.

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// `/item` sleeps as long as an injected `SLEEP(n)` says, until it is fixed.
async fn target(fixed: Arc<AtomicBool>) -> String {
    let item = async move |uri: axum::http::Uri| {
        let query = uri.query().unwrap_or_default().to_string();
        let n = query.split("SLEEP(").nth(1).and_then(|r| {
            let n = r.split(')').next()?;
            n.parse::<u64>().ok()
        });
        if let Some(n) = n.filter(|_| !fixed.load(Ordering::SeqCst)) {
            tokio::time::sleep(Duration::from_secs(n)).await;
        }
        "one item"
    };
    let app = axum::Router::new().fallback(item);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test]
async fn a_blind_injection_is_confirmed_by_time_and_a_slow_page_is_not() {
    let fixed = Arc::new(AtomicBool::new(false));
    let url = target(fixed.clone()).await;
    let delay = |id: &str, method: &str, q: &str| {
        let input = json!({ "method": method, "url": format!("{url}/item?id={q}") });
        reply(tool_use(id, "test_delay", input))
    };
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            reply(tool_use(
                "p1",
                "dispatch_intent",
                json!({ "from_node": 0, "title": "Blind SQLi", "rationale": "", "host": "127.0.0.1" }),
            )),
            reply(end_turn("p2", "ok")),
            reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
        ],
        vec![
            delay("w1", "GET", "1"),
            delay("w2", "GET", "{{seconds}}"),
            delay("w3", "GET", "{{callback_url}};{{seconds}}"),
            delay("w4", "DELETE", "1'%20AND%20SLEEP({{seconds}})--"),
            delay("w5", "GET", "1%20{{seconds}}"),
            delay("w6", "GET", "1'%20AND%20SLEEP({{seconds}})--"),
            reply(tool_use(
                "w7",
                "record_finding",
                json!({
                    "title": "Blind SQL injection", "severity": "high", "vuln_type": "sqli",
                    "host": "127.0.0.1", "description": "d", "reproduction": "r",
                    "request_ids": ["r8"], "control_request_id": "r4"
                }),
            )),
            finish_worker("w8"),
        ],
    );
    let run = make_run(Setup::new(mock.client()));
    crate::engine::execute(run.clone()).await.unwrap();
    let asked = requests_of(&mock, "You are a worker");
    let told = |n: usize, text: &str| {
        let all = asked[n].to_string();
        assert!(all.contains(text), "{text}: {all}");
    };
    told(0, "test_delay");
    told(1, "put {{seconds}} where");
    told(2, "whole value of a parameter");
    told(3, "use http_request for it");
    told(5, "NO DELAY");
    told(6, "FOLLOWS");
    told(7, "CONFIRMED");
    // The refused ones and the denied write sent nothing.
    assert_eq!(run.ledger.len(), 3 + 8 + 8);

    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, Verification::Verified);
    assert_eq!(f.proof.as_ref().unwrap().checks.len(), 8);
    let sent = david_judah::to_unified(&f, "127.0.0.1", &|id| run.ledger.get(id), "t");
    assert_eq!(sent["raw_data"]["evidence"], json!([]));

    // The same check after a repair.
    fixed.store(true, Ordering::SeqCst);
    let plan = david_core::delay::AnyPlan::new(
        &run.ledger,
        &f.request_ids,
        &f.quotes,
        f.control_id.as_deref(),
        &f.vuln_type,
    )
    .unwrap();
    let r = crate::prove::check(&run.sender(1), &plan).await;
    assert_eq!(r.verdict, david_core::proof::Verdict::Fixed, "{}", r.reason);
    assert_eq!(r.checks.len(), 3, "it stops at the first delay");
}
