//! `test_injection`, `try_values`, `probe_body` and the planner's leads.

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

/// What a database makes of `7` with something behind it: whether the row is
/// found, or `None` for a statement that does not parse.
fn row(id: &str) -> Option<bool> {
    let id = id.strip_suffix("-- -").unwrap_or(id);
    let Some((n, rest)) = id.split_once("' AND ") else {
        return (id.matches('\'').count().is_multiple_of(2)).then_some(id == "7");
    };
    let (a, b) = rest.split_once('=')?;
    let b = format!("{b}'");
    let text = |t: &str| Some(t.strip_prefix('\'')?.strip_suffix('\'')?.to_string());
    let (a, b) = (text(a)?, text(&b)?);
    (!a.contains('\'') && !b.contains('\'')).then_some(n == "7" && a == b)
}

/// `/item` puts `id` into a statement until it is fixed, `/safe` never does.
/// `/calc` works out `{{a*b}}`. `/user` saves any field but needs a name.
async fn target(fixed: Arc<AtomicBool>) -> String {
    use axum::response::IntoResponse;
    let answer = async move |uri: axum::http::Uri, body: String| {
        let q: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                .into_owned()
                .collect();
        let id = q.get("id").cloned().unwrap_or_default();
        let shown = id.replace('\'', "&#39;");
        let html = |code: u16, text: String| {
            let kind = [("content-type", "text/html")];
            let code = axum::http::StatusCode::from_u16(code).unwrap();
            (code, kind, text).into_response()
        };
        let page = |found: bool| match found {
            true => html(200, format!("<h1>Item {shown}</h1> Red lamp, 12 euro")),
            false => html(200, format!("<h1>Item {shown}</h1> nothing here")),
        };
        match uri.path() {
            "/item" if !fixed.load(Ordering::SeqCst) => match row(&id) {
                Some(found) => page(found),
                None => html(500, "SQLITE_ERROR: unrecognized token: \"'\"".into()),
            },
            "/filter" if id.contains('\'') => html(403, "blocked".into()),
            "/item" | "/safe" | "/filter" => page(id == "7"),
            "/calc" => {
                let inside = id.split("{{").nth(1).and_then(|r| r.split("}}").next());
                let sum = inside.and_then(|e| {
                    let (a, b) = e.split_once('*')?;
                    Some(a.parse::<u64>().ok()? * b.parse::<u64>().ok()?)
                });
                html(200, format!("Dear {}", sum.map_or(id, |n| n.to_string())))
            }
            _ => {
                let v: serde_json::Value = serde_json::from_str(&body).unwrap();
                match v["name"].is_string() {
                    true => axum::Json(v).into_response(),
                    false => (axum::http::StatusCode::BAD_REQUEST, "name?").into_response(),
                }
            }
        }
    };
    let app = axum::Router::new().fallback(answer);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

pub(super) fn dispatch(id: &str, title: &str) -> Reply {
    reply(tool_use(
        id,
        "dispatch_intent",
        json!({ "from_node": 0, "title": title, "rationale": "", "host": "127.0.0.1" }),
    ))
}

#[tokio::test]
async fn an_injection_is_found_confirmed_and_retested_by_code() {
    let fixed = Arc::new(AtomicBool::new(false));
    let url = target(fixed.clone()).await;
    let test = |id: &str, method: &str, at: &str, kinds: serde_json::Value| {
        let input = json!({
            "method": method, "url": format!("{url}{at}"), "normal": "7", "kinds": kinds
        });
        reply(tool_use(id, "test_injection", input))
    };
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            dispatch("p1", "SQL injection"),
            reply(end_turn("p2", "ok")),
            reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
        ],
        vec![
            test("w1", "GET", "/item?id=7", json!([])),
            test("w2", "GET", "/item?id={{value}}&x={{value}}", json!([])),
            test("w3", "DELETE", "/item?id={{value}}", json!([])),
            test("w4", "GET", "/item?id={{value}}", json!(["sql"])),
            test("w5", "GET", "/safe?id={{value}}", json!([])),
            test(
                "w6",
                "GET",
                "/calc?id={{value}}",
                json!(["template", "command"]),
            ),
            test("w6b", "GET", "/filter?id={{value}}", json!([])),
            // r1, r2 normal; r3, r4 quotes; r5, r6 a pair; r7 to r13 the test.
            reply(tool_use(
                "w7",
                "record_finding",
                json!({
                    "title": "SQL injection", "severity": "high", "vuln_type": "sqli",
                    "host": "127.0.0.1", "description": "d", "reproduction": "r",
                    "request_ids": ["r9"], "control_request_id": "r10"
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
    told(1, "it is in 0");
    told(2, "it is in 2");
    told(4, "INJECTABLE, in single quotes");
    told(4, "One quote gives a SQLite error (r3); two quotes do not");
    told(4, "r9");
    told(4, "r10");
    told(5, "NO: no condition changed the answer");
    told(6, "TEMPLATE: RAN");
    told(6, "COMMAND: NO");
    told(7, "conditions were refused, so a filter may stand in front");
    told(8, "CONFIRMED");

    // The checklist says the same, from the traffic alone.
    let written = crate::engine::write_artifacts(&run).await.unwrap();
    let line = written.coverage.unwrap();
    assert!(
        line.starts_with("Inputs tested, by the recorded traffic: 4 inputs"),
        "{line}"
    );
    let dir = run.cfg.out_dir.clone();
    let list = std::fs::read(dir.join("coverage.json")).unwrap();
    let list: serde_json::Value = serde_json::from_slice(&list).unwrap();
    let state = |path: &str, class: &str| {
        let all = list["inputs"].as_array().unwrap();
        let one = all.iter().find(|e| e["url"] == format!("{url}{path}"));
        one.unwrap_or_else(|| panic!("{path} in {list}"))["checks"][class]["state"].clone()
    };
    assert_eq!(state("/item", "sqli"), "found");
    assert_eq!(state("/safe", "sqli"), "tested");
    assert_eq!(state("/filter", "sqli"), "inconclusive");
    // It ran, and the worker did not record it.
    assert_eq!(state("/calc", "ssti"), "inconclusive");
    assert_eq!(state("/calc", "rce"), "tested");
    let report = std::fs::read_to_string(dir.join("report.md")).unwrap();
    assert!(report.contains("## Inputs tested"));
    if let Ok(copy) = std::env::var("DAVID_KEEP") {
        std::fs::write(copy, &report).unwrap();
    }
    assert_eq!(run.ledger.get("r1").unwrap().method, "GET");

    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, Verification::Verified);
    assert_eq!(f.proof.as_ref().unwrap().checks.len(), 7);

    // The template finding is an ordinary one: a quote and a control.
    let ran = run.ledger.map(|e| {
        let n = e.response_body.strip_prefix("Dear ")?;
        (n.len() >= 9 && n.parse::<u64>().is_ok()).then(|| (e.id.clone(), n.to_string()))
    });
    let (id, product) = ran.into_iter().flatten().next().unwrap();
    let control = format!("r{}", id[1..].parse::<u32>().unwrap() - 1);
    let plan = david_core::delay::AnyPlan::new(
        &run.ledger,
        std::slice::from_ref(&id),
        &[product],
        Some(&control),
        "ssti",
    )
    .unwrap();
    let r = crate::prove::check(&run.sender(1), &plan).await;
    assert_eq!(
        r.verdict,
        david_core::proof::Verdict::Reproduced,
        "{}",
        r.reason
    );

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
}

#[tokio::test]
async fn values_and_bodies_are_compared_and_leads_reach_the_planner() {
    let url = target(Arc::new(AtomicBool::new(false))).await;
    let mock = MockHttpClient::new();
    let values = json!({
        "method": "GET", "url": format!("{url}/item?id={{{{value}}}}"), "normal": "7",
        "values": ["8", "7'", "7<b>x"]
    });
    let body = json!({
        "method": "POST", "url": format!("{url}/user"), "body": r#"{"name":"a","n":1}"#,
        "extra": [{ "name": "is_admin", "value": "true" }]
    });
    let mut denied = body.clone();
    denied["url"] = json!("http://other.example.com/user");
    script(
        &mock,
        vec![
            dispatch("p1", "Look at values"),
            reply(end_turn("p2", "ok")),
            reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
        ],
        vec![
            reply(tool_use("w1", "try_values", values)),
            reply(tool_use("w2", "probe_body", denied)),
            reply(tool_use("w3", "probe_body", body)),
            finish_worker("w4"),
        ],
    );
    let mut setup = Setup::new(mock.client());
    setup.writes = WritePolicy::Allow;
    let run = make_run(setup);
    crate::engine::execute(run.clone()).await.unwrap();
    let asked = requests_of(&mock, "You are a worker");
    let told = |n: usize, text: &str| {
        let all = asked[n].to_string();
        assert!(all.contains(text), "{text}: {all}");
    };
    told(1, "new: here nothing");
    told(1, "SQLite error");
    told(1, "comes back as sent");
    told(2, "scope");
    told(
        3,
        "is_admin added as true: 200, accepted, answer differs, THE ANSWER NOW HAS THIS FIELD",
    );
    told(3, "name left out: 400, refused");
    told(3, "n as an object: 200, accepted");
    // Two normal requests and three values; two bodies and seven changes.
    assert_eq!(run.ledger.len(), 5 + 9);

    let planner = requests_of(&mock, "You are the planner");
    let last = planner.last().unwrap().to_string();
    assert!(last.contains("LEADS read from recorded traffic"), "{last}");
    assert!(
        last.contains("sqli: GET 127.0.0.1/item, parameter id"),
        "{last}"
    );
}
