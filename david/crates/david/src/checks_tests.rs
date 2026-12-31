//! The checks decided in code, against small targets that have the weakness
//! and ones that do not; and what fixed rules tell the planner.

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::Request as Req;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::proof::{finding, http, one_worker, request, unverified};
use super::resume::{dispatch, dry, finish_worker, fresh_dir, llm, params};
use super::*;
use crate::checks::jwt::tests::hs256;
use crate::retest::retest;
use crate::setup::build_run;
use david_core::proof::Verdict;

/// A target that answers by method, decoded path and query, headers and body.
async fn target<F, R>(f: F) -> String
where
    F: Fn(String, String, HeaderMap, String) -> R + Clone + Send + Sync + 'static,
    R: Future<Output = Response> + Send + 'static,
{
    let app = axum::Router::new().fallback(move |r: Req| {
        let f = f.clone();
        async move {
            let (head, body) = r.into_parts();
            let q = head.uri.to_string().replace('+', "%20");
            let q = percent(&q);
            let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
            let body = String::from_utf8_lossy(&body).into_owned();
            f(head.method.to_string(), q, head.headers, body).await
        }
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}")
}

fn percent(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let hex = (b[i] == b'%')
            .then(|| s.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(hex.unwrap_or(b[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn tool(id: &str, name: &str, input: Value) -> Reply {
    reply(tool_use(id, name, input))
}

fn sqli(id: &str, parameter: &str) -> Reply {
    let input = json!({ "request_id": "r1", "parameter": parameter });
    tool(id, "check_sqli", input)
}

#[tokio::test]
async fn sqli_by_error_names_what_to_cite() {
    let (url, _) = serve(|p| {
        // Balanced quotes are fine.
        if p.matches("%27").count() % 2 == 1 {
            quote_breaks_sql("%27")
        } else {
            (200, "text/plain", "a lamp".into())
        }
    })
    .await;
    let steps = vec![
        http("w1", "GET", format!("{url}/item?id=1")),
        sqli("w2", "id"),
        finding("w3", "r4", Some("r5"), QUOTE),
        finish_worker("w4"),
    ];
    let (run, told) = one_worker(steps, WritePolicy::Deny).await;
    let said = &told[2];
    assert!(said.contains("SHOWN, an unbalanced quote"), "{said}");
    assert!(said.contains(QUOTE));
    let f = run.findings.lock().unwrap().clone();
    assert_eq!(f[0].verification, Verification::Verified, "{}", told[3]);
}

const QUOTE: &str = "error in your SQL syntax";

/// A shop whose item id goes into a quoted string of a query. Errors are
/// swallowed, and the page repeats the id.
async fn blind_shop(m: String, q: String, _: HeaderMap, _: String) -> Response {
    assert_eq!(m, "GET");
    let id = q.split_once("id=").unwrap().1;
    let found = match id.split_once("' AND ") {
        None => id == "7",
        Some(("7", rest)) => match rest.strip_suffix(" AND '1'='1") {
            Some(cond) => cond.split_once('=').is_some_and(|(a, b)| a == b),
            None => false,
        },
        Some(_) => false,
    };
    let text = if found {
        "Green desk lamp"
    } else {
        "No such item"
    };
    format!(
        "<h1>{text}</h1><p>You asked for {}</p>",
        id.replace('\'', "&#39;")
    )
    .into_response()
}

#[tokio::test]
async fn sqli_by_conditions_is_confirmed() {
    let url = target(blind_shop).await;
    let steps = vec![
        http("w1", "GET", format!("{url}/item?id=7")),
        sqli("w2", "id"),
        // r2, r3 as it was; r4, r5 quotes; r6 a number; r7 to r10 a string.
        finding("w3", "r7", Some("r8"), "Green desk lamp"),
        finish_worker("w4"),
    ];
    let (run, told) = one_worker(steps, WritePolicy::Deny).await;
    let said = &told[2];
    assert!(
        said.contains("works out conditions in the value (a quoted string)"),
        "{said}"
    );
    assert!(
        said.contains(r#"[\"r7\"]"#) && said.contains("Green desk lamp"),
        "{said}"
    );
    let f = run.findings.lock().unwrap().clone();
    assert_eq!(f[0].verification, Verification::Verified, "{}", told[3]);
}

#[tokio::test]
async fn pages_that_only_repeat_or_change_are_no_sqli() {
    let n = Arc::new(AtomicUsize::new(0));
    let url = target(move |_, q: String, _, _| {
        let n = n.clone();
        async move {
            if q.starts_with("/news") {
                // Another page every time.
                let k = n.fetch_add(1, Ordering::SeqCst);
                let words: Vec<String> = (0..50).map(|w| format!("w{}", w * (k + 3))).collect();
                return words.join(" ").into_response();
            }
            format!("You searched for {q}").into_response()
        }
    })
    .await;
    for (path, verdict) in [
        ("/search?id=7", "NOT SHOWN"),
        ("/news?id=7", "INCONCLUSIVE"),
    ] {
        let steps = vec![
            http("w1", "GET", format!("{url}{path}")),
            sqli("w2", "id"),
            sqli("w3", "nope"),
            finish_worker("w4"),
        ];
        let (run, told) = one_worker(steps, WritePolicy::Deny).await;
        assert!(told[2].contains(verdict), "{}", told[2]);
        assert!(told[3].contains("has no parameter") && told[3].contains("id (query)"));
        assert!(run.ledger.len() <= 15);
    }
}

#[tokio::test]
async fn checks_obey_the_write_policy() {
    let (url, seen) = serve(quote_breaks_sql).await;
    let mock = MockHttpClient::new();
    let run = make_run(Setup::new(mock.client()));
    run.ledger.record(david_core::Exchange {
        status: Some(200),
        replay: Some(david_core::Replayable::default()),
        ..david_core::Exchange::blank("POST", &format!("{url}/item?id=1"), "127.0.0.1")
    });
    let input = serde_json::from_value(json!({ "request_id": "r1", "parameter": "id" })).unwrap();
    let e = crate::checks::sqli::check(&run, 1, input)
        .await
        .unwrap_err();
    assert!(!e.is_empty());
    assert!(seen.lock().unwrap().is_empty(), "nothing was sent");
}

/// Waits as long as an injected SLEEP says, unless fixed.
async fn sleepy(fixed: Arc<AtomicUsize>) -> String {
    target(move |_, q: String, _, _| {
        let fixed = fixed.clone();
        async move {
            let secs = q
                .split_once("SLEEP(")
                .and_then(|(_, r)| r.split_once(')'))
                .and_then(|(n, _)| n.parse::<u64>().ok())
                .unwrap_or(0);
            if fixed.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(secs * 100)).await;
            }
            "always the same".into_response()
        }
    })
    .await
}

fn timing(id: &str) -> Reply {
    tool(
        id,
        "check_timing",
        json!({ "request_id": "r1", "parameter": "id", "delay_seconds": 5,
                "payload": "1' AND SLEEP({delay})-- -" }),
    )
}

#[tokio::test]
async fn a_delay_that_follows_the_payload_confirms_a_blind_bug() {
    let fixed = Arc::new(AtomicUsize::new(0));
    let url = sleepy(fixed.clone()).await;
    // r2 warms up, r3 to r11 are the nine samples, r12 the measurement; then
    // one, three and r17 for the control.
    let record = |id: &str, class: &str, control: &str| {
        tool(
            id,
            "record_finding",
            json!({
                "title": format!("Blind {class} in id"), "severity": "high", "vuln_type": class,
                "host": "127.0.0.1", "description": "d", "reproduction": "r",
                "request_ids": ["r12"], "quotes": [crate::checks::timing::SHOWN],
                "control_request_id": control
            }),
        )
    };
    let steps = vec![
        http("w1", "GET", format!("{url}/item?id=1")),
        timing("w2"),
        record("w3", "open-redirect", "r17"),
        record("w4", "sqli", "r1"),
        record("w5", "sqli", "r17"),
        finish_worker("w6"),
    ];
    let dir = fresh_dir("timing");
    let mock = MockHttpClient::new();
    let planner = vec![
        dispatch("p1", "Test it", "127.0.0.1"),
        reply(end_turn("p2", "ok")),
        tool("p3", "prove_goal", json!({ "summary": "done" })),
    ];
    script(&mock, planner, steps);
    let run = build_run(
        params("timing", &dir, WritePolicy::Deny),
        llm(&mock),
        None,
        dry(),
        crate::events::Events::none(),
    )
    .await
    .unwrap();
    run_to_end(&run).await;
    crate::engine::write_artifacts(&run).await.unwrap();
    let told: Vec<String> = requests_of(&mock, "You are a worker")
        .iter()
        .map(Value::to_string)
        .collect();
    let said = &told[2];
    assert!(
        said.contains("SHOWN: every delayed answer was late"),
        "{said}"
    );
    assert!(
        said.contains("measurement r12") && said.contains("r17"),
        "{said}"
    );
    assert!(
        told[3].contains("does not show any other class"),
        "{}",
        told[3]
    );
    assert!(
        told[4].contains("give the control measurement"),
        "{}",
        told[4]
    );
    let f = run.findings.lock().unwrap().clone();
    let sql = f.iter().find(|f| f.vuln_type == "sqli").unwrap();
    assert_eq!(sql.verification, Verification::Verified, "{}", told[5]);
    drop(run);

    let node = format!("n{}", sql.node);
    let done = retest(request(&dir, &[&node])).await.unwrap();
    assert_eq!(
        done[0].1.verdict,
        Verdict::Reproduced,
        "{}",
        done[0].1.reason
    );
    fixed.store(1, Ordering::SeqCst);
    let done = retest(request(&dir, &[&node])).await.unwrap();
    assert_eq!(done[0].1.verdict, Verdict::Fixed, "{}", done[0].1.reason);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn no_delay_is_no_finding() {
    let url = sleepy(Arc::new(AtomicUsize::new(1))).await;
    let steps = vec![
        http("w1", "GET", format!("{url}/item?id=1")),
        timing("w2"),
        // r2 warms up, r3 to r7 are the samples until it gave up.
        finding(
            "w3",
            "r8",
            Some("r1"),
            "response time follows the payload's delay: no",
        ),
        finish_worker("w4"),
    ];
    let (run, told) = one_worker(steps, WritePolicy::Deny).await;
    assert!(told[2].contains("NOT DELAYED"), "{}", told[2]);
    unverified(&run);
}

const STRONG: &str = "9f8a7b6c5d4e3f2a1b";

/// Serves an account page to a token it accepts.
async fn token_target(accept: fn(&str) -> bool) -> String {
    target(move |_, _, h, _| async move {
        let token = h
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default();
        if token.split('.').count() == 3 && accept(token) {
            "Welcome back, alice@example.com. Your balance: 42.00".into_response()
        } else {
            (StatusCode::UNAUTHORIZED, "login required").into_response()
        }
    })
    .await
}

fn signed_by(token: &str, secret: &str) -> bool {
    use aws_lc_rs::hmac;
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (text, sig) = token.rsplit_once('.').unwrap();
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    hmac::verify(&key, text.as_bytes(), &b64.decode(sig).unwrap_or_default()).is_ok()
}

async fn jwt_run(url: &str, secret: &str, cite: Option<(&str, &str)>) -> (Arc<Run>, String) {
    let token = hs256(json!({ "sub": "alice", "role": "user" }), secret);
    let mock = MockHttpClient::new();
    let mut steps = vec![
        tool(
            "w1",
            "http_request",
            json!({ "method": "GET", "url": format!("{url}/me"), "as_identity": "alice" }),
        ),
        tool("w2", "check_jwt", json!({ "request_id": "r1" })),
    ];
    if let Some((proof, control)) = cite {
        steps.push(tool(
            "w3",
            "record_finding",
            json!({
                "title": "Forged tokens are accepted", "severity": "critical",
                "vuln_type": "auth-bypass", "host": "127.0.0.1", "description": "d",
                "reproduction": "r", "request_ids": [proof], "quotes": ["Welcome back"],
                "control_request_id": control
            }),
        ));
    }
    steps.push(finish_worker("w4"));
    let planner = vec![
        dispatch("p1", "Test it", "127.0.0.1"),
        reply(end_turn("p2", "ok")),
        tool("p3", "prove_goal", json!({ "summary": "done" })),
    ];
    script(&mock, planner, steps);
    let mut setup = Setup::new(mock.client());
    setup.identities = vec![account("alice", &token)];
    let run = make_run(setup);
    crate::engine::execute(run.clone()).await.unwrap();
    let all: String = mock
        .requests()
        .iter()
        .map(|r| r.json().to_string())
        .collect();
    assert!(!all.contains(&token), "the model never sees the real token");
    let kept = serde_json::to_string(&run.ledger.all()).unwrap();
    assert!(!kept.contains(&token));
    let told = requests_of(&mock, "You are a worker")[2].to_string();
    (run, told)
}

#[tokio::test]
async fn forged_tokens_are_found_and_confirmed() {
    // r2 the real token, r3 none, r4 zeros, r5 and r6 alg none, r7 signed.
    type Case = (
        fn(&str) -> bool,
        &'static str,
        &'static str,
        (&'static str, &'static str),
    );
    let cases: [Case; 3] = [
        (
            |_| true,
            STRONG,
            "the signature is not checked",
            ("r4", "r3"),
        ),
        (
            |t| t.ends_with('.') || signed_by(t, STRONG),
            STRONG,
            "alg none and no signature",
            ("r5", "r4"),
        ),
        (
            |t| signed_by(t, "changeme"),
            "changeme",
            "well-known secret is accepted",
            ("r7", "r4"),
        ),
    ];
    for (accept, secret, says, cite) in cases {
        let url = token_target(accept).await;
        let (run, told) = jwt_run(&url, secret, Some(cite)).await;
        assert!(told.contains(says), "{told}");
        let f = run.findings.lock().unwrap().clone();
        assert_eq!(f[0].verification, Verification::Verified, "{says}");
    }
}

#[tokio::test]
async fn a_token_that_is_checked_is_not_reported() {
    let url = token_target(|t| signed_by(t, STRONG)).await;
    let (_, told) = jwt_run(&url, STRONG, None).await;
    assert!(
        told.contains("NOT SHOWN: forged tokens are refused"),
        "{told}"
    );
}

#[tokio::test]
async fn graphql_lists_operations_and_what_is_open() {
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = bodies.clone();
    let url = target(move |m: String, q: String, _, body: String| {
        log.lock().unwrap().push(format!("{m} {body}"));
        async move {
            let sent = format!("{q}{}", percent(&body));
            let out = if sent.contains("__schema") {
                json!({ "data": { "__schema": {
                    "queryType": { "fields": [{ "name": "order", "type": { "name": "Order" },
                        "args": [{ "name": "id", "type": { "name": "ID" } }] }] },
                    "mutationType": { "fields": [{ "name": "deleteUser", "args": [],
                        "type": { "name": "Boolean" } }] }
                } } })
            } else if body.starts_with('[') {
                json!([{ "data": { "__typename": "Query" } }, { "data": { "__typename": "Query" } }])
            } else {
                json!({ "data": { "__typename": "Query" } })
            };
            axum::Json(out).into_response()
        }
    })
    .await;
    let run = |writes| {
        let steps = vec![
            tool(
                "w1",
                "check_graphql",
                json!({ "url": format!("{url}/graphql") }),
            ),
            finish_worker("w2"),
        ];
        one_worker(steps, writes)
    };
    let (_, told) = run(WritePolicy::Allow).await;
    let said = &told[1];
    for want in [
        "query order(id: ID): Order",
        "mutation deleteUser(): Boolean",
        "Several operations fit in one request",
        "Form posts are accepted",
    ] {
        assert!(said.contains(want), "{want}: {said}");
    }
    assert!(
        bodies
            .lock()
            .unwrap()
            .iter()
            .all(|b| !b.contains("deleteUser"))
    );
    bodies.lock().unwrap().clear();
    let (_, told) = run(WritePolicy::Deny).await;
    assert!(told[1].contains("query order"), "{}", told[1]);
    assert!(bodies.lock().unwrap().iter().all(|b| b.starts_with("GET")));
}

/// Recorded traffic gives the planner leads, a confirmed finding gives it next
/// steps, and work on either takes them off the list.
#[tokio::test]
async fn the_planner_sees_signals_and_next_steps() {
    let (url, _) = serve(quote_breaks_sql).await;
    let mock = MockHttpClient::new();
    let step = |id: &str, chain: &str| {
        tool(
            id,
            "dispatch_intent",
            json!({ "from_node": 0, "title": format!("Follow {chain}"), "rationale": "r",
                    "host": "127.0.0.1", "chain": chain }),
        )
    };
    let planner = vec![
        dispatch("p1", "Look around", "127.0.0.1"),
        reply(end_turn("p2", "ok")),
        // The signal, from the first worker's traffic.
        tool(
            "p3",
            "dispatch_intent",
            json!({ "from_node": 0, "title": "SQL injection in id of /item", "rationale": "r",
                    "host": "127.0.0.1", "vuln_class": "sqli", "endpoint": "/item",
                    "parameter": "id" }),
        ),
        reply(end_turn("p4", "ok")),
        step("p5", "n9-impact"),
        step("p6", "n3-impact"),
        reply(end_turn("p7", "ok")),
        tool("p8", "prove_goal", json!({ "summary": "done" })),
    ];
    let worker = vec![
        http("w1", "GET", format!("{url}/item?id=%27")),
        finish_worker("w2"),
        http("w3", "GET", format!("{url}/item?id=%27")),
        http("w4", "GET", format!("{url}/item?id=1")),
        finding("w5", "r2", Some("r3"), QUOTE),
        finish_worker("w6"),
        finish_worker("w7"),
    ];
    script(&mock, planner, worker);
    let run = make_run(Setup::new(mock.client()));
    crate::engine::execute(run.clone()).await.unwrap();
    for f in run.findings.lock().unwrap().iter() {
        assert_eq!(f.verification, Verification::Verified);
    }
    let plan: Vec<String> = requests_of(&mock, "You are the planner")
        .iter()
        .map(|r| r["messages"].to_string())
        .collect();
    assert!(!plan[0].contains("SIGNALS in"));
    assert!(
        plan[2].contains("SIGNALS in") && plan[2].contains("parameter id"),
        "{}",
        plan[2]
    );
    assert!(!plan[4].contains("SIGNALS in"), "covered: {}", plan[4]);
    assert!(plan[4].contains("n3-impact (sqli; ready)"), "{}", plan[4]);
    assert!(plan[5].contains("n9-impact is not one of the open next steps"));
    assert!(!plan[7].contains("n3-impact (sqli"), "taken: {}", plan[7]);
    let g = run.graph.lock().unwrap();
    assert_eq!(g.chains_taken(), ["n3-impact"]);
    assert!(g.edges.iter().any(|e| (e.from, e.to) == (3, 4)));
}
