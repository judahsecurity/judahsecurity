//! Probes from the tool call to a confirmed finding and a retest, against
//! targets that are really vulnerable, really fixed, or behind a firewall.

use super::*;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use david_core::ProbeVerdict;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

type Params = Query<HashMap<String, String>>;

#[derive(Default)]
struct Shop {
    fixed: AtomicBool,
    /// Coupons and how often each was redeemed.
    coupons: Mutex<HashMap<String, u32>>,
}

/// `' AND 1=2` and `' AND SLEEP(2)` after a name, as a database reads them.
async fn query(q: &str, fixed: bool) -> bool {
    let Some((name, rest)) = q.split_once("' AND ").filter(|_| !fixed) else {
        return q == "lamp";
    };
    if let Some(n) = rest.strip_prefix("SLEEP(") {
        let secs: f64 = n.split(')').next().unwrap().parse().unwrap();
        tokio::time::sleep(Duration::from_secs_f64(secs)).await;
        return false;
    }
    let (a, b) = rest.trim_end_matches("-- ").split_once('=').unwrap();
    name == "lamp" && a == b
}

const HEAD: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI3In0";
/// Signed with a secret that is in no list.
const GOOD: &str = "c2lnbmVkIHdpdGggYSBnb29kIGxvbmcgc2VjcmV0ISE";

async fn target() -> (String, Arc<Shop>) {
    let shop = Arc::new(Shop::default());
    type S = State<Arc<Shop>>;
    let app = Router::new()
        .route(
            "/search",
            get(|State(s): S, q: Params| async move {
                let hit = query(&q["q"], s.fixed.load(Ordering::SeqCst)).await;
                format!(
                    "Results for {}: {}",
                    q["q"].replace('\'', "&#39;"),
                    if hit {
                        "a lamp, in stock"
                    } else {
                        "nothing found"
                    }
                )
            }),
        )
        // The same, but nothing in the page follows the query.
        .route(
            "/track",
            get(|State(s): S, q: Params| async move {
                query(&q["q"], s.fixed.load(Ordering::SeqCst)).await;
                "ok"
            }),
        )
        .route(
            "/guarded",
            get(|q: Params| async move {
                if q["q"].contains('\'') {
                    let page = "<h1>Sorry, you have been blocked</h1>";
                    return (
                        StatusCode::FORBIDDEN,
                        [("server", "cloudflare"), ("cf-ray", "1")],
                        page,
                    )
                        .into_response();
                }
                "ok".into_response()
            }),
        )
        // Decodes the token without looking at its signature.
        .route(
            "/me",
            get(|State(s): S, h: HeaderMap| async move {
                let token = h
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Bearer "))
                    .unwrap_or_default();
                let good = token.starts_with(HEAD)
                    && (!s.fixed.load(Ordering::SeqCst) || token.ends_with(GOOD));
                match good {
                    true => (StatusCode::OK, "orders of alice: a lamp"),
                    false => (StatusCode::UNAUTHORIZED, "log in first"),
                }
            }),
        )
        .route(
            "/coupons",
            post(|State(s): S, code: String| async move {
                s.coupons.lock().unwrap().insert(code, 0);
                (StatusCode::CREATED, "created")
            }),
        )
        // Looks, thinks, then marks the coupon as used.
        .route(
            "/redeem",
            post(|State(s): S, code: String| async move {
                let fixed = s.fixed.load(Ordering::SeqCst);
                let used = {
                    let mut all = s.coupons.lock().unwrap();
                    let n = all.entry(code.clone()).or_default();
                    let used = *n > 0;
                    if fixed {
                        *n += 1;
                    }
                    used
                };
                tokio::time::sleep(Duration::from_millis(40)).await;
                if used {
                    return (StatusCode::CONFLICT, "already used");
                }
                *s.coupons.lock().unwrap().get_mut(&code).unwrap() += 1;
                (StatusCode::OK, "coupon redeemed")
            }),
        )
        .route(
            "/graphql",
            post(|| async {
                axum::Json(json!({ "data": { "__schema": {
                    "queryType": { "name": "Q" }, "mutationType": null, "subscriptionType": null,
                    "types": [
                        { "name": "Q", "kind": "OBJECT", "fields": [{ "name": "order",
                            "args": [{ "name": "id", "type": { "name": "ID", "kind": "SCALAR" } }],
                            "type": { "name": "Order", "kind": "OBJECT" } }] },
                        { "name": "Order", "kind": "OBJECT", "fields": [{ "name": "total",
                            "args": [], "type": { "name": "Int", "kind": "SCALAR" } }] }
                    ] } } }))
            }),
        )
        .with_state(shop.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, shop)
}

fn plan() -> Vec<Reply> {
    vec![
        reply(tool_use(
            "p1",
            "dispatch_intent",
            json!({ "from_node": 0, "title": "Probe", "rationale": "", "host": "127.0.0.1" }),
        )),
        reply(end_turn("p2", "ok")),
        reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
    ]
}

/// Runs one worker through these tool calls; returns what it was sent.
async fn work(calls: Vec<(&str, Value)>, writes: WritePolicy) -> (Arc<Run>, Vec<Value>) {
    let mock = MockHttpClient::new();
    let mut replies: Vec<Reply> = calls
        .into_iter()
        .enumerate()
        .map(|(n, (name, input))| reply(tool_use(&format!("w{n}"), name, input)))
        .collect();
    replies.push(reply(tool_use(
        "end",
        "finish_intent",
        json!({ "summary": "s", "status": "done" }),
    )));
    script(&mock, plan(), replies);
    let mut setup = Setup::new(mock.client());
    setup.writes = writes;
    setup.identities = serde_json::from_value(json!([{
        "name": "alice", "headers": { "Authorization": format!("Bearer {HEAD}.{GOOD}") }
    }]))
    .unwrap();
    let run = make_run(setup);
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(mock.remaining(), 0);
    let sent = requests_of(&mock, "You are a worker");
    (run, sent)
}

/// The probe among the recorded exchanges.
fn probe_of(run: &Run) -> david_core::Exchange {
    let all = run.ledger.all();
    all.into_iter().find(|e| e.probe.is_some()).unwrap()
}

fn verdict_of(run: &Run) -> (ProbeVerdict, String) {
    let p = probe_of(run).probe.unwrap();
    (p.verdict, p.reason)
}

fn finding(class: &str, probe: &str) -> (&'static str, Value) {
    (
        "record_finding",
        json!({
            "title": format!("{class} found"), "severity": "high", "vuln_type": class,
            "host": "127.0.0.1", "description": "d", "reproduction": "r",
            "request_ids": [probe]
        }),
    )
}

/// The probe of a finding carried out once more, as a retest does.
async fn retested(run: &Run) -> david_core::Receipt {
    let f = run.findings.lock().unwrap()[0].clone();
    let plan = david_core::Plan::for_class(
        &run.ledger,
        &f.request_ids,
        &f.quotes,
        f.control_id.as_deref(),
        &f.vuln_type,
    )
    .unwrap();
    crate::prove::check(&run.sender(1), &plan).await
}

/// Confirmed at first, fixed after the target is.
async fn confirmed_then_fixed(run: &Run, shop: &Shop) {
    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, Verification::Verified, "{:?}", f.proof);
    shop.fixed.store(true, Ordering::SeqCst);
    let again = retested(run).await;
    assert_eq!(
        again.verdict,
        david_core::proof::Verdict::Fixed,
        "{}",
        again.reason
    );
}

fn condition(url: &str) -> Value {
    json!({
        "request": { "method": "GET", "url": format!("{url}?q={{{{payload}}}}") },
        "normal": "lamp", "payload": "lamp' AND {{a}}={{b}}-- "
    })
}

fn delay(url: &str) -> Value {
    json!({
        "request": { "method": "GET", "url": format!("{url}?q={{{{payload}}}}") },
        "payload": "x' AND SLEEP({{delay}})-- ", "delay_seconds": 1
    })
}

#[tokio::test]
async fn a_followed_condition_becomes_a_confirmed_finding() {
    let (url, shop) = target().await;
    let calls = vec![
        ("check_condition", condition(&format!("{url}/search"))),
        finding("sqli", "r10"),
        finding("idor", "r10"),
    ];
    let (run, sent) = work(calls, WritePolicy::Deny).await;
    assert_eq!(probe_of(&run).id, "r10", "nine requests, then the probe");
    assert!(sent[1].to_string().contains("probe r10: CONFIRMED"));
    let other = &run.findings.lock().unwrap()[1].verification.clone();
    assert!(
        matches!(other, Verification::Unverified(w) if w.contains("not idor")),
        "{other:?}"
    );
    confirmed_then_fixed(&run, &shop).await;
}

#[tokio::test]
async fn a_delay_that_runs_becomes_a_confirmed_finding() {
    let (url, shop) = target().await;
    let calls = vec![
        ("check_delay", delay(&format!("{url}/track"))),
        finding("sqli", "r12"),
    ];
    let (run, _) = work(calls, WritePolicy::Deny).await;
    confirmed_then_fixed(&run, &shop).await;
}

#[tokio::test]
async fn nothing_found_and_a_block_are_told_apart() {
    let (url, _) = target().await;
    let track = condition(&format!("{url}/track"));
    let (run, _) = work(vec![("check_condition", track)], WritePolicy::Deny).await;
    assert_eq!(verdict_of(&run).0, ProbeVerdict::NotDetected);
    assert_eq!(run.ledger.len(), 4, "one round is enough");

    let dead_end = json!({
        "claim": "q is not injectable", "vuln_class": "sqli", "host": "127.0.0.1",
        "endpoint": "/guarded", "parameter": "q", "request_ids": ["r3"], "reason": "no change"
    });
    let calls = vec![
        ("check_condition", condition(&format!("{url}/guarded"))),
        ("record_dead_end", dead_end),
        (
            "http_request",
            json!({ "method": "GET", "url": format!("{url}/guarded?q='") }),
        ),
    ];
    let (run, sent) = work(calls, WritePolicy::Deny).await;
    let (verdict, why) = verdict_of(&run);
    assert_eq!(verdict, ProbeVerdict::Filtered);
    assert!(why.contains("Cloudflare blocked"), "{why}");
    assert_eq!(run.graph.lock().unwrap().dead_ends.live().count(), 0);
    let last = sent[3].to_string();
    assert!(last.contains("not the application's answer"));
    assert!(crate::frontier::for_planner(&run).contains("Cloudflare stopped"));
}

#[tokio::test]
async fn a_token_without_a_good_signature_is_shown_to_work() {
    let (url, shop) = target().await;
    let calls = vec![
        (
            "check_token",
            json!({ "request": {
                "method": "GET", "url": format!("{url}/me"), "as_identity": "alice"
            } }),
        ),
        finding("jwt", "r7"),
    ];
    let (run, sent) = work(calls, WritePolicy::Deny).await;
    let (_, why) = verdict_of(&run);
    assert!(why.contains("a wrong signature"), "{why}");
    let kept = serde_json::to_string(&run.ledger.all()).unwrap();
    let told = sent.last().unwrap().to_string();
    for text in [kept, told] {
        assert!(!text.contains(HEAD), "no part of the token is kept");
    }
    confirmed_then_fixed(&run, &shop).await;

    // A page everyone sees shows nothing about the token.
    let public = json!({ "request": {
        "method": "GET", "url": format!("{url}/track?q=x"), "as_identity": "alice"
    } });
    let (run, _) = work(vec![("check_token", public)], WritePolicy::Deny).await;
    assert_eq!(verdict_of(&run).0, ProbeVerdict::Inconclusive);
}

fn redeem(url: &str) -> Value {
    json!({
        "request": { "method": "POST", "url": format!("{url}/redeem"), "body": "{{nonce}}" },
        "setup": [{ "method": "POST", "url": format!("{url}/coupons"), "body": "{{nonce}}" }],
        "copies": 5, "success_text": "coupon redeemed"
    })
}

#[tokio::test]
async fn a_race_is_confirmed_against_the_same_requests_in_turn() {
    let (url, shop) = target().await;
    let (run, _) = work(vec![("check_race", redeem(&url))], WritePolicy::Allow).await;
    let (verdict, why) = verdict_of(&run);
    assert_eq!(verdict, ProbeVerdict::Confirmed, "{why}");
    let id = probe_of(&run).id;

    let calls = vec![("check_race", redeem(&url)), finding("race", &id)];
    let (run, _) = work(calls, WritePolicy::Allow).await;
    confirmed_then_fixed(&run, &shop).await;

    let before = shop.coupons.lock().unwrap().len();
    let (run, sent) = work(vec![("check_race", redeem(&url))], WritePolicy::Deny).await;
    assert!(run.ledger.is_empty());
    assert_eq!(shop.coupons.lock().unwrap().len(), before);
    assert!(sent[1].to_string().contains("are disabled"));
}

#[tokio::test]
async fn different_requests_can_race_each_other() {
    let (url, _) = target().await;
    let calls = vec![(
        "race_requests",
        json!({
            "method": "POST", "url": format!("{url}/coupons"), "body": "A", "copies": 2,
            "also": [{ "method": "GET", "url": format!("{url}/track?q=x") }]
        }),
    )];
    let (run, sent) = work(calls, WritePolicy::Allow).await;
    let methods: Vec<String> = run.ledger.all().into_iter().map(|e| e.method).collect();
    assert_eq!(methods, ["POST", "POST", "GET"]);
    assert!(sent[1].to_string().contains("2 distinct outcome(s)"));
}

#[tokio::test]
async fn a_graphql_schema_is_listed_in_short() {
    let (url, _) = target().await;
    let ask = || vec![("graphql_schema", json!({ "url": format!("{url}/graphql") }))];
    let (_, sent) = work(ask(), WritePolicy::Allow).await;
    let told = sent[1].to_string();
    assert!(told.contains("query order(id: ID): Order"), "{told}");
    assert!(told.contains("type Order { total: Int }"));
    let (run, sent) = work(ask(), WritePolicy::Deny).await;
    assert_eq!(run.ledger.len(), 1, "only the GET");
    assert!(sent[1].to_string().contains("only reads"));
}

/// Two servers in one: the front passes on what Content-Length says, the back
/// reads chunks and waits for the end of them. Fixed, it refuses both lengths.
async fn two_servers(fixed: Arc<AtomicBool>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let fixed = fixed.load(Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    return;
                };
                let head = head.to_ascii_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let passed = &body[..len.min(body.len())];
                let plain = head.contains("transfer-encoding: chunked");
                let done = passed.contains("0\r\n\r\n") || passed.contains('X') || !plain;
                if !fixed && !done {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    url
}

#[tokio::test]
async fn servers_that_disagree_on_a_length_are_found() {
    let fixed = Arc::new(AtomicBool::new(false));
    let url = two_servers(fixed.clone()).await;
    let calls = vec![
        ("check_smuggling", json!({ "url": url })),
        finding("request smuggling", "r7"),
    ];
    let (run, _) = work(calls, WritePolicy::Allow).await;
    let (_, why) = verdict_of(&run);
    assert!(why.contains("front goes by Content-Length"), "{why}");
    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, Verification::Verified, "{:?}", f.proof);
    fixed.store(true, Ordering::SeqCst);
    let again = retested(&run).await;
    assert_eq!(
        again.verdict,
        david_core::proof::Verdict::Fixed,
        "{}",
        again.reason
    );
}

/// Four different values, one answer: the worker is told to move on.
#[tokio::test]
async fn one_answer_to_every_value_is_pointed_out() {
    let (url, _) = target().await;
    let calls = (1..=4)
        .map(|n| {
            let url = format!("{url}/search?q=value{n}");
            ("http_request", json!({ "method": "GET", "url": url }))
        })
        .collect();
    let (_, sent) = work(calls, WritePolicy::Deny).await;
    let note = "different requests to this endpoint got the same answer";
    assert!(!sent[3].to_string().contains(note));
    assert!(sent[4].to_string().contains(note));
}

/// A planner that stops with much untested is told what is open, once.
#[tokio::test]
async fn a_conclusion_is_held_back_while_much_is_open() {
    let (url, _) = serve(|path| {
        let links: String = (0..8)
            .map(|n| format!("<a href=\"/api/things{n}?id=1\">x</a>"))
            .collect();
        match path {
            "/" => (200, "text/html", links),
            _ => (404, "text/html", "no".into()),
        }
    })
    .await;
    let mock = MockHttpClient::new();
    let mut planner = plan();
    planner.push(reply(tool_use(
        "p4",
        "prove_goal",
        json!({ "summary": "done", "left_open": "the pages listed are static documentation" }),
    )));
    script(
        &mock,
        planner,
        vec![
            reply(tool_use(
                "w1",
                "http_request",
                json!({ "method": "GET", "url": url }),
            )),
            reply(tool_use(
                "w2",
                "finish_intent",
                json!({ "summary": "s", "status": "done" }),
            )),
        ],
    );
    let run = make_run(Setup::new(mock.client()));
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(mock.remaining(), 0);
    let last = requests_of(&mock, "You are the planner")
        .pop()
        .unwrap()
        .to_string();
    assert!(last.contains("8 known endpoints were never requested"));
    assert!(last.contains("nobody tested 127.0.0.1 for"));
    assert_eq!(
        run.graph.lock().unwrap().goal_proved.as_deref(),
        Some("done")
    );
}
