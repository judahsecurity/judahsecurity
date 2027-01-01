//! The checks decided by code, against a target that is vulnerable in one
//! place and sound in the place next to it.

use std::sync::Arc;
use std::time::Duration;

use anthropic::transport::mock::MockHttpClient;
use axum::extract::{Json, Query};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};
use url::Url;

use super::{Setup, make_run};
use crate::probe::{Base, fire};
use crate::run::{Run, WritePolicy};
use crate::tools::*;

pub(super) type Params = Query<std::collections::BTreeMap<String, String>>;

const SIGNATURE: &str = "c2lnbmF0dXJlLW9mLXRoZS1yZWFsLXRva2Vu";

fn token() -> String {
    format!(
        "{}.{}.{SIGNATURE}",
        B64.encode(r#"{"alg":"RS256"}"#),
        B64.encode(r#"{"sub":"alice"}"#)
    )
}

pub(super) fn page(text: &str) -> Response {
    // Every page has a number of its own, as real ones do.
    Html(format!(
        "<h1>Shop</h1><p>{text}</p><i>{}</i>",
        rand::random_range(1_000_000_000u64..9_999_999_999)
    ))
    .into_response()
}

/// `1`, `1-0` and `1` in balanced quotes are item 1, as a database reads them.
fn reads_as_one(v: &str) -> bool {
    matches!(v, "1" | "1-0")
}

async fn sql_error(q: Params) -> Response {
    let id = q["id"].as_str();
    if id.matches('\'').count() % 2 == 1 {
        let e = "You have an error in your SQL syntax; check near ''' at line 1";
        (StatusCode::INTERNAL_SERVER_ERROR, e).into_response()
    } else {
        page("A red chair, in stock")
    }
}

async fn sql_blind(q: Params) -> Response {
    if reads_as_one(&q["id"]) {
        page("A red chair, in stock")
    } else {
        page("Nothing was found here")
    }
}

/// Evaluates a condition the way a database would, and shows no error.
async fn sql_condition(q: Params) -> Response {
    let id = q["id"].as_str();
    let holds = match id.split_once(" AND ").and_then(|(_, c)| c.split_once('=')) {
        Some((a, b)) => a == b,
        None => reads_as_one(id),
    };
    if holds {
        page("A red chair, in stock")
    } else {
        page("Nothing was found here")
    }
}

/// Repeats its input and checks it: no injection.
async fn safe(q: Params) -> Response {
    let id = q["id"].replace('\'', "&#39;").replace('"', "&quot;");
    if q["id"] == "1" {
        page(&format!("Item {id}: a red chair"))
    } else {
        page(&format!("There is no item {id}"))
    }
}

async fn slow(q: Params) -> Response {
    let secs = q["id"]
        .split_once("SLEEP(")
        .and_then(|(_, r)| r.split(')').next()?.parse().ok())
        .unwrap_or(0);
    tokio::time::sleep(Duration::from_secs(secs)).await;
    page("done")
}

async fn hidden(q: Params) -> Response {
    if q.contains_key("debug") {
        page("Query plan: full scan over products")
    } else {
        page("Products")
    }
}

/// Accepts a token without a signature, but not one with a wrong signature.
async fn takes_none(h: HeaderMap) -> Response {
    check(&h, |t| t == token() || t.ends_with('.'))
}

async fn sound(h: HeaderMap) -> Response {
    check(&h, |t| t == token())
}

fn check(h: &HeaderMap, good: impl Fn(&str) -> bool) -> Response {
    let auth = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "));
    match auth {
        Some(t) if good(t) => Json(json!({"email": "alice@shop.example"})).into_response(),
        _ => (StatusCode::UNAUTHORIZED, "log in").into_response(),
    }
}

async fn graphql(Json(q): Json<Value>) -> Response {
    let text = q["query"].as_str().unwrap_or_default();
    Json(if q.is_array() {
        json!({"errors": [{"message": "no batches"}]})
    } else if text == "{__typename}" {
        json!({"data": {"__typename": "Query"}})
    } else if text.contains("queryType") {
        json!({"data": {"__schema": {"queryType": {"name": "Query"}, "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [{"name": "invoice",
                "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}],
                "type": {"kind": "OBJECT", "name": "Invoice"}}]}]}}})
    } else if text.contains("usr") {
        json!({"errors": [{"message": "Cannot query field. Did you mean \"user\"?"}]})
    } else {
        json!({"errors": [{"message": "refused"}]})
    })
    .into_response()
}

pub(super) async fn target() -> String {
    let app = axum::Router::new()
        .route("/error", get(sql_error))
        .route("/blind", get(sql_blind))
        .route("/cond", get(sql_condition))
        .route("/safe", get(safe))
        .route("/slow", get(slow))
        .route("/hidden", get(hidden))
        .route("/none", get(takes_none))
        .route("/sound", get(sound))
        .route(
            "/public",
            get(|| async { "hello, your email and id: debug role" }),
        )
        .route("/graphql", post(graphql));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

pub(super) fn run(writes: WritePolicy) -> Arc<Run> {
    let mut s = Setup::new(MockHttpClient::new().client());
    s.writes = writes;
    make_run(s)
}

/// Records a GET, as `http_request` would, and returns its id.
pub(super) async fn sent(run: &Run, url: &str, auth: bool) -> String {
    let b = Base {
        method: "GET".into(),
        url: Url::parse(url).unwrap(),
        headers: if auth {
            vec![("Authorization".into(), format!("Bearer {}", token()))]
        } else {
            vec![]
        },
        body: None,
        identity: None,
    };
    fire(run, 0, &b).await.unwrap().id
}

#[tokio::test]
async fn sql_injection_is_told_from_input_checks() {
    let (url, run) = (target().await, run(WritePolicy::Deny));
    for (path, want) in [
        ("error", "verdict: confirmed, twice."),
        ("blind", "verdict: likely, twice."),
        ("cond", "verdict: confirmed, recorded as"),
        ("safe", "verdict: not_detected."),
        ("public", "verdict: not_detected. Quotes change nothing"),
    ] {
        let request_id = sent(&run, &format!("{url}/{path}?id=1"), false).await;
        let before = run.ledger.len();
        let i = VerifySqliInput {
            request_id,
            param: "id".into(),
            place: None,
        };
        let got = crate::probe::sqli(&run, 0, i).await.unwrap();
        assert!(got.contains(want), "{path}: {got}");
        assert!(run.ledger.len() - before <= 40, "{path}");
    }
}

/// What the tool says to cite passes David's own proof check.
#[tokio::test]
async fn the_evidence_it_names_holds() {
    let (url, run) = (target().await, run(WritePolicy::Deny));
    let request_id = sent(&run, &format!("{url}/error?id=1"), false).await;
    let i = VerifySqliInput {
        request_id,
        param: "id".into(),
        place: None,
    };
    let got = crate::probe::sqli(&run, 0, i).await.unwrap();
    let id_after = |mark: &str| {
        let rest = &got[got.find(mark).unwrap() + mark.len()..];
        rest.split([' ', ',']).next().unwrap().to_string()
    };
    let (proof, control) = (id_after("cite "), id_after("and give "));
    let quote = "You have an error in your SQL syntax";
    assert!(run.ledger.get(&proof).unwrap().contains(quote));
    let control = run.ledger.get(&control).unwrap();
    assert!(!control.contains(quote) && control.status == Some(200));
}

#[tokio::test]
async fn a_delay_is_told_from_a_slow_page() {
    let (url, run) = (target().await, run(WritePolicy::Deny));
    let ask = async |path: &str| {
        let i = VerifyTimingInput {
            request_id: sent(&run, &format!("{url}/{path}?id=1"), false).await,
            param: "id".into(),
            place: None,
            payload: "1 AND SLEEP({delay})".into(),
            delay_seconds: Some(1),
        };
        crate::measure::timing(&run, 0, i).await.unwrap()
    };
    let (slow, safe) = tokio::join!(ask("slow"), ask("safe"));
    assert!(slow.contains("verdict: confirmed, recorded"), "{slow}");
    assert!(safe.contains("verdict: not_delayed."), "{safe}");
}

#[tokio::test]
async fn values_are_grouped_by_their_answer() {
    let (url, run) = (target().await, run(WritePolicy::Deny));
    let i = BatchProbeInput {
        request_id: sent(&run, &format!("{url}/error?id=1"), false).await,
        param: "id".into(),
        place: None,
        values: ["2", "3", "2'", "3'"].map(String::from).to_vec(),
    };
    let got = crate::probe::batch(&run, 0, i).await.unwrap();
    assert!(
        got.contains(r#""2'" r6, "3'" r7 -> status 500; DATABASE ERROR: You have"#),
        "{got}"
    );
    assert!(
        got.contains(r#"like the normal answer: "2" r4, "3" r5"#),
        "{got}"
    );
}

#[tokio::test]
async fn a_hidden_parameter_is_found() {
    let (url, run) = (target().await, run(WritePolicy::Deny));
    for (path, hit) in [("hidden", true), ("public", false)] {
        let i = MineParametersInput {
            request_id: sent(&run, &format!("{url}/{path}"), false).await,
            place: None,
            names: vec![],
        };
        let got = crate::probe::mine(&run, 0, i).await.unwrap();
        assert_eq!(got.contains("debug: r"), hit, "{got}");
        assert_eq!(got.contains("No name made a difference"), !hit, "{got}");
        assert!(!got.contains("Not tested"), "{got}");
    }
}

#[tokio::test]
async fn forged_tokens() {
    let (url, run) = (target().await, run(WritePolicy::Deny));
    for (path, want) in [
        (
            "none",
            "verdict: confirmed. The server accepts a token with no signature",
        ),
        ("sound", "verdict: not_detected."),
        ("public", "verdict: not_decisive."),
    ] {
        let i = VerifyJwtInput {
            request_id: sent(&run, &format!("{url}/{path}"), true).await,
        };
        let got = crate::jwt::verify(&run, 0, i).await.unwrap();
        assert!(got.contains(want), "{path}: {got}");
        assert!(got.contains("never expires"), "{got}");
        assert!(!got.contains(SIGNATURE));
        if path == "none" {
            // The proof check takes what the verdict says to cite.
            let after = |m: &str| {
                let rest = &got[got.find(m).unwrap() + m.len()..];
                rest.split([' ', ',', '.']).next().unwrap().to_string()
            };
            assert!(
                run.ledger
                    .shows_auth_bypass(&[after("cite ")], Some(&after("and give ")))
            );
        }
    }
}

#[tokio::test]
async fn graphql_endpoint() {
    let (url, run_w) = (target().await, run(WritePolicy::Allow));
    let input = |path: &str| VerifyGraphqlInput {
        url: format!("{url}/{path}"),
        as_identity: None,
    };
    let got = crate::graphql::verify(&run_w, 0, input("graphql"))
        .await
        .unwrap();
    for want in [
        "introspection: open",
        "query invoice(id: ID): Invoice",
        "suggestions: errors name fields",
        "aliases: limited",
        "batches: not supported",
        "nesting: limited",
    ] {
        assert!(got.contains(want), "{want}\n{got}");
    }
    // With writes denied nothing but GET goes out.
    let run_r = run(WritePolicy::Deny);
    let got = crate::graphql::verify(&run_r, 0, input("graphql"))
        .await
        .unwrap();
    assert!(got.contains("no GraphQL answer"), "{got}");
    assert!(run_r.ledger.all().iter().all(|e| e.method == "GET"));
}

/// A probe of a request that changes data follows the write policy.
#[tokio::test]
async fn probes_follow_the_write_policy() {
    let (url, allowed) = (target().await, run(WritePolicy::Allow));
    let b = Base {
        method: "POST".into(),
        url: Url::parse(&format!("{url}/graphql?id=1")).unwrap(),
        headers: vec![],
        body: None,
        identity: None,
    };
    let ex = fire(&allowed, 0, &b).await.unwrap();
    let denied = run(WritePolicy::Deny);
    let request_id = denied.ledger.record(ex);
    let i = BatchProbeInput {
        request_id,
        param: "id".into(),
        place: None,
        values: vec!["2".into()],
    };
    let got = crate::probe::batch(&denied, 0, i).await;
    assert!(got.unwrap_err().contains("disabled for this run"));
    assert_eq!(denied.ledger.len(), 1);
}

/// Answers each request it reads with the Transfer-Encoding view of where it
/// ends, as a server behind a proxy that goes by Content-Length would.
async fn desynced() -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut c, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = c.read(&mut buf).await {
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            for path in text.split("HTTP/1.1").filter_map(|p| p.rsplit_once('/')) {
                let body = format!("you asked for /{}", path.1.trim());
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                c.write_all(answer.as_bytes()).await.unwrap();
            }
        }
    });
    url
}

#[tokio::test]
async fn raw_requests_go_out_as_written() {
    let url = desynced().await;
    let hidden = "POST /one HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 48\r\n\
                  Transfer-Encoding : chunked\r\n\r\n0\r\n\r\nGET /hidden HTTP/1.1\r\nX: y";
    let input = |host: &str| RawRequestInput {
        url: url.clone(),
        requests: vec![
            hidden.into(),
            format!("GET /two HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        ],
        separate_connections: false,
        as_identity: None,
    };
    // Even a GET needs leave, and a host out of scope is never sent.
    let denied = run(WritePolicy::Deny);
    let e = crate::raw::send(&denied, 0, input("127.0.0.1")).await;
    assert!(e.unwrap_err().contains("disabled for this run"));
    let run = run(WritePolicy::Allow);
    let e = crate::raw::send(&run, 0, input("other.example")).await;
    assert!(e.unwrap_err().contains("out of scope"));
    assert_eq!(run.ledger.len(), 0);

    let got = crate::raw::send(&run, 0, input("127.0.0.1")).await.unwrap();
    assert!(got.contains("2 answer(s)"), "{got}");
    let first = run.ledger.get("r1").unwrap();
    assert!(first.request_raw.contains("Transfer-Encoding : chunked"));
    assert!(first.contains("you asked for /hidden"));
    assert!(run.ledger.get("r2").unwrap().contains("you asked for /two"));
}

/// The planner reaches a worker that is in the middle of its intent.
async fn directed(action: &str) -> (Arc<Run>, Vec<Value>) {
    use super::{Reply, end_turn, reply, requests_of, script, tool_use};
    let started = Arc::new(tokio::sync::Notify::new());
    let told = Arc::new(tokio::sync::Notify::new());
    let mock = MockHttpClient::new();
    let order = json!({ "intent": 1, "action": action, "message": "the admin is on port 81" });
    let mut worker = vec![Reply {
        body: tool_use("w1", "search_graph", json!({ "query": "admin" })),
        signal: Some(started.clone()),
        wait_for: Some(told.clone()),
    }];
    if action == "tell" {
        worker.push(super::resume::finish_worker("w2"));
    }
    script(
        &mock,
        vec![
            reply(tool_use(
                "p1",
                "dispatch_intent",
                json!({ "from_node": 0, "title": "first", "rationale": "", "host": "127.0.0.1" }),
            )),
            Reply {
                body: tool_use("p2", "direct_worker", order),
                signal: None,
                wait_for: Some(started),
            },
            Reply {
                body: end_turn("p3", "ok"),
                signal: Some(told),
                wait_for: None,
            },
            reply(tool_use("p4", "prove_goal", json!({ "summary": "done" }))),
        ],
        worker,
    );
    let client = anthropic::Client::builder()
        .api_key("test-key")
        .http_client(mock.clone())
        .build()
        .unwrap();
    let run = make_run(Setup::new(client));
    tokio::time::timeout(Duration::from_secs(10), crate::engine::execute(run.clone()))
        .await
        .expect("the run hung")
        .unwrap();
    assert_eq!(mock.remaining(), 0);
    (run, requests_of(&mock, "You are a worker"))
}

#[tokio::test]
async fn the_planner_can_tell_a_running_worker_something() {
    let (_, asked) = directed("tell").await;
    assert!(
        asked[1]
            .to_string()
            .contains("[Message from the planner: the admin is on port 81]")
    );
}

#[tokio::test]
async fn the_planner_can_stop_a_running_worker() {
    let (run, asked) = directed("stop").await;
    assert_eq!(asked.len(), 1);
    let g = run.graph.lock().unwrap();
    assert_eq!(
        g.node(1).unwrap().status,
        Some(david_core::IntentStatus::Failed)
    );
    assert!(
        g.node_detail(&[1])
            .contains("stopped by the planner after 1 turns")
    );
}
