//! The checks decided in code, against small targets that have the weakness
//! and ones that do not; and what fixed rules tell the planner.

use axum::extract::Request as Req;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use super::proof::one_worker;
use super::resume::{dispatch, finish_worker};
use super::*;
use crate::checks::jwt::tests::hs256;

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

/// The check sends requests that a list of permitted ones cannot vet.
#[tokio::test]
async fn a_list_of_writes_does_not_permit_a_token_check() {
    let url = token_target(|_| true).await;
    let (run, n) = run_with(|s| {
        s.writes = WritePolicy::Listed;
        s.permitted = david_core::PermittedWrites::parse(&["POST /me"], "127.0.0.1").unwrap();
        let token = hs256(json!({ "sub": "alice" }), STRONG);
        s.identities = vec![account("alice", &token)];
    });
    let filled = (format!("{url}/me"), Vec::new(), Some(b"{}".to_vec()));
    let ex = crate::prove::send_filled(&run.sender(n), "POST", Some("alice"), filled, |_| {})
        .await
        .unwrap();
    let asked = input(json!({ "request_id": ex.id }));
    let why = crate::checks::jwt::check(&run, n, asked).await.unwrap_err();
    assert!(why.contains("only listed requests"), "{why}");
    assert_eq!(run.ledger.len(), 1);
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

async fn start(app: axum::Router) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

/// A target that answers every path with `reply`.
async fn paths_target(reply: fn(&str) -> (u16, String)) -> String {
    target(move |_, q, _, _| async move {
        let (status, body) = reply(q.split('?').next().unwrap());
        (StatusCode::from_u16(status).unwrap(), body).into_response()
    })
    .await
}

fn run_with(change: impl FnOnce(&mut Setup)) -> (Arc<Run>, usize) {
    let mut setup = Setup::new(MockHttpClient::new().client());
    setup.writes = WritePolicy::Allow;
    change(&mut setup);
    let run = make_run(setup);
    let intent = run
        .graph
        .lock()
        .unwrap()
        .add_intent(0, "check", "", Some("127.0.0.1".into()))
        .unwrap();
    (run, intent)
}

fn input<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).unwrap()
}

// ---------- discover_paths ----------

#[tokio::test]
async fn discovered_paths_keep_their_base() {
    let url = paths_target(|path| match path {
        "/api/internal-report" => (200, "numbers".into()),
        _ => (404, "no".into()),
    })
    .await;
    let (run, n) = run_with(|_| {});
    let out = crate::checks::paths::discover(
        &run,
        n,
        input(json!({ "base_url": format!("{url}/api"), "extra": ["internal-report"] })),
    )
    .await
    .unwrap();
    assert!(out.contains("/api/internal-report: 200"), "{out}");
    let map = run.endpoints.lock().unwrap();
    let paths: Vec<&str> = map
        .with_use(&[])
        .iter()
        .map(|(e, _)| e.path.as_str())
        .collect();
    assert_eq!(paths, ["/api/internal-report"]);
}

/// As an account, asking for /logout would end its session.
#[tokio::test]
async fn paths_that_may_act_are_not_tried() {
    let url = paths_target(|_| (404, "no".into())).await;
    let (run, n) = run_with(|_| {});
    let asked = input(json!({ "base_url": url, "extra": ["account/delete", "reports"] }));
    crate::checks::paths::discover(&run, n, asked)
        .await
        .unwrap();
    let sent = run.ledger.map(|e| e.url.clone());
    assert!(sent.iter().any(|u| u.ends_with("/reports")));
    assert!(
        !sent
            .iter()
            .any(|u| u.contains("logout") || u.contains("delete")),
        "{sent:?}"
    );
}

/// A site that answers 200 to everything has no hits.
#[tokio::test]
async fn a_catch_all_page_is_no_hit() {
    let url = paths_target(|_| (200, "<h1>Welcome to the shop front page</h1>".into())).await;
    let (run, n) = run_with(|_| {});
    let out = crate::checks::paths::discover(&run, n, input(json!({ "base_url": url })))
        .await
        .unwrap();
    assert!(
        run.endpoints.lock().unwrap().with_use(&[]).is_empty(),
        "{out}"
    );
}

// ---------- scan_known_issues ----------

/// Scans with a stand-in relay that answers `reply`; gives the result, the
/// job it got, and the run.
async fn scan(reply: Value, asked: Value) -> (String, Value, Arc<Run>) {
    let job: Arc<Mutex<Value>> = Default::default();
    let seen = job.clone();
    let app = axum::Router::new()
        .route(
            "/healthz",
            axum::routing::get(|| async { axum::Json(json!({ "features": ["scope_rules"] })) }),
        )
        .route(
            "/run",
            axum::routing::post(move |axum::Json(b): axum::Json<Value>| {
                *seen.lock().unwrap() = b;
                async move { axum::Json(reply) }
            }),
        );
    let url = start(app).await;
    let (run, n) = run_with(|s| {
        s.sandbox = Some(crate::sandbox::SandboxClient::new(url, RELAY_TOKEN).unwrap());
    });
    let out = crate::checks::known::scan(&run, n, input(asked))
        .await
        .unwrap();
    let job = job.lock().unwrap().clone();
    (out, job, run)
}

fn scanned(sent: u64) -> Value {
    json!({
        "ok": true, "exit_code": 0, "requests_sent": sent,
        "stdout": json!({
            "template-id": "git-config", "matched-at": "http://127.0.0.1/.git/config",
            "info": { "name": "Git Configuration", "severity": "medium" }
        }).to_string(),
        "exchanges": [{
            "request": { "method": "GET", "url": "http://127.0.0.1/.git/config", "headers": {} },
            "response": { "status": 200, "headers": {}, "body": "[core]" }
        }],
    })
}

#[tokio::test]
async fn a_scan_keeps_the_pace_of_the_run_and_reports_matches_as_leads() {
    let (out, job, run) = scan(scanned(40), json!({ "url": "http://127.0.0.1/" })).await;
    assert!(out.contains("ran to the end"), "{out}");
    assert!(
        out.contains("[medium] Git Configuration (git-config)"),
        "{out}"
    );
    assert!(out.contains("a lead, not a finding"), "{out}");
    assert_eq!(run.ledger.get("r1").unwrap().status, Some(200));

    let l = crate::governor::tests_limits();
    assert_eq!(job["egress_pacing"]["rate_per_second"], json!(l.rate));
    assert_eq!(
        job["egress_pacing"]["max_concurrent"],
        json!(l.max_in_flight)
    );
    let command = job["command"].as_str().unwrap();
    assert!(
        command.contains(&format!("-rl {} ", l.rate as u32)),
        "{command}"
    );
    assert!(command.contains("-tags config "), "{command}");
    assert_eq!(job["method_policy"]["allow_writes"], json!(false));
}

#[tokio::test]
async fn the_written_out_tag_finds_the_templates_too() {
    let asked = json!({ "url": "http://127.0.0.1/", "tags": ["misconfiguration"] });
    let (_, job, _) = scan(scanned(1), asked).await;
    let command = job["command"].as_str().unwrap();
    assert!(
        command.contains("-tags misconfig,misconfiguration "),
        "{command}"
    );
}

/// However a scan is cut short, its result says so and never reads as clean.
#[tokio::test]
async fn a_scan_that_was_cut_short_says_so() {
    let quiet = |change: Value| {
        let mut r = json!({ "ok": true, "exit_code": 0, "stdout": "", "requests_sent": 9 });
        r.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        r
    };
    for (reply, why) in [
        (
            quiet(json!({ "requests_sent": 5000 })),
            "limit of 5000 requests",
        ),
        (
            quiet(
                json!({ "egress": [{ "allowed": false, "reason": "run request ceiling reached" }] }),
            ),
            "limit of",
        ),
        (
            quiet(
                json!({ "egress": [{ "allowed": false, "reason": "egress pacing wait exceeded" }] }),
            ),
            "back off",
        ),
        (quiet(json!({ "timed_out": true })), "time ran out"),
        (
            quiet(json!({ "exit_code": 1, "stderr": "[FTL] no templates provided" })),
            "no templates provided",
        ),
    ] {
        let (out, _, _) = scan(reply, json!({ "url": "http://127.0.0.1/" })).await;
        assert!(out.contains("NOT COMPLETE"), "{out}");
        assert!(out.contains(why), "{out}");
        assert!(!out.contains("No template matched"), "{out}");
    }
}

/// nuclei itself, with the default tags and the default pace: run with
/// `--ignored`, `DAVID_SANDBOX_URL` and `DAVID_SANDBOX_TOKEN` set.
#[tokio::test]
#[ignore = "needs the probe sandbox"]
async fn nuclei_finds_an_exposed_git_config() {
    let url = paths_target(|path| match path {
        "/.git/config" => (200, "[core]\n\trepositoryformatversion = 0\n".into()),
        _ => (404, "not found".into()),
    })
    .await;
    let (mut run, n) = run_with(|s| {
        s.sandbox = crate::sandbox::SandboxClient::from_env().unwrap();
    });
    let r = Arc::get_mut(&mut run).unwrap();
    let balanced = crate::governor::NoiseProfile::Balanced.limits();
    r.net = Net::new(r.scope.clone(), true, balanced).unwrap();
    let started = std::time::Instant::now();
    let out = crate::checks::known::scan(&run, n, input(json!({ "url": url })))
        .await
        .unwrap();
    let sent = run.ledger.map(|_| ()).len() as f64;
    let rate = sent / started.elapsed().as_secs_f64();
    println!("{out}\n{sent} requests, {rate:.1}/s");
    assert!(out.contains("ran to the end"), "{out}");
    assert!(out.contains("(git-config)"), "{out}");
    assert!(rate < balanced.rate + 1.0, "{rate}");
}
