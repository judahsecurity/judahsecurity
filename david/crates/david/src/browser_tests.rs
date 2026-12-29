//! `open_in_browser` against a stand-in for the sandbox relay, and, on
//! request, against the real one.

use super::*;
use axum::routing::{get, post};
use axum::{Json, Router};

type Jobs = Arc<Mutex<Vec<Value>>>;

/// A relay whose browser runs a payload in the URL's fragment: an alert of an
/// expression shows its result, an alert of a quoted text shows the text.
/// Records each job.
async fn relay() -> (String, Jobs) {
    let jobs: Jobs = Default::default();
    let seen = jobs.clone();
    let run = move |Json(body): Json<Value>| {
        let seen = seen.clone();
        async move {
            let steps = body["browser_steps"].as_array().unwrap().clone();
            let url = steps[0]["url"].as_str().unwrap().to_string();
            let (calc, result) = crate::browser::calculation("test");
            let message = if url.contains(&format!("alert({calc})")) || steps.len() > 1 {
                Some(result)
            } else {
                url.contains("alert('").then_some(calc)
            };
            let dialogs: Vec<Value> = message
                .map(|m| json!({ "kind": "alert", "message": m, "url": url, "step": 1 }))
                .into_iter()
                .collect();
            let session = &body["browser_session"];
            let headers: serde_json::Map<String, Value> = session["headers"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|h| (h[0].as_str().unwrap().to_string(), h[1].clone()))
                .collect();
            let done: Vec<Value> = steps
                .iter()
                .map(|s| json!({ "step": s["action"], "ok": true, "result": "" }))
                .collect();
            let page = json!({
                "status": 200, "url": url, "title": "Shop", "steps": done, "not_run": 0,
                "text": format!("Results. Hello {}", session["local_storage"]),
                "dialogs": dialogs, "elements": "- #q  type=search", "console": [],
            });
            seen.lock().unwrap().push(body);
            Json(json!({
                "ok": true, "exit_code": 0, "stdout": page.to_string(), "requests_sent": 2,
                "exchanges": [
                    { "request": { "method": "GET", "url": "http://127.0.0.1/api/items", "headers": headers },
                      "response": { "status": 200, "headers": { "Content-Type": "application/json" }, "body": "[]" } },
                    { "request": { "method": "GET", "url": "http://127.0.0.1/main.js", "headers": {} },
                      "response": { "status": 200, "headers": { "Content-Type": "text/javascript" }, "body": "x" } },
                ],
                "egress": [{ "method": "POST", "host": "127.0.0.1", "allowed": false, "reason": "writes are denied" }],
            }))
        }
    };
    let app = Router::new()
        .route(
            "/healthz",
            get(|| async {
                Json(json!({ "features": ["scope_rules", "browser_steps", "browser_session"] }))
            }),
        )
        .route("/run", post(run));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, jobs)
}

fn visit(id: &str, input: Value) -> Reply {
    reply(tool_use(id, "open_in_browser", input))
}

/// Runs one worker with these replies on a run with the stand-in relay.
async fn work(
    replies: Vec<Reply>,
    change: impl FnOnce(&mut Setup),
) -> (Arc<Run>, Vec<Value>, Vec<Value>) {
    let (url, jobs) = relay().await;
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            reply(tool_use(
                "p1",
                "dispatch_intent",
                json!({ "from_node": 0, "title": "DOM XSS", "rationale": "", "host": "127.0.0.1" }),
            )),
            reply(end_turn("p2", "ok")),
            reply(tool_use(
                "p3",
                "prove_goal",
                json!({ "summary": "done", "leave_open": "only this page is tested" }),
            )),
        ],
        replies,
    );
    let mut setup = Setup::new(mock.client());
    setup.sandbox = Some(crate::sandbox::SandboxClient::new(url, RELAY_TOKEN).unwrap());
    change(&mut setup);
    let run = make_run(setup);
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(mock.remaining(), 0);
    let asked = requests_of(&mock, "You are a worker");
    let jobs = jobs.lock().unwrap().clone();
    (run, asked, jobs)
}

fn page(payload: &str) -> String {
    format!("http://127.0.0.1/#/search?q={payload}")
}

fn finding(id: &str, proof: &str, control: &str) -> Reply {
    reply(tool_use(
        id,
        "record_finding",
        json!({
            "title": "DOM XSS in search", "severity": "high", "vuln_type": "dom-xss",
            "host": "127.0.0.1", "description": "d", "reproduction": "r",
            "request_ids": [proof], "quotes": ["script ran: yes"], "control_request_id": control
        }),
    ))
}

#[tokio::test]
async fn dom_xss_is_confirmed_by_script_that_ran() {
    let calc = crate::browser::calculation("test").0;
    let (run, asked, jobs) = work(
        vec![
            visit(
                "w1",
                json!({ "url": page(&format!("<img src=x onerror=alert({calc})>")) }),
            ),
            visit("w2", json!({ "url": page("apple") })),
            finding("w3", "r2", "r4"),
            finish_worker("w4"),
        ],
        |_| {},
    )
    .await;
    assert!(asked[0]["system"].to_string().contains(&calc));
    let first = asked[1].to_string();
    for part in [
        "visit r2",
        "script ran: yes",
        "POST 127.0.0.1: writes are denied",
    ] {
        assert!(first.contains(part), "{part}: {first}");
    }
    assert!(!first.contains("main.js"));

    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, Verification::Verified, "{:?}", f.proof);
    // The proof and the control, each opened twice, read-only and paced.
    assert_eq!(jobs.len(), 4);
    for body in &jobs {
        assert!(body["script"].is_null() && body["browser_session"].is_null());
        assert_eq!(body["command"], Value::Null);
        assert_eq!(body["method_policy"]["allow_writes"], false);
        assert_eq!(body["scope_rules"]["exact"], json!(["127.0.0.1"]));
        assert!(body["egress_pacing"]["rate_per_second"].as_f64() > Some(0.0));
    }
    assert_eq!(
        jobs[0]["browser_steps"], jobs[2]["browser_steps"],
        "the same visit again"
    );
    assert!(
        crate::mapper::requested(&run).is_empty(),
        "loading a page tests no endpoint"
    );

    // Judah gets the evidence, marked as nothing it can send itself.
    let sent = david_judah::to_unified(&f, "127.0.0.1", &|id| run.ledger.get(id), "t");
    let evidence = sent["raw_data"]["evidence"].as_array().unwrap();
    assert_eq!(evidence.len(), 2);
    for e in evidence {
        assert_eq!(e["request"]["method"], "GET");
        let body = e["request"]["body"].as_str().unwrap();
        assert!(body.starts_with("[redacted: "), "{body}");
    }
}

#[tokio::test]
async fn a_repeated_payload_is_not_script_that_ran() {
    let calc = crate::browser::calculation("test").0;
    let (run, asked, _) = work(
        vec![
            visit("w1", json!({ "url": page(&format!("alert('{calc}')")) })),
            visit("w2", json!({ "url": page("apple") })),
            finding("w3", "r2", "r4"),
            finish_worker("w4"),
        ],
        |_| {},
    )
    .await;
    let first = asked[1].to_string();
    assert!(first.contains("script ran: no"), "{first}");
    assert!(first.contains("as text and not its result"), "{first}");
    let f = run.findings.lock().unwrap()[0].clone();
    assert!(matches!(f.verification, Verification::Unverified(_)));
}

#[tokio::test]
async fn a_visit_with_an_eval_step_shows_no_xss() {
    let (run, asked, _) = work(
        vec![
            visit(
                "w1",
                json!({ "url": page("x"), "steps": [{ "action": "eval", "expression": "alert(1)" }] }),
            ),
            visit("w2", json!({ "url": page("apple") })),
            finding("w3", "r2", "r4"),
            finish_worker("w4"),
        ],
        |_| {},
    )
    .await;
    let first = asked[1].to_string();
    assert!(first.contains("script ran: no"), "{first}");
    assert!(first.contains("Repeat the visit without eval"), "{first}");
    let f = run.findings.lock().unwrap()[0].clone();
    assert!(matches!(f.verification, Verification::Unverified(_)));
}

#[tokio::test]
async fn a_plain_request_is_no_control_for_a_visit() {
    let calc = crate::browser::calculation("test").0;
    let (target, _) = serve(|_| (200, "text/html", "<p>shop</p>".into())).await;
    let (run, ..) = work(
        vec![
            visit("w1", json!({ "url": page(&format!("alert({calc})")) })),
            send("w2", "GET", format!("{target}/")),
            finding("w3", "r2", "r3"),
            finish_worker("w4"),
        ],
        |_| {},
    )
    .await;
    match &run.findings.lock().unwrap()[0].verification {
        Verification::Unverified(why) => assert!(why.contains("opened in a browser"), "{why}"),
        v => panic!("{v:?}"),
    }
}

#[tokio::test]
async fn an_account_opens_pages_without_its_secrets_being_kept() {
    let (run, asked, jobs) = work(
        vec![
            visit(
                "w1",
                json!({ "url": page("a"), "as_identity": "alice",
                        "local_storage": [{ "name": "token", "value": "{token}" }] }),
            ),
            finish_worker("w2"),
        ],
        |s| {
            s.identities = serde_json::from_value(json!([{
                "name": "alice",
                "headers": { "Authorization": format!("Bearer {ALICE_TOKEN}") },
                "cookies": { "sid": "alice-cookie-0001" }
            }]))
            .unwrap();
        },
    )
    .await;
    let session = &jobs[0]["browser_session"];
    assert_eq!(session["headers"][0][1], format!("Bearer {ALICE_TOKEN}"));
    assert_eq!(session["cookies"], json!({ "sid": "alice-cookie-0001" }));
    assert_eq!(session["local_storage"], json!({ "token": ALICE_TOKEN }));
    let kept = serde_json::to_string(&run.ledger.all()).unwrap();
    for secret in [ALICE_TOKEN, "alice-cookie-0001"] {
        assert!(!kept.contains(secret), "{kept}");
        assert!(!asked[1].to_string().contains(secret));
    }
    let ex = run.ledger.get("r1").unwrap();
    assert_eq!(ex.identity.as_deref(), Some("alice"));
    assert!(ex.replay.unwrap().headers.is_empty());
}

#[tokio::test]
async fn scope_and_write_policy_hold_before_a_browser_starts() {
    let (_, asked, jobs) = work(
        vec![
            visit("w1", json!({ "url": "http://evil.example/" })),
            visit(
                "w2",
                json!({ "url": page("a"), "steps": [{ "action": "open", "url": "http://evil.example/" }] }),
            ),
            visit("w3", json!({ "url": page("a"), "changes_data": true })),
            visit("w4", json!({ "url": "file:///etc/passwd" })),
            finish_worker("w5"),
        ],
        |_| {},
    )
    .await;
    assert!(jobs.is_empty());
    let last = asked[4].to_string();
    assert_eq!(last.matches("evil.example is out of scope").count(), 2);
    assert!(last.contains("is not an http or https URL"));
}

/// The real relay, container and browser. Start both images of
/// `backend/probe_sandbox` on the host's network with
/// `PROBE_ALLOW_PRIVATE_TARGETS=true`, then run it with `--ignored` and
/// `DAVID_SANDBOX_URL` and `DAVID_SANDBOX_TOKEN` set.
#[tokio::test]
#[ignore = "needs the probe sandbox"]
async fn a_real_browser_runs_the_payload() {
    let (site, seen) = serve(|p| match p {
        "/form" => (
            200,
            "text/html",
            "<input id=q><button onclick=\"fetch('/save',{method:'POST'});\
             document.title='done '+q.value;out.textContent=localStorage.t\">Go</button>\
             <p id=out></p>"
                .into(),
        ),
        "/quote" => (
            200,
            "text/html",
            "<script>alert('No results for '+decodeURIComponent(location.hash))</script>".into(),
        ),
        _ => (
            200,
            "text/html",
            "<div id=o></div><script>o.innerHTML='for '+decodeURIComponent(location.hash)</script>"
                .into(),
        ),
    })
    .await;
    let mut setup = Setup::new(MockHttpClient::new().client());
    setup.sandbox = crate::sandbox::SandboxClient::from_env().unwrap();
    setup.identities = serde_json::from_value(json!([{
        "name": "alice", "headers": { "Authorization": format!("Bearer {ALICE_TOKEN}") },
        "cookies": { "sid": "alice-cookie-0001" }
    }]))
    .unwrap();
    let run = make_run(setup);
    let calc = crate::browser::calculation("test").0;
    let open = |path: String, more: Value, who: Option<&'static str>| {
        let mut input = json!({ "url": format!("{site}{path}") });
        input
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let run = run.clone();
        async move {
            let i: crate::tools::OpenInBrowserInput = serde_json::from_value(input).unwrap();
            let (url, writes) = (i.url.clone(), i.changes_data);
            let r = crate::browser::recipe(i, crate::browser::calculation("test")).unwrap();
            let (id, shown) = crate::browser::open(&run.sender(0), &url, who, &r, writes)
                .await
                .unwrap();
            println!("{shown}\n==========");
            (run.ledger.get(&id).unwrap(), shown)
        }
    };
    let payload = format!("#<img src=x onerror=alert({calc})>");
    let (ex, _) = open(
        format!("/{payload}"),
        json!({ "steps": [{ "action": "read", "html": true }] }),
        None,
    )
    .await;
    assert!(ex.script_ran());
    let (ex, shown) = open(format!("/quote{payload}"), json!({}), None).await;
    assert!(!ex.script_ran() && shown.contains("as text and not its result"));
    let steps = json!([{ "action": "fill", "selector": "#q", "text": "hello" },
                       { "action": "click", "selector": "button" }]);
    let more = json!({ "steps": steps, "local_storage": [{ "name": "t", "value": "{token}" }] });
    let (ex, shown) = open("/form".into(), more.clone(), Some("alice")).await;
    assert!(ex.response_body.contains("title: done hello"), "{shown}");
    assert!(ex.response_body.contains("[alice: Authorization]"));
    assert!(shown.contains("refused by the sandbox"));
    let saves = || {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|r| r.0 == "/save")
            .count()
    };
    assert_eq!(saves(), 0, "read-only");
    let mut more = more;
    more["changes_data"] = json!(true);
    open("/form".into(), more, Some("alice")).await;
    assert_eq!(saves(), 1);
    let broken = json!({ "steps": [{ "action": "click", "selector": "#missing" }] });
    let (ex, _) = open("/form".into(), broken, None).await;
    assert!(ex.error.unwrap().contains("step 2 (click #missing) failed"));
}
