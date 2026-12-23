//! Accounts that log in with a password, and visits in the sandbox's browser.
//! The relay here is a stand-in; `backend/tests/test_david_browser.py` runs
//! the browser script itself in the real sandbox.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use axum::Router;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};

use super::proof::{http, one_worker_with, unverified};
use super::*;
use crate::identities::IdentitySpec;
use crate::sandbox::SandboxClient;

const PASSWORD: &str = "p&ss \"word\" 1";
/// The secret of RFC 6238's test vectors.
const TOTP: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

#[derive(Default)]
struct Shop {
    /// Number of the session that is valid; 0 is none.
    session: AtomicUsize,
    logins: AtomicUsize,
    wants_code: std::sync::atomic::AtomicBool,
    log: Mutex<Vec<String>>,
}

const FORM: &str = r#"<form method="post" action="/login"><input type="hidden" name="csrf"
 value="c&amp;1"><input name="email"><input type="password" name="pass"></form>"#;

async fn shop(State(s): State<Arc<Shop>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    let header = |k: &str| {
        let v = parts.headers.get(k).and_then(|v| v.to_str().ok());
        v.unwrap_or_default().to_string()
    };
    let line = format!("{} {}", parts.method, parts.uri.path());
    s.log.lock().unwrap().push(line.clone());
    let n = s.session.load(SeqCst);
    let live = n > 0
        && (header("cookie").contains(&format!("sid=session-{n}-secret"))
            || header("authorization") == format!("Bearer session-{n}-secret"));
    let html = |t: String| ([("content-type", "text/html")], t).into_response();
    let to = |path: &str, cookie: String| {
        (
            axum::http::StatusCode::FOUND,
            [("location", path.to_string()), ("set-cookie", cookie)],
        )
            .into_response()
    };
    let start = || {
        let n = s.logins.fetch_add(1, SeqCst) + 1;
        s.session.store(n, SeqCst);
        n
    };
    match line.as_str() {
        "GET /login" => html(FORM.into()),
        "POST /login" => {
            let sent: std::collections::BTreeMap<String, String> =
                url::form_urlencoded::parse(body.as_bytes())
                    .into_owned()
                    .collect();
            let good =
                sent["csrf"] == "c&1" && sent["email"] == "alice" && sent["pass"] == PASSWORD;
            if !good {
                s.logins.fetch_add(1, SeqCst);
                return html(FORM.into());
            }
            if s.wants_code.load(SeqCst) {
                return html(
                    "<form method=post action=/code><input name=otp maxlength=6></form>".into(),
                );
            }
            to("/home", format!("sid=session-{}-secret; Path=/", start()))
        }
        "POST /code" => {
            assert!(body.len() == 10 && body.starts_with("otp="), "{body}");
            to("/home", format!("sid=session-{}-secret; Path=/", start()))
        }
        "POST /api/login" => {
            let sent: Value = serde_json::from_str(&body).unwrap();
            if sent != json!({ "username": "alice", "password": PASSWORD, "tenant": "t1" }) {
                return axum::http::StatusCode::UNAUTHORIZED.into_response();
            }
            axum::Json(json!({ "data": { "access_token": format!("session-{}-secret", start()) } }))
                .into_response()
        }
        "GET /denied" => axum::http::StatusCode::UNAUTHORIZED.into_response(),
        _ if live => html(format!(
            "Hello alice@example.com, your session is session-{n}-secret"
        )),
        _ if line.contains(" /api/") => axum::http::StatusCode::UNAUTHORIZED.into_response(),
        _ => to("/login", "x=1".into()),
    }
}

async fn listen(app: Router) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

async fn open_shop() -> (String, Arc<Shop>) {
    let s = Arc::new(Shop::default());
    let url = listen(Router::new().fallback(shop).with_state(s.clone())).await;
    (url, s)
}

fn with_login(login: Value) -> IdentitySpec {
    serde_json::from_value(json!({ "name": "alice", "login": login })).unwrap()
}

fn form_login(url: &str) -> Value {
    json!({ "url": format!("{url}/login"), "username": "alice", "password": PASSWORD,
            "check_url": format!("{url}/home"), "check_text": "alice@example.com" })
}

fn setup(login: Value) -> Setup {
    Setup {
        identities: vec![with_login(login)],
        ..Setup::new(no_retry_client(&MockHttpClient::new()))
    }
}

async fn start(login: Value) -> (Arc<Run>, Vec<String>) {
    let run = make_run(setup(login));
    let lines = crate::login::start(&run.reach()).await;
    (run, lines)
}

fn get(url: String) -> crate::reach::Bare {
    crate::reach::Bare {
        method: "GET".into(),
        url,
        headers: vec![],
        body: None,
    }
}

/// Forgets how recently each account was known to be logged in.
fn age(run: &Run) {
    let alice = run.identities.get("alice").unwrap();
    alice.state.lock().unwrap().alive_at = None;
}

#[tokio::test]
async fn a_form_login_is_checked_and_its_session_stays_secret() {
    let (url, shop) = open_shop().await;
    let (run, lines) = start(form_login(&url)).await;
    assert_eq!(lines, ["Logged in as alice."]);
    assert_eq!(run.ledger.len(), 0, "a login is not evidence");
    let alice = run.identities.get("alice");
    let (cx, home) = (run.reach(), get(format!("{url}/home")));
    let ex = cx.send(&home, alice, None).await.unwrap().first;
    assert_eq!(ex.status, Some(200));
    let all = serde_json::to_string(&ex).unwrap() + &run.identities.describe();
    assert!(
        !all.contains("session-1-secret") && !all.contains("p&ss"),
        "{all}"
    );

    shop.wants_code.store(true, SeqCst);
    let (_, lines) = start(form_login(&url)).await;
    assert!(lines[0].contains("totp_secret"), "{lines:?}");
    let mut login = form_login(&url);
    login["totp_secret"] = json!(TOTP);
    assert_eq!(start(login).await.1, ["Logged in as alice."]);
}

#[tokio::test]
async fn a_json_login_yields_a_bearer_token() {
    let (url, _) = open_shop().await;
    let login = json!({ "url": format!("{url}/api/login"), "mode": "json", "username": "alice",
                        "password": PASSWORD, "fields": { "tenant": "t1" },
                        "check_url": format!("{url}/api/me") });
    let (run, lines) = start(login).await;
    assert_eq!(lines, ["Logged in as alice."]);
    let session = run.identities.get("alice").unwrap().session();
    assert_eq!(
        session.headers,
        [("Authorization".into(), "Bearer session-1-secret".into())]
    );
}

#[tokio::test]
async fn a_login_that_proves_nothing_does_not_count() {
    let (url, shop) = open_shop().await;
    let mut wrong = form_login(&url);
    wrong["password"] = json!("nope");
    let (run, lines) = start(wrong).await;
    assert!(
        lines[0].contains("showed the login form again"),
        "{lines:?}"
    );
    assert_eq!(shop.logins.load(SeqCst), 1, "one attempt");
    assert!(run.identities.resolve_name(Some("alice")).is_err());
    let alice = run.identities.get("alice").unwrap();
    assert!(!crate::login::renew(&run.reach(), alice, alice.generation()).await);
    assert_eq!(
        shop.logins.load(SeqCst),
        1,
        "a failed account is left alone"
    );

    // A check page that everyone can open.
    let mut public = form_login(&url);
    public["check_url"] = json!(format!("{url}/login"));
    public["check_text"] = json!("csrf");
    let (_, lines) = start(public).await;
    assert!(lines[0].contains("same logged out"), "{lines:?}");

    // A login page outside the scope is never contacted.
    let mut outside = form_login(&url);
    outside["url"] = json!("http://sso.example.com/login");
    let (_, lines) = start(outside).await;
    assert!(lines[0].contains("scope"), "{lines:?}");
}

#[tokio::test]
async fn an_ended_session_is_replaced_and_a_refusal_is_not_mistaken_for_one() {
    let (url, shop) = open_shop().await;
    let (run, _) = start(form_login(&url)).await;
    let cx = run.reach();
    let alice = run.identities.get("alice");

    shop.session.store(99, SeqCst); // the server drops the session
    age(&run);
    let home = get(format!("{url}/home"));
    // Several workers notice at once: one login.
    let (a, b) = tokio::join!(cx.send(&home, alice, None), cx.send(&home, alice, None));
    for sent in [a.unwrap(), b.unwrap()] {
        assert!(sent.renewed);
        assert_eq!(sent.first.status, Some(302));
        assert_eq!(sent.again.unwrap().status, Some(200));
    }
    assert_eq!(shop.logins.load(SeqCst), 2);

    // The session works, so a 401 is the answer.
    age(&run);
    let sent = cx.send(&get(format!("{url}/denied")), alice, None).await;
    let sent = sent.unwrap();
    assert!(!sent.renewed && sent.again.is_none());
    assert_eq!(shop.logins.load(SeqCst), 2);

    // A request that changes data is not sent twice.
    shop.session.store(99, SeqCst);
    age(&run);
    shop.log.lock().unwrap().clear();
    let mut order = get(format!("{url}/api/order"));
    order.method = "POST".into();
    let sent = cx.send(&order, alice, None).await.unwrap();
    assert!(sent.renewed && sent.again.is_none());
    let log = shop.log.lock().unwrap();
    assert_eq!(log.iter().filter(|l| *l == "POST /api/order").count(), 1);
}

// ---------- the browser ----------

type Jobs = Arc<Mutex<Vec<Value>>>;

/// A relay whose browser reports what `answer(spec, job)` returns.
async fn relay(
    answer: impl Fn(&Value, &Value) -> Value + Clone + Send + Sync + 'static,
) -> (SandboxClient, Jobs) {
    let jobs: Jobs = Default::default();
    let jobs2 = jobs.clone();
    let app = Router::new()
        .route(
            "/healthz",
            axum::routing::get(async || {
                axum::Json(json!({ "ok": true, "features": ["scope_rules"] }))
            }),
        )
        .route(
            "/run",
            axum::routing::post(async move |axum::Json(job): axum::Json<Value>| {
                let line = job["script"].as_str().unwrap().lines().nth(1).unwrap();
                let text = line.strip_prefix("SPEC = json.loads(").unwrap();
                let text: String = serde_json::from_str(text.strip_suffix(')').unwrap()).unwrap();
                let spec: Value = serde_json::from_str(&text).unwrap();
                let out = answer(&spec, &job);
                jobs2.lock().unwrap().push(job);
                axum::Json(out)
            }),
        );
    let url = listen(app).await;
    let client = SandboxClient::new(url, "t".repeat(24)).unwrap();
    (client.with_browser(true), jobs)
}

fn result(page: Value, exchanges: Value, egress: Value) -> Value {
    json!({ "ok": true, "exit_code": 0, "stdout": format!("DAVID-RESULT {page}\n"), "stderr": "",
            "exchanges": exchanges, "egress": egress })
}

fn exchange(method: &str, url: &str, headers: Value, kind: &str, body: &str) -> Value {
    json!({ "request": { "method": method, "url": url, "headers": headers, "body": "" },
            "response": { "status": 200, "headers": { "Content-Type": kind }, "body": body } })
}

#[tokio::test]
async fn a_browser_login_opens_only_its_own_requests_and_keeps_the_token() {
    let (url, _) = open_shop().await;
    let base = url.clone();
    let (sandbox, jobs) = relay(move |spec, job| {
        assert_eq!(spec["login"]["password"], PASSWORD);
        let open = &job["method_policy"]["approved_post_paths"];
        if !open.as_array().unwrap().contains(&json!("/api/session")) {
            let no = |p: &str| {
                json!({ "host": "127.0.0.1", "allowed": false,
                        "reason": format!("POST {p} requires an exact operator-approved path") })
            };
            return result(
                json!({ "submitted": true, "form_left": true }),
                json!([]),
                json!([no("/api/session"), no("/api/orders")]),
            );
        }
        let auth = json!({ "authorization": "Bearer spa-token-123456" });
        result(
            json!({ "submitted": true, "session_changed": true, "check_status": 200,
                    "check_found": true, "session": {
                      "cookies": [{ "name": "sid", "value": "spa-cookie-123", "domain": "127.0.0.1" },
                                  { "name": "ad", "value": "tracker-1234", "domain": "ads.com" }],
                      "storage": { "o": { "local": { "jwt": "spa-token-123456" }, "session": {} } } } }),
            json!([exchange("GET", &format!("{base}/api/me"), auth, "application/json", "{}")]),
            json!([]),
        )
    })
    .await;
    let mut login = form_login(&url);
    login["totp_secret"] = json!(TOTP);
    let run = make_run(Setup {
        sandbox: Some(sandbox),
        ..setup(login)
    });
    let lines = crate::login::start(&run.reach()).await;
    assert_eq!(lines, ["Logged in as alice."]);
    let jobs = jobs.lock().unwrap();
    assert_eq!(jobs.len(), 2);
    assert_eq!(
        jobs[1]["method_policy"]["approved_post_paths"],
        json!(["/login", "/api/session"]),
        "never an order"
    );
    assert_eq!(jobs[1]["method_policy"]["allow_writes"], false);
    assert!(
        !jobs[1].to_string().contains(TOTP),
        "only codes leave David"
    );
    let s = run.identities.get("alice").unwrap().session();
    assert_eq!(s.cookies.keys().collect::<Vec<_>>(), ["sid"]);
    assert_eq!(
        s.headers,
        [("Authorization".into(), "Bearer spa-token-123456".into())]
    );
}

fn browse(id: &str, url: String) -> Reply {
    reply(tool_use(id, "browse", json!({ "url": url })))
}

fn xss(id: &str) -> Reply {
    reply(tool_use(
        id,
        "record_finding",
        json!({ "title": "XSS in q", "severity": "medium", "vuln_type": "xss", "host": "127.0.0.1",
                "description": "d", "reproduction": "r", "request_ids": ["r2"],
                "quotes": ["david-77"], "control_request_id": "r4" }),
    ))
}

/// `runs`: whether the page's script really runs. `lasts`: whether it still
/// does when David repeats the visit.
async fn hunt_xss(runs: bool, lasts: bool) -> (Arc<Run>, Vec<String>, Jobs) {
    let visits = Arc::new(AtomicUsize::new(0));
    let (sandbox, jobs) = relay(move |spec, _| {
        let nth = visits.fetch_add(1, SeqCst);
        let url = spec["url"].as_str().unwrap();
        let fires = url.contains("david-77") && runs && (nth == 0 || lasts);
        let dialogs = if fires {
            json!(["alert: david-77"])
        } else {
            json!([])
        };
        let shown = url.split_once("q=").unwrap().1;
        result(
            json!({ "status": 200, "url": url, "title": "Search", "dialogs": dialogs,
                    "text": format!("Results for {shown}"), "elements": ["input[name=\"q\"]"] }),
            json!([
                exchange("GET", url, json!({}), "text/html", "<p>"),
                exchange(
                    "GET",
                    "http://127.0.0.1/logo.png",
                    json!({}),
                    "image/png",
                    ""
                )
            ]),
            json!([{ "host": "cdn.example.net", "allowed": false, "reason": "host not in scope" }]),
        )
    })
    .await;
    let steps = vec![
        browse("w1", "http://127.0.0.1/?q=david-77".into()),
        browse("w2", "http://127.0.0.1/?q=plain".into()),
        xss("w3"),
        super::resume::finish_worker("w4"),
    ];
    let (run, seen) = one_worker_with(steps, WritePolicy::Deny, Some(sandbox)).await;
    (run, seen, jobs)
}

#[tokio::test]
async fn script_execution_is_proved_by_a_dialog_that_comes_back() {
    let (run, seen, jobs) = hunt_xss(true, true).await;
    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, david_core::Verification::Verified);
    assert_eq!(jobs.lock().unwrap().len(), 4, "proof and control, twice");
    // The page itself and the visit, and not the logo.
    for (id, method) in [("r1", "GET"), ("r2", "BROWSER"), ("r4", "BROWSER")] {
        assert_eq!(run.ledger.get(id).unwrap().method, method);
    }
    let shown = &seen[1];
    for part in [
        "alert: david-77",
        "input[name=",
        "cdn.example.net",
        "r1: GET",
        "visit r2",
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
}

#[tokio::test]
async fn text_on_a_page_is_no_proof_that_script_ran() {
    let (run, seen, jobs) = hunt_xss(false, false).await;
    assert!(run.findings.lock().unwrap().is_empty() || !unverified(&run).is_empty());
    assert!(
        seen.last()
            .unwrap()
            .contains("does not show that script ran")
    );
    assert_eq!(jobs.lock().unwrap().len(), 2);

    let (run, _, _) = hunt_xss(true, false).await;
    assert!(unverified(&run).contains("again"), "{}", unverified(&run));
}

#[tokio::test]
async fn steps_stay_in_scope_and_sessions_out_of_the_record() {
    let (sandbox, jobs) = relay(|spec, _| {
        assert_eq!(spec["headers"]["Authorization"], "Bearer tok-alice-0001");
        let sent = json!({ "Authorization": "Bearer tok-alice-0001", "X-App": "1" });
        result(
            json!({ "status": 200, "url": "http://127.0.0.1/", "title": "",
                    "text": "token tok-alice-0001" }),
            json!([exchange(
                "POST",
                "http://127.0.0.1/save",
                sent,
                "text/plain",
                "ok"
            )]),
            json!([]),
        )
    })
    .await;
    let run = make_run(Setup {
        sandbox: Some(sandbox),
        identities: vec![account("alice", "tok-alice-0001")],
        ..Setup::new(no_retry_client(&MockHttpClient::new()))
    });
    let (cx, alice) = (run.reach(), run.identities.get("alice"));
    let step = |action: &str, value: &str| crate::browser::Step {
        action: action.into(),
        selector: None,
        value: Some(value.into()),
    };
    let go = async |steps: &[crate::browser::Step]| {
        crate::browser::visit(
            &cx,
            &run.ledger,
            None,
            "http://127.0.0.1/",
            steps,
            alice,
            true,
        )
        .await
    };
    for bad in [
        step("goto", "http://evil.com/"),
        step("eval", "1"),
        step("click", ""),
    ] {
        assert!(go(&[bad]).await.is_err());
    }
    assert!(jobs.lock().unwrap().is_empty());

    let v = go(&[step("press", "Enter")]).await.unwrap();
    assert!(crate::browser::changes_state(&v.entry), "it sent a POST");
    assert!(
        jobs.lock().unwrap()[0]["workspace"]
            .as_str()
            .unwrap()
            .starts_with("dvb-")
    );
    let post = run.ledger.get("r1").unwrap();
    let headers = &post.replay.as_ref().unwrap().headers;
    assert_eq!(headers, &[("X-App".to_string(), "1".to_string())]);
    for id in ["r1", "r2"] {
        let text = serde_json::to_string(&run.ledger.get(id).unwrap()).unwrap();
        assert!(!text.contains("tok-alice-0001"), "{text}");
    }
}

#[tokio::test]
async fn no_browser_no_browse_tool() {
    let steps = vec![
        http("w1", "GET", "http://127.0.0.1:9/".into()),
        super::resume::finish_worker("w2"),
    ];
    let (_, seen) = one_worker_with(steps, WritePolicy::Deny, None).await;
    assert!(!seen[0].contains("\"browse\""));
}
