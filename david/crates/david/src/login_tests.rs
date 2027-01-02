//! Signing accounts in with a password, against a stand-in site.

use super::*;
use std::collections::BTreeSet;

use axum::Router;
use axum::body::Bytes;
use axum::extract::Request;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};

use crate::identities::{IdentitySpec, LoginSpec};
use crate::tools::LogInInput;

pub(super) const USER: &str = "alice@example.com";
/// Needs escaping in a form and in JSON.
pub(super) const PASS: &str = "p&s\"w=rd 1;{{x}}+é";

#[derive(Default)]
pub(super) struct State {
    pub(super) issued: usize,
    pub(super) valid: BTreeSet<String>,
    /// Bodies sent to a place to sign in.
    pub(super) logins: Vec<String>,
}

pub(super) type Site = Arc<Mutex<State>>;

fn issue(s: &Site) -> String {
    let mut s = s.lock().unwrap();
    s.issued += 1;
    let v = format!("session-value-{:04}", s.issued);
    s.valid.insert(v.clone());
    v
}

fn cookie(h: &HeaderMap, name: &str) -> Option<String> {
    let all = h.get("cookie")?.to_str().ok()?;
    all.split("; ")
        .find_map(|c| c.strip_prefix(&format!("{name}=")))
        .map(str::to_string)
}

fn html(body: &str) -> Response {
    ([("content-type", "text/html")], body.to_string()).into_response()
}

const FORM: &str = "<form method=post action='?go=1'><input type=hidden name=csrf value='t&amp;1'>\
                    <input name=email><input name=pw type=password><button>Sign in</button></form>";

pub(super) async fn site() -> (String, Site) {
    site_with("<div id=app></div>").await
}

pub(super) async fn site_with(app_page: &'static str) -> (String, Site) {
    let state: Site = Default::default();
    let (a, b, c, d) = (state.clone(), state.clone(), state.clone(), state.clone());
    let app = Router::new()
        .route(
            "/login",
            get(|| async { ([("set-cookie", "pre=before-1")], html(FORM)).into_response() }).post(
                move |h: HeaderMap, body: Bytes| async move {
                    let body = String::from_utf8(body.to_vec()).unwrap();
                    a.lock().unwrap().logins.push(body.clone());
                    let sent: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
                        .into_owned()
                        .collect();
                    let want = [("csrf", "t&1"), ("email", USER), ("pw", PASS)];
                    let right = sent.len() == 3
                        && want.iter().zip(&sent).all(|(w, s)| *w == (&*s.0, &*s.1));
                    if !right || cookie(&h, "pre").as_deref() != Some("before-1") {
                        return html(&format!("<p>Invalid password.</p>{FORM}"));
                    }
                    let set = format!("sid={}; Path=/; HttpOnly", issue(&a));
                    let head = [("set-cookie", set), ("location", "/account".into())];
                    (StatusCode::FOUND, head).into_response()
                },
            ),
        )
        .route(
            "/account",
            get(move |h: HeaderMap| async move {
                let sid = cookie(&h, "sid").unwrap_or_default();
                if b.lock().unwrap().valid.contains(&sid) {
                    return html(&format!("<h1>Hello {USER}</h1><i>{sid}</i>"));
                }
                (StatusCode::FOUND, [("location", "/login?next=account")]).into_response()
            }),
        )
        .route(
            "/api/login",
            post(move |body: Bytes| async move {
                let body = String::from_utf8(body.to_vec()).unwrap();
                c.lock().unwrap().logins.push(body.clone());
                let v: Value = serde_json::from_str(&body).unwrap();
                if v["email"] != USER || v["password"] != PASS {
                    return (StatusCode::UNAUTHORIZED, "no").into_response();
                }
                let t = issue(&c);
                axum::Json(
                    json!({ "data": { "access_token": t }, "refresh": format!("{t}-again") }),
                )
                .into_response()
            }),
        )
        .route(
            "/api/me",
            get(move |h: HeaderMap| async move {
                let auth = h
                    .get("authorization")
                    .map(|v| v.to_str().unwrap().to_string());
                let t = auth.unwrap_or_default().replace("Bearer ", "");
                match d.lock().unwrap().valid.contains(&t) {
                    true => format!("me: {USER}").into_response(),
                    false => (StatusCode::UNAUTHORIZED, "sign in").into_response(),
                }
            }),
        )
        .route(
            "/away/login",
            get(|| async { html(&FORM.replace("?go=1", "http://evil.example/login")) }),
        )
        .route(
            "/mfa/login",
            get(|| async { html(FORM) }).post(|_: Request| async {
                html("<form><input name=code autocomplete=one-time-code></form>")
            }),
        )
        .route("/script/login", get(move || async move { html(app_page) }))
        .route(
            "/cookie/login",
            get(|| async { html(FORM) }).post(|| async {
                // Every visitor gets this one.
                ([("set-cookie", "theme=dark-theme")], "Login failed").into_response()
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, state)
}

pub(super) fn alice(password: &str, url: Option<String>) -> IdentitySpec {
    IdentitySpec {
        client_secrets: Default::default(),
        name: "alice".into(),
        headers: Default::default(),
        cookies: Default::default(),
        local_storage: Default::default(),
        login: Some(LoginSpec {
            username: USER.into(),
            password: password.into(),
            url,
        }),
        notes: String::new(),
        markers: vec![],
    }
}

fn a_run(spec: IdentitySpec) -> Arc<Run> {
    let mut setup = Setup::new(MockHttpClient::new().client());
    setup.identities = vec![spec];
    make_run(setup)
}

fn api(url: &str) -> LogInInput {
    LogInInput {
        identity: "alice".into(),
        url: Some(format!("{url}/api/login")),
        body: Some(r#"{"email":"{{username}}","password":"{{password}}"}"#.into()),
        ..Default::default()
    }
}

/// Everything the run keeps or could show.
pub(super) fn kept(run: &Run) -> String {
    let all = serde_json::to_string(&run.ledger.all()).unwrap();
    let ids = &run.identities;
    format!(
        "{all}{}{}{}",
        serde_json::to_string(&ids.sign_in_state()).unwrap(),
        serde_json::to_string(&ids.saved()).unwrap(),
        ids.sign_ins(),
    )
}

pub(super) fn holds_no_secret(text: &str) {
    for secret in ["w=rd", "p%26s", "w%3Drd", "p&s", "session-value-"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
}

pub(super) async fn visit_as_alice(run: &Run, url: String) -> david_core::Exchange {
    let id = run.identities.resolve_name(Some("alice")).unwrap().unwrap();
    let mut headers = Vec::new();
    id.apply(&mut headers);
    let call = crate::net::HttpCall {
        method: "GET".into(),
        url,
        headers,
        body: None,
        redact: run.identities.secrets(),
    };
    crate::logins::send(&run.sender(0), Some(&id), call)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_form_is_filled_in_at_the_start_and_again_when_the_session_ends() {
    let (url, state) = site().await;
    let run = a_run(alice(PASS, Some(format!("{url}/login"))));
    assert!(run.identities.resolve_name(Some("alice")).is_err());
    crate::logins::at_start(&run.sender(0)).await;
    assert_eq!(run.identities.sign_ins(), "- alice: signed in");
    let page = visit_as_alice(&run, format!("{url}/account")).await;
    assert!(page.response_body.contains("Hello"));
    // Form, password, account, and the account's page as a visitor.
    assert_eq!(run.ledger.all().len(), 4);
    holds_no_secret(&kept(&run));
    assert!(kept(&run).contains("[alice: password]"));
    assert!(run.ledger.all().iter().all(|e| e.replay.is_none()));

    // Too soon after the last time: a refusal then has another reason.
    state.lock().unwrap().valid.clear();
    let page = visit_as_alice(&run, format!("{url}/account")).await;
    assert_eq!(page.status, Some(302));
    let id = run.identities.get("alice").unwrap();
    id.sign_in.lock().unwrap().at = None;
    let page = visit_as_alice(&run, format!("{url}/account")).await;
    assert!(page.response_body.contains("Hello"), "{page:?}");
    assert_eq!(state.lock().unwrap().logins.len(), 2);
    holds_no_secret(&kept(&run));
}

#[tokio::test]
async fn an_api_is_signed_in_to_as_the_model_says() {
    let (url, state) = site().await;
    let run = a_run(alice(PASS, None));
    let told = crate::logins::log_in(&run, 0, api(&url)).await.unwrap();
    assert!(told.ok, "{}", told.text);
    holds_no_secret(&format!("{}{}", told.text, told.seen));
    let me = visit_as_alice(&run, format!("{url}/api/me")).await;
    assert_eq!(me.status, Some(200));
    holds_no_secret(&kept(&run));

    // Again, without being told how.
    state.lock().unwrap().valid.clear();
    let again = LogInInput {
        identity: "alice".into(),
        ..Default::default()
    };
    assert!(crate::logins::log_in(&run, 0, again).await.unwrap().ok);
    let me = visit_as_alice(&run, format!("{url}/api/me")).await;
    assert_eq!(me.status, Some(200));
}

#[tokio::test]
async fn a_wrong_password_is_not_sent_for_ever() {
    let (url, state) = site().await;
    let run = a_run(alice("Wrong-pass-1", None));
    let form = || LogInInput {
        identity: "alice".into(),
        url: Some(format!("{url}/login")),
        ..Default::default()
    };
    let told = crate::logins::log_in(&run, 0, form()).await.unwrap();
    assert!(
        !told.ok && told.text.contains("form came back"),
        "{}",
        told.text
    );
    assert!(told.text.contains("2 of 3 tries"));
    let told = crate::logins::log_in(&run, 0, api(&url)).await.unwrap();
    assert!(!told.ok && told.text.contains("answered 401"));
    crate::logins::log_in(&run, 0, form()).await.unwrap();
    let told = crate::logins::log_in(&run, 0, form()).await.unwrap();
    assert!(!told.ok && told.text.contains("not sent"));
    assert_eq!(state.lock().unwrap().logins.len(), 3);
    assert!(run.identities.resolve_name(Some("alice")).is_err());
    assert!(!kept(&run).contains("Wrong-pass-1"));
}

#[tokio::test]
async fn the_password_goes_only_where_it_belongs() {
    let (url, state) = site().await;
    let run = a_run(alice(PASS, None));
    let at = |path: &str| LogInInput {
        identity: "alice".into(),
        url: Some(format!("{url}{path}")),
        ..Default::default()
    };
    for (path, why) in [
        ("/away/login", "out of scope"),
        ("/mfa/login", "second factor"),
        ("/script/login", "map_javascript"),
        ("/cookie/login", "says that it failed"),
    ] {
        let told = crate::logins::log_in(&run, 0, at(path)).await.unwrap();
        assert!(!told.ok && told.text.contains(why), "{path}: {}", told.text);
    }
    let with = |change: fn(&mut LogInInput)| {
        let mut i = api(&url);
        change(&mut i);
        crate::logins::log_in(&run, 0, i)
    };
    let fill = |selector: &str, text: &str| david_browser::Step::Fill {
        selector: selector.into(),
        text: text.into(),
    };
    for (i, why) in [
        (
            with(|i| i.url = i.url.take().map(|u| u.replace("login", "comments"))).await,
            "nowhere else",
        ),
        (
            with(|i| i.url = i.url.take().map(|u| u + "?p={{password}}")).await,
            "placeholder",
        ),
        (with(|i| i.body = Some("{}".into())).await, "does not hold"),
        (
            with(|i| i.token_header = Some("Host".into())).await,
            "not allowed",
        ),
        (with(|i| i.identity = "bob".into()).await, "no identity"),
    ] {
        let e = i.err().expect(why);
        assert!(e.contains(why), "{e}");
    }
    for (steps, why) in [
        (vec![fill("#u", "x")], "no step fills"),
        (vec![fill("#u", "my {{password}}")], "alone"),
        (
            vec![
                fill("#p", "{{password}}"),
                david_browser::Step::Eval {
                    expression: "1".into(),
                },
            ],
            "eval",
        ),
    ] {
        let i = LogInInput {
            steps,
            ..at("/login")
        };
        let e = crate::logins::log_in(&run, 0, i).await.err().expect(why);
        assert!(e.contains(why), "{e}");
    }
    assert!(state.lock().unwrap().logins.is_empty());
    let login = run.identities.get("alice").unwrap().login.clone().unwrap();
    let filled = crate::logins::filled_steps(&[fill("#a, #b", "{{password}}")], &login);
    assert_eq!(filled, [fill(":is(#a, #b)[type=password]", PASS)]);
}

/// A relay whose browser signs in: it reports a token in storage and a cookie.
async fn relay() -> (String, Arc<Mutex<Vec<Value>>>) {
    let jobs: Arc<Mutex<Vec<Value>>> = Default::default();
    let seen = jobs.clone();
    let run = move |axum::Json(body): axum::Json<Value>| {
        let seen = seen.clone();
        async move {
            let steps = body["browser_steps"].as_array().unwrap().clone();
            let sent = json!({ "email": USER, "password": PASS }).to_string();
            let url = steps[0]["url"].as_str().unwrap().to_string();
            let done: Vec<Value> = steps
                .iter()
                .map(|s| json!({ "step": s["action"], "ok": true, "result": "" }))
                .collect();
            let page = json!({
                "status": 200, "url": url, "title": "In", "steps": done, "not_run": 0,
                "text": "Welcome. Your token is session-value-from-browser", "dialogs": [],
                "elements": "- #q  type=search", "console": [],
                "session": { "cookies": { "sid": "session-value-cookie" }, "removed": [],
                             "local_storage": { "auth": "session-value-from-browser", "lang": "en" } },
            });
            seen.lock().unwrap().push(body);
            axum::Json(json!({
                "ok": true, "exit_code": 0, "stdout": page.to_string(), "requests_sent": 1,
                "exchanges": [{
                    "request": { "method": "POST", "url": "http://127.0.0.1/api/login",
                                 "headers": { "Content-Type": "application/json" }, "body": sent },
                    "response": { "status": 200, "headers": { "Content-Type": "application/json" },
                                  "body": "{\"token\":\"session-value-from-browser\"}" },
                }],
                "egress": [],
            }))
        }
    };
    let features = json!({ "features": ["scope_rules", "browser_steps", "browser_session"] });
    let app = Router::new()
        .route("/healthz", get(move || async move { axum::Json(features) }))
        .route("/run", post(run));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, jobs)
}

#[tokio::test]
async fn a_page_built_by_script_is_signed_in_to_in_the_browser() {
    let (url, _) = site().await;
    let (relay, jobs) = relay().await;
    let mut setup = Setup::new(MockHttpClient::new().client());
    setup.identities = vec![alice(PASS, Some(format!("{url}/script/login")))];
    setup.sandbox =
        Some(crate::sandbox::SandboxClient::new(relay, "t0ken-for-the-stand-in-relay").unwrap());
    let run = make_run(setup);
    crate::logins::at_start(&run.sender(0)).await;
    assert_eq!(run.identities.sign_ins(), "- alice: signed in");
    let jobs = jobs.lock().unwrap().clone();
    assert_eq!(jobs.len(), 1);
    assert!(jobs[0].to_string().contains("\"signing_in\":true"));
    assert!(jobs[0]["browser_steps"].to_string().contains("w=rd"));
    let id = run.identities.get("alice").unwrap();
    assert_eq!(id.token().as_deref(), Some("session-value-from-browser"));
    assert_eq!(id.cookies()["sid"], "session-value-cookie");
    holds_no_secret(&kept(&run));
}

/// The same with the sandbox and its Chromium; see
/// `a_real_browser_runs_the_payload` for how to start it.
#[tokio::test]
#[ignore = "needs the probe sandbox"]
async fn a_real_browser_signs_in() {
    const APP: &str = "<div id=app></div><script>
        const show = () => { app.innerHTML = localStorage.auth ? 'Your orders' :
          '<input name=q type=search><input id=userEmail><input type=password id=p><button id=b>Go</button>';
          const go = () => fetch('/api/login', { method: 'POST',
            body: JSON.stringify({ email: userEmail.value, password: p.value }) })
            .then(r => r.ok ? r.json() : Promise.reject()).then(j => {
              localStorage.auth = j.data.access_token; show(); }, () => { app.append('no'); });
          if (!localStorage.auth) { b.onclick = go; p.onkeydown = e => e.key === 'Enter' && go(); } };
        setTimeout(show, 300)</script>";
    let (url, state) = site_with(APP).await;
    let sandbox = crate::sandbox::SandboxClient::from_env().unwrap();
    let mut setup = Setup::new(MockHttpClient::new().client());
    setup.identities = vec![alice(PASS, Some(format!("{url}/script/login")))];
    setup.sandbox = sandbox.clone();
    let run = make_run(setup);
    crate::logins::at_start(&run.sender(0)).await;
    println!(
        "{}",
        serde_json::to_string_pretty(&run.ledger.all()).unwrap()
    );
    assert_eq!(run.identities.sign_ins(), "- alice: signed in");
    let me = visit_as_alice(&run, format!("{url}/api/me")).await;
    assert_eq!(me.status, Some(200));
    assert_eq!(state.lock().unwrap().logins.len(), 1);
    holds_no_secret(&kept(&run));

    let mut setup = Setup::new(MockHttpClient::new().client());
    setup.identities = vec![alice("Wrong-pass-1", None)];
    setup.sandbox = sandbox;
    let run = make_run(setup);
    let mut i = LogInInput {
        identity: "alice".into(),
        url: Some(format!("{url}/script/login")),
        ..Default::default()
    };
    let told = crate::logins::log_in(&run, 0, i.clone()).await.unwrap();
    assert!(
        !told.ok && told.text.contains("still asks"),
        "{}",
        told.text
    );
    // The password may not be typed where it would show.
    i.steps = serde_json::from_value(json!([
        { "action": "wait", "selector": "#p" },
        { "action": "fill", "selector": "[name=q]", "text": "{{password}}" },
    ]))
    .unwrap();
    let told = crate::logins::log_in(&run, 0, i).await.unwrap();
    assert!(
        !told.ok && told.text.contains("no element"),
        "{}",
        told.text
    );
    assert_eq!(
        run.identities
            .get("alice")
            .unwrap()
            .sign_in
            .lock()
            .unwrap()
            .failed,
        1
    );
    assert!(!kept(&run).contains("Wrong-pass-1"));
}

/// A whole run: the model signs the account in, uses it, and never sees the
/// password or the session.
#[tokio::test]
async fn the_model_never_sees_the_password() {
    let (url, _) = site().await;
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            dispatch_one(),
            reply(end_turn("p2", "ok")),
            reply(tool_use(
                "p3",
                "prove_goal",
                json!({ "summary": "done", "leave_open": "only the login is tested" }),
            )),
        ],
        vec![
            reply(tool_use(
                "w1",
                "http_request",
                json!({ "method": "GET", "url": format!("{url}/api/me"), "as_identity": "alice" }),
            )),
            reply(tool_use(
                "w2",
                "log_in",
                json!({ "identity": "alice", "url": format!("{url}/api/login"),
                        "body": "{\"email\":\"{{username}}\",\"password\":\"{{password}}\"}" }),
            )),
            reply(tool_use(
                "w3",
                "http_request",
                json!({ "method": "GET", "url": format!("{url}/api/me"), "as_identity": "alice" }),
            )),
            finish_worker("w4"),
        ],
    );
    let mut setup = Setup::new(mock.client());
    setup.identities = vec![alice(PASS, None)];
    let run = make_run(setup);
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(mock.remaining(), 0);
    let asked = requests_of(&mock, "You are a worker");
    assert!(asked[0].to_string().contains("alice: not signed in yet"));
    assert!(asked[1].to_string().contains("call log_in"));
    assert!(
        asked[2]
            .to_string()
            .contains("alice is signed in with a token")
    );
    assert!(asked[3].to_string().contains("me: alice@example.com"));
    let all: String = asked
        .iter()
        .chain(&requests_of(&mock, "You are the planner"))
        .map(Value::to_string)
        .collect();
    holds_no_secret(&all);
    holds_no_secret(&kept(&run));
}

#[test]
fn passwords_are_checked_and_hidden() {
    let from = |v: Value, env| {
        let specs: Vec<IdentitySpec> = serde_json::from_value(v).unwrap();
        crate::identities::Identities::from_specs(specs, env)
    };
    let one = |login: Value| json!([{ "name": "a", "login": login }]);
    assert!(from(one(json!({ "username": "u", "password": " p " })), false).is_ok());
    for bad in [
        json!({ "username": "u", "password": "" }),
        json!({ "username": "u", "password": "env:HOME" }),
        json!({ "username": "u", "password": "a\nb" }),
        json!({ "username": "u", "password": "p", "url": "ftp://x/" }),
    ] {
        assert!(from(one(bad.clone()), false).is_err(), "{bad}");
    }
    let twice = json!([{ "name": "a", "login": { "username": "u", "password": "p" } },
                       { "name": "b", "login": { "username": "U", "password": "q" } }]);
    assert!(from(twice, false).is_err());

    let ids = from(
        one(json!({ "username": "u", "password": "password" })),
        false,
    )
    .unwrap();
    let id = ids.get("a").unwrap();
    let login = id.login.clone().unwrap();
    assert!(!format!("{id:?}").contains("\"password\""));
    // Too common to be replaced wherever it stands.
    assert!(ids.secrets().is_empty());
    assert_eq!(
        login.hide(
            "a",
            r#"{"password": "password"} user=u&password=password&x=change password?"#
        ),
        r#"{"password": "[a: password]"} user=u&password=[a: password]&x=change password?"#
    );
}
