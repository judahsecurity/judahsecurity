//! Accounts with a password, answers that never change, and OpenID Connect
//! providers that check what they are sent and ones that do not.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use super::checks::{run_with, start, target};
use super::*;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::Digest as _;

fn specs(v: Value) -> Vec<crate::identities::IdentitySpec> {
    serde_json::from_value(v).unwrap()
}

// ---------- logging in ----------

#[derive(Default)]
struct Shop {
    logins: AtomicUsize,
    /// Sessions of an earlier login are over.
    live: AtomicUsize,
}

fn cookie<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let all = h.get("cookie")?.to_str().ok()?.split("; ");
    all.filter_map(|c| c.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

fn html_shop(shop: Arc<Shop>) -> Router {
    const PAGE: &str = "<form action='/signin' method='POST'>\
        <input type=hidden name=csrf value='csrf-value-77'>\
        <input name='mail' type='email'><input name='secret' type='password'>\
        <button name='go' value='1'>Go</button></form>";
    async fn submit(
        State(s): State<Arc<Shop>>,
        h: HeaderMap,
        Form(f): Form<HashMap<String, String>>,
    ) -> Response {
        s.logins.fetch_add(1, SeqCst);
        let get = |k: &str| f.get(k).map(String::as_str).unwrap_or_default();
        if cookie(&h, "pre") != Some("pre-cookie-1") || get("csrf") != "csrf-value-77" {
            return (StatusCode::FORBIDDEN, "csrf").into_response();
        }
        if get("mail") != "alice@example.com" || get("secret") != "p&ss \"word\"" {
            return Html(format!(
                "Wrong: {}. {PAGE}",
                get("secret").replace('&', "&amp;")
            ))
            .into_response();
        }
        let n = s.live.fetch_add(1, SeqCst) + 1;
        (
            StatusCode::FOUND,
            [
                ("set-cookie", format!("sid=session-secret-{n}; Path=/")),
                ("location", "/home".into()),
            ],
        )
            .into_response()
    }
    async fn me(State(s): State<Arc<Shop>>, h: HeaderMap) -> Response {
        let want = format!("session-secret-{}", s.live.load(SeqCst));
        match cookie(&h, "sid") == Some(&want) {
            true => "alice's page".into_response(),
            false => StatusCode::UNAUTHORIZED.into_response(),
        }
    }
    async fn item(
        s: State<Arc<Shop>>,
        h: HeaderMap,
        Query(q): Query<HashMap<String, String>>,
    ) -> Response {
        let page = me(s, h).await;
        match page.status() {
            StatusCode::OK if q["id"].contains('\'') => {
                "You have an error in your SQL syntax".into_response()
            }
            _ => page,
        }
    }
    let page = || async { ([("set-cookie", "pre=pre-cookie-1")], Html(PAGE)) };
    Router::new()
        .route("/login", get(page))
        .route("/signin", post(submit))
        .route("/me", get(me))
        .route("/item", get(item))
        .with_state(shop)
}

fn alice(url: &str, password: &str) -> Value {
    json!([{
        "name": "alice",
        "login": {
            "url": format!("{url}/login"), "username": "alice@example.com",
            "password": password, "check": format!("{url}/me")
        }
    }])
}

fn plain(url: String) -> crate::renew::Plain {
    crate::renew::Plain {
        method: "GET".into(),
        url,
        headers: Vec::new(),
        body: None,
        callback: None,
    }
}

fn leaked(run: &Run, secret: &str) -> bool {
    let all = run.ledger.all();
    all.iter()
        .any(|e| serde_json::to_string(e).unwrap().contains(secret))
}

#[tokio::test]
async fn a_form_login_gives_a_session_that_is_renewed() {
    let shop = Arc::new(Shop::default());
    let url = start(html_shop(shop.clone())).await;
    // The operator's own login is sent also when the run may not write.
    let (run, n) = run_with(|s| {
        s.writes = WritePolicy::Deny;
        s.identities = specs(alice(&url, "p&ss \"word\""));
    });
    let early = run.identities.resolve_name(Some("alice")).unwrap_err();
    assert!(early.contains("not logged in yet"), "{early}");
    crate::logins::start(&run).await;
    let who = run.identities.resolve_name(Some("alice")).unwrap().unwrap();
    let me = plain(format!("{url}/me"));
    let (ex, _) = crate::renew::send_as(&run, n, &me, Some(&who))
        .await
        .unwrap();
    assert_eq!(ex.status, Some(200));

    // The session ends; the next request logs in again and is repeated.
    shop.live.fetch_add(1, SeqCst);
    let (ex, note) = crate::renew::send_as(&run, n, &me, Some(&who))
        .await
        .unwrap();
    assert_eq!(ex.status, Some(200), "{note:?}");
    assert!(note.unwrap().contains("renewed"));
    assert_eq!(shop.logins.load(SeqCst), 2);

    for secret in ["session-secret", "p&ss", "p%26ss", "p&amp;ss", "%22word"] {
        assert!(!leaked(&run, secret), "{secret} was recorded");
    }
    assert!(run.identities.saved().is_empty(), "not saved with the run");
}

#[tokio::test]
async fn a_retest_logs_in_first_and_never_takes_a_failed_login_for_fixed() {
    use super::proof::{finding, request, saved_run_as};
    use david_core::proof::Verdict;
    let url = start(html_shop(Arc::default())).await;
    let item = |id: &str, q: &str| {
        let call = json!({
            "method": "GET", "url": format!("{url}/item?id={q}"), "as_identity": "alice"
        });
        reply(tool_use(id, "http_request", call))
    };
    // r1 to r3 are the login: its page, the form and the check.
    let steps = vec![
        item("w1", "'"),
        item("w2", "1"),
        finding("w3", "r4", Some("r5"), "error in your SQL syntax"),
    ];
    let who = |password: &str| specs(alice(&url, password));
    let (dir, told) = saved_run_as("login", who("p&ss \"word\""), steps).await;
    assert!(told[3].contains("recorded as CONFIRMED"), "{}", told[3]);
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read(&path).map(|b| String::from_utf8_lossy(&b).into_owned());
        let text = text.unwrap_or_default();
        assert!(
            !text.contains("session-secret") && !text.contains("p&ss"),
            "{path:?}"
        );
    }
    for (password, verdict) in [
        ("p&ss \"word\"", Verdict::Reproduced),
        ("not-the-password", Verdict::Inconclusive),
    ] {
        let mut ask = request(&dir, &[]);
        ask.identities = crate::identities::Identities::from_specs(who(password), false).unwrap();
        let (_, r) = crate::retest::retest(ask).await.unwrap().remove(0);
        assert_eq!(r.verdict, verdict, "{}", r.reason);
    }
}

#[tokio::test]
async fn a_wrong_password_is_tried_once_and_the_account_not_used() {
    let shop = Arc::new(Shop::default());
    let url = start(html_shop(shop.clone())).await;
    let (run, _) = run_with(|s| s.identities = specs(alice(&url, "wrong&password")));
    crate::logins::start(&run).await;
    let why = run.identities.resolve_name(Some("alice")).unwrap_err();
    assert!(why.contains("the login page came back"), "{why}");
    assert!(run.identities.describe().contains("CANNOT BE USED"));
    assert!(run.identities.names().is_empty());
    assert_eq!(shop.logins.load(SeqCst), 1);
    for secret in ["wrong&password", "wrong&amp;password", "wrong%26password"] {
        assert!(!leaked(&run, secret), "also where the page repeats it");
    }
}

#[tokio::test]
async fn a_json_login_and_a_form_that_leads_away() {
    let url = target(|method, path, body| match (method, path) {
        ("POST", "/api/login") => {
            let v: Value = serde_json::from_str(body).unwrap_or_default();
            let ok = v["email"] == "bob" && v["password"] == "bob-password" && v["tenant"] == "t1";
            match ok {
                true => (200, r#"{"session":{"key":"opaque-token-0001"}}"#.into()),
                false => (401, "no".into()),
            }
        }
        ("GET", "/away") => (
            200,
            "<form method=post action='https://elsewhere.example/in'>\
             <input name=user><input name=p type=password></form>"
                .into(),
        ),
        _ => (404, "no".into()),
    })
    .await;
    let login = |name: &str, path: &str| {
        json!({
            "name": name,
            "login": {
                "url": format!("{url}{path}"), "username": "bob", "password": "bob-password",
                "username_field": "email", "extra": { "tenant": "t1" }, "token_field": "key",
                "header": "X-Key"
            }
        })
    };
    let (run, _) = run_with(|s| {
        s.identities = specs(json!([login("bob", "/api/login"), login("carol", "/away")]));
    });
    crate::logins::start(&run).await;
    let bob = run.identities.resolve_name(Some("bob")).unwrap().unwrap();
    let mut headers = Vec::new();
    bob.apply(&mut headers);
    assert_eq!(
        headers,
        [("X-Key".to_string(), "opaque-token-0001".to_string())]
    );
    let why = run.identities.resolve_name(Some("carol")).unwrap_err();
    assert!(why.contains("another origin"), "{why}");
    assert!(!leaked(&run, "opaque-token-0001") && !leaked(&run, "bob-password"));
}

// ---------- answers that never change ----------

#[tokio::test]
async fn a_worker_is_told_and_then_stopped_when_answers_do_not_change() {
    let url = target(|_, path, _| match path {
        "/echo" => (200, "no results".into()),
        p if p.starts_with("/list/") => (200, "[]".into()),
        "/count" => (200, format!("{}", rand::random::<u16>())),
        _ => (200, "<html>the shell of an application</html>".into()),
    })
    .await;
    let (run, n) = run_with(|_| {});
    let ask = async |path: &str, k: usize| {
        let call = json!({ "method": "GET", "url": format!("{url}/{path}?q=payload-{k}") });
        crate::worker::http_request(&run, n, serde_json::from_value(call).unwrap()).await
    };
    for k in 1..=20 {
        let out = ask("echo", k).await.unwrap();
        let told = out.contains("different requests in a row");
        assert_eq!(told, k == 6 || k == 12, "{k}: {out}");
    }
    let sent = run.ledger.len();
    assert!(ask("echo", 21).await.unwrap_err().contains("not sent"));
    assert_eq!(run.ledger.len(), sent);
    for k in 1..=21 {
        assert!(!ask("count", k).await.unwrap().contains("in a row"));
    }
    assert!(run.sameness.describe().is_empty());

    for k in 1..=7 {
        let out = ask(&format!("list/{}", "y".repeat(k)), 1).await.unwrap();
        assert!(
            !out.contains("different paths"),
            "empty lists are no catch-all"
        );
    }
    for k in 1..=6 {
        let out = ask(&format!("page-{}", "x".repeat(k)), 1).await.unwrap();
        assert_eq!(out.contains("for 6 different paths"), k == 6, "{out}");
    }
    assert!(run.sameness.describe().contains("one and the same page"));
}

// ---------- OpenID Connect ----------

/// A provider. `strict` checks what it should.
fn provider(strict: bool) -> Router {
    /// What was asked for, and whether the code was used.
    type Code = (HashMap<String, String>, bool);
    let codes: Arc<Mutex<HashMap<String, Code>>> = Arc::default();
    let issued = codes.clone();
    let authorize = move |Query(q): Query<HashMap<String, String>>| async move {
        let get = |k: &str| q.get(k).cloned().unwrap_or_default();
        let to = get("redirect_uri");
        let fits = match strict {
            true => to == "https://app.test/cb",
            // The mistake: only the beginning is compared.
            false => to.starts_with("https://app.test"),
        };
        if get("client_id") != "shop" || !fits {
            return (StatusCode::BAD_REQUEST, "bad client or redirect").into_response();
        }
        let weak = get("code_challenge_method") != "S256" || get("response_type") != "code";
        if strict && weak {
            let to = format!("{to}?error=invalid_request");
            return (StatusCode::FOUND, [("location", to)]).into_response();
        }
        let code = format!("code-{}", rand::random::<u64>());
        let to = format!("{to}?code={code}&state={}", get("state"));
        issued.lock().unwrap().insert(code, (q, false));
        (StatusCode::FOUND, [("location", to)]).into_response()
    };
    let token = move |Form(f): Form<HashMap<String, String>>| async move {
        let get = |k: &str| f.get(k).cloned().unwrap_or_default();
        let mut all = codes.lock().unwrap();
        let Some((asked, used)) = all.get_mut(&get("code")) else {
            return (StatusCode::BAD_REQUEST, "no such code").into_response();
        };
        let hash = sha2::Sha256::digest(get("code_verifier").as_bytes());
        let wrong = *used
            || URL_SAFE_NO_PAD.encode(hash) != asked["code_challenge"]
            || get("redirect_uri") != asked["redirect_uri"];
        *used = true;
        if strict && wrong {
            return (StatusCode::BAD_REQUEST, r#"{"error":"invalid_grant"}"#).into_response();
        }
        let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let mut claims = json!({ "aud": "shop", "exp": 4102444800u64, "sub": "1" });
        if strict {
            claims["nonce"] = asked["nonce"].clone().into();
        }
        let id = format!("{}.{}.c2ln", part(json!({ "alg": "RS256" })), part(claims));
        Json(json!({ "access_token": "access-token-1", "id_token": id })).into_response()
    };
    Router::new()
        .route("/auth", get(authorize))
        .route("/token", post(token))
}

async fn checked(strict: bool, change: impl FnOnce(&mut Value)) -> (String, Arc<Run>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let meta = json!({
        "issuer": url, "authorization_endpoint": format!("{url}/auth"),
        "token_endpoint": format!("{url}/token"),
        "code_challenge_methods_supported": ["S256"]
    });
    let app = provider(strict).route(
        "/.well-known/openid-configuration",
        get(move || async move { Json(meta) }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (run, n) = run_with(|_| {});
    let mut call = json!({
        "url": url, "redeem": true,
        "authorization_url": format!(
            "{url}/auth?client_id=shop&redirect_uri=https%3A%2F%2Fapp.test%2Fcb&response_type=code\
             &scope=openid&state=s&nonce=n&code_challenge=c&code_challenge_method=S256"
        )
    });
    change(&mut call);
    let out = crate::oidc::check_oidc(&run, n, serde_json::from_value(call).unwrap())
        .await
        .unwrap();
    (out, run)
}

/// The line about one thing that was tried.
fn line<'a>(out: &'a str, what: &str) -> &'a str {
    let found = out.lines().find(|l| l.contains(what));
    found.unwrap_or_else(|| panic!("no line about {what:?} in {out}"))
}

#[tokio::test]
async fn a_careful_provider_has_nothing_accepted() {
    let (out, _) = checked(true, |_| {}).await;
    // The explanation at the end has the word too.
    let lines = out.lines().filter(|l| l.starts_with("- "));
    let bad: Vec<_> = lines
        .filter(|l| l.contains("ACCEPTED") || l.contains("CANNOT") || l.contains("nonce"))
        .collect();
    assert!(bad.is_empty(), "{bad:?}\n{out}");
    assert!(line(&out, "the same code again").contains("turned down"));
}

#[tokio::test]
async fn a_careless_provider_is_seen_through() {
    let (out, _) = checked(false, |_| {}).await;
    for what in [
        "begins like the real one",
        "after the real one as a user name",
        "another path on the real host",
        "no PKCE challenge",
        "the same code again",
        "without its PKCE verifier",
        "with a wrong PKCE verifier",
        "for another redirect_uri",
    ] {
        assert!(
            line(&out, what).contains("ACCEPTED"),
            "{}",
            line(&out, what)
        );
    }
    assert!(
        line(&out, "= a foreign host (").contains("turned down"),
        "{out}"
    );
    line(&out, "does not carry the nonce");
}

#[tokio::test]
async fn nothing_is_concluded_from_a_provider_that_has_not_decided() {
    // Everyone is sent to the login first, whatever they ask.
    let url = target(|_, _, _| (200, "<h1>Please log in</h1>".into())).await;
    let (out, run) = checked(true, |call| {
        call["authorization_url"] = json!(format!(
            "{url}/auth?client_id=x&redirect_uri=https://app.test/cb"
        ));
    })
    .await;
    assert!(out.contains("CANNOT TELL"), "{out}");
    let posts = run.ledger.map(|e| e.method == "POST");
    assert!(!posts.contains(&true));
}
