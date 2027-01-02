//! `confirm_race` from the first test to the retest, and `check_oidc`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use aws_lc_rs::digest::{SHA256, digest};
use axum::extract::{Request as Req, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::proof::{one_worker, retest_all, retest_with, saved_by};
use super::resume::finish_worker;
use super::*;
use david_core::proof::Verdict;

async fn start(app: axum::Router) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

#[derive(Default)]
struct Coupons {
    used: Mutex<HashSet<String>>,
    made: AtomicUsize,
    /// How many were applied.
    applied: AtomicUsize,
    fixed: AtomicBool,
    /// Copies are answered alike, but a coupon is counted once.
    counts_once: AtomicBool,
}

/// Coupons that can be made and redeemed. Until it is fixed it checks a
/// coupon, pauses and then marks it; afterwards both are one step.
async fn coupons() -> (String, Arc<Coupons>) {
    async fn answer(State(c): State<Arc<Coupons>>, r: Req) -> Response {
        let path = r.uri().path().to_string();
        if path == "/me" {
            let n = c.applied.load(Ordering::SeqCst);
            return format!(r#"{{"me":{{"discount":"{}.00"}}}}"#, n * 5).into_response();
        }
        let Some(code) = path.strip_prefix("/redeem/").map(str::to_string) else {
            let n = c.made.fetch_add(1, Ordering::SeqCst);
            return format!(r#"{{"coupon":{{"code":"C{n}"}}}}"#).into_response();
        };
        let free = if c.fixed.load(Ordering::SeqCst) {
            c.used.lock().unwrap().insert(code)
        } else {
            let free = !c.used.lock().unwrap().contains(&code);
            tokio::time::sleep(Duration::from_millis(80)).await;
            let first = c.used.lock().unwrap().insert(code);
            if free && !first && c.counts_once.load(Ordering::SeqCst) {
                return "coupon applied".into_response();
            }
            free
        };
        match free {
            true => {
                c.applied.fetch_add(1, Ordering::SeqCst);
                "coupon applied".into_response()
            }
            false => (StatusCode::CONFLICT, "already used").into_response(),
        }
    }
    let c = Arc::new(Coupons::default());
    let app = axum::Router::new().fallback(answer).with_state(c.clone());
    (start(app).await, c)
}

fn race(url: &str) -> Value {
    json!({
        "method": "POST", "url": format!("{url}/redeem/{{{{value}}}}"), "copies": 4,
        "success": "coupon applied",
        "prepare": [{ "method": "POST", "url": format!("{url}/coupons") }], "take": "code"
    })
}

fn with_readback(url: &str) -> Value {
    let mut v = race(url);
    v["readback"] = json!({ "url": format!("{url}/me"), "field": "discount" });
    v
}

fn with_values(url: &str, n: usize) -> Value {
    let mut v = race(url);
    v["prepare"] = json!([]);
    v["take"] = Value::Null;
    v["values"] = (0..n).map(|n| format!("v{n}")).collect();
    v
}

fn confirm(id: &str, input: Value) -> Reply {
    reply(tool_use(id, "confirm_race", input))
}

fn finding(id: &str, class: &str, proof: &str, control: &str) -> Reply {
    reply(tool_use(
        id,
        "record_finding",
        json!({
            "title": "A coupon works several times", "severity": "high", "vuln_type": class,
            "host": "127.0.0.1", "description": "d", "reproduction": "r",
            "request_ids": [proof], "control_request_id": control
        }),
    ))
}

/// A coupon and four copies per round: round 1 is r1 and r2 to r5, sent in
/// turn; round 2 is r6 and r7 to r10, sent together.
#[tokio::test]
async fn a_race_is_confirmed_by_racing_again_and_retested() {
    let (url, c) = coupons().await;
    let steps = vec![
        confirm("w1", race(&url)),
        finding("w2", "sqli", "r7", "r2"),
        finding("w3", "race", "r7", "r8"),
        finding("w4", "race", "r7", "r2"),
        finish_worker("w5"),
    ];
    let (dir, run, told) = saved_by("race", steps, WritePolicy::Allow).await;
    let has = |n: usize, text: &str| assert!(told[n].contains(text), "{text}: {}", told[n]);
    has(1, "SHOWN");
    has(1, "1 of 4 requests took effect every time");
    has(1, "in 2 of 2 races");
    has(2, "this test does not show sqli");
    has(3, "was not sent in turn");
    has(4, "CONFIRMED");
    assert_eq!(c.made.load(Ordering::SeqCst), 8, "four rounds, twice");
    let f = run.findings.lock().unwrap().last().unwrap().clone();
    assert_eq!(f.verification, Verification::Verified);
    assert_eq!(f.proof.as_ref().unwrap().checks.len(), 4);
    let sent = david_judah::to_unified(&f, "127.0.0.1", &|id| run.ledger.get(id), "t");
    assert_eq!(sent["raw_data"]["evidence"], json!([]));

    // It holds the saved run as long as it lives.
    drop(run);
    let r = retest_all(&dir).await;
    assert_eq!(r.verdict, Verdict::Reproduced, "{}", r.reason);
    c.fixed.store(true, Ordering::SeqCst);
    let r = retest_all(&dir).await;
    assert_eq!(r.verdict, Verdict::Fixed, "{}", r.reason);
    assert!(r.reason.contains("in all 8 races"), "{}", r.reason);
}

#[tokio::test]
async fn what_the_server_counted_decides() {
    let (url, c) = coupons().await;
    let steps = vec![confirm("w1", with_readback(&url)), finish_worker("w2")];
    let (_, told) = one_worker(steps, WritePolicy::Allow).await;
    assert!(told[1].contains("SHOWN"), "{}", told[1]);
    assert!(told[1].contains("by 5 every time"), "{}", told[1]);
    assert!(told[1].contains("by up to 20"), "{}", told[1]);
    assert!(!told[1].contains("Only the answers"), "{}", told[1]);

    // The same answers, but each coupon counted once.
    c.counts_once.store(true, Ordering::SeqCst);
    let steps = vec![
        confirm("w1", race(&url)),
        confirm("w2", with_readback(&url)),
        finish_worker("w3"),
    ];
    let (_, told) = one_worker(steps, WritePolicy::Allow).await;
    assert!(told[1].contains("Only the answers were counted"));
    assert!(told[2].contains("CANNOT TELL"), "{}", told[2]);
    assert!(told[2].contains("moved no further"), "{}", told[2]);
}

#[tokio::test]
async fn codes_are_spent_once_for_the_test_and_once_for_the_proof() {
    let (url, c) = coupons().await;
    let steps = vec![
        confirm("w1", with_values(&url, 7)),
        confirm("w2", with_values(&url, 8)),
        finding("w3", "race", "r5", "r1"),
        finish_worker("w4"),
    ];
    let (dir, run, told) = saved_by("race-codes", steps, WritePolicy::Allow).await;
    assert!(told[1].contains("at least 8 different"), "{}", told[1]);
    assert!(told[2].contains("SHOWN"), "{}", told[2]);
    assert!(told[3].contains("CONFIRMED"), "{}", told[3]);
    assert_eq!(run.ledger.len(), 2 * 4 * 4);
    assert_eq!(c.used.lock().unwrap().len(), 8);
    drop(run);
    let sent = c.used.lock().unwrap().len();
    let r = retest_all(&dir).await;
    assert_eq!(r.verdict, Verdict::Inconclusive);
    assert!(r.reason.contains("are spent"), "{}", r.reason);
    assert_eq!(c.used.lock().unwrap().len(), sent);

    let new = |from: usize, n: usize| (from..from + n).map(|n| format!("new{n}")).collect();
    let r = retest_with(&dir, new(0, 4)).await;
    assert_eq!(r.verdict, Verdict::Reproduced, "{}", r.reason);
    c.fixed.store(true, Ordering::SeqCst);
    let r = retest_with(&dir, new(4, 4)).await;
    assert_eq!(r.verdict, Verdict::Inconclusive, "too few to tell");
    let r = retest_with(&dir, new(8, 16)).await;
    assert_eq!(r.verdict, Verdict::Fixed, "{}", r.reason);
}

#[tokio::test]
async fn a_limit_that_holds_is_no_finding_and_a_hidden_write_needs_leave() {
    let (url, c) = coupons().await;
    c.fixed.store(true, Ordering::SeqCst);
    let steps = vec![confirm("w1", race(&url)), finish_worker("w2")];
    let (_, told) = one_worker(steps, WritePolicy::Allow).await;
    assert!(told[1].contains("CANNOT TELL"), "{}", told[1]);
    assert!(told[1].contains("none of 4 races"), "{}", told[1]);

    // A harmless request does not hide that the setup writes.
    let mut get = race(&url);
    get["method"] = json!("GET");
    let steps = vec![
        confirm("w1", race(&url)),
        confirm("w2", get),
        finish_worker("w3"),
    ];
    let (run, told) = one_worker(steps, WritePolicy::Deny).await;
    assert_eq!(told[2].matches("requests are disabled").count(), 2);
    assert_eq!(run.ledger.len(), 0);
}

// ---------- OpenID Connect ----------

/// A provider. `strict` checks what it should.
async fn provider(strict: bool) -> String {
    provider_with(strict, None).await
}

/// `secret`: what the client needs, and whether it goes in the form.
async fn provider_with(strict: bool, secret: Option<(&'static str, bool)>) -> String {
    /// What was asked for, and whether the code was used.
    type Code = (HashMap<String, String>, bool);
    let codes: Arc<Mutex<HashMap<String, Code>>> = Arc::default();
    let form = |t: &[u8]| -> HashMap<String, String> {
        url::form_urlencoded::parse(t).into_owned().collect()
    };
    let answer = move |r: Req| {
        let codes = codes.clone();
        async move {
            let (head, body) = r.into_parts();
            let host = head.headers["host"].to_str().unwrap().to_string();
            if head.uri.path().starts_with("/.well-known/") {
                return json!({
                    "issuer": format!("http://{host}"),
                    "authorization_endpoint": format!("http://{host}/auth"),
                    "token_endpoint": format!("http://{host}/token"),
                    "code_challenge_methods_supported": ["S256"]
                })
                .to_string()
                .into_response();
            }
            if head.uri.path() == "/auth" {
                let q = form(head.uri.query().unwrap_or("").as_bytes());
                return authorize(strict, q, &codes);
            }
            let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
            let mut f = form(&body);
            if let Some((secret, in_form)) = secret {
                let basic = crate::identities::basic_auth("shop", secret);
                let by_header = head
                    .headers
                    .get("authorization")
                    .is_some_and(|h| h.to_str().unwrap() == format!("Basic {basic}"));
                let by_form = f.get("client_secret").is_some_and(|s| s == secret);
                let ok = if in_form { by_form } else { by_header };
                if strict && !ok {
                    let why = r#"{"error":"invalid_client"}"#;
                    return (StatusCode::UNAUTHORIZED, why).into_response();
                }
                f.remove("client_secret");
            }
            redeem(strict, &f, &codes)
        }
    };
    fn authorize(
        strict: bool,
        q: HashMap<String, String>,
        codes: &Mutex<HashMap<String, Code>>,
    ) -> Response {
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
        codes.lock().unwrap().insert(code, (q, false));
        (StatusCode::FOUND, [("location", to)]).into_response()
    }
    fn redeem(
        strict: bool,
        f: &HashMap<String, String>,
        codes: &Mutex<HashMap<String, Code>>,
    ) -> Response {
        let get = |k: &str| f.get(k).cloned().unwrap_or_default();
        let mut all = codes.lock().unwrap();
        let Some((asked, used)) = all.get_mut(&get("code")) else {
            return (StatusCode::BAD_REQUEST, "no such code").into_response();
        };
        let hash = digest(&SHA256, get("code_verifier").as_bytes());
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
        json!({ "access_token": "access-token-1", "id_token": id })
            .to_string()
            .into_response()
    }
    start(axum::Router::new().fallback(answer)).await
}

async fn checked(
    url: &str,
    writes: WritePolicy,
    change: impl FnOnce(&mut Value),
) -> (std::result::Result<String, String>, Arc<Run>) {
    checked_as(url, writes, Vec::new(), change).await
}

async fn checked_as(
    url: &str,
    writes: WritePolicy,
    identities: Vec<crate::identities::IdentitySpec>,
    change: impl FnOnce(&mut Value),
) -> (std::result::Result<String, String>, Arc<Run>) {
    let mut setup = Setup::new(MockHttpClient::new().client());
    setup.writes = writes;
    setup.identities = identities;
    let run = make_run(setup);
    let mut call = json!({
        "url": url, "redeem": true,
        "authorization_url": format!(
            "{url}/auth?client_id=shop&redirect_uri=https%3A%2F%2Fapp.test%2Fcb&response_type=code\
             &scope=openid&state=s&nonce=n&code_challenge=c&code_challenge_method=S256"
        )
    });
    change(&mut call);
    let input = serde_json::from_value(call).unwrap();
    let out = crate::checks::oidc::check(&run, 1, input).await;
    (out, run)
}

/// The line about one thing that was tried.
fn line<'a>(out: &'a str, what: &str) -> &'a str {
    let found = out.lines().find(|l| l.contains(what));
    found.unwrap_or_else(|| panic!("no line about {what:?} in {out}"))
}

#[tokio::test]
async fn a_careful_provider_has_nothing_accepted() {
    let url = provider(true).await;
    let (out, run) = checked(&url, WritePolicy::Allow, |_| {}).await;
    let out = out.unwrap();
    // The explanation at the end has the word too.
    let lines = out.lines().filter(|l| l.starts_with("- "));
    let bad: Vec<_> = lines
        .filter(|l| l.contains("ACCEPTED") || l.contains("CANNOT") || l.contains("nonce"))
        .collect();
    assert!(bad.is_empty(), "{bad:?}\n{out}");
    assert!(line(&out, "the same code again").contains("turned down"));
    let posts = run.ledger.map(|e| e.method == "POST");
    assert_eq!(posts.iter().filter(|p| **p).count(), 5);
}

#[tokio::test]
async fn a_careless_provider_is_seen_through() {
    let url = provider(false).await;
    let (out, run) = checked(&url, WritePolicy::Allow, |_| {}).await;
    let out = out.unwrap();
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
        let l = line(&out, what);
        assert!(l.contains("ACCEPTED"), "{l}");
    }
    assert!(line(&out, "= a foreign host (").contains("turned down"));
    line(&out, "does not carry the nonce");
    // Nothing went to the foreign addresses.
    let hosts = run.ledger.map(|e| e.host.clone());
    assert!(hosts.iter().all(|h| h == "127.0.0.1"), "{hosts:?}");
}

#[tokio::test]
async fn nothing_is_concluded_from_a_provider_that_has_not_decided() {
    let provider = provider(true).await;
    // Everyone is sent to the login first, whatever they ask.
    let login = axum::Router::new().fallback(async || "<h1>Please log in</h1>");
    let login = start(login).await;
    let (out, run) = checked(&provider, WritePolicy::Allow, |call| {
        call["authorization_url"] = json!(format!(
            "{login}/auth?client_id=x&redirect_uri=https://app.test/cb"
        ));
    })
    .await;
    assert!(out.as_ref().unwrap().contains("CANNOT TELL"), "{out:?}");
    assert!(!run.ledger.map(|e| e.method == "POST").contains(&true));
}

#[tokio::test]
async fn codes_are_exchanged_only_with_leave_and_nothing_goes_out_of_scope() {
    let url = provider(false).await;
    let (out, run) = checked(&url, WritePolicy::Deny, |_| {}).await;
    let out = out.unwrap();
    assert!(line(&out, "codes were not exchanged").contains("disabled"));
    assert!(line(&out, "no PKCE challenge").contains("ACCEPTED"));
    assert!(!run.ledger.map(|e| e.method == "POST").contains(&true));
    let (out, run) = checked("https://id.example.com", WritePolicy::Allow, |_| {}).await;
    assert!(out.is_err());
    assert_eq!(run.ledger.len(), 0);
}

#[tokio::test]
async fn a_client_secret_is_used_and_never_recorded() {
    const SECRET: &str = "s3cret+of/the shop";
    let account = || -> Vec<crate::identities::IdentitySpec> {
        serde_json::from_value(json!([{
            "name": "alice", "cookies": { "sid": "alice-session" },
            "client_secrets": { "shop": SECRET }
        }]))
        .unwrap()
    };
    for in_form in [false, true] {
        let url = provider_with(true, Some((SECRET, in_form))).await;
        let (out, _) = checked(&url, WritePolicy::Allow, |_| {}).await;
        let out = out.unwrap();
        assert!(
            line(&out, "CANNOT TELL").contains("client_secrets"),
            "{out}"
        );

        let (out, run) = checked_as(&url, WritePolicy::Allow, account(), |_| {}).await;
        let out = out.unwrap();
        line(&out, "control, a correct exchange");
        for what in [
            "the same code again",
            "without its PKCE verifier",
            "without the client secret",
            "with a wrong client secret",
        ] {
            let l = line(&out, what);
            assert!(l.contains("turned down"), "{l}");
        }
        let all = serde_json::to_string(&run.ledger.all()).unwrap();
        assert!(all.contains("[alice: client secret]"));
        let basic = crate::identities::basic_auth("shop", SECRET);
        for text in [&out, &all] {
            for secret in [SECRET, "s3cret%2Bof%2Fthe+shop", &basic] {
                assert!(!text.contains(secret), "{secret} in {text}");
            }
        }
    }
    // A provider that does not look at the secret.
    let url = provider_with(false, Some((SECRET, false))).await;
    let (out, _) = checked_as(&url, WritePolicy::Allow, account(), |_| {}).await;
    let out = out.unwrap();
    for what in ["without the client secret", "with a wrong client secret"] {
        let l = line(&out, what);
        assert!(l.contains("ACCEPTED"), "{l}");
    }
}
