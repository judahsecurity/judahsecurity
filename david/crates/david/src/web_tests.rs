//! Tests of several requests, and that the proof check repeats them as a
//! whole; the account matrix, filters, bodies and the login guard.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anthropic::transport::mock::MockHttpClient;
use axum::body::Bytes;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use david_core::Plan;
use david_core::proof::Verdict;
use serde_json::{Value, json};
use url::Url;

use super::probe_tests::{Params, page, run, sent, target};
use super::{Setup, make_run};
use crate::identities::IdentitySpec;
use crate::probe::{Base, fire};
use crate::run::{Run, WritePolicy};
use crate::tools::*;

async fn serve(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

/// The id after `mark` in what a tool said.
fn after(text: &str, mark: &str) -> String {
    let rest = &text[text
        .find(mark)
        .unwrap_or_else(|| panic!("{mark} in {text}"))
        + mark.len()..];
    rest.split([' ', ',', '.', ':']).next().unwrap().to_string()
}

/// The proof check, as `record_finding` and a retest run it.
async fn proved(run: &Run, proof: &str, quote: &str, control: &str, class: &str) -> Verdict {
    let plan = Plan::for_class(
        &run.ledger,
        &[proof.to_string()],
        &[quote.to_string()],
        Some(control),
        class,
    )
    .unwrap();
    let r = crate::prove::check(&run.sender(0), &plan).await;
    eprintln!("{}", r.reason);
    r.verdict
}

/// Records a request with a body.
async fn posted(run: &Run, url: &str, kind: &str, body: &str) -> String {
    let b = Base {
        method: "POST".into(),
        url: Url::parse(url).unwrap(),
        headers: vec![("Content-Type".into(), kind.into())],
        body: Some(body.as_bytes().to_vec()),
        identity: None,
    };
    fire(run, 0, &b).await.unwrap().id
}

#[tokio::test]
async fn a_condition_is_proved_by_repeating_the_test() {
    let (url, run) = (target().await, run(WritePolicy::Deny));
    let i = VerifySqliInput {
        request_id: sent(&run, &format!("{url}/cond?id=1"), false).await,
        param: "id".into(),
        place: None,
    };
    let got = crate::probe::sqli(&run, 0, i).await.unwrap();
    let (proof, control) = (after(&got, "recorded as "), after(&got, "give "));
    let quote = crate::measure::CONDITION_DECIDES;
    assert_eq!(
        proved(&run, &proof, quote, &control, "sqli").await,
        Verdict::Reproduced
    );
}

#[tokio::test]
async fn a_delay_is_proved_until_it_is_fixed() {
    let fixed = Arc::new(Mutex::new(false));
    let f = fixed.clone();
    let slow = move |q: Params| async move {
        let secs = q["id"]
            .split_once("SLEEP(")
            .and_then(|(_, r)| r.split(')').next()?.parse().ok())
            .unwrap_or(0);
        if !*f.lock().unwrap() {
            tokio::time::sleep(Duration::from_secs(secs)).await;
        }
        page("done")
    };
    let url = serve(axum::Router::new().route("/slow", get(slow))).await;
    let run = run(WritePolicy::Deny);
    let i = VerifyTimingInput {
        request_id: sent(&run, &format!("{url}/slow?id=1"), false).await,
        param: "id".into(),
        place: None,
        payload: "1 AND SLEEP({delay})".into(),
        delay_seconds: Some(1),
    };
    let got = crate::measure::timing(&run, 0, i).await.unwrap();
    let (proof, control) = (after(&got, "recorded as "), after(&got, "give "));
    let quote = crate::measure::DELAY_RAN;
    let check = async || proved(&run, &proof, quote, &control, "sqli").await;
    assert_eq!(check().await, Verdict::Reproduced);
    *fixed.lock().unwrap() = true;
    assert_eq!(check().await, Verdict::Fixed);
}

/// A shop whose codes work once; `/redeem` looks before it acts.
fn shop() -> axum::Router {
    let codes: Arc<Mutex<HashSet<String>>> = Arc::default();
    let (a, b, c) = (codes.clone(), codes.clone(), codes);
    axum::Router::new()
        .route(
            "/codes",
            post(move || async move {
                let code = format!("C{}", rand::random_range(100_000..999_999));
                a.lock().unwrap().insert(code.clone());
                json!({ "code": code }).to_string()
            }),
        )
        .route(
            "/redeem",
            post(move |q: Params| async move {
                let there = b.lock().unwrap().contains(&q["code"]);
                tokio::time::sleep(Duration::from_millis(80)).await;
                b.lock().unwrap().remove(&q["code"]);
                if there {
                    "credit added"
                } else {
                    "code is used"
                }
            }),
        )
        .route(
            "/sound",
            post(move |q: Params| async move {
                if c.lock().unwrap().remove(&q["code"]) {
                    "credit added"
                } else {
                    "code is used"
                }
            }),
        )
}

#[tokio::test]
async fn a_race_is_proved_with_a_new_code_each_time() {
    let url = serve(shop()).await;
    let run = run(WritePolicy::Allow);
    for (path, won) in [("redeem", true), ("sound", false)] {
        let setup = posted(&run, &format!("{url}/codes"), "text/plain", "").await;
        let made: Value =
            serde_json::from_str(&run.ledger.get(&setup).unwrap().response_body).unwrap();
        let code = made["code"].as_str().unwrap();
        let i = VerifyRaceInput {
            request_id: posted(&run, &format!("{url}/{path}?code={code}"), "text/plain", "").await,
            success: "credit added".into(),
            setup_request_id: Some(setup),
            take: Some(r#""code":"(\w+)""#.into()),
            copies: 5,
            http2: None,
        };
        let got = crate::measure::race(&run, 0, i).await.unwrap();
        assert_eq!(got.contains("verdict: confirmed"), won, "{got}");
        assert_eq!(got.contains("verdict: not_shown"), !won, "{got}");
        if won {
            let (proof, control) = (after(&got, "recorded as "), after(&got, "give "));
            let quote = crate::measure::RACE_WON;
            assert_eq!(
                proved(&run, &proof, quote, &control, "race-condition").await,
                Verdict::Reproduced
            );
        }
    }
}

/// Over HTTP/2 no copy is complete before all are there.
#[tokio::test]
async fn copies_share_one_http2_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/buy", listener.local_addr().unwrap());
    type Ended = (tokio::time::Instant, Vec<u8>);
    let ends: Arc<Mutex<Vec<Ended>>> = Arc::default();
    let seen = ends.clone();
    let conns = Arc::new(Mutex::new(0));
    let count = conns.clone();
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            *count.lock().unwrap() += 1;
            let mut c = h2::server::handshake(io).await.unwrap();
            while let Some(Ok((req, mut answer))) = c.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    let mut all = Vec::new();
                    while let Some(Ok(d)) = body.data().await {
                        all.extend_from_slice(&d);
                    }
                    seen.lock()
                        .unwrap()
                        .push((tokio::time::Instant::now(), all));
                    let head = axum::http::Response::builder()
                        .status(201)
                        .body(())
                        .unwrap();
                    let mut s = answer.send_response(head, false).unwrap();
                    s.send_data(Bytes::from_static(b"bought"), true).unwrap();
                });
            }
        }
    });
    let run = run(WritePolicy::Allow);
    for body in [Some(b"item=7".to_vec()), None] {
        ends.lock().unwrap().clear();
        let spec = crate::race::RaceSpec {
            method: "POST".into(),
            url: Url::parse(&url).unwrap(),
            host: "127.0.0.1".into(),
            headers: vec![],
            body: body.clone(),
            copies: 8,
            http2: Some(true),
        };
        let out = crate::race::race(&spec, run.net.allow_internal(), None)
            .await
            .unwrap();
        assert_eq!(out.protocol, "HTTP/2");
        assert!(
            out.exchanges
                .iter()
                .all(|e| e.status == Some(201) && e.response_body == "bought"),
            "{:?}",
            out.exchanges
        );
        let ends = ends.lock().unwrap();
        assert_eq!(ends.len(), 8);
        assert!(
            ends.iter()
                .all(|(_, b)| *b == body.clone().unwrap_or_default())
        );
        let spread = ends[7].0 - ends[0].0;
        assert!(spread < Duration::from_millis(50), "{spread:?}");
    }
    assert_eq!(*conns.lock().unwrap(), 2);
}

#[tokio::test]
async fn a_websocket_conversation_is_recorded_and_repeated() {
    use futures_util::{SinkExt as _, StreamExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/chat", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut ws = tokio_tungstenite::accept_async(io).await.unwrap();
                ws.send("welcome to support".into()).await.unwrap();
                while let Some(Ok(m)) = ws.next().await {
                    let Ok(t) = m.into_text() else { break };
                    let answer = match t.as_str() {
                        "history 1" => "your own history".to_string(),
                        "history 2" => "bob: my card is 4111".to_string(),
                        _ => break,
                    };
                    ws.send(answer.into()).await.unwrap();
                }
            });
        }
    });
    let input = |m: &[&str]| WebsocketInput {
        url: url.clone(),
        headers: vec![],
        messages: m.iter().map(|s| s.to_string()).collect(),
        listen_seconds: Some(1),
        as_identity: None,
    };
    let denied = run(WritePolicy::Deny);
    let got = crate::socket::open(&denied, 0, input(&[])).await.unwrap();
    assert!(
        got.contains("connected") && got.contains("< welcome to support"),
        "{got}"
    );
    let e = crate::socket::open(&denied, 0, input(&["history 1"])).await;
    assert!(e.unwrap_err().contains("disabled for this run"));

    let run = run(WritePolicy::Allow);
    for n in ["history 2", "history 1"] {
        crate::socket::open(&run, 0, input(&[n])).await.unwrap();
    }
    assert!(
        run.ledger
            .get("r1")
            .unwrap()
            .contains("> history 2\n< bob: my card")
    );
    assert_eq!(
        proved(&run, "r1", "bob: my card is 4111", "r2", "info-disclosure").await,
        Verdict::Reproduced
    );
}

/// A front end that puts what is left of one visitor's request in front of
/// the next one's.
#[tokio::test]
async fn smuggling_is_proved_on_another_connection() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let left: Arc<Mutex<String>> = Arc::default();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = listener.accept().await {
            let left = left.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = c.read(&mut buf).await {
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let text = std::mem::take(&mut *left.lock().unwrap()) + &text;
                    if let Some((_, rest)) = text.split_once("0\r\n\r\n") {
                        *left.lock().unwrap() = rest.to_string();
                    }
                    let path = text.split(' ').nth(1).unwrap().to_string();
                    let body = format!("this is the page {path}");
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    c.write_all(answer.as_bytes()).await.unwrap();
                }
            });
        }
    });
    let run = run(WritePolicy::Allow);
    let input = |hidden: &str| RawRequestInput {
        url: url.clone(),
        requests: vec![
            format!(
                "POST /a HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 30\r\n\
                 Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n{hidden}"
            ),
            "GET /mine HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".into(),
        ],
        separate_connections: true,
        as_identity: None,
    };
    crate::raw::send(&run, 0, input("GET /hidden HTTP/1.1\r\nX: "))
        .await
        .unwrap();
    crate::raw::send(&run, 0, input("")).await.unwrap();
    assert!(run.ledger.get("r4").unwrap().contains("the page /mine"));
    assert_eq!(
        proved(
            &run,
            "r2",
            "this is the page /hidden",
            "r4",
            "request-smuggling"
        )
        .await,
        Verdict::Reproduced
    );
}

/// A server that holds the provider's public key as text and lets the token
/// choose the algorithm.
#[tokio::test]
async fn a_published_key_used_as_a_secret_is_found() {
    use aws_lc_rs::encoding::{AsDer as _, PublicKeyX509Der};
    use aws_lc_rs::signature::KeyPair as _;
    let pair = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let key = pair.public_key();
    let der: PublicKeyX509Der = key.as_der().unwrap();
    let b64 = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        lines.join("\n")
    );
    let jwks = json!({"keys": [{"kty": "RSA", "kid": "k1",
        "n": B64.encode(key.modulus().big_endian_without_leading_zero()),
        "e": B64.encode(key.exponent().big_endian_without_leading_zero())}]});
    let real = format!(
        "{}.{}.cmVhbC1zaWduYXR1cmU",
        B64.encode(r#"{"alg":"RS256","kid":"k1"}"#),
        B64.encode(r#"{"sub":"alice","exp":4000000000}"#)
    );
    let good = real.clone();
    let me = move |h: HeaderMap| async move {
        let t = h
            .get("authorization")
            .and_then(|v| v.to_str().ok()?.strip_prefix("Bearer ").map(str::to_string))
            .unwrap_or_default();
        let hs = t.rsplit_once('.').is_some_and(|(signed, sig)| {
            let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, pem.as_bytes());
            let alg = crate::jwt::part(&t, 0).is_some_and(|h| h["alg"] == "HS256");
            let sig = B64.decode(sig).unwrap_or_default();
            alg && aws_lc_rs::hmac::verify(&k, signed.as_bytes(), &sig).is_ok()
        });
        if hs || t == good {
            (StatusCode::OK, "alice@shop.example, balance 12")
        } else {
            (StatusCode::UNAUTHORIZED, "log in")
        }
    };
    let url = serve(axum::Router::new().route("/me", get(me)).route(
        "/.well-known/jwks.json",
        get(move || async move { jwks.to_string() }),
    ))
    .await;
    let run = run(WritePolicy::Deny);
    let b = Base {
        method: "GET".into(),
        url: Url::parse(&format!("{url}/me")).unwrap(),
        headers: vec![("Authorization".into(), format!("Bearer {real}"))],
        body: None,
        identity: None,
    };
    let request_id = fire(&run, 0, &b).await.unwrap().id;
    let got = crate::jwt::verify(&run, 0, VerifyJwtInput { request_id })
        .await
        .unwrap();
    assert!(
        got.contains("verdict: confirmed. The server accepts a token with the published key,"),
        "{got}"
    );
    assert!(got.contains("a key of our own in its header: 401"), "{got}");
    assert!(got.contains("kid naming an empty file: 401"), "{got}");
}

#[tokio::test]
async fn a_body_tells_what_it_checks() {
    let app = axum::Router::new().route(
        "/users",
        post(|b: Bytes| async move {
            let b: Value = serde_json::from_slice(&b).unwrap();
            let bad = |why: &str| (StatusCode::BAD_REQUEST, why.to_string()).into_response();
            if !b["email"].is_string() {
                return bad("email must be text");
            }
            if b["age"].is_object() {
                return (StatusCode::INTERNAL_SERVER_ERROR, "oops").into_response();
            }
            let mut out = json!({"email": b["email"], "id": rand::random_range(1..999_999)});
            if !b["role"].is_null() {
                out["role"] = b["role"].clone();
            }
            axum::Json(out).into_response()
        }),
    );
    let url = serve(app).await;
    let run = run(WritePolicy::Allow);
    let i = ProbeBodyInput {
        request_id: posted(
            &run,
            &format!("{url}/users"),
            "application/json",
            r#"{"email":"a@b.example","age":3}"#,
        )
        .await,
        object: None,
        names: vec![],
        unique: vec!["email".into()],
    };
    let got = crate::body::probe(&run, 0, i).await.unwrap();
    for want in [
        "email: REQUIRED",
        "its type is checked",
        "age: not required",
        "SERVER ERROR for object",
        "role: RECOGNIZED",
    ] {
        assert!(got.contains(want), "{want}\n{got}");
    }
    assert_eq!(got.matches("RECOGNIZED").count(), 1, "{got}");
    assert!(run.ledger.len() <= 61);
}

#[tokio::test]
async fn a_filter_is_walked_around_or_left_alone() {
    let answer = |q: &str| -> Response {
        if q.contains("UNION SELECT") {
            (StatusCode::FORBIDDEN, "Request blocked").into_response()
        } else {
            page("items")
        }
    };
    let hits = Arc::new(Mutex::new(0));
    let app = axum::Router::new()
        .route(
            "/items",
            get(move |q: Params| async move { answer(&q["id"]) }),
        )
        // Blocks the sender for good after the first hit.
        .route(
            "/strict",
            get(move |q: Params| async move {
                let mut n = hits.lock().unwrap();
                *n += usize::from(q["id"].contains("UNION"));
                if *n > 0 {
                    (StatusCode::FORBIDDEN, "Request blocked").into_response()
                } else {
                    page("items")
                }
            }),
        );
    let url = serve(app).await;
    let run = run(WritePolicy::Deny);
    let ask = async |path: &str, payload: &str| {
        let i = ProbeFilterInput {
            request_id: sent(&run, &format!("{url}/{path}?id=1"), false).await,
            param: "id".into(),
            place: None,
            payload: payload.into(),
        };
        crate::filter::probe(&run, 0, i).await.unwrap()
    };
    let got = ask("items", "1 UNION SELECT 2").await;
    for want in [
        "none alone",
        "SQL comments for spaces: PASSES",
        "mixed case: PASSES",
        "after 6 KB of padding: refused",
    ] {
        assert!(got.contains(want), "{want}\n{got}");
    }
    assert!(ask("items", "harmless").await.contains("no filter"));
    let before = run.ledger.len();
    assert!(ask("strict", "1 UNION SELECT 2").await.contains("stopped:"));
    assert_eq!(run.ledger.len() - before, 4);
}

fn two_accounts() -> Arc<Run> {
    let mut s = Setup::new(MockHttpClient::new().client());
    s.writes = WritePolicy::Allow;
    s.identities = ["alice", "bob"]
        .map(|n| {
            serde_json::from_value::<IdentitySpec>(json!({
                "name": n, "headers": {"Authorization": format!("Bearer token-of-{n}")},
                "markers": [format!("{n}@shop.example")]
            }))
            .unwrap()
        })
        .to_vec();
    make_run(s)
}

#[tokio::test]
async fn the_matrix_shows_who_reads_what() {
    let app = axum::Router::new().route(
        "/{what}/{id}",
        get(
            |Path((what, id)): Path<(String, u32)>, h: HeaderMap| async move {
                let who = h
                    .get("authorization")
                    .and_then(|v| v.to_str().ok()?.strip_prefix("Bearer token-of-"));
                let data = format!("order {id} of alice@shop.example, 3 chairs");
                match (what.as_str(), who) {
                    ("news", _) => "a sale on chairs".into_response(),
                    (_, None) => StatusCode::UNAUTHORIZED.into_response(),
                    ("private", Some("bob")) => StatusCode::FORBIDDEN.into_response(),
                    _ => data.into_response(),
                }
            },
        ),
    );
    let url = serve(app).await;
    let run = two_accounts();
    for path in ["open/1", "open/2", "private/1", "news/1"] {
        let b = Base {
            method: "GET".into(),
            url: Url::parse(&format!("{url}/{path}")).unwrap(),
            headers: vec![],
            body: None,
            identity: run.identities.get("alice"),
        };
        fire(&run, 0, &b).await.unwrap();
    }
    let got = crate::matrix::run_matrix(&run, 0, Default::default())
        .await
        .unwrap();
    assert!(got.contains("3 route(s), 6 request(s) sent"), "{got}");
    assert_eq!(got.matches("EXPOSED").count(), 1, "{got}");
    assert!(got.contains("EXPOSED: bob gets alice's marker"), "{got}");
    assert!(got.contains("/news/1 (public)"), "{got}");
    assert!(!got.contains("SAME:"), "{got}");
    // Asked again, everything is known.
    let got = crate::matrix::run_matrix(&run, 0, Default::default())
        .await
        .unwrap();
    assert!(got.contains(" 0 request(s) sent"), "{got}");
}

#[tokio::test]
async fn a_given_account_is_not_locked() {
    let tries: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
    let seen = tries.clone();
    let app = axum::Router::new().route(
        "/login",
        post(
            move |axum::Form(f): axum::Form<HashMap<String, String>>| async move {
                *seen.lock().unwrap().entry(f["user"].clone()).or_default() += 1;
                StatusCode::UNAUTHORIZED
            },
        ),
    );
    let url = serve(app).await;
    let run = two_accounts();
    run.net.logins().protect(run.identities.login_names());
    let login = |user: &str, p: &str| Base {
        method: "POST".into(),
        url: Url::parse(&format!("{url}/login")).unwrap(),
        headers: vec![(
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        body: Some(format!("user={user}&password={p}").into_bytes()),
        identity: None,
    };
    for k in 0..4 {
        let p = format!("guess{k}");
        let r = fire(&run, 0, &login("alice@shop.example", &p)).await;
        assert_eq!(r.is_ok(), k < 2, "{k}");
        fire(&run, 0, &login("someone", &p)).await.unwrap();
    }
    // Copies of one login are held as well, also in a race and by hand.
    let race = RaceRequestsInput {
        method: "POST".into(),
        url: format!("{url}/login"),
        headers: vec![],
        body: Some("user=bob@shop.example&password=x".into()),
        form: vec![],
        copies: 5,
        http2: None,
        as_identity: None,
    };
    let e = crate::worker::race_requests(&run, 0, race).await;
    assert!(e.unwrap_err().contains("could lock it"));
    let raw = RawRequestInput {
        url: url.clone(),
        requests: vec![
            "POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nuser=alice@shop.example&password=x"
                .into(),
        ],
        separate_connections: false,
        as_identity: None,
    };
    assert!(crate::raw::send(&run, 0, raw).await.is_err());
    let tries = tries.lock().unwrap();
    assert_eq!(tries["alice@shop.example"], 2);
    assert_eq!(tries["someone"], 4);
    assert!(!tries.contains_key("bob@shop.example"));
}
