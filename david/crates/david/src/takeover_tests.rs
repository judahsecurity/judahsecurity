//! A person signing an account in, against a stand-in for the relay and, on
//! request, the real one.

use super::login_tests::{PASS, USER, alice, holds_no_secret, kept, site_with, visit_as_alice};
use super::*;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use tokio::sync::Notify;

use crate::takeover::{Request, handle};

const RELAY_TOKEN: &str = "t0ken-for-the-stand-in-relay";

/// A relay whose browser runs until it is told to end. `text` is the page the
/// person leaves behind.
async fn relay(site: String, elements: &'static str) -> (String, Arc<Mutex<Vec<Value>>>) {
    let asks: Arc<Mutex<Vec<Value>>> = Default::default();
    let live: Arc<Mutex<Option<String>>> = Default::default();
    let end = Arc::new(Notify::new());
    let (seen, live2, end2) = (asks.clone(), live.clone(), end.clone());
    let run = move |Json(body): Json<Value>| {
        let (live, end, site) = (live.clone(), end.clone(), site.clone());
        async move {
            assert_eq!(body["method_policy"]["allow_writes"], true);
            assert!(body["timeout_sec"].as_f64().unwrap() > 500.0);
            *live.lock().unwrap() = Some(body["browser_live"].as_str().unwrap().to_string());
            end.notified().await;
            *live.lock().unwrap() = None;
            let page = json!({
                "status": 200, "url": format!("{site}/home?code=session-value-code"), "title": "In",
                "steps": [{ "step": "open", "ok": true, "result": "" }], "not_run": 0,
                "text": "Welcome", "dialogs": [], "elements": elements, "console": [],
                "session": { "cookies": { "sid": "session-value-cookie" }, "removed": [], "local_storage": {} },
            });
            let typed = |method: &str, path: &str, body: &str, answer: &str| {
                json!({
                    "request": { "method": method, "url": format!("{site}{path}"),
                                 "headers": { "Cookie": "sid=session-value-cookie" }, "body": body },
                    "response": { "status": 302, "headers": { "Location": "/cb?code=session-value-code" },
                                  "body": answer },
                })
            };
            Json(json!({
                "ok": true, "exit_code": 0, "stdout": page.to_string(), "requests_sent": 1, "egress": [],
                "exchanges": [
                    typed("POST", "/login", "user=alice&password=By-hand-1", "<p>ok</p>"),
                    typed("POST", "/otp", "{\"otp\":\"By-hand-2\",\"n\":[7731]}", "{\"r\":\"session-value-long-one\"}"),
                    typed("POST", "/odd", "By-hand-3", ""),
                    typed("GET", "/cb?code=session-value-code&page=2", "", ""),
                ],
            }))
        }
    };
    let drive = move |Json(body): Json<Value>| {
        let (seen, live, end) = (seen.clone(), live2.clone(), end2.clone());
        async move {
            if live.lock().unwrap().as_deref() != body["live"].as_str() {
                return (StatusCode::NOT_FOUND, Json(json!({}))).into_response();
            }
            let ask = body["ask"].clone();
            seen.lock().unwrap().push(ask.clone());
            if ask["end"] == true {
                end.notify_one();
                return Json(json!({ "ended": true })).into_response();
            }
            Json(
                json!({ "frame": "/9j/AA", "url": "http://x/", "title": "Sign in", "tabs": 1,
                         "seconds_left": 500 }),
            )
            .into_response()
        }
    };
    let features = json!({ "features":
        ["scope_rules", "browser_steps", "browser_session", "browser_live"] });
    let app = Router::new()
        .route("/healthz", get(move || async move { Json(features) }))
        .route("/run", post(run))
        .route("/live", post(drive));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, asks)
}

type Told = tokio::sync::mpsc::UnboundedReceiver<Value>;

/// A run whose account has no password.
fn a_run(site: &str, relay: Option<String>) -> (Arc<Run>, Told) {
    let (events, told) = crate::events::Events::channel();
    let mut setup = Setup::new(MockHttpClient::new().client());
    setup.identities = vec![alice("", Some(format!("{site}/login")))];
    setup.events = events;
    setup.sandbox = relay.map(|r| crate::sandbox::SandboxClient::new(r, RELAY_TOKEN).unwrap());
    (make_run(setup), told)
}

async fn ask(run: &Arc<Run>, v: Value) -> Result<Value, String> {
    let req: Request = serde_json::from_value(v).unwrap();
    handle(run, req).await
}

/// Opens the browser and waits until it shows the page.
async fn opened(run: &Arc<Run>) -> Value {
    let v = ask(
        run,
        json!({ "action": "open", "identity": "alice", "by": "user 1" }),
    )
    .await;
    assert_eq!(v.unwrap()["state"], "open");
    for _ in 0..50 {
        let v = ask(run, json!({ "action": "act" })).await.unwrap();
        if v.get("frame").is_some() {
            return v;
        }
        assert_eq!(v["state"], "starting");
    }
    panic!("it never opened");
}

fn events(told: &mut Told) -> Vec<Value> {
    std::iter::from_fn(|| told.try_recv().ok())
        .filter(|e| e["type"] == "david_takeover")
        .collect()
}

#[tokio::test]
async fn a_person_signs_in_what_david_cannot() {
    let (site, _) = site_with("").await;
    let (relay, asks) = relay(site.clone(), "- #q  type=search").await;
    let (run, mut told) = a_run(&site, Some(relay));
    crate::logins::at_start(&run.sender(0)).await;
    assert!(
        run.ledger.all().is_empty(),
        "nothing to try without a password"
    );
    crate::takeover::offer_missing(&run);
    let e = events(&mut told);
    assert_eq!(
        (&e[0]["state"], &e[0]["identity"]),
        (&json!("offered"), &json!("alice"))
    );
    assert!(run.identities.sign_ins().contains("only a person"));

    // A worker asks and waits; the person comes.
    let waiting = {
        let run = run.clone();
        let i =
            serde_json::from_value(json!({ "identity": "alice", "why": "no password" })).unwrap();
        tokio::spawn(async move { crate::takeover::ask_to_sign_in(&run, i).await })
    };
    let page = opened(&run).await;
    assert_eq!(
        (&page["state"], &page["title"]),
        (&json!("open"), &json!("Sign in"))
    );
    let twice = ask(
        &run,
        json!({ "action": "open", "identity": "alice", "by": "user 1" }),
    )
    .await;
    assert!(twice.unwrap_err().contains("already open"));
    let input = json!([{ "do": "text", "text": "By-hand-1" }]);
    ask(&run, json!({ "action": "act", "inputs": input }))
        .await
        .unwrap();
    assert!(asks.lock().unwrap().iter().any(|a| a["inputs"] == input));
    let end = ask(&run, json!({ "action": "close", "keep": true }))
        .await
        .unwrap();
    assert_eq!(
        (&end["state"], &end["ok"]),
        (&json!("closed"), &json!(true)),
        "{end}"
    );
    assert!(end["offers"].as_array().unwrap().is_empty());
    assert!(waiting.await.unwrap().unwrap().contains("a person did it"));

    let id = run.identities.resolve_name(Some("alice")).unwrap().unwrap();
    assert_eq!(id.cookies()["sid"], "session-value-cookie");
    assert_eq!(run.identities.sign_ins(), "- alice: signed in");
    let notes = run.control.steering.lock().unwrap().join(" ");
    assert!(notes.contains("signed alice in by hand"));
    // Names of fields are kept, never what was typed, in no record or event.
    let all = kept(&run);
    assert!(all.contains("user=[hidden]&password=[hidden]"), "{all}");
    assert!(all.contains("page=2") && all.contains("code=hidden"));
    let rest: Vec<Value> = std::iter::from_fn(|| told.try_recv().ok()).collect();
    for text in [&all, &notes, &json!(rest).to_string()] {
        holds_no_secret(text);
        assert!(
            !text.contains("By-hand") && !text.contains("7731"),
            "{text}"
        );
        assert!(!text.contains("/9j/"), "a picture was kept");
    }
    assert!(
        run.ledger
            .all()
            .iter()
            .all(|e| e.visit.is_some() || e.replay.is_none())
    );
}

#[tokio::test]
async fn a_browser_that_shows_no_session_signs_nobody_in() {
    let (site, _) = site_with("").await;
    // The sign-in page is still there.
    let (relay, _) = relay(site.clone(), "- #p  type=password").await;
    let (run, mut told) = a_run(&site, Some(relay));
    opened(&run).await;
    let end = ask(&run, json!({ "action": "close", "keep": true }))
        .await
        .unwrap();
    assert_eq!(end["ok"], false);
    assert!(end["message"].as_str().unwrap().contains("still asked"));
    opened(&run).await;
    let end = ask(&run, json!({ "action": "close", "keep": false }))
        .await
        .unwrap();
    assert!(end["message"].as_str().unwrap().contains("without keeping"));
    assert!(run.identities.resolve_name(Some("alice")).is_err());
    assert!(run.control.steering.lock().unwrap().is_empty());
    let states: Vec<Value> = events(&mut told)
        .iter()
        .map(|e| e["state"].clone())
        .collect();
    assert_eq!(states, ["open", "closed", "open", "closed"]);
}

#[tokio::test]
async fn what_a_person_may_open_is_limited() {
    let (site, _) = site_with("").await;
    let (run, _told) = a_run(&site, None);
    let open = |more: Value| {
        let mut v = json!({ "action": "open", "identity": "alice", "by": "user 1" });
        v.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        v
    };
    assert!(
        ask(&run, open(json!({})))
            .await
            .unwrap_err()
            .contains("no sandbox")
    );
    assert!(!crate::takeover::possible(&run));

    let (relay, _) = relay(site.clone(), "").await;
    let (run, _told) = a_run(&site, Some(relay));
    for (more, why) in [
        (json!({ "identity": "bob" }), "no identity"),
        (json!({ "identity": "anonymous" }), "choose one"),
        (json!({ "url": "http://evil.example/login" }), "scope"),
        (json!({ "by": " " }), "recorded"),
    ] {
        let e = ask(&run, open(more)).await.unwrap_err();
        assert!(e.contains(why), "{e}");
    }
    let closed = ask(&run, json!({ "action": "act" })).await.unwrap();
    assert_eq!(closed["state"], "closed");

    // Declined: the worker goes on, and does not ask again.
    let i = || serde_json::from_value(json!({ "identity": "alice", "why": "2FA" })).unwrap();
    let asking = {
        let (run, i) = (run.clone(), i());
        tokio::spawn(async move { crate::takeover::ask_to_sign_in(&run, i).await })
    };
    while ask(&run, json!({ "action": "status" })).await.unwrap()["offers"] == json!([]) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    ask(&run, json!({ "action": "decline", "identity": "alice" }))
        .await
        .unwrap();
    assert!(asking.await.unwrap().unwrap_err().contains("left_open"));
    assert!(crate::takeover::ask_to_sign_in(&run, i()).await.is_err());
}

/// Over the service, with its token only.
#[tokio::test]
async fn the_service_passes_the_browser_on() {
    let (backend, _seen) = serve_full(200).await;
    let never = Arc::new(Notify::new());
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![Reply {
            body: end_turn("p1", "ok"),
            signal: None,
            wait_for: Some(never),
        }],
        vec![],
    );
    let svc = start_service(&mock, &backend).await;
    let http = reqwest::Client::new();
    let mut body = start_body("sess-b", "app.example.com");
    body["identities"] = json!([{ "name": "alice", "login":
        { "username": USER, "url": "https://app.example.com/login" } }]);
    let r = http
        .post(format!("{svc}/v1/runs"))
        .bearer_auth(SERVICE_TOKEN)
        .json(&body);
    assert_eq!(r.send().await.unwrap().status(), 202);
    let ask = |id: &str, token: &str, v: Value| {
        http.post(format!("{svc}/v1/runs/{id}/browser"))
            .bearer_auth(token)
            .json(&v)
            .send()
    };
    let status = json!({ "action": "status" });
    assert_eq!(
        ask("sess-b", "wrong", status.clone())
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        ask("other", SERVICE_TOKEN, status.clone())
            .await
            .unwrap()
            .status(),
        404
    );
    let r = ask("sess-b", SERVICE_TOKEN, status).await.unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(
        (&v["state"], &v["accounts"]),
        (&json!("closed"), &json!(["alice"]))
    );
    let open = json!({ "action": "open", "identity": "alice", "by": "user 1" });
    let r = ask("sess-b", SERVICE_TOKEN, open).await.unwrap();
    assert_eq!(r.status(), 409);
    assert!(
        r.json::<Value>().await.unwrap()["error"]
            .as_str()
            .unwrap()
            .contains("no sandbox")
    );
}

/// The same with the sandbox and its Chromium; see
/// `a_real_browser_runs_the_payload` for how to start it.
#[tokio::test]
#[ignore = "needs the probe sandbox"]
async fn a_person_drives_a_real_browser() {
    const APP: &str = "<style>input{position:fixed;left:0;width:100%;height:30%}</style>
        <input id=u style='top:0'><input id=p type=password style='top:50%'><script>
        p.onkeydown = e => { if (e.key === 'Enter') fetch('/api/login', { method: 'POST',
          body: JSON.stringify({ email: u.value, password: p.value }) }).then(r => r.json()).then(j => {
            localStorage.auth = j.data.access_token; document.body.textContent = 'Your orders'; }) }</script>";
    let (site, state) = site_with(APP).await;
    let (mut run, _told) = a_run(&site, None);
    Arc::get_mut(&mut run).unwrap().sandbox = crate::sandbox::SandboxClient::from_env().unwrap();
    let url = format!("{site}/script/login");
    let open = json!({ "action": "open", "identity": "alice", "by": "user 1", "url": url });
    ask(&run, open).await.unwrap();
    let act = |inputs: Value| ask(&run, json!({ "action": "act", "inputs": inputs }));
    let started = std::time::Instant::now();
    while act(json!([])).await.unwrap().get("frame").is_none() {
        assert!(started.elapsed().as_secs() < 30);
    }
    let click = |y: f64| {
        [
            json!({ "do": "down", "x": 0.5, "y": y }),
            json!({ "do": "up", "x": 0.5, "y": y }),
        ]
    };
    let text = |t: &str| json!({ "do": "text", "text": t });
    let typed = [&click(0.1)[..], &[text(USER)], &click(0.6), &[text(PASS)]].concat();
    let page = act(json!(typed)).await.unwrap();
    assert!(page["frame"].as_str().unwrap().len() > 1_000, "{page}");
    let asked = std::time::Instant::now();
    act(json!([{ "do": "key", "key": "Enter" }])).await.unwrap();
    println!("one picture took {:?}", asked.elapsed());
    while state.lock().unwrap().issued == 0 {
        act(json!([])).await.unwrap();
    }
    act(json!([])).await.unwrap();
    let end = ask(&run, json!({ "action": "close", "keep": true }))
        .await
        .unwrap();
    assert_eq!(end["ok"], true, "{end}");
    let me = visit_as_alice(&run, format!("{site}/api/me")).await;
    assert_eq!(me.status, Some(200));
    holds_no_secret(&kept(&run));
}
