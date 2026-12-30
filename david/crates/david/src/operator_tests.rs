//! What a person supplies: files to read, a sign-in by hand; and bytes a
//! worker writes itself.

use super::*;
use axum::routing::{get, post};
use axum::{Json, Router};
use david_core::Verification;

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
async fn work(
    calls: Vec<(&str, Value)>,
    change: impl FnOnce(&mut Setup),
    during: impl AsyncFnOnce(Arc<Run>),
) -> (Arc<Run>, Vec<Value>) {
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
    change(&mut setup);
    let run = make_run(setup);
    let (done, ()) = tokio::join!(crate::engine::execute(run.clone()), during(run.clone()));
    done.unwrap();
    assert_eq!(mock.remaining(), 0);
    let mut sent = requests_of(&mock, "You are the planner");
    sent.truncate(1);
    sent.extend(requests_of(&mock, "You are a worker"));
    (run, sent)
}

fn source() -> crate::material::Material {
    let dir = std::env::temp_dir().join(format!("david-op-{:016x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("app.js"),
        "app.get('/api/users/:id', (req, res) => {\n  res.send(db.query(\"SELECT * FROM users WHERE id = '\" + req.params.id));\n});\n",
    )
    .unwrap();
    let m = crate::material::Material::load(std::slice::from_ref(&dir), None);
    std::fs::remove_dir_all(dir).unwrap();
    m.unwrap().unwrap()
}

fn finding(ids: Value, quotes: Value, control: Option<&str>) -> (&'static str, Value) {
    (
        "record_finding",
        json!({
            "title": "SQL injection in users", "severity": "high", "vuln_type": "sqli",
            "host": "127.0.0.1", "description": "d", "reproduction": "r",
            "request_ids": ids, "quotes": quotes, "control_request_id": control
        }),
    )
}

/// The source leads to the place, the running target proves it, and the
/// finding cites both. Without a request it stays unverified.
#[tokio::test]
async fn a_finding_from_source_is_proved_on_the_target() {
    let (url, _) = serve(|path| match path {
        "/api/users/1" => (200, "text/plain", "alice".into()),
        "/" => (200, "text/html", "home".into()),
        _ => (
            500,
            "text/plain",
            "ORA-00933: SQL command not properly ended".into(),
        ),
    })
    .await;
    let line = "SELECT * FROM users WHERE id = '";
    let calls = vec![
        ("read_material", json!({ "path": "app.js" })),
        finding(json!(["r1"]), json!([line]), None),
        (
            "http_request",
            json!({ "method": "GET", "url": format!("{url}/") }),
        ),
        (
            "http_request",
            json!({ "method": "GET", "url": format!("{url}/api/users/1") }),
        ),
        (
            "http_request",
            json!({ "method": "GET", "url": format!("{url}/api/users/1'") }),
        ),
        finding(
            json!(["r4", "r1"]),
            json!(["ORA-00933: SQL command", line]),
            Some("r3"),
        ),
    ];
    let (run, sent) = work(calls, |s| s.material = Some(source()), async |_| {}).await;
    assert!(
        sent[0].to_string().contains("GET /api/users/{id}"),
        "{}",
        sent[0]
    );
    let only_file = sent[3].to_string();
    assert!(
        only_file.contains("nothing the target answered shows it"),
        "{only_file}"
    );
    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, Verification::Verified, "{:?}", f.proof);
    assert_eq!(f.request_ids, ["r4", "r1"]);
    // The route of the source is on the endpoint map once the target answers.
    let map = serde_json::to_string(&*run.endpoints.lock().unwrap()).unwrap();
    assert!(map.contains("/api/users/"), "{map}");
}

/// Two requests in one go need write permission; the bytes arrive as written,
/// both answers are shown, and the proof can be sent again.
#[tokio::test]
async fn raw_bytes_are_sent_as_written_and_again() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let got: Arc<Mutex<Vec<String>>> = Default::default();
    let seen = got.clone();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            let odd = text.contains("\nX-Odd : 1\n");
            seen.lock().unwrap().push(text);
            let body = if odd {
                "odd header taken"
            } else {
                "plain answer"
            };
            let one = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(format!("{one}{one}").as_bytes()).await;
        }
    });
    let url = format!("http://{addr}");
    let raw = |odd: &str| format!("GET /a HTTP/1.1\r\nHost: {addr}\r\n{odd}\r\n");
    let calls = vec![
        ("raw_request", json!({ "url": url, "raw": raw("") })),
        (
            "raw_request",
            json!({ "url": url, "raw": raw("X-Odd : 1\n") }),
        ),
        (
            "raw_request",
            json!({ "url": url, "raw": format!("{0}{0}", raw("")) }),
        ),
        (
            "raw_request",
            json!({ "url": url, "raw": "GET / HTTP/1.1\r\nHost: other.com\r\n\r\n" }),
        ),
        finding(json!(["r2"]), json!(["odd header taken"]), Some("r1")),
    ];
    let (run, sent) = work(calls, |_| {}, async |_| {}).await;
    assert!(
        sent[2].to_string().contains("plain answerHTTP/1.1 200 OK"),
        "{}",
        sent[2]
    );
    assert!(
        sent[5]
            .to_string()
            .contains("other.com, which is out of scope")
    );
    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, Verification::Verified, "{:?}", f.proof);
    let got = got.lock().unwrap().clone();
    // Twice for the proof; the pair was refused, as this run may not write.
    assert_eq!(got.iter().filter(|g| **g == raw("X-Odd : 1\n")).count(), 2);
    assert!(
        got.iter().all(|g| g.matches("GET /a").count() == 1),
        "{got:?}"
    );
}

/// A worker asks; a person signs in on the page; the worker acts as the
/// account, and no model or file sees the password or the session.
#[tokio::test]
async fn a_person_signs_in_and_workers_use_the_session() {
    let asked: Arc<Mutex<Vec<(String, Value)>>> = Default::default();
    let log = asked.clone();
    let live = move |path: &'static str| {
        let log = log.clone();
        post(move |Json(body): Json<Value>| {
            let log = log.clone();
            async move {
                log.lock().unwrap().push((path.into(), body));
                Json(match path {
                    "start" => json!({ "id": "live-1" }),
                    "input" => json!({ "image": "eA==", "width": 1, "height": 1, "blocked": [] }),
                    _ => json!({
                        "sites": [
                            { "origin": "http://127.0.0.1", "storage": [["theme", "dark"]],
                              "cookies": [["sid", "secret-session-0123456789"]] },
                            { "origin": "https://idp.example", "storage": [],
                              "cookies": [["idp", "foreign-session"]] }
                        ],
                        "tokens": [["http://127.0.0.1:81", "Bearer secret-token-0123456789"],
                                   ["https://idp.example", "Bearer foreign-token"]]
                    }),
                })
            }
        })
    };
    let app = Router::new()
        .route(
            "/healthz",
            get(|| async { Json(json!({ "features": ["scope_rules", "live"] })) }),
        )
        .route("/live", live("start"))
        .route("/live/live-1", live("input"))
        .route("/live/live-1/end", live("end"));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let headers: Arc<Mutex<String>> = Default::default();
    let kept = headers.clone();
    let site = Router::new().fallback(move |h: axum::http::HeaderMap| {
        *kept.lock().unwrap() = format!("{h:?}");
        async { "hello alice" }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, site).await.unwrap() });

    let (events, mut rx) = crate::events::Events::channel();
    let calls = vec![
        (
            "ask_to_sign_in",
            json!({ "url": format!("{url}/login"), "reason": "It wants a code.",
                    "name": "alice", "account": "any user" }),
        ),
        (
            "http_request",
            json!({ "method": "GET", "url": format!("{url}/me"), "as_identity": "alice" }),
        ),
    ];
    let person = async |run: Arc<Run>| {
        let ask = loop {
            let e = rx.recv().await.unwrap();
            if e["type"] == "browser_needed" {
                break e["ask"].clone();
            }
        };
        let act = async |v: Value| {
            let c = serde_json::from_value(v).unwrap();
            crate::takeover::command(&run, c).await
        };
        assert!(
            act(json!({ "action": "input", "events": [] }))
                .await
                .is_err()
        );
        let outside = json!({ "action": "start", "url": "https://other.com/" });
        assert!(act(outside).await.is_err());
        let start = json!({
            "action": "start", "url": ask["url"], "sign_in_hosts": ["idp.example"]
        });
        act(start).await.unwrap();
        assert!(run.takeover.busy());
        let typed = json!({ "action": "input", "events": [{ "type": "text", "text": "hunter2" }] });
        assert_eq!(act(typed).await.unwrap()["image"], "eA==");
        let save = json!({ "action": "save", "name": "alice", "account": "alice@shop.example" });
        assert_eq!(act(save).await.unwrap()["saved"], "alice");
        assert!(!run.takeover.busy());
    };
    let (run, sent) = work(
        calls,
        |s| {
            s.sandbox = Some(crate::sandbox::SandboxClient::new(relay, "r".repeat(32)).unwrap());
            s.events = events;
        },
        person,
    )
    .await;
    let start = asked.lock().unwrap()[0].1.clone();
    let hosts = start["scope_rules"]["exact"].to_string();
    assert!(
        hosts.contains("idp.example") && hosts.contains("127.0.0.1"),
        "{hosts}"
    );
    // The run's own scope did not grow.
    assert!(!run.scope.allows("idp.example"));
    let h = headers.lock().unwrap().clone();
    assert!(h.contains("sid=secret-session-0123456789"), "{h}");
    assert!(
        h.contains("Bearer secret-token-0123456789") && !h.contains("foreign"),
        "{h}"
    );
    let models = format!("{sent:?}");
    let files = serde_json::to_string(&run.ledger.all()).unwrap();
    let saved = serde_json::to_string(&run.identities.saved()).unwrap();
    for text in [models, files, saved] {
        assert!(
            !text.contains("hunter2") && !text.contains("secret-"),
            "{text}"
        );
    }
}
