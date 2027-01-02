//! `sweep_inputs` against a site with one mistake of each kind, places that
//! look alike and are safe, and things a sweep has to leave alone.

use super::*;
use crate::tools::{HttpRequestInput, SweepInputsInput};

type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Whether a statement with `id` in single quotes finds row 7, or `None` when
/// it does not parse.
fn row(id: &str) -> Option<bool> {
    let whole = format!("'{id}'");
    if !whole.matches('\'').count().is_multiple_of(2) {
        return None;
    }
    let mut parts = whole.split(" AND ");
    let first = parts.next()? == "'7'";
    Some(first && parts.all(|p| p.split_once('=').is_some_and(|(a, b)| a == b)))
}

async fn site() -> (String, Seen) {
    use axum::response::IntoResponse;
    let seen: Seen = Seen::default();
    let log = seen.clone();
    let answer = async move |method: axum::http::Method, uri: axum::http::Uri, body: String| {
        let at = format!("{method} {uri}");
        log.lock().unwrap().push((at, body.clone()));
        let q: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
                .into_owned()
                .collect();
        let v = q.values().next().cloned().unwrap_or_default();
        let escaped = v.replace('<', "&lt;").replace('\'', "&#39;");
        let page = |code: u16, text: String| {
            let code = axum::http::StatusCode::from_u16(code).unwrap();
            (code, [("content-type", "text/html")], text).into_response()
        };
        let to = |at: String| (axum::http::StatusCode::FOUND, [("location", at)]).into_response();
        match uri.path() {
            "/" => page(
                200,
                "<a href='/item?id=7'>1</a><a href='/safe?id=7'>2</a><a href='/hello?name=joe'>3</a>\
                 <a href='/calc?note=hello'>4</a><a href='/read?file=a.txt'>5</a>\
                 <a href='/go?next=home'>6</a><a href='/stay?next=home'>7</a>\
                 <a href='/wall?id=7'>8</a><a href='/logout?why=x'>9</a>\
                 <a href='/users/7'>10</a><form method=post action=/order><input name=item><input name=password></form>"
                    .into(),
            ),
            "/item" => match row(&v) {
                Some(true) => page(200, "Red lamp, 12 euro".into()),
                Some(false) => page(200, "nothing here".into()),
                None => page(500, "sorry".into()),
            },
            "/hello" => page(200, format!("Hello {v}")),
            "/calc" => {
                let inside = v.split("{{").nth(1).and_then(|r| r.split("}}").next());
                let sum = inside.and_then(|e| e.split_once('*')).and_then(|(a, b)| {
                    Some(a.parse::<u64>().ok()? * b.parse::<u64>().ok()?)
                });
                page(200, format!("Dear {}", sum.map_or(escaped, |n| n.to_string())))
            }
            "/read" if v.ends_with("etc/passwd") => page(200, "root:x:0:0:root:/root:/bin/sh".into()),
            "/go" => to(v),
            "/stay" => to(format!("/pages/{}", v.replace('/', ""))),
            "/wall" => page(403, "no".into()),
            "/order" => page(200, format!("ordered {body}")),
            _ => page(200, format!("you asked for {escaped}")),
        }
    };
    let app = axum::Router::new().fallback(answer);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, seen)
}

/// Asks for a page as a worker does, so that what it names is known.
async fn visit(run: &Arc<Run>, intent: usize, method: &str, url: String, body: Option<&str>) {
    let input = HttpRequestInput {
        method: method.into(),
        url,
        body: body.map(str::to_string),
        ..HttpRequestInput::default()
    };
    crate::worker::http_request(run, intent, input)
        .await
        .unwrap();
}

fn intent(run: &Run) -> usize {
    let mut g = run.graph.lock().unwrap();
    g.add_intent(0, "Sweep the inputs", "", None).unwrap()
}

async fn sweep(run: &Arc<Run>, intent: usize, i: SweepInputsInput) -> String {
    crate::sweep_inputs::sweep(run, intent, i).await.unwrap()
}

/// The lines of one block of the answer.
fn block<'a>(s: &'a str, title: &str) -> &'a str {
    let rest = s.split_once(title).map_or("", |x| x.1);
    rest.split("\n\n").next().unwrap()
}

#[tokio::test]
async fn each_mistake_is_found_and_nothing_else() {
    let (url, seen) = site().await;
    let mock = MockHttpClient::new();
    let run = make_run(Setup::new(mock.client()));
    let n = intent(&run);
    visit(&run, n, "GET", format!("{url}/"), None).await;
    // The other inputs are only named by the page.
    visit(&run, n, "GET", format!("{url}/item?id=7"), None).await;
    visit(&run, n, "GET", format!("{url}/users/7"), None).await;

    // The planner is told, and may not end the run without a word.
    let told = crate::coverage::for_planner(&run).unwrap();
    assert!(told.contains("/item id (query)"), "{told}");
    assert!(told.contains("sqli"), "{told}");
    let open = crate::coverage::open_work(&run);
    assert_eq!(open.len(), 1, "{open:?}");
    assert!(open[0].contains("never tested for a serious class"));

    let mut out = Vec::new();
    for _ in 0..4 {
        out.push(sweep(&run, n, SweepInputsInput::default()).await);
    }
    assert!(
        out[3].starts_with("swept 0 input(s) with 0 request(s)"),
        "{}",
        out[3]
    );
    let all = out.join("\n\n");
    let hits = |s: &str| {
        let found = out.iter().map(|o| block(o, "LOOKS LIKE A HIT"));
        found.flat_map(str::lines).filter(|l| l.contains(s)).count()
    };
    for (at, class) in [
        ("/item id", "sqli: INJECTABLE"),
        ("/hello name", "xss: "),
        ("/calc note", "ssti: RAN"),
        ("/read file", "lfi: "),
        ("/go next", "open-redirect: "),
    ] {
        let line = all.lines().find(|l| l.contains(at) && l.contains(class));
        assert!(line.is_some(), "{at} {class}: {all}");
        assert!(line.unwrap().contains("[r"), "a request to cite: {line:?}");
    }
    // Shown on the page, but not worked out.
    assert!(block(&all, "NO SIGN").contains("/safe id"));
    for safe in ["/safe ", "/stay ", "/users/", "/wall ", "/logout", "/order"] {
        assert_eq!(hits(safe), 0, "{safe}: {all}");
    }
    assert!(all.contains("the normal value is refused (403)"), "{all}");

    // Values in a path are not endpoints to follow a finding up on.
    let near = crate::steer::places(&run);
    assert!(near.iter().any(|p| p.endpoint == "/users/{id}"));
    assert!(near.iter().all(|p| !p.endpoint.contains('%')));

    // Left alone: what changes data and what ends a session.
    let asked = seen.lock().unwrap().clone();
    for (at, _) in &asked {
        assert!(at.starts_with("GET ") && !at.contains("/logout"), "{at}");
    }
    assert!(
        all.contains("changes data, which this run may not"),
        "{all}"
    );
    assert!(all.contains("its path sounds as if"), "{all}");
    // Ten inputs take about ten requests each.
    assert!(asked.len() < 140, "{}", asked.len());

    // Hits that nobody recorded stay open; the rest does not.
    let open = crate::coverage::open_work(&run);
    assert!(
        open[0].starts_with("5 input(s) gave an answer that looks like a hit"),
        "{open:?}"
    );
    let told = crate::coverage::for_planner(&run).unwrap();
    assert!(told.contains("looks as if it worked"), "{told}");
    // Shown escaped, it needs a closer look.
    let list = crate::coverage::list(&run, Some("/safe id"), false);
    assert!(
        list.contains("sqli tested") && list.contains("xss inconclusive"),
        "{list}"
    );
}

/// With writes allowed a sweep still has to be told to use them.
#[tokio::test]
async fn data_is_changed_only_when_asked() {
    let (url, seen) = site().await;
    let mock = MockHttpClient::new();
    let mut setup = Setup::new(mock.client());
    setup.writes = WritePolicy::Allow;
    let run = make_run(setup);
    let n = intent(&run);
    visit(&run, n, "GET", format!("{url}/"), None).await;
    let body = r#"{"item":7,"name":"lamp","password":"x","paid":true}"#;
    visit(&run, n, "POST", format!("{url}/order"), Some(body)).await;
    let posts = |seen: &Seen| {
        let all = seen.lock().unwrap();
        all.iter().filter(|s| s.0.starts_with("POST")).count()
    };
    let only = |changes_data| SweepInputsInput {
        filter: Some("/order".into()),
        changes_data,
        ..SweepInputsInput::default()
    };
    let s = sweep(&run, n, only(false)).await;
    assert!(s.contains("set changes_data to include it"), "{s}");
    assert_eq!(posts(&seen), 1);
    let s = sweep(&run, n, only(true)).await;
    assert!(posts(&seen) > 5, "{s}");
    assert!(s.contains("password: a password or another secret"), "{s}");
    // One field at a time, the others as they were; a number stays one.
    let all = seen.lock().unwrap().clone();
    let bodies: Vec<Value> = all
        .iter()
        .filter(|s| s.0.starts_with("POST"))
        .map(|s| serde_json::from_str(&s.1).unwrap())
        .collect();
    for b in &bodies {
        let changed = usize::from(b["item"] != 7) + usize::from(b["name"] != "lamp");
        assert!(
            changed <= 1 && b["password"] == "x" && b["paid"] == true,
            "{b}"
        );
    }
    assert!(bodies.iter().any(|b| b["item"] == "7'"));
}

/// A limit ends the sweep, and what was not answered does not count.
#[tokio::test]
async fn a_rate_limit_stops_it() {
    let (url, seen) = serve(|p| match p {
        "/" => (
            200,
            "text/html",
            "<a href='/a?id=1'>a</a><a href='/b?id=1'>b</a><a href='/c?x=1'>c</a>".into(),
        ),
        _ => (429, "text/html", "slow down".into()),
    })
    .await;
    let mock = MockHttpClient::new();
    let run = make_run(Setup::new(mock.client()));
    let n = intent(&run);
    visit(&run, n, "GET", format!("{url}/"), None).await;
    let s = sweep(&run, n, SweepInputsInput::default()).await;
    assert!(s.starts_with("swept 1 input(s)"), "{s}");
    assert!(s.contains("limits the rate"), "{s}");
    assert!(seen.lock().unwrap().len() <= 6);
    let c = crate::coverage::of(&run);
    let done = c.inputs.iter().flat_map(|e| e.checks.values());
    let tested = done.filter(|c| c.state == crate::coverage::State::Tested);
    assert_eq!(tested.count(), 0);
}

/// The planner cannot end the run over untested inputs without a reason, and
/// can with one.
#[tokio::test]
async fn untested_inputs_need_a_reason() {
    let (url, _) = site().await;
    let mock = MockHttpClient::new();
    let end = |id: &str, why: Option<&str>| {
        let mut i = json!({ "summary": "done" });
        if let Some(why) = why {
            i["leave_open"] = json!(why);
        }
        reply(tool_use(id, "prove_goal", i))
    };
    script(
        &mock,
        vec![
            reply(tool_use(
                "p1",
                "dispatch_intent",
                json!({ "from_node": 0, "title": "Look", "rationale": "", "host": "127.0.0.1" }),
            )),
            reply(end_turn("p2", "ok")),
            reply(tool_use("p3", "list_inputs", json!({ "open_only": true }))),
            end("p4", None),
            end(
                "p5",
                Some("the operator only wants the start page looked at"),
            ),
        ],
        vec![
            send("w1", "GET", format!("{url}/")),
            send("w2", "GET", format!("{url}/item?id=7")),
            finish_worker("w3"),
        ],
    );
    let run = make_run(Setup::new(mock.client()));
    crate::engine::execute(run.clone()).await.unwrap();
    let asked = requests_of(&mock, "You are the planner");
    let round = asked[2].to_string();
    assert!(
        round.contains("INPUTS. Inputs tested, by the recorded traffic"),
        "{round}"
    );
    assert!(asked[3].to_string().contains("sqli untested"));
    let refused = asked[4].to_string();
    assert!(
        refused.contains("never tested for a serious class"),
        "{refused}"
    );
    let g = run.graph.lock().unwrap();
    let why = g.goal_proved.as_deref().unwrap();
    assert!(why.contains("only wants the start page"), "{why}");
}

/// An address that the target fetches is a hit; without a callback server
/// the class is left open.
#[tokio::test]
async fn a_fetched_address_is_a_hit() {
    let start = async || {
        let fetch = async |uri: axum::http::Uri| {
            let pairs = url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes());
            let to = pairs.into_owned().next().map_or(String::new(), |p| p.1);
            if to.starts_with("http") && uri.path() == "/fetch" {
                let _ = reqwest::Client::builder()
                    .no_proxy()
                    .build()
                    .unwrap()
                    .get(to)
                    .send()
                    .await;
            }
            let page = "<a href='/fetch?url=1'>a</a><a href='/keep?url=1'>b</a>";
            ([("content-type", "text/html")], page)
        };
        let app = axum::Router::new().fallback(fetch);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    };
    let url = start().await;
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let at = format!("http://localhost:{port}/oob");
    let mock = MockHttpClient::new();
    let mut setup = Setup::new(mock.client());
    setup.callbacks = Some(crate::callbacks::CallbackServer::on(tcp, &at, None).unwrap());
    let run = make_run(setup);
    let n = intent(&run);
    visit(&run, n, "GET", format!("{url}/"), None).await;
    let s = sweep(&run, n, SweepInputsInput::default()).await;
    let hits = block(&s, "LOOKS LIKE A HIT");
    assert!(
        hits.contains("/fetch url (query): ssrf: the address sent in r"),
        "{s}"
    );
    assert!(!hits.contains("/keep"), "{s}");
    let list = crate::coverage::list(&run, Some("/keep"), false);
    assert!(list.contains("ssrf tested"), "{list}");

    let run = make_run(Setup::new(mock.client()));
    let n = intent(&run);
    visit(&run, n, "GET", format!("{url}/"), None).await;
    sweep(&run, n, SweepInputsInput::default()).await;
    let list = crate::coverage::list(&run, Some("/keep"), false);
    assert!(list.contains("ssrf untested"), "{list}");
}

// ---------- sweeps that code starts ----------

fn swept_by_code(run: &Run) -> Option<david_core::graph::Node> {
    let g = run.graph.lock().unwrap();
    let mut all = g
        .nodes
        .iter()
        .filter(|n| n.title == crate::sweep_inputs::BY_CODE);
    let one = all.next().cloned();
    assert!(all.next().is_none(), "one intent for all passes");
    one
}

/// The engine tests what a worker brought, without a model, and the planner
/// hears of the hit.
#[tokio::test]
async fn the_engine_starts_the_first_tests() {
    let (url, _) = site().await;
    for on in [true, false] {
        let mock = MockHttpClient::new();
        let mut planner = vec![
            reply(tool_use(
                "p1",
                "dispatch_intent",
                json!({ "from_node": 0, "title": "Look", "rationale": "", "host": "127.0.0.1" }),
            )),
            reply(end_turn("p2", "ok")),
        ];
        // How many rounds there are depends on which ends first.
        planner.extend((0..8).map(|n| reply(end_turn(&format!("q{n}"), "waiting"))));
        script(
            &mock,
            planner,
            vec![
                send("w1", "GET", format!("{url}/")),
                send("w2", "GET", format!("{url}/item?id=7")),
                finish_worker("w3"),
            ],
        );
        let mut setup = Setup::new(mock.client());
        setup.sweep_inputs = on;
        let run = make_run(setup);
        tokio::time::timeout(Duration::from_secs(60), crate::engine::execute(run.clone()))
            .await
            .expect("the run ends")
            .unwrap();
        let prompt = requests_of(&mock, "You are the planner")[0]["system"].to_string();
        assert_eq!(
            prompt.contains("David's code runs the cheap first tests"),
            on
        );
        assert_eq!(
            prompt.contains("dispatch one intent that calls sweep_inputs"),
            !on
        );
        let Some(node) = swept_by_code(&run) else {
            assert!(!on);
            continue;
        };
        assert!(on);
        assert_eq!(node.status, Some(david_core::IntentStatus::Done));
        let outcome = node.outcome.unwrap();
        for hit in [
            "/item id (query): sqli: INJECTABLE",
            "/hello name (query): xss",
        ] {
            assert!(outcome.contains(hit), "{outcome}");
        }
        assert_eq!(requests_of(&mock, "You are a worker").len(), 3);
        let rounds = requests_of(&mock, "You are the planner");
        let last = rounds.last().unwrap().to_string();
        assert!(last.contains("sqli: INJECTABLE"), "{last}");
        let open = crate::coverage::open_work(&run);
        assert!(open[0].contains("looks like a hit"), "{open:?}");
    }
}

/// What code alone varies, and what it leaves to somebody who can judge it.
#[tokio::test]
async fn code_changes_only_what_the_run_made() {
    for writes in [WritePolicy::Allow, WritePolicy::Ask, WritePolicy::Deny] {
        let seen = Seen::default();
        let log = seen.clone();
        let answer = async move |method: axum::http::Method, uri: axum::http::Uri, body: String| {
            log.lock().unwrap().push((format!("{method} {uri}"), body));
            let made = method == "POST" && uri.path() == "/notes";
            let text = if made {
                r#"{"id":41,"title":"x"}"#
            } else {
                r#"{"ok":true,"title":"x"}"#
            };
            ([("content-type", "application/json")], text)
        };
        let app = axum::Router::new().fallback(answer);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mock = MockHttpClient::new();
        let mut setup = Setup::new(mock.client());
        setup.writes = WritePolicy::Allow;
        setup.sweep_inputs = true;
        let mut run = make_run(setup);
        let n = intent(&run);
        let body = Some(r#"{"title":"milk"}"#);
        // Here the site itself names the field.
        visit(&run, n, "GET", format!("{url}/notes"), None).await;
        for (method, path) in [
            ("POST", "/notes"),
            ("PUT", "/notes/41"),
            ("PUT", "/lists/7"),
            ("PUT", "/users/41"),
            ("POST", "/orders"),
            ("POST", "/order-history"),
            ("POST", "/send-mail"),
        ] {
            visit(&run, n, method, format!("{url}{path}"), body).await;
        }
        crate::worker::give_back_leases(&run, n);
        Arc::get_mut(&mut run).unwrap().approver = Approver::new(writes, Default::default());
        let before = seen.lock().unwrap().len();
        let went = crate::sweep_inputs::by_code(&run).await;
        let sent: Vec<String> = seen.lock().unwrap()[before..]
            .iter()
            .map(|s| s.0.clone())
            .collect();
        if writes != WritePolicy::Allow {
            assert_eq!(went, None);
            assert!(sent.is_empty() && swept_by_code(&run).is_none(), "{sent:?}");
            continue;
        }
        let went = went.unwrap();
        assert!(!went.hits && !went.more && !went.limited, "{went:?}");
        for at in ["POST /notes", "PUT /notes/41", "POST /order-history"] {
            assert!(
                sent.iter().filter(|s| *s == at).count() > 3,
                "{at}: {sent:?}"
            );
        }
        for s in &sent {
            let ok = ["POST /notes", "PUT /notes/", "POST /order-history"];
            assert!(ok.iter().any(|o| s.starts_with(o)), "{s}");
        }
        // Nobody has to wait for it afterwards, and it does not start again.
        assert_eq!(run.leases.lock().unwrap().holder("127.0.0.1"), None);
        assert_eq!(crate::sweep_inputs::by_code(&run).await, None);
        // A worker that asks gets the others.
        let all = SweepInputsInput {
            filter: Some("/lists".into()),
            changes_data: true,
            ..SweepInputsInput::default()
        };
        assert!(!sweep(&run, n, all).await.starts_with("swept 0"));
    }
}

/// What a visitor is refused is asked for again once there is an account.
#[tokio::test]
async fn an_account_opens_what_was_refused() {
    let answer = async |h: axum::http::HeaderMap, uri: axum::http::Uri| {
        let known = h.contains_key("authorization") || uri.path() == "/";
        let code = if known { 200 } else { 401 };
        let text = "<a href='/mine?id=7'>mine</a>";
        let code = axum::http::StatusCode::from_u16(code).unwrap();
        (code, [("content-type", "text/html")], text)
    };
    let app = axum::Router::new().fallback(answer);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for accounts in [false, true] {
        let mock = MockHttpClient::new();
        let mut setup = Setup::new(mock.client());
        setup.sweep_inputs = true;
        if accounts {
            setup.identities = vec![
                account("the-admin", "t-admin-1"),
                account("alice", "t-alice-1"),
            ];
        }
        let run = make_run(setup);
        let n = intent(&run);
        visit(&run, n, "GET", format!("{url}/"), None).await;
        crate::sweep_inputs::by_code(&run).await.unwrap();
        let id = swept_by_code(&run).unwrap().id;
        let mut who = Vec::new();
        run.ledger.each(|e| {
            if e.intent == Some(id) {
                who.push(e.identity.clone());
            }
        });
        let list = crate::coverage::list(&run, Some("/mine"), false);
        if accounts {
            assert!(who.iter().all(|w| w.as_deref() == Some("alice")), "{who:?}");
            assert!(list.contains("sqli tested"), "{list}");
        } else {
            assert_eq!(who.len(), 1, "a refused input takes one request");
            assert!(list.contains("sqli untested"), "{list}");
        }
    }
}

/// An input whose test was cut short is free for the next sweep.
#[tokio::test]
async fn a_cut_off_test_does_not_count_as_done() {
    let limit = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let now = limit.clone();
    let answer = async move |uri: axum::http::Uri| {
        let stop = uri.path() != "/" && now.load(std::sync::atomic::Ordering::SeqCst);
        let code = axum::http::StatusCode::from_u16(if stop { 429 } else { 200 }).unwrap();
        (
            code,
            [("content-type", "text/html")],
            "<a href='/a?id=1'>a</a>",
        )
    };
    let app = axum::Router::new().fallback(answer);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mock = MockHttpClient::new();
    let mut setup = Setup::new(mock.client());
    setup.sweep_inputs = true;
    let run = make_run(setup);
    let n = intent(&run);
    visit(&run, n, "GET", format!("{url}/"), None).await;
    let went = crate::sweep_inputs::by_code(&run).await.unwrap();
    assert!(went.limited && !went.more, "{went:?}");
    limit.store(false, std::sync::atomic::Ordering::SeqCst);
    crate::sweep_inputs::by_code(&run).await.unwrap();
    let list = crate::coverage::list(&run, Some("/a"), false);
    assert!(list.contains("sqli tested"), "{list}");
}

/// A sweep that a crash cut off is not handed to a worker on resume.
#[tokio::test]
async fn no_worker_takes_over_a_sweep_by_code() {
    use crate::checkpoint::{self, Checkpoint};
    let dir = resume::fresh_dir("sweep");
    let mock = MockHttpClient::new();
    let none = crate::events::Events::none;
    let mut params = resume::params("sweep", &dir, WritePolicy::Deny);
    params.sweep_inputs = true;
    let run = crate::setup::build_run(params, resume::llm(&mock), None, resume::dry(), none())
        .await
        .unwrap();
    {
        let mut g = run.graph.lock().unwrap();
        let id = g
            .add_intent(0, crate::sweep_inputs::BY_CODE, "", None)
            .unwrap();
        g.set_status(id, david_core::IntentStatus::Running);
    }
    checkpoint::save(&run).await;
    drop(run);
    let (cp, saved) = Checkpoint::open(&dir).unwrap();
    let mock = MockHttpClient::new();
    script(&mock, vec![reply(end_turn("p1", "nothing"))], vec![]);
    let run = crate::setup::resume_run(
        cp,
        saved,
        "t",
        None,
        None,
        None,
        Default::default(),
        resume::llm(&mock),
        None,
        resume::dry(),
        none(),
    )
    .unwrap();
    assert!(run.cfg.sweep_inputs, "a resume keeps the choice");
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(requests_of(&mock, "You are a worker").len(), 0);
    let node = swept_by_code(&run).unwrap();
    assert_eq!(node.status, Some(david_core::IntentStatus::Done));
    drop(run);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Forms that only the site's code names are shown to the planner together.
#[tokio::test]
async fn forms_nobody_submitted_are_pointed_out() {
    let (url, _) = site().await;
    let mock = MockHttpClient::new();
    for (writes, shown) in [(WritePolicy::Allow, true), (WritePolicy::Deny, false)] {
        let mut setup = Setup::new(mock.client());
        setup.writes = writes;
        let run = make_run(setup);
        let n = intent(&run);
        visit(&run, n, "GET", format!("{url}/"), None).await;
        let told = crate::coverage::for_planner(&run).unwrap();
        assert_eq!(told.contains("Never submitted"), shown, "{told}");
        assert_eq!(told.contains("/order: item"), shown, "{told}");
    }
}

/// A wrong password is a normal answer of a login, and one quote that breaks
/// it is worth a look even if no database is named.
#[tokio::test]
async fn a_login_is_tested_with_a_wrong_password() {
    for (path, hit) in [("/login", true), ("/safe-login", false)] {
        let failed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = failed.clone();
        let answer = async move |uri: axum::http::Uri, body: String| {
            let v: Value = serde_json::from_str(&body).unwrap_or_default();
            let name = v["email"].as_str().unwrap_or_default();
            if uri.path() == "/" {
                return (200, "fetch('/login',{body:{email,password}})".to_string());
            }
            if !name.matches('\'').count().is_multiple_of(2) && uri.path() == "/login" {
                return (500, "Internal Server Error".into());
            }
            count.fetch_add(
                usize::from(name == "a@b.c"),
                std::sync::atomic::Ordering::SeqCst,
            );
            (401, "Wrong email or password".into())
        };
        let answer = async move |uri: axum::http::Uri, body: String| {
            let (code, text) = answer(uri, body).await;
            (axum::http::StatusCode::from_u16(code).unwrap(), text)
        };
        let app = axum::Router::new().fallback(answer);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mock = MockHttpClient::new();
        let mut setup = Setup::new(mock.client());
        setup.writes = WritePolicy::Allow;
        setup.sweep_inputs = true;
        let run = make_run(setup);
        let n = intent(&run);
        visit(&run, n, "GET", format!("{url}/"), None).await;
        let body = Some(r#"{"email":"a@b.c","password":"wrong"}"#);
        visit(&run, n, "POST", format!("{url}{path}"), body).await;
        crate::worker::give_back_leases(&run, n);
        let went = crate::sweep_inputs::by_code(&run).await.unwrap();
        let outcome = swept_by_code(&run).unwrap().outcome.unwrap();
        assert_eq!(went.hits, hit, "{outcome}");
        assert_eq!(
            outcome.contains("One quote gives a server error twice"),
            hit
        );
        let list = crate::coverage::list(&run, Some("login"), false);
        assert_eq!(list.contains("looks as if it worked"), hit, "{list}");
        // Many wrong tries can lock an account: the one made before and these.
        let tries = failed.load(std::sync::atomic::Ordering::SeqCst);
        assert!(tries <= 5, "{tries} tries with the real name");
    }
}
