//! Blind comparisons against a target that does and does not evaluate its
//! input, and leads from recorded traffic reaching worker and planner.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use axum::Router;
use axum::extract::{Query, State};
use axum::routing::get;
use david_core::proof::Verdict;

use super::resume::finish_worker;
use super::*;
use crate::blind::{Comparison, Kind, PROOFS, Template};

#[derive(Default)]
struct Shop {
    fixed: std::sync::atomic::AtomicBool,
    hits: AtomicUsize,
}

type Params = Query<std::collections::BTreeMap<String, String>>;

/// `1 AND 7>5` -> whether the condition holds.
fn holds(id: &str) -> Option<bool> {
    let (a, b) = id.split_once(" AND ")?.1.split_once('>')?;
    Some(a.parse::<u32>().ok()? > b.parse::<u32>().ok()?)
}

fn noise(parts: usize) -> String {
    (0..parts)
        .filter(|_| rand::random())
        .map(|i| format!("<li>offer {}</li>", ["a", "b", "c"][i % 3].repeat(i + 1)))
        .collect()
}

async fn shop() -> (String, Arc<Shop>) {
    let s = Arc::new(Shop::default());
    let app = Router::new()
        // Injectable, on a page that also varies by itself.
        .route(
            "/item",
            get(async |State(s): State<Arc<Shop>>, Query(q): Params| {
                s.hits.fetch_add(1, SeqCst);
                let id = &q["id"];
                let found = !s.fixed.load(SeqCst) && holds(id) != Some(false);
                let text = if found { "In stock" } else { "Sold out" };
                axum::response::Html(format!("<p>{id}</p><b>{text}</b>{}", noise(5)))
            }),
        )
        // Not injectable: many parts at random, or two servers taking turns.
        .route("/noisy", get(async || axum::response::Html(noise(30))))
        .route(
            "/turns",
            get(async |State(s): State<Arc<Shop>>| {
                ["server one", "server two"][s.hits.fetch_add(1, SeqCst) % 2]
            }),
        )
        .route(
            "/plain",
            get(async |State(s): State<Arc<Shop>>, Query(q): Params| {
                s.hits.fetch_add(1, SeqCst);
                format!("Nothing found for {}", q["id"])
            }),
        )
        .route(
            "/sleep",
            get(async |State(s): State<Arc<Shop>>, Query(q): Params| {
                let n = q["id"].trim_start_matches("SLEEP(").trim_end_matches(')');
                let n: u64 = n.parse().unwrap();
                if !s.fixed.load(SeqCst) {
                    tokio::time::sleep(Duration::from_millis(crate::blind::SECOND * n)).await;
                }
                "ok"
            }),
        )
        .with_state(s.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, s)
}

fn template(kind: Kind, url: String) -> Template {
    Template {
        kind,
        method: "GET".into(),
        url,
        headers: vec![],
        body: None,
    }
}

fn condition(url: &str, path: &str) -> Template {
    let url = format!("{url}{path}?id=1%20AND%20{{a}}%3E{{b}}");
    template(Kind::Condition, url)
}

fn quiet_run() -> Arc<Run> {
    make_run(Setup::new(no_retry_client(&MockHttpClient::new())))
}

async fn compare(run: &Run, t: &Template) -> Comparison {
    crate::blind::compare(&run.reach(), &run.ledger, None, t, None)
        .await
        .unwrap()
}

/// Checks a finding that cites `c`, as `record_finding` and a retest do.
async fn check(run: &Run, c: &Comparison, quote: &str) -> Result<Verdict, String> {
    let ids = [c.entry.id.clone()];
    let control = c.control.as_deref();
    let plan = crate::prove::plan(&run.ledger, &ids, &[quote.into()], control, "sqli")?;
    let r = crate::prove::check(&run.reach(), &run.ledger, None, &plan).await;
    Ok(r.verdict)
}

#[tokio::test]
async fn a_blind_injection_is_proved_and_its_fix_is_seen() {
    let (url, shop) = shop().await;
    let run = quiet_run();
    let c = compare(&run, &condition(&url, "/item")).await;
    assert!(c.holds, "{}", c.entry.response_body);
    assert_eq!(shop.hits.load(SeqCst), 16);
    let marker = c.marker.clone().unwrap();
    assert!(
        marker.contains("In stock") || marker.contains("Sold out"),
        "{marker}"
    );
    assert_eq!(check(&run, &c, PROOFS[0]).await, Ok(Verdict::Reproduced));
    shop.fixed.store(true, SeqCst);
    assert_eq!(check(&run, &c, PROOFS[0]).await, Ok(Verdict::Fixed));

    let none = compare(&run, &condition(&url, "/item")).await;
    assert!(!none.holds);
    let e = check(&run, &none, "no consistent difference").await;
    assert!(e.unwrap_err().contains("proves something only"));
}

#[tokio::test]
async fn pages_that_only_vary_do_not_pass_for_a_database() {
    let (url, shop) = shop().await;
    let run = quiet_run();
    let c = compare(&run, &condition(&url, "/plain")).await;
    assert!(!c.holds);
    assert_eq!(shop.hits.load(SeqCst), 2, "ends at once");
    // By chance about once in 1,000 and once in 3,400 comparisons.
    for path in ["/noisy", "/turns"] {
        let mut passed = 0;
        for _ in 0..40 {
            passed += usize::from(compare(&run, &condition(&url, path)).await.holds);
        }
        assert!(passed <= 2, "{path}: {passed} of 40");
    }
}

#[tokio::test]
async fn a_delay_is_proved_by_answers_that_follow_it() {
    let (url, shop) = shop().await;
    let run = quiet_run();
    let t = template(Kind::Delay, format!("{url}/sleep?id=SLEEP({{delay}})"));
    let c = compare(&run, &t).await;
    assert!(c.holds, "{}", c.entry.response_body);
    assert_eq!(check(&run, &c, PROOFS[1]).await, Ok(Verdict::Reproduced));
    shop.fixed.store(true, SeqCst);
    assert!(!compare(&run, &t).await.holds);
}

#[tokio::test]
async fn leads_reach_the_worker_and_then_the_planner() {
    let (target, _) = serve(|path| match path {
        "/item?id=1%27" => (500, "text/html", "SQLSTATE[42000]: syntax error".into()),
        _ => (200, "text/html", "a page of the shop".into()),
    })
    .await;
    let mock = MockHttpClient::new();
    let dispatch = |id: &str, title: &str, class: Value| {
        reply(tool_use(
            id,
            "dispatch_intent",
            json!({ "from_node": 0, "title": title, "rationale": "r", "host": "127.0.0.1",
                    "endpoint": "/item", "vuln_class": class }),
        ))
    };
    let blind = json!({ "kind": "condition", "method": "POST", "url": format!("{target}/item"),
                        "body": "id={a}>{b}" });
    script(
        &mock,
        vec![
            dispatch("p1", "Map the shop", Value::Null),
            reply(end_turn("p2", "ok")),
            dispatch("p3", "Follow the database error", json!("sqli")),
            reply(end_turn("p4", "ok")),
            reply(tool_use("p5", "prove_goal", json!({ "summary": "done" }))),
        ],
        vec![
            reply(tool_use(
                "w1",
                "http_request",
                json!({ "method": "GET", "url": format!("{target}/item?id=1%27") }),
            )),
            finish_worker("w2"),
            reply(tool_use("w3", "blind_test", blind)),
            finish_worker("w4"),
        ],
    );
    let run = make_run(Setup::new(mock.client()));
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(mock.remaining(), 0);

    let worker = requests_of(&mock, "You are a worker");
    let told = worker[1]["messages"].to_string();
    assert!(told.contains("Noticed in this traffic") && told.contains("sqli at 127.0.0.1/item"));
    let refused = worker[3]["messages"].to_string();
    assert!(
        refused.contains("state-changing requests are disabled"),
        "{refused}"
    );
    assert_eq!(run.ledger.len(), 1);

    let planner = requests_of(&mock, "You are the planner");
    let listed = |r: &Value| r["messages"][0].to_string().contains("LEADS (signs");
    let shown: Vec<bool> = planner.iter().map(listed).collect();
    assert_eq!(shown, [false, false, true, true, false]);
}

#[tokio::test]
async fn a_run_does_not_end_over_input_nobody_tried() {
    let (target, seen) = serve(|path| match path {
        "/" => (
            200,
            "text/html",
            "<a href='/item?id=1'>i</a><a href='/news'>n</a>".into(),
        ),
        _ => (200, "text/html", format!("page {path}")),
    })
    .await;
    let mock = MockHttpClient::new();
    let get = |id: &str, path: &str| {
        let url = format!("{target}{path}");
        reply(tool_use(
            id,
            "http_request",
            json!({ "method": "GET", "url": url }),
        ))
    };
    let dispatch = |id: &str, title: &str| {
        let input =
            json!({ "from_node": 0, "title": title, "rationale": "r", "host": "127.0.0.1" });
        reply(tool_use(id, "dispatch_intent", input))
    };
    let prove = |id: &str| {
        reply(tool_use(
            id,
            "prove_goal",
            json!({ "summary": "all tested" }),
        ))
    };
    script(
        &mock,
        vec![
            dispatch("p1", "Map the shop"),
            reply(end_turn("p2", "ok")),
            prove("p3"),
            dispatch("p4", "Vary the id of an item"),
            reply(end_turn("p5", "ok")),
            // One page is left: the list was shown, but no reason is given.
            prove("p6"),
            reply(tool_use(
                "p7",
                "prove_goal",
                json!({ "summary": "all tested", "untested_reason": "news is static" }),
            )),
        ],
        vec![
            get("w1", "/"),
            finish_worker("w2"),
            get("w3", "/item?id=1"),
            get("w4", "/item?id=2"),
            finish_worker("w5"),
        ],
    );
    let run = make_run(Setup::new(mock.client()));
    crate::engine::execute(run.clone()).await.unwrap();
    crate::engine::write_artifacts(&run).await.unwrap();
    assert_eq!(mock.remaining(), 0);
    assert_eq!(seen.lock().unwrap().len(), 3);

    let planner = requests_of(&mock, "You are the planner");
    let refusal = |r: &Value| {
        r["messages"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .to_string()
    };
    let first = refusal(&planner[3]);
    assert!(first.contains("not concluded: 2 place(s)"), "{first}");
    assert!(first.contains("never tried with two values: id"), "{first}");
    let second = refusal(&planner[6]);
    assert!(second.contains("not concluded: 1 place(s)"), "{second}");
    assert!(second.contains("/news (named in r1): never requested"));
    let report = std::fs::read_to_string(run.cfg.out_dir.join("report.md")).unwrap();
    assert!(
        report.contains("The planner's reason: news is static"),
        "{report}"
    );
}

/// Codes, how often each was redeemed, and whether the check is atomic.
#[derive(Default)]
struct Coupons {
    used: Mutex<std::collections::BTreeMap<String, usize>>,
    fixed: std::sync::atomic::AtomicBool,
}

async fn coupons() -> (String, Arc<Coupons>) {
    use axum::routing::post;
    let s = Arc::new(Coupons::default());
    let app = Router::new()
        // Answers {"data":{"id":"code-<name>"}}.
        .route(
            "/coupons",
            post(async |body: String| format!(r#"{{"data":{{"id":"code-{body}"}}}}"#)),
        )
        .route(
            "/redeem",
            post(async |State(s): State<Arc<Coupons>>, code: String| {
                let before = s.used.lock().unwrap().get(&code).copied().unwrap_or(0);
                if !s.fixed.load(SeqCst) {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                let mut used = s.used.lock().unwrap();
                let now = used.entry(code).or_default();
                if before > 0 || (s.fixed.load(SeqCst) && *now > 0) {
                    return (axum::http::StatusCode::CONFLICT, "already used".to_string());
                }
                *now += 1;
                (axum::http::StatusCode::OK, "redeemed".to_string())
            }),
        )
        .route(
            "/history",
            get(async |State(s): State<Arc<Coupons>>| {
                let used = s.used.lock().unwrap();
                let each = |(code, n): (&String, &usize)| format!("<li>{code}</li>").repeat(*n);
                used.iter().map(each).collect::<String>()
            }),
        )
        // Counts every time: no limit, so no race.
        .route(
            "/vote",
            post(async |State(s): State<Arc<Coupons>>, who: String| {
                *s.used.lock().unwrap().entry(who).or_default() += 1;
                "counted"
            }),
        )
        .with_state(s.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, s)
}

fn race_input(url: &str, path: &str, readback: bool) -> Value {
    let mut v = json!({ "method": "POST", "url": format!("{url}{path}"), "body": "{canary}",
                        "copies": 6 });
    if readback {
        v["readback"] = json!({ "url": format!("{url}/history") });
    }
    v
}

#[tokio::test]
async fn a_race_is_proved_on_new_objects_and_its_fix_is_seen() {
    let (url, shop) = coupons().await;
    let mock = MockHttpClient::new();
    let test = |id: &str, input: Value| reply(tool_use(id, "race_test", input));
    let mut made = race_input(&url, "/redeem", true);
    made["body"] = json!("{made}");
    made["setup"] = json!({ "method": "POST", "url": format!("{url}/coupons"),
                            "body": "{canary}", "capture": "id" });
    let mut fixed = made.clone();
    fixed["copies"] = json!(50);
    let mut none = race_input(&url, "/redeem", true);
    none["body"] = json!("SUMMER");
    script(
        &mock,
        vec![
            reply(tool_use(
                "p1",
                "dispatch_intent",
                json!({ "from_node": 0, "title": "Race the coupon", "rationale": "r",
                        "host": "127.0.0.1", "vuln_class": "race" }),
            )),
            reply(end_turn("p2", "ok")),
            reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
        ],
        vec![
            test("w1", none),
            test("w2", fixed),
            test("w3", race_input(&url, "/vote", true)),
            test("w4", race_input(&url, "/redeem", false)),
            test("w5", made),
            finish_worker("w6"),
        ],
    );
    let mut setup = Setup::new(mock.client());
    setup.writes = WritePolicy::Allow;
    let run = make_run(setup);
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(mock.remaining(), 0);
    let worker = requests_of(&mock, "You are a worker");
    let told = |i: usize| {
        let all = worker[i]["messages"].as_array().unwrap().clone();
        all.last().unwrap().to_string()
    };
    assert!(
        told(1).contains("needs an object of its own"),
        "{}",
        told(1)
    );
    assert!(told(2).contains("copies must be between"), "{}", told(2));
    assert!(
        told(3).contains("there is no limit to break"),
        "{}",
        told(3)
    );
    assert!(
        told(4).contains(crate::race_proof::PROOFS[1]),
        "{}",
        told(4)
    );
    assert!(
        told(5).contains(crate::race_proof::PROOFS[0]),
        "{}",
        told(5)
    );

    let races = run.ledger.all();
    let race = races.iter().rfind(|e| e.method == "RACE").unwrap();
    let control = told(5).split(" as the control").next().unwrap().to_string();
    let control = control.rsplit(' ').next().unwrap().to_string();
    // A race that found nothing is no proof, whatever else is quoted from it.
    let quote = ["Result: ".to_string()];
    let ids = [race.id.clone()];
    let why = crate::prove::plan(&run.ledger, &ids, &quote, Some(&control), "race").err();
    assert!(why.unwrap().contains("proves something only with"));
    let check = async || {
        let quote = [crate::race_proof::PROOFS[0].to_string()];
        let ids = [race.id.clone()];
        let plan = crate::prove::plan(&run.ledger, &ids, &quote, Some(&control), "race").unwrap();
        let changes: Vec<bool> = plan.requests().map(crate::browser::changes_state).collect();
        assert_eq!(changes, [true, true]);
        crate::prove::check(&run.reach(), &run.ledger, None, &plan).await
    };
    let r = check().await;
    assert_eq!(r.verdict, Verdict::Reproduced, "{r:?}");
    shop.fixed.store(true, SeqCst);
    let r = check().await;
    assert_eq!(r.verdict, Verdict::Fixed, "{r:?}");
}
