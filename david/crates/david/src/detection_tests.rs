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
