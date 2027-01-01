//! Blind injections and races, against targets that have the bug and targets
//! that only look like it.

use std::collections::{HashMap, HashSet};

use super::checks::{run_with, start};
use super::proof::saved_run_of;
use super::*;
use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use david_core::proof::Verdict;

fn input<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).unwrap()
}

type Params = Query<HashMap<String, String>>;

/// What a database makes of `7 AND a-b=c`.
fn row_found(id: &str) -> bool {
    let Some((_, condition)) = id.split_once(" AND ") else {
        return true;
    };
    let n = |s: &str| s.trim().parse::<i64>().ok();
    (|| {
        let (sum, c) = condition.split_once('=')?;
        let (a, b) = sum.split_once('-')?;
        Some(n(a)? - n(b)? == n(c)?)
    })()
    .unwrap_or(false)
}

/// `/item` is injectable and `/safe` is not; both repeat what they got and
/// have a part that always changes.
fn shop() -> Router {
    let page = |id: &str, found: bool| {
        let ad: u32 = rand::random_range(0..4);
        let text = if found { "In stock" } else { "Sold out" };
        format!("<p>{text}</p><i>{id}</i><b>ad{ad}</b>")
    };
    Router::new()
        .route(
            "/item",
            get(move |Query(q): Params| async move { page(&q["id"], row_found(&q["id"])) }),
        )
        .route(
            "/safe",
            get(move |Query(q): Params| async move { page(&q["id"], true) }),
        )
}

fn blind(url: &str) -> Value {
    json!({ "method": "GET", "url": format!("{url}?id=7%20AND%20{{{{condition}}}}") })
}

#[tokio::test]
async fn a_blind_injection_is_told_from_a_page_that_changes() {
    let url = start(shop()).await;
    let (run, n) = run_with(|s| s.writes = WritePolicy::Deny);
    let check = |path: &str| input(blind(&format!("{url}{path}")));
    let out = crate::trials::check_blind(&run, n, check("/item"))
        .await
        .unwrap();
    assert!(out.contains("m1: SHOWN"), "{out}");
    assert!(out.contains("stock"), "{out}");
    let out = crate::trials::check_blind(&run, n, check("/safe"))
        .await
        .unwrap();
    assert!(out.contains("m2: NOT SHOWN"), "{out}");
    assert_eq!(run.ledger.len(), 30, "one first, then 14, each time");
}

#[tokio::test]
async fn a_delay_must_be_as_long_as_asked() {
    // A second of this target is 150 ms.
    let wait = |ms: u64| tokio::time::sleep(Duration::from_millis(ms));
    let asked = |q: &str| {
        let n = q
            .split_once("sleep(")
            .and_then(|(_, n)| n.strip_suffix(')'));
        n.and_then(|n| n.parse::<u64>().ok()).unwrap_or(0)
    };
    let app = Router::new()
        .route(
            "/item",
            get(move |Query(q): Params| async move {
                wait(asked(&q["id"]) * 150).await;
                "ok"
            }),
        )
        .route(
            // A filter that is slow with every payload that is not zero.
            "/slow",
            get(move |Query(q): Params| async move {
                wait(if asked(&q["id"]) > 0 { 600 } else { 0 }).await;
                "ok"
            }),
        );
    let url = start(app).await;
    let (run, n) = run_with(|_| {});
    for (path, expect) in [("item", "m1: SHOWN"), ("slow", "m2: CANNOT TELL")] {
        let i = input(json!({
            "method": "GET", "url": format!("{url}/{path}?id=7;sleep({{{{delay}}}})")
        }));
        let out = crate::trials::check_blind_with(&run, n, i, Duration::from_millis(150))
            .await
            .unwrap();
        assert!(out.contains(expect), "{out}");
    }
}

/// Coupons that can be made and redeemed. `racy` checks, pauses and then
/// marks the coupon; otherwise both are one step.
fn coupons(racy: bool) -> Router {
    let used: Arc<Mutex<HashSet<String>>> = Arc::default();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Router::new()
        .route(
            "/coupons",
            post(move || async move {
                let n = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Json(json!({ "coupon": { "code": format!("C{n}") } }))
            }),
        )
        .route(
            "/redeem/{code}",
            post(move |Path(code): Path<String>| async move {
                let free = if racy {
                    let free = !used.lock().unwrap().contains(&code);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    used.lock().unwrap().insert(code);
                    free
                } else {
                    used.lock().unwrap().insert(code)
                };
                match free {
                    true => (StatusCode::OK, "coupon applied"),
                    false => (StatusCode::CONFLICT, "already used"),
                }
            }),
        )
}

fn race(url: &str) -> Value {
    json!({
        "method": "POST", "url": format!("{url}/redeem/{{{{fresh}}}}"), "copies": 4,
        "success": "coupon applied",
        "prepare": [{ "method": "POST", "url": format!("{url}/coupons") }], "take": "code"
    })
}

#[tokio::test]
async fn a_race_is_confirmed_only_where_the_limit_breaks() {
    let (racy, safe) = (start(coupons(true)).await, start(coupons(false)).await);
    let (run, n) = run_with(|_| {});
    let confirm = |v: Value| crate::trials::confirm_race(&run, n, input(v));
    let out = confirm(race(&racy)).await.unwrap();
    assert!(out.contains("m1: SHOWN"), "{out}");
    assert!(
        out.contains("1 of 4 requests took effect every time"),
        "{out}"
    );
    let out = confirm(race(&safe)).await.unwrap();
    assert!(out.contains("m2: CANNOT TELL"), "{out}");
    assert!(out.contains("none of 4 races"), "{out}");

    // Codes the worker has, instead of a request that makes them.
    let values = |of: &[&str]| {
        let mut v = race(&racy);
        v["prepare"] = json!([]);
        v["take"] = Value::Null;
        v["values"] = json!(of);
        v
    };
    let out = confirm(values(&["v1", "v2", "v3", "v4"])).await.unwrap();
    assert!(out.contains("m3: SHOWN"), "{out}");
    let sent = run.ledger.len();
    let out = confirm(values(&["v5", "v6"])).await.unwrap_err();
    assert!(out.contains("at least 4 different values"), "{out}");
    assert_eq!(run.ledger.len(), sent);
}

#[tokio::test]
async fn a_race_needs_leave_to_write() {
    let url = start(coupons(true)).await;
    let (run, n) = run_with(|s| s.writes = WritePolicy::Deny);
    let out = crate::trials::confirm_race(&run, n, input(race(&url))).await;
    assert!(out.unwrap_err().contains("disabled"));
    // A harmless request does not hide that the setup writes.
    let mut v = race(&url);
    v["method"] = json!("GET");
    let out = crate::trials::confirm_race(&run, n, input(v)).await;
    assert!(out.unwrap_err().contains("disabled"));
    assert!(run.ledger.is_empty());
}

fn finding(id: &str, class: &str, url: String) -> Reply {
    reply(tool_use(
        id,
        "record_finding",
        json!({
            "title": format!("Blind {class}"), "severity": "high", "vuln_type": class,
            "host": "127.0.0.1", "url": url, "description": "d", "reproduction": "r",
            "measurement_id": "m1"
        }),
    ))
}

/// A finding rests on a measurement, only for what was measured, and a retest
/// measures again.
#[tokio::test]
async fn a_measured_finding_is_confirmed_and_retested() {
    let fixed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let now = fixed.clone();
    let app = Router::new().route(
        "/item",
        get(move |Query(q): Params| async move {
            let safe = now.load(std::sync::atomic::Ordering::SeqCst);
            if safe || row_found(&q["id"]) {
                "In stock"
            } else {
                "Sold out"
            }
        }),
    );
    let url = start(app).await;
    let steps = vec![
        reply(tool_use("w1", "check_blind", blind(&format!("{url}/item")))),
        finding("w2", "idor", format!("{url}/item")),
        finding("w3", "sqli", format!("{url}/other")),
        finding("w4", "sqli", format!("{url}/item?id=7")),
    ];
    let (dir, told) = saved_run_of("trial", steps).await;
    assert!(
        told[2].contains("not recorded: m1 shows an injection"),
        "{}",
        told[2]
    );
    assert!(
        told[3].contains("the finding is about /other"),
        "{}",
        told[3]
    );
    assert!(told[4].contains("recorded as CONFIRMED"), "{}", told[4]);

    let (f, r) = super::proof::retest_of(&dir).await;
    assert_eq!(r.verdict, Verdict::Reproduced, "{}", r.reason);
    assert_eq!(f.verification, Verification::Verified);
    fixed.store(true, std::sync::atomic::Ordering::SeqCst);
    let (_, r) = super::proof::retest_of(&dir).await;
    assert_eq!(r.verdict, Verdict::Fixed, "{}", r.reason);
}
