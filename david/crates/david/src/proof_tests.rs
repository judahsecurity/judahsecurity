//! Findings that are, and are not, confirmed by sending their proof again,
//! and retests of a saved run.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::resume::{dispatch, dry, finish_worker, fresh_dir, llm, params};
use super::*;
use crate::checkpoint::Checkpoint;
use crate::retest::{Request, retest};
use crate::setup::build_run;
use david_core::proof::Verdict;

const QUOTE: &str = "error in your SQL syntax";

pub(super) fn http(id: &str, method: &str, url: String) -> Reply {
    reply(tool_use(
        id,
        "http_request",
        json!({ "method": method, "url": url }),
    ))
}

pub(super) fn finding(id: &str, proof: &str, control: Option<&str>, quote: &str) -> Reply {
    reply(tool_use(
        id,
        "record_finding",
        json!({
            "title": "SQL injection in id", "severity": "high", "vuln_type": "sqli",
            "host": "127.0.0.1", "description": "d", "reproduction": "r",
            "request_ids": [proof], "quotes": [quote], "control_request_id": control
        }),
    ))
}

/// Runs one worker and returns the run and the text of each request it made
/// to the model.
pub(super) async fn one_worker(steps: Vec<Reply>, writes: WritePolicy) -> (Arc<Run>, Vec<String>) {
    let mock = MockHttpClient::new();
    let planner = vec![
        dispatch("p1", "Test it", "127.0.0.1"),
        reply(end_turn("p2", "ok")),
        reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
    ];
    script(&mock, planner, steps);
    let mut setup = Setup::new(mock.client());
    setup.writes = writes;
    let run = make_run(setup);
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(mock.remaining(), 0);
    let seen = requests_of(&mock, "You are a worker");
    (run, seen.iter().map(Value::to_string).collect())
}

/// The reason the run's only finding is not confirmed.
fn unverified(run: &Run) -> String {
    let f = run.findings.lock().unwrap();
    assert_eq!(f.len(), 1);
    match &f[0].verification {
        Verification::Unverified(why) => why.clone(),
        v => panic!("{v:?}"),
    }
}

#[tokio::test]
async fn a_page_that_always_says_it_is_not_confirmed() {
    // Any id gives the text, but at first the control happened not to.
    let n = AtomicUsize::new(0);
    let (url, seen) = serve(move |_| {
        let text = if n.fetch_add(1, Ordering::SeqCst) == 1 {
            "a lamp"
        } else {
            "You have an error in your SQL syntax"
        };
        (200, "text/plain", text.into())
    })
    .await;
    let steps = vec![
        http("w1", "GET", format!("{url}/item?id='")),
        http("w2", "GET", format!("{url}/item?id=1")),
        finding("w3", "r1", Some("r2"), QUOTE),
        finish_worker("w4"),
    ];
    let (run, _) = one_worker(steps, WritePolicy::Deny).await;
    let why = unverified(&run);
    assert!(
        why.contains("harmless request shows the quoted text"),
        "{why}"
    );
    assert_eq!(seen.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn a_result_that_does_not_come_back_is_not_confirmed() {
    let n = AtomicUsize::new(0);
    let (url, seen) = serve(move |_| match n.fetch_add(1, Ordering::SeqCst) {
        0 => (500, "text/plain", "error in your SQL syntax".into()),
        _ => (200, "text/plain", "a lamp".into()),
    })
    .await;
    let steps = vec![
        http("w1", "GET", format!("{url}/item?id='")),
        http("w2", "GET", format!("{url}/item?id=1")),
        finding("w3", "r1", None, QUOTE),
        finding("w4", "r1", Some("r2"), QUOTE),
        finish_worker("w5"),
    ];
    let (run, told) = one_worker(steps, WritePolicy::Deny).await;
    assert!(told[3].contains("no control request cited"));
    let why = unverified(&run);
    assert!(why.contains("did not happen again"), "{why}");
    // The read cache would have answered the repeat from r1.
    assert_eq!(seen.lock().unwrap().len(), 4);
}

/// A state-changing proof is repeated when writes are allowed, and a finding
/// once confirmed is not lost to a worse attempt.
#[tokio::test]
async fn an_allowed_write_is_repeated_and_a_confirmation_kept() {
    let (url, seen) = serve(quote_breaks_sql).await;
    let steps = vec![
        http("w1", "POST", format!("{url}/item?id='")),
        http("w2", "GET", format!("{url}/item?id=1")),
        finding("w3", "r1", Some("r2"), QUOTE),
        finding("w4", "r1", Some("r2"), "text that is not there"),
        finish_worker("w5"),
    ];
    let (run, told) = one_worker(steps, WritePolicy::Allow).await;
    assert!(told[3].contains("CONFIRMED"), "{}", told[3]);
    assert!(told[4].contains("already confirmed"), "{}", told[4]);
    let f = run.findings.lock().unwrap().clone();
    assert_eq!(f[0].verification, Verification::Verified);
    assert_eq!(f[0].quotes, [QUOTE]);
    assert_eq!(seen.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn a_race_is_reported_but_not_confirmed() {
    let (url, log) = coupon_server().await;
    let steps = vec![
        reply(tool_use(
            "w1",
            "race_requests",
            json!({ "method": "POST", "url": format!("{url}/redeem"), "copies": 2 }),
        )),
        http("w2", "GET", format!("{url}/redeem")),
        finding("w3", "r1", Some("r3"), "coupon redeemed"),
        finish_worker("w4"),
    ];
    let (run, _) = one_worker(steps, WritePolicy::Allow).await;
    let why = unverified(&run);
    assert!(why.contains("part of a race"), "{why}");
    assert_eq!(log.lock().unwrap().accepted, 3, "nothing was sent again");
}

/// What the retest target does: 0 has the bug, 1 is fixed, 2 is down.
type Mode = Arc<AtomicUsize>;

async fn saved_run(name: &str) -> (PathBuf, Mode, Arc<Mutex<Vec<(String, String)>>>) {
    let mode = Mode::default();
    let m = mode.clone();
    let (url, seen) = serve(move |path| match m.load(Ordering::SeqCst) {
        0 => quote_breaks_sql(path),
        1 => (200, "text/plain", "a lamp".into()),
        _ => (503, "text/plain", "maintenance".into()),
    })
    .await;
    let dir = fresh_dir(name);
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            dispatch("p1", "Test it", "127.0.0.1"),
            reply(end_turn("p2", "ok")),
            reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
        ],
        vec![
            http("w1", "GET", format!("{url}/item?id='")),
            http("w2", "GET", format!("{url}/item?id=1")),
            finding("w3", "r1", Some("r2"), QUOTE),
            finish_worker("w4"),
        ],
    );
    let run = build_run(
        params(name, &dir, WritePolicy::Deny),
        llm(&mock),
        None,
        dry(),
        crate::events::Events::none(),
    )
    .await
    .unwrap();
    run_to_end(&run).await;
    crate::engine::write_artifacts(&run).await.unwrap();
    assert_eq!(
        run.findings.lock().unwrap()[0].verification,
        Verification::Verified
    );
    (dir, mode, seen)
}

/// Runs one worker, saves the run, and returns what the worker was told.
pub(super) async fn saved_by(
    name: &str,
    steps: Vec<Reply>,
    writes: WritePolicy,
) -> (PathBuf, Arc<Run>, Vec<String>) {
    let dir = fresh_dir(name);
    let mock = MockHttpClient::new();
    let planner = vec![
        dispatch("p1", "Test it", "127.0.0.1"),
        reply(end_turn("p2", "ok")),
        reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
    ];
    script(&mock, planner, steps);
    let params = params(name, &dir, writes);
    let none = crate::events::Events::none();
    let run = build_run(params, llm(&mock), None, dry(), none)
        .await
        .unwrap();
    run_to_end(&run).await;
    crate::engine::write_artifacts(&run).await.unwrap();
    let seen = requests_of(&mock, "You are a worker");
    (dir, run, seen.iter().map(Value::to_string).collect())
}

/// Retests a run that has one finding.
pub(super) async fn retest_all(dir: &std::path::Path) -> david_core::Receipt {
    let mut done = retest(request(dir, &[])).await.unwrap();
    assert_eq!(done.len(), 1);
    done.remove(0).1
}

/// The same with new values for a race.
pub(super) async fn retest_with(dir: &std::path::Path, values: Vec<String>) -> david_core::Receipt {
    let all = || Request {
        race_values: values.clone(),
        ..request(dir, &[])
    };
    let why = retest(all()).await.err().unwrap().to_string();
    assert!(why.contains("name the one finding"), "{why}");
    let state = std::fs::read_to_string(dir.join("state.json")).unwrap();
    let state: Value = serde_json::from_str(&state).unwrap();
    let id = format!("n{}", state["findings"][0]["node"]);
    let one = Request {
        findings: vec![id],
        ..all()
    };
    retest(one).await.unwrap().remove(0).1
}

fn request(dir: &std::path::Path, findings: &[&str]) -> Request {
    Request {
        dir: dir.into(),
        findings: findings.iter().map(|s| s.to_string()).collect(),
        by: "tester".into(),
        race_values: vec![],
        identities: Default::default(),
        judah: JudahClient::new(JudahConfig {
            base_url: None,
            api_key: None,
            agent_id: "t".into(),
            sink: Some(dir.join("reported.jsonl")),
        })
        .unwrap(),
        sandbox: None,
        callbacks: None,
    }
}

#[tokio::test]
async fn a_retest_tells_fixed_from_down_and_keeps_the_history() {
    let (dir, mode, seen) = saved_run("retest").await;
    assert_eq!(seen.lock().unwrap().len(), 4);
    let traffic = std::fs::read(dir.join("traffic.jsonl")).unwrap();

    let expect = [
        (0, Verdict::Reproduced),
        (2, Verdict::Inconclusive),
        (1, Verdict::Fixed),
    ];
    for (m, verdict) in expect {
        mode.store(m, Ordering::SeqCst);
        let done = retest(request(&dir, &["n2"])).await.unwrap();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].1.verdict, verdict, "{}", done[0].1.reason);
        assert_eq!(done[0].1.by.as_deref(), Some("tester"));
    }
    assert_eq!(seen.lock().unwrap().len(), 10);

    let state = crate::checkpoint::peek(&dir).unwrap().unwrap();
    let f = &state.findings[0];
    let verdicts: Vec<_> = f.retests.iter().map(|r| r.verdict).collect();
    assert_eq!(verdicts, expect.map(|(_, v)| v));
    assert_eq!(f.verification, Verification::Verified, "it was real");
    assert_eq!(f.retests[2].checks[0].repeat.as_deref(), Some("t3r1"));
    assert_eq!(
        std::fs::read(dir.join("traffic.jsonl")).unwrap(),
        traffic,
        "the run's own traffic is untouched"
    );
    let third: Value =
        serde_json::from_slice(&std::fs::read(dir.join("retest-3.json")).unwrap()).unwrap();
    assert_eq!(third["exchanges"].as_array().unwrap().len(), 2);
    let report = std::fs::read_to_string(dir.join("report.md")).unwrap();
    assert!(report.contains("## Retest 3") && report.contains("fixed: r1 no longer"));
    let sent = std::fs::read_to_string(dir.join("reported.jsonl")).unwrap();
    let last: Value = serde_json::from_str(sent.lines().last().unwrap()).unwrap();
    assert_eq!(last["raw_data"]["retest"]["verdict"], "fixed");

    assert!(retest(request(&dir, &["n9"])).await.is_err());
    assert!(retest(request(&dir, &["x"])).await.is_err());
    let mut anonymous = request(&dir, &[]);
    anonymous.by = " ".into();
    assert!(retest(anonymous).await.is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

/// The scope, the write policy and the accounts still decide what is sent.
#[tokio::test]
async fn a_retest_sends_nothing_it_may_not() {
    let (dir, _, seen) = saved_run("retest-limits").await;
    let before = seen.lock().unwrap().len();
    let state = std::fs::read_to_string(dir.join("state.json")).unwrap();
    let traffic = std::fs::read_to_string(dir.join("traffic.jsonl")).unwrap();
    let edit = |file: &str, change: &dyn Fn(&mut Value)| {
        let text = if file == "state.json" {
            &state
        } else {
            &traffic
        };
        let mut lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        lines.iter_mut().for_each(change);
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        std::fs::write(dir.join(file), text).unwrap();
    };
    let reason = async || {
        let done = retest(request(&dir, &[])).await.unwrap();
        assert_eq!(done[0].1.verdict, Verdict::Inconclusive);
        done[0].1.reason.clone()
    };

    edit("traffic.jsonl", &|e| e["method"] = json!("POST"));
    let why = reason().await;
    assert!(
        why.contains("state-changing requests are disabled"),
        "{why}"
    );
    edit("traffic.jsonl", &|e| e["identity"] = json!("alice"));
    let why = reason().await;
    assert!(why.contains("needs its test account"), "{why}");
    edit("traffic.jsonl", &|e| {
        e.as_object_mut().unwrap().remove("replay");
    });
    let why = reason().await;
    assert!(why.contains("cannot be sent again"), "{why}");
    edit("traffic.jsonl", &|_| ());
    edit("state.json", &|s| {
        s["params"]["scope"] = json!(["example.com"])
    });
    let why = reason().await;
    assert!(why.contains("scope"), "{why}");
    assert_eq!(seen.lock().unwrap().len(), before);

    // Not while the run is held by another process.
    std::fs::write(
        dir.join("state.json"),
        state.replace("\"finished\"", "\"stopped\""),
    )
    .unwrap();
    let held = Checkpoint::open(&dir).unwrap();
    assert!(retest(request(&dir, &[])).await.is_err());
    drop(held);
    std::fs::remove_dir_all(dir).unwrap();
}
