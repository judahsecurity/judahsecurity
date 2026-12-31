//! Goals, their proof, and what keeps a run from ending, end to end with
//! scripted models.

use super::resume::{dispatch, dry, finish_worker, fresh_dir, llm, params};
use super::*;
use crate::checkpoint::{self, Checkpoint};
use crate::run::Mode;
use crate::setup::{self, RunParams, build_run};

const SPLITTER: &str = "You prepare an authorized";
const PLANNER: &str = "You are the planner";

fn conclude(id: &str) -> Reply {
    reply(tool_use(id, "conclude", json!({ "summary": id })))
}

fn prove(id: &str, input: Value) -> Reply {
    reply(tool_use(id, "prove_goal", input))
}

fn set_goals(id: &str, goals: Value, rules: Value) -> Reply {
    reply(tool_use(
        id,
        "set_goals",
        json!({ "goals": goals, "rules": rules }),
    ))
}

fn asked(name: &str, goal: &str) -> RunParams {
    RunParams {
        goal: Some(goal.into()),
        ..params(name, &fresh_dir(name), WritePolicy::Deny)
    }
}

async fn start(p: RunParams, mock: &MockHttpClient) -> Arc<Run> {
    build_run(p, llm(mock), None, dry(), crate::events::Events::none())
        .await
        .unwrap()
}

fn planner_text(mock: &MockHttpClient) -> String {
    requests_of(mock, PLANNER).pop().unwrap().to_string()
}

fn shop(path: &str) -> (u16, &'static str, String) {
    match path {
        "/" => (
            200,
            "text/html",
            "<script>fetch('/api/orders');fetch('/api/admin');http.post('/api/pay',{a:1})</script>"
                .into(),
        ),
        p if p.contains("%27") => (
            500,
            "text/plain",
            "You have an error in your SQL syntax".into(),
        ),
        _ => (200, "text/plain", "order 1001 of alice".into()),
    }
}

/// The request becomes goals and rules, each goal needs its own evidence, and
/// the run ends when the last one is proven.
#[tokio::test]
async fn each_goal_is_proven_on_its_own() {
    let (url, _) = serve(shop).await;
    let request = "Show SQL injection in /item and read order 1001. Do not brute force logins.";
    let sqli = json!({ "text": "Show SQL injection in /item", "vuln_class": "SQL injection" });
    let order = json!({ "text": "Read order 1001" });
    let rule = |quote: &str| json!([{ "text": "Do not brute force logins", "quote": quote }]);
    let mock = MockHttpClient::new();
    script_routes(
        &mock,
        vec![
            (
                SPLITTER,
                vec![
                    set_goals("s1", json!([sqli, order]), rule("no brute forcing please")),
                    set_goals(
                        "s2",
                        json!([sqli, order]),
                        rule("do not  brute force logins"),
                    ),
                ],
            ),
            (
                PLANNER,
                vec![
                    dispatch("p1", "Test the item page", "127.0.0.1"),
                    reply(end_turn("p2", "ok")),
                    // n2 is the fact, n3 the unconfirmed and n4 the confirmed finding.
                    prove(
                        "p3",
                        json!({ "goal": "g1", "evidence": ["n3"], "reason": "r" }),
                    ),
                    prove(
                        "p4",
                        json!({ "goal": "g1", "evidence": ["n2"], "reason": "r" }),
                    ),
                    prove(
                        "p5",
                        json!({ "goal": "g1", "evidence": ["n4"], "reason": "r" }),
                    ),
                    prove(
                        "p6",
                        json!({ "goal": "g2", "evidence": ["n2"], "reason": "r" }),
                    ),
                    prove(
                        "p7",
                        json!({ "goal": "g2", "evidence": ["n2"], "reason": "r",
                                "request_ids": ["r1"], "quotes": ["order 1001 of alice"] }),
                    ),
                    reply(end_turn("p8", "Both goals are met.")),
                ],
            ),
            (
                "",
                vec![
                    send("w1", "GET", format!("{url}/item?id=1")),
                    send("w2", "GET", format!("{url}/item?id='")),
                    reply(tool_use(
                        "w3",
                        "record_fact",
                        json!({ "title": "Order 1001 is readable", "detail": "r1" }),
                    )),
                    item_finding("w4", "Error page of the search", "misconfig", None),
                    item_finding("w5", "SQL injection in id", "sqli", Some("r1")),
                    finish_worker("w6"),
                ],
            ),
        ],
    );
    let run = start(asked("goals", request), &mock).await;
    run_to_end(&run).await;
    assert_eq!(mock.remaining(), 0);

    let split = requests_of(&mock, SPLITTER);
    assert!(split[1].to_string().contains("copied exactly"));
    for role in [PLANNER, "You are a worker"] {
        let system = requests_of(&mock, role)[0]["system"].to_string();
        assert!(system.contains("Do not brute force logins"), "{system}");
    }
    let last = planner_text(&mock);
    for said in [
        "finding n3 is not confirmed",
        "only a confirmed finding of that kind",
        "g1 is proven.",
        "a fact alone does not prove a goal",
        "g2 is proven. Every goal is proven",
    ] {
        assert!(last.contains(said), "lacks {said:?}: {last}");
    }
    let g = run.graph.lock().unwrap().clone();
    assert!(g.objectives.all_proven());
    assert_eq!(g.goal_proved.as_deref(), Some("Both goals are met."));
    crate::engine::write_artifacts(&run).await.unwrap();
    let report = std::fs::read_to_string(run.cfg.out_dir.join("report.md")).unwrap();
    assert!(report.contains("**proven** by n2, r1"), "{report}");
    assert!(report.contains("Rule: Do not brute force logins"));
    assert!(setup::final_answer(&run).contains("Read order 1001 (proven by n2, r1)"));
    std::fs::remove_dir_all(&run.cfg.out_dir).unwrap();
}

fn item_finding(id: &str, title: &str, class: &str, control: Option<&str>) -> Reply {
    reply(tool_use(
        id,
        "record_finding",
        json!({
            "title": title, "severity": "high", "vuln_type": class, "host": "127.0.0.1",
            "description": "d", "reproduction": "r", "request_ids": ["r2"],
            "quotes": ["You have an error in your SQL syntax"], "control_request_id": control
        }),
    ))
}

/// A run whose request cannot be split still runs, with the request as one
/// open-ended goal, which no finding proves.
#[tokio::test]
async fn a_request_that_is_not_split_stays_whole() {
    let mock = MockHttpClient::new();
    script_routes(
        &mock,
        vec![
            (SPLITTER, vec![reply(end_turn("s1", "I cannot"))]),
            (
                PLANNER,
                vec![
                    prove(
                        "p1",
                        json!({ "goal": "g1", "evidence": ["n0"], "reason": "r" }),
                    ),
                    // The host was never touched, which the first try is told.
                    conclude("p2"),
                    conclude("p3"),
                ],
            ),
        ],
    );
    let run = start(asked("whole", "Look at the shop"), &mock).await;
    run_to_end(&run).await;
    assert_eq!(mock.remaining(), 0);
    let last = planner_text(&mock);
    assert!(last.contains("g1 is open-ended"), "{last}");
    assert!(last.contains("127.0.0.1: no request was sent to it"));
    let g = run.graph.lock().unwrap().clone();
    assert_eq!(g.objectives.goals[0].text, "Look at the shop");
    assert_eq!(g.goal_proved.as_deref(), Some("p3"));
    std::fs::remove_dir_all(&run.cfg.out_dir).unwrap();
}

/// A planner that just stops is shown what it never touched, once, and the
/// report names what stayed untested.
#[tokio::test]
async fn untouched_endpoints_hold_the_run_up_once() {
    let (url, _) = serve(shop).await;
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            dispatch("p1", "Read the start page", "127.0.0.1"),
            reply(end_turn("p2", "ok")),
            reply(end_turn("p3", "nothing more")),
            // Woken by the gate.
            dispatch("p4", "Read the orders", "127.0.0.1"),
            reply(end_turn("p5", "ok")),
            conclude("p6"),
        ],
        vec![
            send("w1", "GET", format!("{url}/")),
            finish_worker("w2"),
            send("w3", "GET", format!("{url}/api/orders")),
            finish_worker("w4"),
        ],
    );
    let dir = fresh_dir("held");
    let run = start(params("held", &dir, WritePolicy::Deny), &mock).await;
    run_to_end(&run).await;
    assert_eq!(mock.remaining(), 0);
    let rounds = requests_of(&mock, PLANNER);
    let woken = rounds[3]["messages"][0].to_string();
    assert!(woken.contains("the run was about to end"), "{woken}");
    assert!(woken.contains("/api/orders: never requested"), "{woken}");
    assert!(woken.contains("/api/admin: never requested"), "{woken}");
    assert!(
        !woken.contains("/api/pay: never"),
        "writes are not allowed: {woken}"
    );
    crate::engine::write_artifacts(&run).await.unwrap();
    let report = std::fs::read_to_string(dir.join("report.md")).unwrap();
    assert!(report.contains("/api/admin: never requested`"), "{report}");
    assert!(report.contains("/api/pay"), "{report}");
    assert!(report.contains("writes were not allowed"), "{report}");
    assert!(!report.contains("/api/orders: never"), "{report}");
    std::fs::remove_dir_all(dir).unwrap();
}

/// In coverage mode an endpoint holds the run up until it is tested or left
/// out for a reason, and the reason is reported.
#[tokio::test]
async fn coverage_mode_settles_every_endpoint() {
    let (url, _) = serve(shop).await;
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            dispatch("p1", "Read the start page", "127.0.0.1"),
            reply(end_turn("p2", "ok")),
            conclude("p3"),
            dispatch("p4", "Read the orders", "127.0.0.1"),
            reply(end_turn("p5", "ok")),
            // Only /api/admin is left, and it still holds.
            conclude("p6"),
            reply(tool_use(
                "p7",
                "conclude",
                json!({ "summary": "covered", "left_out": [
                    { "items": ["u1", "u2"], "reason": "belongs to another team" } ] }),
            )),
        ],
        vec![
            send("w1", "GET", format!("{url}/")),
            finish_worker("w2"),
            send("w3", "GET", format!("{url}/api/orders")),
            finish_worker("w4"),
        ],
    );
    let dir = fresh_dir("coverage");
    let mut p = params("coverage", &dir, WritePolicy::Deny);
    p.mode = Mode::Coverage;
    let run = start(p, &mock).await;
    run_to_end(&run).await;
    assert_eq!(mock.remaining(), 0);
    let last = planner_text(&mock);
    assert!(last.contains("This run is for coverage"));
    crate::engine::write_artifacts(&run).await.unwrap();
    let report = std::fs::read_to_string(dir.join("report.md")).unwrap();
    assert!(
        report.contains("/api/admin: never requested` (belongs to another team)"),
        "{report}"
    );
    assert_eq!(
        checkpoint::peek(&dir).unwrap().unwrap().params.mode,
        Mode::Coverage
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// An endpoint that refused everybody without a session is not done while
/// there is an account to try it with.
#[tokio::test]
async fn a_refused_endpoint_is_to_be_tried_as_an_account() {
    let (url, _) = serve(|p| match p {
        "/" => (200, "text/html", "<script>fetch('/api/me')</script>".into()),
        _ => (401, "text/plain", "log in first".into()),
    })
    .await;
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![
            dispatch("p1", "Look", "127.0.0.1"),
            reply(end_turn("p2", "ok")),
            conclude("p3"),
            conclude("p4"),
        ],
        vec![
            send("w1", "GET", format!("{url}/")),
            send("w2", "GET", format!("{url}/api/me")),
            finish_worker("w3"),
        ],
    );
    let mut setup = Setup::new(mock.client());
    setup.identities = serde_json::from_value(json!([
        { "name": "alice", "headers": { "Authorization": "Bearer alice-secret-token" } }
    ]))
    .unwrap();
    let run = make_run(setup);
    run_to_end(&run).await;
    assert_eq!(mock.remaining(), 0);
    let last = planner_text(&mock);
    assert!(last.contains("never tried as an account"), "{last}");
}

/// Goals are kept with the run: a resumed run neither splits the request
/// again nor is held up again by what it was already shown.
#[tokio::test]
async fn goals_survive_a_resume() {
    let mock = MockHttpClient::new();
    let mut stuck = reply(end_turn("p2", "never"));
    stuck.wait_for = Some(Arc::new(Notify::new()));
    script_routes(
        &mock,
        vec![
            (
                SPLITTER,
                vec![set_goals(
                    "s1",
                    json!([{ "text": "Read order 7" }]),
                    json!([]),
                )],
            ),
            (PLANNER, vec![conclude("p1"), stuck]),
        ],
    );
    let p = asked("goals-resume", "Read order 7");
    let dir = p.out_dir.clone();
    let run = start(p, &mock).await;
    let engine = tokio::spawn(crate::engine::execute(run.clone()));
    for _ in 0..500 {
        if requests_of(&mock, PLANNER).len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    run.control.request_stop();
    tokio::time::timeout(Duration::from_secs(10), engine)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(run);

    let (cp, saved) = Checkpoint::open(&dir).unwrap();
    let mock = MockHttpClient::new();
    script(&mock, vec![conclude("q1")], vec![]);
    let run = setup::resume_run(
        cp,
        saved,
        "tester",
        None,
        None,
        Default::default(),
        llm(&mock),
        None,
        dry(),
        crate::events::Events::none(),
    )
    .unwrap();
    run_to_end(&run).await;
    assert_eq!(mock.remaining(), 0);
    let g = run.graph.lock().unwrap().clone();
    assert_eq!(g.objectives.goals[0].text, "Read order 7");
    assert_eq!(g.goal_proved.as_deref(), Some("q1"));
    assert!(setup::final_answer(&run).contains("Read order 7 (not proven)"));
    std::fs::remove_dir_all(dir).unwrap();
}
