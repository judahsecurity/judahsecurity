//! The run is led by what code works out: objectives, follow-ups, what is
//! left open, and why a proof failed.

use super::*;

fn planner(id: &str, tool: &str, input: Value) -> Reply {
    reply(tool_use(id, tool, input))
}

fn get(id: &str, url: String) -> Reply {
    reply(tool_use(
        id,
        "http_request",
        json!({ "method": "GET", "url": url }),
    ))
}

fn done(id: &str) -> Reply {
    reply(tool_use(
        id,
        "finish_intent",
        json!({ "summary": "ok", "status": "done" }),
    ))
}

fn sqli(id: &str, url: &str) -> Reply {
    reply(tool_use(
        id,
        "record_finding",
        json!({
            "title": "SQL injection in q", "severity": "high", "vuln_type": "sqli",
            "host": "127.0.0.1", "url": format!("{url}/search?q=1"),
            "description": "q reaches SQL", "reproduction": "send a quote",
            "request_ids": ["r1"], "quotes": ["error in your SQL syntax"],
            "control_request_id": "r2"
        }),
    ))
}

fn text(v: &Value) -> String {
    v["messages"].to_string()
}

const FIRST: &str = "Your intent [n1]";

/// Objectives are set, a finding brings follow-ups, the run may not end while
/// they are open, the worker that takes one on gets the finding and a
/// playbook, and an objective is closed only with what it asks for.
#[tokio::test]
async fn findings_lead_to_the_next_work_and_hold_the_conclusion() {
    let (url, _) = serve(quote_breaks_sql).await;
    let mock = MockHttpClient::new();
    let dispatch = |id: &str, title: &str, follow_up: Option<&str>| {
        planner(
            id,
            "dispatch_intent",
            json!({
                "from_node": 0, "title": title, "rationale": "r", "host": "127.0.0.1",
                "vuln_class": "sqli", "endpoint": if follow_up.is_some() { "/export" } else { "/search" },
                "follow_up": follow_up
            }),
        )
    };
    script_routes(
        &mock,
        vec![
            (
                "You are the planner",
                vec![
                    planner(
                        "p1",
                        "set_objectives",
                        json!({ "objectives": ["Find out whether an attacker can bypass the login"] }),
                    ),
                    dispatch("p2", "Test the search", None),
                    reply(end_turn("p3", "waiting")),
                    // Round 2: too early, then with the sweep.
                    planner("p4", "prove_goal", json!({ "summary": "one bug" })),
                    dispatch("p5", "Sweep the endpoints nearby", Some("sweep:n3")),
                    dispatch("p6", "Sweep again", Some("sweep:n3")),
                    reply(end_turn("p7", "waiting")),
                    // Round 3: a fact does not show a bypass; the finding does.
                    planner(
                        "p8",
                        "close_objective",
                        json!({ "objective": 1, "met": true, "evidence": ["n2"] }),
                    ),
                    planner(
                        "p9",
                        "close_objective",
                        json!({ "objective": 1, "met": true, "evidence": ["n3"] }),
                    ),
                    planner(
                        "p10",
                        "prove_goal",
                        json!({ "summary": "done", "leave_open": "the next step needs a login, which is out of bounds" }),
                    ),
                ],
            ),
            (
                FIRST,
                vec![
                    get("w1", format!("{url}/search?q='")),
                    get("w2", format!("{url}/search?q=1")),
                    get("w3", format!("{url}/export?q=1")),
                    reply(tool_use(
                        "w4",
                        "record_fact",
                        json!({ "title": "No SQL injection", "detail": "tried", "host": "127.0.0.1" }),
                    )),
                    reply(tool_use(
                        "w5",
                        "record_fact",
                        json!({ "title": "Search at /search", "detail": "q", "host": "127.0.0.1" }),
                    )),
                    sqli("w6", &url),
                    reply(tool_use(
                        "w7",
                        "finish_intent",
                        json!({ "summary": "ok", "status": "done", "left_open": ["POST on /search"] }),
                    )),
                ],
            ),
            // Asked once for the result of its case before it may finish.
            ("", vec![done("x1"), done("x2")]),
        ],
    );
    let mut setup = Setup::new(mock.client());
    setup.out_dir = std::env::temp_dir().join(format!("david-steer-{}", std::process::id()));
    let out = setup.out_dir.clone();
    let run = make_run(setup);
    run_to_end(&run).await;
    crate::engine::write_artifacts(&run).await.unwrap();
    assert_eq!(mock.remaining(), 0);

    let p = requests_of(&mock, "You are the planner");
    assert!(text(&p[0]).contains("OBJECTIVES: none yet"));
    let second = text(&p[3]);
    assert!(second.contains("1. Find out whether an attacker can bypass the login (open)"));
    assert!(second.contains("[chain:n3]") && second.contains("[sweep:n3]"));
    assert!(second.contains("Test sqli on /export"), "{second}");
    assert!(second.contains("n1: POST on /search"));
    let refused = text(&p[4]);
    assert!(
        refused.contains("not concluded: 3 point(s) are open"),
        "{refused}"
    );
    assert!(text(&p[6]).contains("is not an open follow-up"));
    assert!(text(&p[8]).contains("only a confirmed finding shows"));

    let w = requests_of(&mock, "You are a worker");
    assert!(text(&w[0]).contains("PLAYBOOK for this class: SQL injection"));
    assert!(text(&w[4]).contains("rules out sqli for more than was tested"));
    let sweeper = text(w.last().unwrap());
    assert!(sweeper.contains("follows up finding n3"));
    assert!(sweeper.contains("send a quote"));

    let report = std::fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("## Objectives"));
    assert!(report.contains("met, shown by n3"));
    assert!(report.contains("**Left open:**"));
    let _ = std::fs::remove_dir_all(out);
}

/// Runs one worker with the given replies.
async fn one_worker(
    setup: Setup,
    mock: &MockHttpClient,
    steps: Vec<Reply>,
    looks: Vec<Reply>,
) -> Arc<Run> {
    script_routes(
        mock,
        vec![
            (SECOND_LOOK, looks),
            (
                "You are the planner",
                vec![
                    planner(
                        "p1",
                        "dispatch_intent",
                        json!({ "from_node": 0, "title": "look", "rationale": "" }),
                    ),
                    reply(end_turn("p2", "ok")),
                    planner(
                        "p3",
                        "prove_goal",
                        json!({ "summary": "done", "leave_open": "the rest is not part of this test" }),
                    ),
                ],
            ),
            ("", steps),
        ],
    );
    let run = make_run(setup);
    run_to_end(&run).await;
    assert_eq!(mock.remaining(), 0);
    run
}

/// A finding whose proof repeats can still claim too much. The doubt lowers
/// its confidence, reaches the worker, and asks for a follow-up.
#[tokio::test]
async fn a_second_look_can_doubt_a_confirmed_finding() {
    let (url, _) = serve(quote_breaks_sql).await;
    let mock = MockHttpClient::new();
    let mut setup = Setup::new(mock.client());
    setup.decider = true;
    let steps = vec![
        get("w1", format!("{url}/search?q='")),
        get("w2", format!("{url}/search?q=1")),
        sqli("w3", &url),
        done("w4"),
    ];
    let looks = vec![reply(look("s1", false, "the page only explains SQL"))];
    let run = one_worker(setup, &mock, steps, looks).await;

    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, Verification::Verified);
    assert_eq!(f.doubt.as_deref(), Some("the page only explains SQL"));
    assert_eq!(f.confidence(), david_core::Confidence::High);
    let asked = requests_of(&mock, SECOND_LOOK);
    assert!(text(&asked[0]).contains("You have an error in your SQL syntax"));
    assert!(
        text(&asked[0]).contains("a lamp"),
        "the control is shown too"
    );
    let w = requests_of(&mock, "You are a worker");
    assert!(text(&w[3]).contains("A second look is not convinced"));
    let p = requests_of(&mock, "You are the planner");
    assert!(text(&p[2]).contains("[prove:n2]"));
    assert!(
        !text(&p[2]).contains("[chain:n2]"),
        "doubtful ground is not built on"
    );
}

/// Five payloads, one answer: the worker is told that the payload is not read.
#[tokio::test]
async fn a_worker_is_told_when_its_input_changes_nothing() {
    let (url, _) = serve(|_| (200, "text/plain", "please log in".into())).await;
    let mock = MockHttpClient::new();
    let mut steps: Vec<Reply> = (0..5)
        .map(|i| get(&format!("w{i}"), format!("{url}/s?q=payload{i}")))
        .collect();
    steps.push(done("w9"));
    one_worker(Setup::new(mock.client()), &mock, steps, vec![]).await;
    let w = requests_of(&mock, "You are a worker");
    let note = "5 different inputs to this endpoint got exactly the same answer";
    assert!(!text(&w[4]).contains(note));
    assert!(text(&w[5]).contains(note));
}

/// A quote with a value that changes: the worker is told what to quote.
#[tokio::test]
async fn a_failed_proof_says_what_to_fix() {
    let n = std::sync::atomic::AtomicUsize::new(100);
    let (url, _) = serve(move |path| {
        let n = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let page = format!("error in your SQL syntax, incident {n}");
        let page = if path.contains("%27") {
            page
        } else {
            "a lamp".into()
        };
        (200, "text/plain", page)
    })
    .await;
    let mock = MockHttpClient::new();
    let steps = vec![
        get("w1", format!("{url}/search?q='")),
        get("w2", format!("{url}/search?q=1")),
        reply(tool_use(
            "w3",
            "record_finding",
            json!({
                "title": "SQL injection in q", "severity": "high", "vuln_type": "sqli",
                "host": "127.0.0.1", "description": "d", "reproduction": "r",
                "request_ids": ["r1"], "quotes": ["error in your SQL syntax, incident 100"],
                "control_request_id": "r2"
            }),
        )),
        sqli("w4", &url),
        done("w5"),
    ];
    let run = one_worker(Setup::new(mock.client()), &mock, steps, vec![]).await;
    let w = requests_of(&mock, "You are a worker");
    assert!(text(&w[3]).contains("What to fix: the quote holds a value that changes"));
    let f = run.findings.lock().unwrap().clone();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].verification, Verification::Verified, "the fix worked");
}

/// Failures are remembered for every worker, until the tool works again.
#[tokio::test]
async fn broken_tools_and_silent_hosts_are_remembered() {
    let mock = MockHttpClient::new();
    let run = make_run(Setup::new(mock.client()));
    let fail = |why: &str| crate::steer::note_tool(&run, "run_command", false, why);
    fail("sandbox unreachable");
    fail("wrong flag");
    fail("sandbox unreachable");
    fail("sandbox unreachable");
    assert!(crate::steer::trouble(&run).is_empty());
    fail("sandbox unreachable");
    let t = crate::steer::trouble(&run);
    assert!(
        t[0].contains("run_command failed 3 times in a row"),
        "{t:?}"
    );
    crate::steer::note_tool(&run, "run_command", true, "ok");
    assert!(crate::steer::trouble(&run).is_empty());

    // A port nobody listens on.
    let addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    for _ in 0..4 {
        let call = crate::net::HttpCall {
            method: "GET".into(),
            url: format!("http://{addr}/"),
            headers: vec![],
            body: None,
            redact: vec![],
        };
        let ex = run.net.send(&call, Some(1)).await.unwrap();
        assert!(ex.status.is_none());
        run.ledger.record(ex);
    }
    let t = crate::steer::trouble(&run);
    assert!(t[0].contains("did not answer the last 4 requests"), "{t:?}");
}

/// A host that takes the effort and gives nothing is pointed out.
#[tokio::test]
async fn one_sided_effort_is_pointed_out() {
    let mock = MockHttpClient::new();
    let run = make_run(Setup::new(mock.client()));
    {
        let mut g = run.graph.lock().unwrap();
        let i = g.add_intent(0, "t", "", None).unwrap();
        for _ in 0..90 {
            g.touch_asset("dry.test", Some(i));
        }
        assert!(!g.assets.is_empty());
        for _ in 0..10 {
            g.touch_asset("rich.test", Some(i));
        }
        for n in 0..4 {
            g.add_fact(i, &format!("f{n}"), "", Some("rich.test".into()));
        }
    }
    let s = crate::steer::for_planner(&run);
    assert!(
        s.contains("- dry.test took 90% of all requests and gave 0 of 4"),
        "{s}"
    );
    assert!(!s.contains("- rich.test took"));
}
