//! Follow-ups that come from how the run went.

use super::*;
use crate::approach::{brief, follow_ups};

fn ids(run: &Run) -> Vec<String> {
    let g = run.graph.lock().unwrap();
    follow_ups(run, &g).into_iter().map(|f| f.id).collect()
}

fn answered(run: &Run, intent: usize, path: &str) {
    run.ledger.record(
        serde_json::from_value(json!({
            "id": "", "intent": intent, "method": "GET", "url": format!("http://127.0.0.1{path}"),
            "host": "127.0.0.1", "request_raw": "", "status": 404, "response_head": "",
            "response_body": "", "body_truncated": false, "error": null, "elapsed_ms": 1,
            "identity": null, "at": "2026-01-01T00:00:00Z"
        }))
        .unwrap(),
    );
}

/// A worker that loses the model is cut off; the run may not end before
/// another one took its work on, and that one gets what was done.
#[tokio::test]
async fn the_work_of_a_cut_off_worker_is_handed_on() {
    let (url, _) = serve(|_| (200, "text/plain", "hello".into())).await;
    let mock = MockHttpClient::new();
    let dispatch = |id: &str, title: &str, follow_up: Option<&str>| {
        reply(tool_use(
            id,
            "dispatch_intent",
            json!({ "from_node": 0, "title": title, "rationale": "r", "host": "127.0.0.1",
                    "follow_up": follow_up }),
        ))
    };
    let mut cut = end_turn("w3", "x");
    cut["stop_reason"] = json!("max_tokens");
    script(
        &mock,
        vec![
            dispatch("p1", "Map the login", None),
            reply(end_turn("p2", "waiting")),
            reply(tool_use(
                "p3",
                "prove_goal",
                json!({ "summary": "all seen" }),
            )),
            dispatch("p4", "Finish the login map", Some("finish:n1")),
            reply(end_turn("p5", "waiting")),
            reply(tool_use(
                "p6",
                "prove_goal",
                json!({ "summary": "all seen" }),
            )),
            reply(tool_use(
                "p7",
                "prove_goal",
                json!({ "summary": "done", "leave_open": "no objectives were set here" }),
            )),
        ],
        vec![
            reply(tool_use(
                "w1",
                "http_request",
                json!({ "method": "GET", "url": format!("{url}/login") }),
            )),
            reply(tool_use(
                "w2",
                "record_fact",
                json!({ "title": "Login takes a phone number", "detail": "d" }),
            )),
            reply(cut.clone()),
            reply(cut.clone()),
            reply(cut),
            reply(tool_use(
                "w6",
                "finish_intent",
                json!({ "summary": "ok", "status": "done" }),
            )),
        ],
    );
    let run = make_run(Setup::new(mock.client()));
    run_to_end(&run).await;

    let refused = requests_of(&mock, "You are the planner")[3].to_string();
    assert!(refused.contains("follow-up finish:n1"), "{refused}");
    let workers = requests_of(&mock, "You are a worker");
    let last = workers.last().unwrap()["messages"].to_string();
    for part in [
        "finishes the work of n1",
        "Login takes a phone number",
        "/login as anonymous: 200",
        "hit the length limit",
    ] {
        assert!(last.contains(part), "{part} is missing: {last}");
    }
    assert!(ids(&run).is_empty(), "taken on");
}

#[tokio::test]
async fn each_host_is_searched_for_hidden_paths() {
    let mut setup = Setup::new(MockHttpClient::new().client());
    setup.sandbox =
        Some(crate::sandbox::SandboxClient::new("http://127.0.0.1:1", "t".repeat(24)).unwrap());
    let run = make_run(setup);
    assert!(ids(&run).is_empty(), "no host answered yet");
    answered(&run, 1, "/");
    assert_eq!(ids(&run), ["discover:127.0.0.1"]);
    assert!(brief(&run, "discover:127.0.0.1").unwrap().contains("ffuf"));

    for n in 0..80 {
        answered(&run, 1, &format!("/page/{n}"));
    }
    assert_eq!(ids(&run).len(), 1, "a crawl is not a search");
    for p in ["/.env", "/.git/config", "/server-status", "/backup.zip"] {
        answered(&run, 1, p);
    }
    assert!(ids(&run).is_empty());

    let run = make_run(Setup::new(MockHttpClient::new().client()));
    answered(&run, 1, "/");
    assert!(ids(&run).is_empty(), "no tools to search with");
}
