//! Workers held to their lane: guidance, tools and the right to change data.

use super::resume::finish_worker;
use super::*;
use crate::sandbox::SandboxClient;

/// Runs one intent with `extra` dispatch fields and every write allowed.
/// Returns the run and each request its worker made to the model.
async fn one_intent(
    extra: Value,
    sandbox: Option<SandboxClient>,
    steps: Vec<Reply>,
) -> (Arc<Run>, Vec<Value>, Vec<Value>) {
    let mock = MockHttpClient::new();
    let mut input = json!({ "from_node": 0, "title": "Test the shop", "rationale": "r",
                            "host": "127.0.0.1" });
    for (k, v) in extra.as_object().unwrap() {
        input[k] = v.clone();
    }
    let planner = vec![
        reply(tool_use("p1", "dispatch_intent", input)),
        reply(end_turn("p2", "ok")),
        reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
    ];
    script(&mock, planner, steps);
    let run = make_run(Setup {
        writes: WritePolicy::Allow,
        sandbox,
        ..Setup::new(mock.client())
    });
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(mock.remaining(), 0);
    let worker = requests_of(&mock, "You are a worker");
    (run, worker, requests_of(&mock, "You are the planner"))
}

fn tools_of(request: &Value) -> Vec<&str> {
    let tools = request["tools"].as_array().unwrap();
    tools.iter().map(|t| t["name"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn a_specialist_gets_its_guidance_and_only_its_tools() {
    let (target, seen) = serve(quote_breaks_sql).await;
    let race = json!({ "method": "GET", "url": format!("{target}/item?id=1"), "copies": 2 });
    let steps = vec![
        reply(tool_use("w1", "race_requests", race)),
        finish_worker("w2"),
    ];
    let extra =
        json!({ "vuln_class": "SQL injection", "endpoint": "/item", "specialist": "recon" });
    let (run, worker, planner) = one_intent(extra, None, steps).await;

    let system = worker[0]["system"].to_string();
    assert!(
        system.contains("You are the injection specialist"),
        "{system}"
    );
    assert!(!system.contains("race_requests") && !system.contains("you only read"));
    let tools = tools_of(&worker[0]);
    assert!(tools.contains(&"record_finding") && !tools.contains(&"race_requests"));
    let refused = worker[1]["messages"].to_string();
    assert!(refused.contains("not a tool of the injection specialist"));
    assert!(seen.lock().unwrap().is_empty());

    assert!(
        planner[0]["system"]
            .to_string()
            .contains("- http-protocol: ")
    );
    assert!(
        planner[1]
            .to_string()
            .contains("queued intent n1 for injection")
    );
    // Kept with the run, so a resumed worker is the same one.
    let saved = serde_json::to_string(&*run.graph.lock().unwrap()).unwrap();
    let graph: ExplorationGraph = serde_json::from_str(&saved).unwrap();
    assert_eq!(
        graph.node(1).unwrap().specialist.as_deref(),
        Some("injection")
    );
}

#[tokio::test]
async fn a_read_only_specialist_changes_nothing_even_if_the_run_may() {
    let (target, seen) = serve(quote_breaks_sql).await;
    let (relay, jobs) = serve_full_with(200, relay_reply(&target)).await;
    let steps = || {
        let post = json!({ "method": "POST", "url": format!("{target}/item"), "body": "a=1" });
        vec![
            reply(tool_use("w1", "http_request", post)),
            reply(tool_use(
                "w2",
                "run_command",
                json!({ "command": "curl -s http://127.0.0.1/" }),
            )),
            finish_worker("w3"),
        ]
    };
    let sandbox = || Some(SandboxClient::new(relay.clone(), "t".repeat(24)).unwrap());
    let allowed = || {
        let jobs = jobs.lock().unwrap();
        let (_, _, body) = jobs.iter().rfind(|(path, _, _)| path == "/run").unwrap();
        serde_json::from_str::<Value>(body).unwrap()["method_policy"]["allow_writes"].clone()
    };

    let recon = json!({ "specialist": "recon" });
    let (_, worker, _) = one_intent(recon, sandbox(), steps()).await;
    assert!(worker[0]["system"].to_string().contains("you only read"));
    assert!(
        worker[1]["messages"]
            .to_string()
            .contains("recon specialist only reads")
    );
    assert!(seen.lock().unwrap().is_empty(), "the POST was not sent");
    assert_eq!(allowed(), false);

    // The same steps by a worker without a lane.
    let (_, worker, _) = one_intent(json!({}), sandbox(), steps()).await;
    let system = worker[0]["system"].to_string();
    assert!(!system.contains(" specialist.") && system.contains("race_requests"));
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(allowed(), true);
}
