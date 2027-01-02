//! Memory shared with Judah: what a run is told of earlier runs, and what it
//! reports back.

use super::proof::{finding, http};
use super::resume::{dry, finish_worker, fresh_dir, llm, params};
use super::*;
use crate::memory::HostMemory;
use crate::setup::build_run;

fn known(path: &str) -> Vec<HostMemory> {
    serde_json::from_value(json!([{
        "host": "127.0.0.1",
        "endpoints": [
            { "method": "GET", "path": path, "parameters": ["id"], "statuses": { "alice": 200 } },
            { "method": null, "path": "/api/internal/export", "parameters": [] },
            { "method": "BAD METHOD", "path": "/x", "parameters": [] }
        ],
        "tests": [{ "method": "GET", "path": path, "test": "sqli", "parameter": "id",
                    "outcome": "tested_clean", "identity": "", "at": "2026-11-02T10:00:00Z" }],
        "facts": ["GET /admin answered 401 for anonymous"],
        "findings": [{ "title": "Reflected XSS in q", "severity": "medium",
                       "status": "false_positive", "endpoint": "/search" }],
        "added_later": true
    }]))
    .unwrap()
}

fn intent(id: &str) -> Reply {
    reply(tool_use(
        id,
        "dispatch_intent",
        json!({ "from_node": 0, "title": "SQL injection in item id", "rationale": "r",
                "host": "127.0.0.1", "vuln_class": "sqli", "endpoint": "/item", "parameter": "id" }),
    ))
}

#[tokio::test]
async fn a_run_starts_from_earlier_ones_and_reports_what_it_learned() {
    let (url, _) = serve(|p| match p {
        "/old" => (302, "text/plain", String::new()),
        "/nothing" => (404, "text/plain", "no".into()),
        "/api/orders/1001?expand=1" => (200, "application/json", "{}".into()),
        "/reset/a8f3kd92jf02kd" => (200, "text/html", "<p>new password</p>".into()),
        p => quote_breaks_sql(p),
    })
    .await;
    let (backend, seen) = serve_full(200).await;
    let dir = fresh_dir("memory");
    let mock = MockHttpClient::new();
    let planner = vec![
        // An old dead end refuses nothing.
        intent("p1"),
        reply(end_turn("p2", "ok")),
        reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
    ];
    let dead_end = reply(tool_use(
        "w8",
        "record_dead_end",
        json!({ "claim": "No template injection in id", "reason": "comes back as sent",
                "vuln_class": "ssti", "host": "127.0.0.1", "endpoint": "/item",
                "parameter": "id", "request_ids": ["r2"] }),
    ));
    let worker = vec![
        http("w1", "GET", format!("{url}/item?id=%27")),
        http("w2", "GET", format!("{url}/item?id=1")),
        http("w3", "GET", format!("{url}/api/orders/1001?expand=1")),
        http("w4", "GET", format!("{url}/reset/a8f3kd92jf02kd")),
        http("w5", "GET", format!("{url}/nothing")),
        http("w6", "GET", format!("{url}/item/%3Cb%3E")),
        finding("w7", "r1", Some("r2"), "error in your SQL syntax"),
        dead_end,
        finish_worker("w9"),
    ];
    script(&mock, planner, worker);
    let mut p = params("memory", &dir, WritePolicy::Deny);
    p.memory = known("/item");
    let stream = crate::events::start(
        crate::events::Callback {
            url: format!("{backend}/cb"),
            token: "t".into(),
        },
        reqwest::Client::new(),
    );
    let run = build_run(p, llm(&mock), None, dry(), stream.events.clone())
        .await
        .unwrap();
    run_to_end(&run).await;
    stream.finish().await;

    // What it was told.
    let plan: Vec<String> = requests_of(&mock, "You are the planner")
        .iter()
        .map(|r| r["messages"].to_string())
        .collect();
    for want in [
        "sqli on GET 127.0.0.1/item parameter id: tested_clean (2026-11-02)",
        "[medium, false_positive] Reflected XSS in q on 127.0.0.1/search",
        "GET /admin answered 401",
        "GET 127.0.0.1/item (id) [alice 200]",
    ] {
        assert!(plan[0].contains(want), "{want}: {}", plan[0]);
    }
    let last = plan.last().unwrap();
    assert!(!last.contains("Endpoints seen"), "on the map now");
    assert!(last.contains("? /api/internal/export"), "{last}");
    let told = requests_of(&mock, "You are a worker")[0]["messages"].to_string();
    assert!(told.contains("Earlier runs tested this endpoint"), "{told}");

    // What it reported: the last event has all of it.
    let events = posted_events(&seen);
    let memory: Vec<&Value> = events.iter().filter(|e| e["type"] == "memory").collect();
    assert!(!memory.is_empty());
    let all = &memory.last().unwrap()["hosts"][0];
    assert_eq!(all["host"], "127.0.0.1");
    let node = |path: &str| -> Option<&Value> {
        let nodes = all["nodes"].as_array().unwrap();
        nodes.iter().find(|n| n["path"] == path)
    };
    let item = node("/item").unwrap();
    assert_eq!(item["statuses"], json!({ "anonymous": 200 }));
    assert_eq!(item["parameters"], json!(["id"]));
    let tests: Vec<(&str, &str)> = item["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| (t["test"].as_str().unwrap(), t["outcome"].as_str().unwrap()))
        .collect();
    assert_eq!(tests, [("sqli", "finding"), ("ssti", "tested_clean")]);
    let order = node("/api/orders/{id}").unwrap();
    assert_eq!(
        (&order["kind"], &order["parameters"]),
        (&json!("api"), &json!(["expand"]))
    );
    assert!(node("/reset/{id}").is_some());
    assert!(node("/nothing").is_none());
    assert_eq!(all["nodes"].as_array().unwrap().len(), 3, "{all}");
    let text = all.to_string();
    for value in ["1001", "a8f3kd92jf02kd", "%3C", "export"] {
        assert!(!text.contains(value), "{value}");
    }

    // The memory outlives a restart.
    drop(run);
    let state = crate::checkpoint::peek(&dir).unwrap().unwrap();
    assert_eq!(state.params.memory[0].tests[0].test, "sqli");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn the_service_takes_memory_with_a_new_run() {
    let (backend, seen) = serve_full(200).await;
    let mock = MockHttpClient::new();
    script(
        &mock,
        vec![reply(tool_use(
            "p1",
            "prove_goal",
            json!({ "summary": "ok" }),
        ))],
        vec![],
    );
    let svc = start_service(&mock, &backend).await;
    let mut body = start_body("sess-memory", "127.0.0.1");
    body["memory"] = serde_json::to_value(known("/item")).unwrap();
    let r = reqwest::Client::new()
        .post(format!("{svc}/v1/runs"))
        .bearer_auth(SERVICE_TOKEN)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 202);
    wait_for_event(&seen, "done").await;
    let plan = mock.requests()[0].json()["messages"].to_string();
    assert!(plan.contains("EARLIER RUNS on these hosts"), "{plan}");
}
