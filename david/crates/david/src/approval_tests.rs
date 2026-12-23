//! Leave for state-changing requests from the page, the run's limit, and a
//! retest through the service.

use super::resume::{post, resume_body, status, wait_for_status};
use super::*;

fn write(id: &str, url: &str) -> Reply {
    let input = json!({ "method": "POST", "url": url, "body": "x" });
    reply(tool_use(id, "http_request", input))
}

fn finish(id: &str) -> Reply {
    let input = json!({ "summary": "ok", "status": "done" });
    reply(tool_use(id, "finish_intent", input))
}

fn dispatch(host: &str) -> Reply {
    let input = json!({ "from_node": 0, "title": "t", "rationale": "", "host": host });
    reply(tool_use("p1", "dispatch_intent", input))
}

async fn question(seen: &Seen, number: u64) -> Value {
    for _ in 0..400 {
        let asked = posted_events(seen).into_iter();
        let mut asked = asked.filter(|e| e["type"] == "approval_request");
        if let Some(e) = asked.find(|e| e["approval"] == number) {
            return e;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "question {number} was never asked: {:?}",
        posted_events(seen)
    );
}

/// Every answer the worker got, in order.
fn told(mock: &MockHttpClient) -> Vec<String> {
    let all = requests_of(mock, "You are a worker").into_iter().skip(1);
    all.map(|r| {
        r["messages"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .to_string()
    })
    .collect()
}

#[tokio::test]
async fn the_page_decides_on_writes_and_starts_a_retest() {
    let (backend, seen) = serve_full(200).await;
    let mock = MockHttpClient::new();
    let host = "david-test.invalid";
    let url = format!("https://{host}/a");
    let finding = json!({
        "title": "Directory listing", "severity": "low", "vuln_type": "misconfig", "host": host,
        "description": "d", "reproduction": "r", "request_ids": [], "quotes": []
    });
    script(
        &mock,
        vec![
            dispatch(host),
            reply(end_turn("p2", "ok")),
            reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
            conclude_untested("done"),
        ],
        vec![
            write("w1", &url),
            write("w2", &url),
            write("w3", &url),
            write("w3b", &format!("https://{host}/b")),
            reply(tool_use("w4", "record_finding", finding)),
            finish("w5"),
        ],
    );
    let svc = start_service(&mock, &backend).await;
    let id = "asks-1";
    let mut body = start_body(id, host);
    body["writes"] = json!("ask");
    assert_eq!(post(&svc, "/v1/runs", body).await.0, 202);
    let path = format!("/v1/runs/{id}/approve");

    let q = question(&seen, 1).await;
    assert!(
        q["what"].as_str().unwrap().contains(&format!("POST {url}")),
        "{q}"
    );
    let no = json!({ "approval": 1, "allow": false, "by": "user 7" });
    assert_eq!(post(&svc, &path, no.clone()).await.0, 202);
    question(&seen, 2).await;
    assert_eq!(
        post(&svc, &path, no).await.0,
        409,
        "an old question stays closed"
    );
    let nobody = json!({ "approval": 2, "allow": true, "by": " " });
    assert_eq!(post(&svc, &path, nobody).await.0, 400);
    let yes = json!({ "approval": 2, "allow": true, "all": true, "by": "user 7" });
    assert_eq!(post(&svc, &path, yes).await.0, 202);
    wait_for_event(&seen, "done").await;

    let told = told(&mock);
    assert!(
        told[0].contains("the operator declined this request"),
        "{}",
        told[0]
    );
    assert!(
        !told[1].contains("declined") && !told[2].contains("declined"),
        "{told:?}"
    );
    let events = posted_events(&seen);
    let count = |t: &str| events.iter().filter(|e| e["type"] == t).count();
    assert_eq!((count("approval_request"), count("approval_done")), (2, 2));

    let s = wait_for_status(&svc, id, "finished").await;
    assert_eq!(s["findings"], 1);
    let dir = std::env::temp_dir().join(format!("david-svc-{}", std::process::id()));
    let report = std::fs::read_to_string(dir.join(id).join("report.md")).unwrap();
    assert!(
        report.contains("- declined by user 7: worker n"),
        "{report}"
    );
    assert!(report.contains("- allowed by user 7, and everything after it: worker n"));

    // The finished run cannot go on, but its findings can be checked again.
    assert_eq!(
        post(&svc, &format!("/v1/runs/{id}/resume"), resume_body())
            .await
            .0,
        409
    );
    seen.lock().unwrap().clear();
    let again = format!("/v1/runs/{id}/retest");
    let mut body = json!({ "retested_by": "user 7", "callback_token": "a-second-callback-token" });
    let (code, said) = post(&svc, &again, body.clone()).await;
    assert_eq!((code, &said["status"]), (202, &json!("retesting")));
    let done = wait_for_event(&seen, "done").await;
    assert_eq!(done["retest"], true);
    let answer = done["answer"].as_str().unwrap();
    assert!(
        answer.contains("Directory listing: inconclusive"),
        "{answer}"
    );
    let sent = wait_for_event(&seen, "findings").await;
    assert!(
        sent["findings"][0].to_string().contains("inconclusive"),
        "{sent}"
    );
    wait_for_status(&svc, id, "finished").await;
    // A failure is told as well.
    seen.lock().unwrap().clear();
    body["findings"] = json!(["n99"]);
    assert_eq!(post(&svc, &again, body).await.0, 202);
    let done = wait_for_event(&seen, "done").await;
    assert!(
        done["answer"].as_str().unwrap().contains("no finding n99"),
        "{done}"
    );
    assert_eq!(status(&svc, "never-was").await["error"], "no such run");
}

#[tokio::test]
async fn a_run_sends_no_more_writes_than_it_may() {
    let (target, seen) = serve(|_| (200, "text/plain", "ok".into())).await;
    let mock = MockHttpClient::new();
    let get = json!({ "method": "GET", "url": format!("{target}/b") });
    script(
        &mock,
        vec![
            dispatch("127.0.0.1"),
            reply(end_turn("p2", "ok")),
            reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
        ],
        vec![
            write("w1", &format!("{target}/a")),
            write("w2", &format!("{target}/a")),
            write("w3", &format!("{target}/a")),
            reply(tool_use("w4", "http_request", get)),
            finish("w5"),
        ],
    );
    let mut setup = Setup::new(mock.client());
    setup.writes = WritePolicy::Allow;
    setup.max_writes = 2;
    let run = make_run(setup);
    crate::engine::execute(run.clone()).await.unwrap();
    crate::engine::write_artifacts(&run).await.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 3);
    let told = told(&mock);
    assert!(
        told[2].contains("may send 2 state-changing requests"),
        "{}",
        told[2]
    );
    let report = std::fs::read_to_string(run.cfg.out_dir.join("report.md")).unwrap();
    assert!(
        report.contains(&format!("| POST | {target}/a | 2 | r2 |")),
        "{report}"
    );
}

#[tokio::test]
async fn a_note_reaches_a_worker_that_is_already_running() {
    let (target, _) = serve(|_| (200, "text/plain", "ok".into())).await;
    let mock = MockHttpClient::new();
    let (asked, noted) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let get = |id: &str, path: &str| {
        let input = json!({ "method": "GET", "url": format!("{target}{path}") });
        reply(tool_use(id, "http_request", input))
    };
    let second = Reply {
        signal: Some(asked.clone()),
        wait_for: Some(noted.clone()),
        ..get("w2", "/b")
    };
    script(
        &mock,
        vec![
            dispatch("127.0.0.1"),
            reply(end_turn("p2", "ok")),
            // Woken by the note, then by the worker's end.
            reply(end_turn("p3", "seen")),
            reply(tool_use("p4", "prove_goal", json!({ "summary": "done" }))),
        ],
        vec![get("w1", "/a"), second, get("w3", "/c"), finish("w4")],
    );
    let run = make_run(Setup::new(real_timer_client(&mock)));
    let going = tokio::spawn(crate::engine::execute(run.clone()));
    asked.notified().await;
    run.control.steer("Leave /c alone.");
    noted.notify_one();
    going.await.unwrap().unwrap();
    let told = told(&mock);
    assert!(!told[0].contains("NEW OPERATOR NOTE"), "{}", told[0]);
    assert!(
        told[1].contains("NEW OPERATOR NOTE") && told[1].contains("Leave /c alone."),
        "{told:#?}"
    );
    assert!(!told[2].contains("NEW OPERATOR NOTE"), "told once");
}

#[tokio::test]
async fn a_preflight_says_what_is_missing() {
    let (target, seen) = serve(|_| (200, "text/plain", "ok".into())).await;
    let (good, bad) = (MockHttpClient::new(), MockHttpClient::new());
    good.push_json(
        200,
        tool_use("a", "graph_detail", json!({ "node_ids": [0] })),
    );
    good.push_json(200, verdict("v", true, "same"));
    let denied =
        json!({ "type": "error", "error": { "type": "authentication_error", "message": "no" } });
    bad.push_json(401, denied.clone());
    let scope = Arc::new(david_core::Scope::new(["127.0.0.1"], [] as [&str; 0]).unwrap());
    let limits = crate::governor::tests_limits();
    let net = Net::new(scope.clone(), true, limits, None).unwrap();
    let out = std::env::temp_dir().join(format!("david-preflight-{}", std::process::id()));
    let check = async |first: &MockHttpClient, second: &MockHttpClient, url: &str| {
        let profile = |n: &str, c: &MockHttpClient| Profile::new(n, no_retry_client(c), None);
        let all = vec![profile("main", first), profile("spare", second)];
        let llm = Llm::new("claude-opus-5-5", all).unwrap();
        crate::preflight::check(&crate::preflight::Setting {
            llm: &llm,
            decision_model: Some("claude-haiku-5-5"),
            net: &net,
            scope: &scope,
            sandbox: None,
            proxied: false,
            identities: &Default::default(),
            url,
            out: &out,
        })
        .await
    };
    let r = check(&good, &bad, &target).await;
    let text = r.text();
    assert!(r.ready(), "{text}");
    assert!(
        text.contains("ok    model profile main") && text.contains("WARN  model profile spare")
    );
    assert!(
        text.contains("ok    decision model") && text.contains("answers 200"),
        "{text}"
    );
    assert!(text.contains("WARN  no sandbox"), "{text}");
    assert_eq!(seen.lock().unwrap().len(), 1);

    let (good, bad) = (MockHttpClient::new(), MockHttpClient::new());
    for _ in 0..3 {
        bad.push_json(401, denied.clone());
    }
    good.push_json(
        200,
        tool_use("a", "graph_detail", json!({ "node_ids": [0] })),
    );
    good.push_json(200, verdict("v", true, "same"));
    let r = check(&bad, &good, "http://out-of-scope.example/").await;
    assert!(!r.ready());
    assert!(
        r.text().contains("FAIL  model profile main"),
        "{}",
        r.text()
    );
    assert!(
        r.text()
            .contains("FAIL  target http://out-of-scope.example/"),
        "{}",
        r.text()
    );
    let _ = std::fs::remove_dir_all(out);
}
