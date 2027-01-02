//! The application's source in a run.

use serde_json::{Value, json};

use super::gaps_tests::{changed, folder};
use crate::code::{Given, call, import, read, report};

const APP: &str = "const express = require('express');\nconst app = express();\n\
app.get('/orders/:id', requireAuth, show);\napp.post('/orders', requireAuth, show);\n\
app.put('/orders/:id', requireAuth, show);\napp.get('/orders/all', requireAuth, show);\n\
app.delete('/orders/:id', drop);\napp.get('/ping', (req, res) => { exec('ping ' + req.query.host); });\n\
function show(req, res) { res.json(load(1)); }\nfunction load(id) { return id; }\n\
const key = 'AKIAABCDEFGHIJKLMNOP';\n\
const pem = `-----BEGIN PRIVATE KEY-----\nMIIsecretline\n-----END PRIVATE KEY-----`;\nfunction drop(req, res) {}\n";

fn given(dir: &std::path::Path, base: Option<String>) -> Given {
    Given::parse(dir.to_str().unwrap(), base).unwrap()
}

#[tokio::test]
async fn source_leads_the_run_and_proves_nothing() {
    let (dir, old) = (folder(), folder());
    std::fs::write(dir.join("app.js"), APP).unwrap();
    std::fs::write(
        old.join("app.js"),
        APP.replace("'/orders/:id', drop", "'/orders/:id', requireAuth, drop"),
    )
    .unwrap();
    let code = read(&given(&dir, Some(old.display().to_string()))).unwrap();
    let run = changed(|r| r.code = Some(std::sync::Arc::new(code)));
    let said = import(&run, run.code.as_ref().unwrap()).unwrap();
    assert!(said.contains("6 route(s)"), "{said}");

    let listed = crate::mapper::list(&run, None, true);
    assert!(
        listed.contains("DELETE https://127.0.0.1/orders/{id}") && listed.contains("(host)"),
        "{listed}"
    );
    // Before anything was recorded.
    let leads = crate::leads::for_planner(&run).unwrap();
    for want in [
        "[source_access] DELETE /orders/{id} has no login check",
        "[source_flow] GET /ping",
        "(command)",
        "[source_change] a check in front of a route went away",
        "[secret]",
        "app.js:7",
    ] {
        assert!(leads.contains(want), "{want}: {leads}");
    }
    assert!(run.findings.lock().unwrap().is_empty());

    let ask = async |name: &str, v: Value| call(&run, name, v).await;
    let s = ask("code_read", json!({"file": "app.js", "line": 11}))
        .await
        .unwrap();
    assert!(
        s.contains("AKIAABCD[removed]") && !s.contains("AKIAABCDE"),
        "{s}"
    );
    assert!(
        !s.contains("MIIsecretline") && s.contains("   15  function drop"),
        "{s}"
    );
    let s = ask(
        "code_search",
        json!({"find": "secretline", "within": "text"}),
    )
    .await
    .unwrap();
    assert!(!s.contains("MIIsecretline"), "{s}");
    let s = ask("code_calls", json!({"symbol": "load"})).await.unwrap();
    assert!(s.contains("show at app.js:9 [exact]"), "{s}");
    let s = ask("code_flows", json!({"class": "command"}))
        .await
        .unwrap();
    assert!(
        s.contains("req.query.host comes in") && s.contains("GET /ping"),
        "{s}"
    );
    let s = ask(
        "code_flows",
        json!({"sources": ["req.nothing"], "sinks": ["exec"]}),
    )
    .await
    .unwrap();
    assert!(s.contains("found nowhere: req.nothing"), "{s}");
    let s = ask("code_access", json!({})).await.unwrap();
    assert!(s.contains("DELETE /orders/{id}"), "{s}");
    let s = ask("code_changes", json!({})).await.unwrap();
    assert!(s.contains("lost requireAuth"), "{s}");
    for (n, v) in [
        ("code_read", json!({"file": "../../etc/passwd"})),
        ("code_calls", json!({"symbol": "nope"})),
        ("code_search", json!({})),
        ("code_flows", json!({"sources": ["re:("]})),
    ] {
        assert!(ask(n, v).await.is_err(), "{n}");
    }
    let r = report(&run);
    assert!(
        r.contains("not findings") && r.contains("DELETE /orders/{id}"),
        "{r}"
    );
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::remove_dir_all(old).unwrap();
}

#[tokio::test]
async fn source_is_said_to_run_in_scope_and_is_found_again() {
    let dir = folder();
    std::fs::write(dir.join("app.js"), APP).unwrap();
    let path = dir.to_str().unwrap();
    let put = |at: &str| {
        let g = Given::parse(&format!("{at}={path}"), None).unwrap();
        // As a resume does, from what was saved.
        let g: Given = serde_json::from_value(serde_json::to_value(g).unwrap()).unwrap();
        let code = std::sync::Arc::new(read(&g).unwrap());
        let run = changed(|r| r.code = Some(code));
        import(&run, run.code.as_ref().unwrap()).map(|_| crate::mapper::list(&run, None, true))
    };
    assert!(put("https://elsewhere.test").is_err());
    let host = changed(|_| {}).target.clone();
    let listed = put(&format!("https://{host}/shop")).unwrap();
    assert!(listed.contains("/shop/ping (host)"), "{listed}");
    assert!(listed.contains("/shop/orders/{id} (id)"), "{listed}");
    assert!(read(&given(&dir.join("none"), None)).is_err());
    assert!(read(&given(&dir, Some("no-such-thing".into()))).is_err());
    let run = changed(|_| {});
    assert!(
        call(&run, "code_search", json!({"find": "a"}))
            .await
            .is_err()
    );
    assert!(report(&run).is_empty() && crate::code::describe(&run).is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}
