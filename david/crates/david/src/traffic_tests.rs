//! Recorded traffic: HAR files in and out, source maps, and what recorded
//! answers show together.

use std::sync::{Arc, Mutex};

use anthropic::transport::mock::MockHttpClient;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use david_core::{Plan, Verification};
use serde_json::{Value, json};

use super::probe_tests::{Params, run, sent, target};
use super::{Setup, make_run};
use crate::run::{Run, WritePolicy};
use crate::tools::*;

fn folder() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("david-traffic-{:x}", rand::random::<u64>()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run_in(dir: &std::path::Path) -> Arc<Run> {
    let mut s = Setup::new(MockHttpClient::new().client());
    s.out_dir = dir.to_path_buf();
    s.identities = vec![
        serde_json::from_value(json!({"name": "alice",
            "headers": {"Authorization": "Bearer token-of-alice-1"}}))
        .unwrap(),
    ];
    make_run(s)
}

fn made(n: usize, method: &str, url: &str, headers: Value, body: &str, answer: &str) -> Value {
    let mut request = json!({"method": method, "url": url, "headers": headers});
    if !body.is_empty() {
        request["postData"] = json!({"mimeType": "application/json", "text": body});
    }
    json!({"startedDateTime": format!("2026-01-02T03:04:{n:02}.000Z"), "time": 20,
        "request": request,
        "response": {"status": 200, "statusText": "OK",
            "headers": [{"name": "content-type", "value": "application/json"}],
            "content": {"size": answer.len(), "mimeType": "application/json", "text": answer}}})
}

fn capture() -> Value {
    let who = |t: &str| json!([{"name": "Authorization", "value": format!("Bearer {t}")}]);
    json!({"log": {"version": "1.2", "entries": [
        made(1, "POST", "http://127.0.0.1/login", json!([]),
            r#"{"user":"carol","password":"carols-password"}"#,
            r#"{"access_token":"token-of-carol-7"}"#),
        made(2, "GET", "http://127.0.0.1/api/orders?page=1", who("token-of-carol-7"), "",
            r#"[{"id":5001,"total":3}]"#),
        made(3, "GET", "http://127.0.0.1/api/orders/5001", who("token-of-alice-1"), "",
            r#"{"id":5001,"owner":"token-of-alice-1"}"#),
        made(4, "GET", "https://tracker.example/t.js", json!([]), "", "{}"),
        made(5, "PUT", "http://127.0.0.1/api/orders/5001",
            json!([{"name": "X-CSRF-Token", "value": "f00df00df00df00d"}]),
            r#"{"note":"x"}"#, r#"{"id":5001}"#),
    ]}})
}

fn import(run: &Run, dir: &std::path::Path, har: &Value) -> String {
    let file = dir.join("capture.har");
    std::fs::write(&file, har.to_string()).unwrap();
    crate::har::import(run, crate::har::read(&file).unwrap())
}

#[tokio::test]
async fn an_imported_capture_shows_where_to_look_and_proves_nothing() {
    let dir = folder();
    let run = run_in(&dir);
    let said = import(&run, &dir, &capture());
    assert_eq!(said, "4 request(s) imported, 1 out of scope");
    assert_eq!(
        import(&run, &dir, &capture()),
        "0 request(s) imported, 1 out of scope, 4 already there"
    );

    let kept = serde_json::to_string(&run.ledger.all()).unwrap();
    for gone in [
        "carols-password",
        "token-of-carol",
        "token-of-alice",
        "f00df00d",
    ] {
        assert!(!kept.contains(gone), "{gone}\n{kept}");
    }
    let party = |id: &str| run.ledger.get(id).unwrap().party().map(str::to_string);
    assert_eq!(party("r1").as_deref(), Some("anonymous"));
    assert_eq!(party("r2"), None);
    assert_eq!(party("r3").as_deref(), Some("alice"));
    assert_eq!(party("r4").as_deref(), Some("anonymous"));

    // Known, and untested.
    let list = crate::mapper::list(&run, None, true);
    for want in [
        "POST http://127.0.0.1/login",
        "GET http://127.0.0.1/api/orders",
        "PUT http://127.0.0.1/api/orders/{id}",
    ] {
        assert!(list.contains(want), "{want}\n{list}");
    }
    let leads = crate::leads::list(&run, Default::default());
    assert!(
        leads.contains("works as alice (r3) and was never tried as"),
        "{leads}"
    );
    let graph = run.graph.lock().unwrap().overview();
    assert!(
        graph.contains("4 request(s) a person made on 127.0.0.1"),
        "{graph}"
    );

    let quotes = ["\"id\":5001".to_string()];
    let v = run.ledger.verify(&["r4".into()], &quotes);
    assert!(matches!(v, Verification::Unverified(why) if why.contains("imported")));
    let own = {
        let mut e = run.ledger.get("r4").unwrap();
        e.imported = None;
        run.ledger.record(e)
    };
    let e = Plan::for_class(&run.ledger, &[own], &quotes, Some("r1"), "sqli").unwrap_err();
    assert!(e.contains("r1 was imported"), "{e}");
    // Sent again without its session, it would be another request.
    let e = crate::probe::Base::load(&run, "r2").err().unwrap();
    assert!(e.contains("session was not kept"), "{e}");
    assert!(
        crate::probe::Base::load(&run, "r3")
            .unwrap()
            .identity
            .is_some()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn an_export_can_be_handed_on_and_read_again() {
    let dir = folder();
    let run = run_in(&dir);
    let url = target().await;
    sent(
        &run,
        &format!("{url}/cond?id=1&token=secret-token-42"),
        false,
    )
    .await;
    let mut login = run.ledger.get("r1").unwrap();
    login.request_raw = "POST /login HTTP/1.1\ncookie: sid=77aa88bb99cc\n\nx=1".into();
    login.method = "POST".into();
    login.replay = None;
    run.ledger.record(login);
    crate::engine::write_artifacts(&run).await.unwrap();

    let out = dir.join("out.har");
    let export = |more: &[&str]| -> String {
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            args: crate::har::ExportArgs,
        }
        let mut line = vec!["x", dir.to_str().unwrap(), "--out", out.to_str().unwrap()];
        line.extend(more);
        let cli = <Cli as clap::Parser>::parse_from(line);
        crate::har::export(&cli.args).unwrap();
        std::fs::read_to_string(&out).unwrap()
    };
    let all = export(&[]);
    assert!(
        !all.contains("77aa88bb99cc") && !all.contains("secret-token-42"),
        "{all}"
    );
    let doc: Value = serde_json::from_str(&all).unwrap();
    let entries = doc["log"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["_davidId"], "r1");
    assert!(
        entries[0]["response"]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("A red chair")
    );
    assert_eq!(entries[1]["request"]["postData"]["text"], "x=1");
    assert!(export(&["--with-sessions"]).contains("77aa88bb99cc"));
    let some: Value = serde_json::from_str(&export(&["--method", "post"])).unwrap();
    assert_eq!(some["log"]["entries"].as_array().unwrap().len(), 1);

    let (dir2, _) = (folder(), export(&[]));
    let other = run_in(&dir2);
    let said = crate::har::import(&other, crate::har::read(&out).unwrap());
    assert_eq!(said, "2 request(s) imported");
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::remove_dir_all(dir2).unwrap();
}

#[tokio::test]
async fn source_maps_give_the_original_source() {
    let map = |name: &str, text: &str| {
        json!({"version": 3, "sources": [format!("webpack://shop/./src/{name}"),
            "webpack://shop/./node_modules/lib/i.js"], "sourcesContent": [text, "lib()"]})
        .to_string()
    };
    let main = map(
        "admin/api.ts",
        "// only for staff\nexport const ban = () => fetch('/api/internal/ban', {method: 'POST'});\n\
         const key = 'AKIAABCDEFGHIJKLMNOP';\n",
    );
    let small = base64::engine::general_purpose::STANDARD.encode(map("small.ts", "small()"));
    let lost = map("lost.ts", "lost()");
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let app = axum::Router::new().fallback(get(move |u: axum::http::Uri| async move {
        seen.lock().unwrap().push(u.path().to_string());
        let js = |t: String| ([("content-type", "text/javascript")], t).into_response();
        match u.path() {
            "/" => Html(
                "<script src=/js/app.js></script><script src=/js/b.js></script>\
                 <script src=/js/c.js></script>",
            )
            .into_response(),
            "/js/app.js" => js("go()\n//# sourceMappingURL=app.js.map".into()),
            "/js/app.js.map" => main.clone().into_response(),
            "/js/b.js" => js(format!(
                "b()\n//# sourceMappingURL=data:application/json;base64,{small}"
            )),
            "/js/c.js" => js("c()\n//# sourceMappingURL=https://cdn.example/c.js.map".into()),
            "/old/lost.js.map" => lost.clone().into_response(),
            _ => axum::http::StatusCode::NOT_FOUND.into_response(),
        }
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = folder();
    let run = run_in(&dir);
    let learn = async |path: &str| {
        let id = sent(&run, &format!("{url}{path}"), false).await;
        let ex = run.ledger.get(&id).unwrap();
        crate::mapper::learn(&run, 0, &ex, None).await
    };
    let note = learn("/").await.unwrap();
    assert!(
        note.contains("hold 2 original source file(s)") && note.contains("src/admin/api.ts:3"),
        "{note}"
    );
    assert!(learn("/old/lost.js.map").await.unwrap().contains("hold 1"));
    // Each map is asked for once.
    learn("/").await;
    let maps = |p: &&String| p.ends_with(".map");
    assert_eq!(asked.lock().unwrap().iter().filter(maps).count(), 2);

    let list = crate::mapper::list(&run, Some("ban"), true);
    assert!(
        list.contains("POST") && list.contains("/api/internal/ban"),
        "{list}"
    );
    let read = |file: Option<&str>, find: Option<&str>| {
        let i = ReadSourceInput {
            file: file.map(str::to_string),
            find: find.map(str::to_string),
            line: None,
        };
        crate::sources::read(&run, i).unwrap()
    };
    let all = read(None, None);
    assert!(
        all.contains("3 file(s) from 3 source map(s); 3 library"),
        "{all}"
    );
    let hit = read(None, Some("STAFF"));
    assert!(
        hit.contains("src/admin/api.ts:1: // only for staff"),
        "{hit}"
    );
    let whole = read(Some("api.ts"), None);
    assert!(
        whole.contains("lines 1 to 3 of 3") && whole.contains("fetch("),
        "{whole}"
    );

    // A resumed run has the files but reads its leads anew.
    for fresh in [false, true] {
        if fresh {
            *run.leads.lock().unwrap() = Default::default();
        }
        let l = crate::leads::list(&run, Default::default());
        assert!(
            l.contains("[secret] source file src/admin/api.ts line 3"),
            "{fresh} {l}"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn recorded_answers_are_compared_without_sending() {
    let url = target().await;
    let run = run(WritePolicy::Deny);
    let get = async |path: &str| sent(&run, &format!("{url}{path}"), false).await;
    let base = vec![get("/cond?id=1").await, get("/cond?id=1").await];
    let yes = vec![
        get("/cond?id=1%20AND%203=3").await,
        get("/cond?id=1%20AND%208=8").await,
    ];
    let no = vec![
        get("/cond?id=1%20AND%203=4").await,
        get("/cond?id=1%20AND%208=9").await,
    ];
    let before = run.ledger.len();
    let ask = |b: &[String], p: &[String], f: &[String], canary: Option<&str>| {
        let i = CompareRecordedInput {
            baseline_ids: b.to_vec(),
            probe_ids: p.to_vec(),
            false_ids: f.to_vec(),
            canary: canary.map(str::to_string),
        };
        crate::diff::compare(&run, i)
    };
    let got = ask(&base, &yes, &no, None).unwrap();
    assert!(got.contains("condition: DECIDES"), "{got}");
    assert!(got.contains("delay: none shown"), "{got}");
    let got = ask(&base, &yes, &yes, None).unwrap();
    assert!(got.contains("condition: no effect shown"), "{got}");
    assert!(ask(&base, &["r99".into()], &[], None).is_err());
    assert!(ask(&base, &yes, &[], Some("ab<")).is_err());

    // Late answers, as they were recorded.
    let slow: Vec<String> = [2_100, 2_200]
        .iter()
        .map(|ms| {
            let mut e = run.ledger.get(&yes[0]).unwrap();
            e.elapsed_ms = *ms;
            run.ledger.record(e)
        })
        .collect();
    let got = ask(&base, &slow, &[], None).unwrap();
    assert!(got.contains("delay: every probe was late"), "{got}");
    assert_eq!(run.ledger.len(), before + 2);
}

#[tokio::test]
async fn a_marker_is_found_with_what_survived() {
    let app = axum::Router::new().route(
        "/s",
        get(|q: Params| async move {
            let safe = q["q"].replace('<', "&lt;").replace('"', "&quot;");
            Response::builder()
                .header("content-type", "text/html")
                .header("x-query", q["q"].split('\'').next().unwrap())
                .body(axum::body::Body::from(format!(
                    "<p>{safe}</p><a title='{safe}'>x</a><script>var q=\"{safe}\"</script>"
                )))
                .unwrap()
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let run = run(WritePolicy::Deny);
    let id = sent(&run, &format!("{url}/s?q=david7%27%22%3C%3E"), false).await;
    let i = CompareRecordedInput {
        baseline_ids: vec![],
        probe_ids: vec![id],
        false_ids: vec![],
        canary: Some("david7'\"<>".into()),
    };
    let got = crate::diff::compare(&run, i).unwrap();
    for want in [
        "r1 response_header: no special character as sent (x-query)",
        "r1 html_text: '> as sent\n",
        "r1 html_attr_single: '> as sent, enough to BREAK OUT",
        "r1 script_block: '> as sent, enough to BREAK OUT",
    ] {
        assert!(got.contains(want), "{want}\n{got}");
    }
}
