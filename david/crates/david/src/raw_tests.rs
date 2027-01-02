//! Raw requests, other hosts, refused paths and ways past a filter, against a
//! small server that is read byte by byte.

use super::inject::dispatch;
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn row(id: &str) -> Option<bool> {
    // `7'` breaks the statement; `7' AND 'a'='b` decides.
    let id = id.strip_suffix("-- -").unwrap_or(id);
    let Some((n, rest)) = id.split_once("' AND ") else {
        return id
            .matches('\'')
            .count()
            .is_multiple_of(2)
            .then_some(id == "7");
    };
    let (a, b) = rest.split_once('=')?;
    Some(n == "7" && a.strip_suffix('\'')? == b)
}

/// A filter that refuses quotes it can read in front of an application.
fn answer(head: &str, body: &[u8], fixed: bool) -> (u16, String) {
    let line = head.lines().next().unwrap_or_default();
    let target = line.split(' ').nth(1).unwrap_or_default().to_string();
    let field = |n: &str| {
        head.lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .starts_with(n)
                    .then(|| l[n.len()..].trim())
            })
            .unwrap_or_default()
            .to_string()
    };
    let host = field("host:");
    if host.starts_with("admin.corp") && !fixed {
        return (
            200,
            "Payroll: 4711 euro to Ms Example, internal use only".into(),
        );
    }
    if host.ends_with(".invalid") || host.ends_with(".corp") {
        return (404, format!("no site called {host} here"));
    }
    let path = target.split('?').next().unwrap_or_default();
    match path {
        "/" => (
            200,
            "<a href='http://admin.corp:8080/'>staff</a> welcome".into(),
        ),
        "/admin" => (403, "forbidden".into()),
        "/;x=1/admin" if !fixed => (200, "User list: alice bob carol, delete buttons".into()),
        "/api/item" => {
            let text = String::from_utf8_lossy(body);
            let refused = |t: &str| t.contains('\'') || t.contains("%27");
            // A character set it does not know is let through unread.
            if !body.starts_with(&[0xff, 0xfe]) && refused(&text) {
                return (406, "blocked by filter".into());
            }
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            match v["id"].as_str().and_then(row) {
                Some(true) => (200, "Red lamp, 12 euro, in stock now".into()),
                Some(false) => (200, "nothing was found for this".into()),
                None => (500, "bad statement".into()),
            }
        }
        "/spa/x" => (403, "forbidden".into()),
        p if p.contains("spa") => (200, "start page of the app for any path at all".into()),
        _ => (404, "not found".into()),
    }
}

async fn site(fixed: Arc<AtomicBool>) -> String {
    let serve = async |mut io: TcpStream, fixed: bool| {
        let mut buf = Vec::new();
        let mut tmp = vec![0; 64 * 1024];
        let (head, body) = loop {
            let n = io.read(&mut tmp).await.unwrap_or(0);
            buf.extend_from_slice(&tmp[..n]);
            let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                if n == 0 {
                    return;
                }
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let low = head.to_ascii_lowercase();
            let body = &buf[end + 4..];
            if low.contains("transfer-encoding: chunked") {
                if body.ends_with(b"0\r\n\r\n") {
                    break (head, crate::race::dechunk(body));
                }
            } else {
                let len = low.split("content-length: ").nth(1);
                let len = len.map_or(0, |l| l.lines().next().unwrap().parse().unwrap());
                if body.len() >= len {
                    break (head, body.to_vec());
                }
            }
        };
        let (status, text) = answer(&head, &body, fixed);
        let answer = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{text}",
            text.len()
        );
        let _ = io.write_all(answer.as_bytes()).await;
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            tokio::spawn(serve(io, fixed.load(Ordering::SeqCst)));
        }
    });
    url
}

fn a_run(mock: &MockHttpClient, mut calls: Vec<Reply>, writes: WritePolicy) -> Arc<Run> {
    calls.push(finish_worker("wz"));
    script(
        mock,
        vec![
            dispatch("p1", "Look behind the filter"),
            reply(end_turn("p2", "ok")),
            reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
        ],
        calls,
    );
    let mut setup = Setup::new(mock.client());
    setup.writes = writes;
    make_run(setup)
}

fn told(mock: &MockHttpClient, n: usize, text: &str) {
    let all = requests_of(mock, "You are a worker")[n].to_string();
    assert!(all.contains(text), "{n} {text}: {all}");
}

async fn retest(run: &Arc<Run>, n: usize) -> david_core::proof::Verdict {
    let f = run.findings.lock().unwrap()[n].clone();
    let plan = david_core::delay::AnyPlan::new(
        &run.ledger,
        &f.request_ids,
        &f.quotes,
        f.control_id.as_deref(),
        &f.vuln_type,
    )
    .unwrap();
    crate::prove::check(&run.sender(1), &plan).await.verdict
}

fn finding(id: &str, class: &str, request: &str, quote: &str, control: &str) -> Reply {
    let quotes = if quote.is_empty() {
        json!([])
    } else {
        json!([quote])
    };
    reply(tool_use(
        id,
        "record_finding",
        json!({
            "title": class, "severity": "high", "vuln_type": class, "host": "127.0.0.1",
            "description": "d", "reproduction": "r", "request_ids": [request],
            "quotes": quotes, "control_request_id": control
        }),
    ))
}

#[tokio::test]
async fn inner_hosts_and_refused_paths_are_opened_and_proved() {
    let fixed = Arc::new(AtomicBool::new(false));
    let url = site(fixed.clone()).await;
    let mock = MockHttpClient::new();
    let get = json!({ "method": "GET", "url": format!("{url}/") });
    let calls = vec![
        reply(tool_use("w1", "http_request", get)),
        // r2 usual, r3 unknown, r4 the leaked name, r5 its neighbour.
        reply(tool_use(
            "w2",
            "test_hosts",
            json!({ "url": format!("{url}/") }),
        )),
        finding("w3", "host-header", "r4", "Payroll: 4711", "r3"),
        reply(tool_use(
            "w4",
            "test_refused_path",
            json!({ "url": format!("{url}/admin") }),
        )),
        reply(tool_use(
            "w5",
            "test_refused_path",
            json!({ "url": format!("{url}/spa/x") }),
        )),
        reply(tool_use(
            "w6",
            "test_refused_path",
            json!({ "url": format!("{url}/") }),
        )),
    ];
    let run = a_run(&mock, calls, WritePolicy::Deny);
    crate::engine::execute(run.clone()).await.unwrap();
    told(&mock, 2, "ANOTHER SITE");
    told(&mock, 2, "r4 admin.corp: 200");
    told(&mock, 2, "repeats the Host it was given");
    told(&mock, 3, "CONFIRMED");
    told(&mock, 4, "OPENED by a path parameter in between: 200");
    told(&mock, 5, "NO: ");
    told(&mock, 5, "but so is a path that does not exist");
    told(&mock, 6, "not the start page");
    assert_eq!(
        retest(&run, 0).await,
        david_core::proof::Verdict::Reproduced
    );

    // The refused page, proved like any other.
    let opened = run
        .ledger
        .map(|e| e.response_body.contains("User list").then(|| e.clone()))
        .into_iter()
        .flatten()
        .next()
        .unwrap();
    assert!(opened.is_raw() && opened.request_raw.starts_with("GET /;x=1/admin HTTP/1.1\n"));
    fixed.store(true, Ordering::SeqCst);
    assert_eq!(retest(&run, 0).await, david_core::proof::Verdict::Fixed);
    // The name was asked for, so it is no lead any more.
    let planner = requests_of(&mock, "You are the planner");
    assert!(
        !planner
            .last()
            .unwrap()
            .to_string()
            .contains("test_hosts asks this")
    );
}

#[tokio::test]
async fn a_filter_is_passed_only_where_the_application_reads_it() {
    let fixed = Arc::new(AtomicBool::new(false));
    let url = site(fixed).await;
    let mock = MockHttpClient::new();
    let item = |more: Value| {
        let mut v = json!({
            "method": "POST", "url": format!("{url}/api/item"), "normal": "7",
            "headers": [{ "name": "Content-Type", "value": "application/json" }],
            "body": r#"{"id":"{{value}}"}"#
        });
        v.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        v
    };
    let way = "\\u escapes";
    let calls = vec![
        reply(tool_use("w1", "test_injection", item(json!({})))),
        reply(tool_use(
            "w2",
            "try_variants",
            item(json!({ "other": "8", "refused": "7'" })),
        )),
        reply(tool_use(
            "w3",
            "test_injection",
            item(json!({ "through": way })),
        )),
        reply(tool_use(
            "w4",
            "try_values",
            item(json!({ "values": ["7'"], "through": way })),
        )),
        reply(tool_use(
            "w5",
            "try_variants",
            item(json!({ "other": "7", "refused": "7'" })),
        )),
        reply(tool_use(
            "w6",
            "try_variants",
            item(json!({ "other": "8", "refused": "9" })),
        )),
        reply(tool_use(
            "w7",
            "try_values",
            item(json!({ "values": ["7"], "through": "magic" })),
        )),
    ];
    let run = a_run(&mock, calls, WritePolicy::Allow);
    crate::engine::execute(run.clone()).await.unwrap();
    told(&mock, 1, "try_variants looks for a way");
    told(&mock, 2, "WORKS: ");
    told(
        &mock,
        2,
        "charset utf-16: passes, but the application does not read",
    );
    told(&mock, 3, "INJECTABLE, in single quotes");
    told(&mock, 4, "500");
    told(&mock, 5, "get the same answer");
    told(&mock, 6, "does not look like a filter");
    told(&mock, 7, "no way to write this request");
    let sent = run.ledger.map(|e| e.request_raw.clone());
    assert!(
        sent.iter()
            .any(|r| r.contains("7\\u0027") || r.contains("\\u0037\\u0027"))
    );
}

#[tokio::test]
async fn raw_requests_keep_to_the_scope_and_the_write_policy() {
    let url = site(Arc::new(AtomicBool::new(false))).await;
    let mock = MockHttpClient::new();
    let raw = |id: &str, request: &str| {
        let i = json!({ "url": format!("{url}/"), "request": request });
        reply(tool_use(id, "raw_request", i))
    };
    let calls = vec![
        raw("w1", "GET /;x=1/admin HTTP/1.1\nHost: x.david.invalid\n"),
        raw("w2", "GET / HTTP/1.1\nHost: 8.8.8.8\n\n"),
        raw(
            "w3",
            "GET http://excluded.example.com/ HTTP/1.1\nHost: 127.0.0.1\n\n",
        ),
        raw("w4", "POST /api/item HTTP/1.1\nHost: 127.0.0.1\n\n{}"),
        raw("w4b", "GET /admin HTTP/1.0\n"),
        raw(
            "w5",
            "GET / HTTP/1.1\nHost: a.corp\nContent-Length: 5\nTransfer-Encoding: chunked\n\n0",
        ),
        raw(
            "w6",
            "GET / HTTP/1.1\nHost: 127.0.0.1\nX-HTTP-Method-Override: DELETE\n\n",
        ),
        reply(tool_use(
            "w7",
            "raw_request",
            json!({ "url": "http://other.example.org/", "request": "GET / HTTP/1.1\n\n" }),
        )),
        raw("w8", "GET / HTTP/1.1\nHost: {{callback_host}}\n\n"),
    ];
    let run = a_run(&mock, calls, WritePolicy::Deny);
    crate::engine::execute(run.clone()).await.unwrap();
    told(&mock, 1, "no site called x.david.invalid here");
    told(&mock, 2, "it is a public address");
    told(&mock, 3, "excluded.example.com is out of scope");
    told(&mock, 4, "write");
    told(&mock, 5, "forbidden");
    told(&mock, 6, "test_smuggling");
    told(&mock, 7, "write");
    told(&mock, 8, "out of scope");
    told(&mock, 9, "only http_request can carry");
    assert_eq!(run.ledger.len(), 2, "the others were not sent");
}

/// Against a real firewall and proxy: `DAVID_FILTER_URL` is one in front of
/// `/item?id=` and `POST /form` (field `id`), `DAVID_PROXY_URL` one that
/// refuses `/admin` and has a site called `admin.corp`.
#[tokio::test]
#[ignore = "needs a firewall and a proxy"]
async fn against_a_real_filter_and_proxy() {
    let filter = std::env::var("DAVID_FILTER_URL").unwrap();
    let proxy = std::env::var("DAVID_PROXY_URL").unwrap();
    let refused = "7' UNION SELECT name,2 FROM sqlite_master-- -";
    let form = |more: Value| {
        let mut v = json!({
            "method": "POST", "url": format!("{filter}/form"), "body": "id={{value}}", "normal": "7",
            "headers": [{ "name": "Content-Type", "value": "application/x-www-form-urlencoded" }]
        });
        v.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        v
    };
    let query = json!({ "method": "GET", "url": format!("{filter}/item?id={{{{value}}}}"),
                        "normal": "7", "other": "8", "refused": refused });
    let json_body = json!({ "method": "POST", "url": format!("{filter}/form"), "normal": "7",
        "other": "8", "refused": refused, "body": r#"{"id":"{{value}}"}"#,
        "headers": [{ "name": "Content-Type", "value": "application/json" }] });
    let mock = MockHttpClient::new();
    let mut calls = vec![
        reply(tool_use("w1", "try_variants", query)),
        reply(tool_use(
            "w2",
            "try_variants",
            form(json!({ "other": "8", "refused": refused })),
        )),
        reply(tool_use("w3", "try_variants", json_body)),
        reply(tool_use(
            "w4",
            "test_refused_path",
            json!({ "url": format!("{proxy}/admin") }),
        )),
        reply(tool_use(
            "w5",
            "test_hosts",
            json!({ "url": format!("{proxy}/"),
            "names": ["admin.corp", "localhost", "nothing.corp"] }),
        )),
        reply(tool_use("w6", "test_injection", form(json!({})))),
    ];
    if let Ok(way) = std::env::var("DAVID_THROUGH") {
        calls.push(reply(tool_use(
            "w7",
            "test_injection",
            form(json!({ "through": way })),
        )));
    }
    let n = calls.len();
    let run = a_run(&mock, calls, WritePolicy::Allow);
    crate::engine::execute(run.clone()).await.unwrap();
    let last = requests_of(&mock, "You are a worker")[n].clone();
    for m in last["messages"].as_array().unwrap() {
        for c in m["content"].as_array().into_iter().flatten() {
            if let Some(t) = c["content"].as_str() {
                println!("== {}\n{t}", c["tool_use_id"]);
            }
        }
    }
}

#[tokio::test]
async fn a_chunked_body_leaves_in_small_pieces() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut io, _) = listener.accept().await.unwrap();
        let (mut all, mut tmp) = (Vec::new(), [0; 4096]);
        while !all.ends_with(b"0\r\n\r\n") {
            let n = io.read(&mut tmp).await.unwrap();
            assert!(n > 0, "the body ended early");
            all.extend_from_slice(&tmp[..n]);
        }
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        io.write_all(ok).await.unwrap();
        String::from_utf8(all).unwrap()
    });
    let scope = Arc::new(Scope::new(["127.0.0.1"], [""; 0]).unwrap());
    let net = Net::new(scope, true, crate::governor::tests_limits()).unwrap();
    let call = |value: &str| crate::net::HttpCall {
        method: "POST".into(),
        url: url.clone(),
        headers: vec![("Transfer-Encoding".into(), value.into())],
        body: Some(b"id=7'".to_vec()),
        redact: vec![],
    };
    assert!(net.send(&call("xchunked"), None).await.is_err());
    let ex = net.send(&call("chunked"), None).await.unwrap();
    assert_eq!(ex.status, Some(200));
    let sent = server.await.unwrap().to_ascii_lowercase();
    assert!(
        sent.ends_with("\r\n\r\n3\r\nid=\r\n2\r\n7'\r\n0\r\n\r\n"),
        "{sent}"
    );
    assert!(!sent.contains("content-length"), "{sent}");
    assert_eq!(sent.matches("transfer-encoding").count(), 1, "{sent}");
}
