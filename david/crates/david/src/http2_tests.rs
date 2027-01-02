//! Races over HTTP/2, and `test_smuggling` from the first probe to the retest.

use super::*;
use crate::h2::{
    DATA, END_HEADERS, END_STREAM, HEADERS, PREFACE, SETTINGS, encode, frame, take_frame,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn worker_run(mock: &MockHttpClient, mut calls: Vec<Reply>, writes: WritePolicy) -> Arc<Run> {
    calls.push(finish_worker("last"));
    script(
        mock,
        vec![
            reply(tool_use(
                "p1",
                "dispatch_intent",
                json!({ "from_node": 0, "title": "Test", "rationale": "", "host": "127.0.0.1" }),
            )),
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
    assert!(all.contains(text), "{text}: {all}");
}

/// A coupon that is checked, and marked as used a moment later. The server is
/// hyper, which speaks HTTP/2 without TLS too.
#[tokio::test]
async fn copies_race_in_one_http2_packet() {
    let used = Arc::new(AtomicBool::new(false));
    let http2 = Arc::new(AtomicUsize::new(0));
    let (u, h) = (used.clone(), http2.clone());
    let redeem = async move |req: axum::extract::Request| {
        if req.version() == axum::http::Version::HTTP_2 {
            h.fetch_add(1, Ordering::SeqCst);
        }
        let body = axum::body::to_bytes(req.into_body(), 1000).await.unwrap();
        if body != "code=A" || u.load(Ordering::SeqCst) {
            return (axum::http::StatusCode::CONFLICT, "used".to_string());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        u.store(true, Ordering::SeqCst);
        (axum::http::StatusCode::OK, "10 euro off".to_string())
    };
    let app = axum::Router::new().fallback(redeem);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/redeem", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mock = MockHttpClient::new();
    let race = |id: &str, http: &str| {
        let input = json!({
            "method": "POST", "url": url, "body": "code=A", "copies": 10, "http": http,
            "headers": [{ "name": "Connection", "value": "close" }]
        });
        reply(tool_use(id, "race_requests", input))
    };
    let calls = vec![race("w1", "2"), race("w2", "auto")];
    let run = worker_run(&mock, calls, WritePolicy::Allow);
    crate::engine::execute(run.clone()).await.unwrap();
    told(
        &mock,
        1,
        "in one packet over HTTP/2 (100 bytes); 1 distinct outcome(s)",
    );
    told(&mock, 1, "10 x 200");
    // Plain http stays with HTTP/1.1 unless told.
    told(&mock, 2, "over HTTP/1.1; 1 distinct outcome(s)");
    told(&mock, 2, "10 x 409");
    assert_eq!(http2.load(Ordering::SeqCst), 10);
    let ex = run.ledger.get("r1").unwrap();
    assert!(
        ex.request_raw
            .starts_with("POST /redeem HTTP/2\n:method: POST\n")
    );
    assert!(ex.request_raw.ends_with("\n\ncode=A") && !ex.request_raw.contains("close"));
    assert!(ex.response_head.starts_with("HTTP/2 200\n"));
}

/// What a server that reads chunks does with `body`: `None` if it waits.
fn chunks(mut body: &str) -> Option<u16> {
    loop {
        let (size, rest) = body.split_once("\r\n")?;
        let Ok(size) = usize::from_str_radix(size, 16) else {
            return Some(400);
        };
        if size == 0 {
            return Some(200);
        }
        body = rest.get(size..)?.strip_prefix("\r\n")?;
    }
}

/// Two servers in a row, as one: the one in front goes by the length, the one
/// behind reads chunks if it knows the header. Once fixed both read chunks.
async fn http1_site(fixed: Arc<AtomicBool>) -> String {
    let serve = async |mut io: TcpStream, fixed: bool| {
        let mut buf = vec![0; 8192];
        let n = io.read(&mut buf).await.unwrap_or(0);
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            return;
        };
        let len = head.split("Content-Length: ").nth(1).unwrap();
        let len: usize = len.lines().next().unwrap().parse().unwrap();
        let passed = body.get(..len).unwrap_or(body);
        // Only the server behind reads past the control character.
        let status = match head.contains("\x0bchunked") {
            true if fixed => chunks(body),
            true => chunks(passed),
            false => Some(200),
        };
        match status {
            Some(s) => {
                let answer = format!("HTTP/1.1 {s} X\r\nContent-Length: 2\r\n\r\nok");
                io.write_all(answer.as_bytes()).await.unwrap();
            }
            None => tokio::time::sleep(Duration::from_secs(60)).await,
        }
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            tokio::spawn(serve(io, fixed.load(Ordering::SeqCst)));
        }
    });
    url
}

#[tokio::test]
async fn servers_that_disagree_are_found_confirmed_and_retested() {
    let fixed = Arc::new(AtomicBool::new(false));
    let url = http1_site(fixed.clone()).await;
    let mock = MockHttpClient::new();
    let test = |id: &str, header: &str| {
        let input = json!({ "url": url, "headers": [{ "name": header, "value": "1" }] });
        reply(tool_use(id, "test_smuggling", input))
    };
    let calls = vec![
        test("w1", "content-length"),
        test("w2", "X-A"),
        // Four variants that do not work, the first probe of the fifth, then
        // control and probe in turn.
        reply(tool_use(
            "w3",
            "record_finding",
            json!({
                "title": "Request smuggling", "severity": "high", "vuln_type": "request smuggling",
                "host": "127.0.0.1", "description": "d", "reproduction": "r",
                "request_ids": ["r7"], "control_request_id": "r6"
            }),
        )),
    ];
    let run = worker_run(&mock, calls, WritePolicy::Allow);
    crate::engine::execute(run.clone()).await.unwrap();
    told(&mock, 1, "is set by the test itself");
    told(&mock, 2, "DISAGREE, CL.TE, control character");
    told(&mock, 3, "CONFIRMED");
    assert_eq!(run.ledger.len(), 5 + 6 + 6);
    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.verification, Verification::Verified);

    fixed.store(true, Ordering::SeqCst);
    let plan = |vuln: &str| {
        david_core::delay::AnyPlan::new(
            &run.ledger,
            &f.request_ids,
            &f.quotes,
            f.control_id.as_deref(),
            vuln,
        )
    };
    assert!(plan("sqli").is_err());
    let plan = plan(&f.vuln_type).unwrap();
    let r = crate::prove::check(&run.sender(1), &plan).await;
    assert_eq!(r.verdict, david_core::proof::Verdict::Fixed, "{}", r.reason);
    assert_eq!(r.checks.len(), 2);
}

/// Takes HTTP/2 and passes the headers named in `passes` on to a server behind
/// it that reads HTTP/1.1, line breaks and all.
async fn http2_site(passes: &'static str) -> String {
    let serve = move |mut io: TcpStream| async move {
        let mut buf = Vec::new();
        let mut greeted = false;
        let mut waits = false;
        loop {
            let mut tmp = [0; 4096];
            match io.read(&mut tmp).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&tmp[..n]),
                _ => return,
            }
            if !greeted && buf.len() >= PREFACE.len() {
                assert_eq!(&buf[..PREFACE.len()], PREFACE);
                buf.drain(..PREFACE.len());
                greeted = true;
                io.write_all(&frame(SETTINGS, 0, 0, &[])).await.unwrap();
            }
            while let Some((kind, _, stream, payload)) = take_frame(&mut buf).unwrap() {
                if kind == HEADERS {
                    let list = loona_hpack::Decoder::new().decode(&payload).unwrap();
                    let raw: Vec<String> = list
                        .iter()
                        .map(|(k, v)| [k.as_slice(), b": ", v.as_slice()].concat())
                        .map(|l| String::from_utf8(l).unwrap())
                        .filter(|l| l.starts_with(passes))
                        .collect();
                    waits = raw.join("\r\n").contains("transfer-encoding: chunked");
                }
                if kind == DATA {
                    let body = String::from_utf8(payload).unwrap();
                    if !waits || chunks(&body).is_some() {
                        let head = encode(&[(b":status".to_vec(), b"200".to_vec())]);
                        let answer = frame(HEADERS, END_HEADERS | END_STREAM, stream, &head);
                        io.write_all(&answer).await.unwrap();
                    }
                }
            }
        }
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            tokio::spawn(serve(io));
        }
    });
    url
}

#[tokio::test]
async fn a_downgrade_that_passes_a_line_break_on_is_found() {
    let (open, sound) = (http2_site("x-david").await, http2_site(":path").await);
    let mock = MockHttpClient::new();
    let test = |id: &str, url: &str| {
        reply(tool_use(
            id,
            "test_smuggling",
            json!({ "url": url, "http": "2" }),
        ))
    };
    let calls = vec![test("w1", &open), test("w2", &sound)];
    let run = worker_run(&mock, calls, WritePolicy::Allow);
    crate::engine::execute(run.clone()).await.unwrap();
    told(
        &mock,
        1,
        "DISAGREE, H2.TE after a line break in a header value",
    );
    told(&mock, 2, "NO: 4 ways to disagree were tried");
    let shown = run.ledger.get("r3").unwrap().request_raw;
    assert!(
        shown.contains("x-david: 1\\r\\ntransfer-encoding: chunked\n"),
        "{shown}"
    );
}

#[tokio::test]
async fn without_write_permission_no_probe_is_sent() {
    let url = http1_site(Arc::new(AtomicBool::new(false))).await;
    let mock = MockHttpClient::new();
    let call = reply(tool_use("w1", "test_smuggling", json!({ "url": url })));
    let run = worker_run(&mock, vec![call], WritePolicy::Deny);
    crate::engine::execute(run.clone()).await.unwrap();
    assert_eq!(run.ledger.len(), 0);
}
