//! The advanced worker tools, called the way the model calls them, against
//! small local servers that have (or lack) the bug each one looks for.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anthropic::transport::mock::MockHttpClient;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::e2e_tests::{RELAY_TOKEN, Setup, coupon_server, make_run};
use crate::run::{Run, WritePolicy};

/// Every request as it arrived, in order.
type Log = Arc<Mutex<Vec<String>>>;

/// A keep-alive HTTP/1.1 server. `lenient` reads Transfer-Encoding even with
/// stray whitespace around its name and prefers it to Content-Length, so what
/// follows the last chunk is taken as the next request.
async fn serve(
    lenient: bool,
    reply: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
) -> (String, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let log = Log::default();
    let (seen, reply) = (log.clone(), Arc::new(reply));
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let (seen, reply) = (seen.clone(), reply.clone());
            tokio::spawn(async move {
                let mut buf = String::new();
                loop {
                    let take = request_end(&buf, lenient);
                    let Some(end) = take else {
                        let mut b = [0; 8192];
                        match s.read(&mut b).await {
                            Ok(n) if n > 0 => buf.push_str(&String::from_utf8_lossy(&b[..n])),
                            _ => return,
                        }
                        continue;
                    };
                    let req: String = buf.drain(..end).collect();
                    let (status, body) = reply(&req);
                    seen.lock().unwrap().push(req);
                    let r = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if s.write_all(r.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (base, log)
}

fn request_end(buf: &str, lenient: bool) -> Option<usize> {
    let head = buf.find("\r\n\r\n")? + 4;
    let field = |name: &str| {
        buf[..head].lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            let k = if lenient { k.trim() } else { k };
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    };
    if lenient && field("transfer-encoding").is_some() {
        return buf[head..].find("0\r\n\r\n").map(|p| head + p + 5);
    }
    let n: usize = field("content-length").map_or(0, |v| v.parse().unwrap());
    (buf.len() >= head + n).then_some(head + n)
}

fn run_with(change: impl FnOnce(&mut Setup)) -> Arc<Run> {
    let mut setup = Setup::new(MockHttpClient::new().client());
    setup.writes = WritePolicy::Allow;
    change(&mut setup);
    make_run(setup)
}

/// Calls a tool as worker n1 would.
async fn call(run: &Arc<Run>, tool: &str, input: Value) -> (String, bool) {
    let block = json!({ "type": "tool_use", "id": "toolu_1", "name": tool, "input": input });
    let block = serde_json::from_value(block).unwrap();
    let (text, ok, _) = crate::worker::dispatch(run, 0, &block).await;
    (text, ok)
}

#[tokio::test]
async fn raw_requests_arrive_byte_for_byte_and_can_prove_a_finding() {
    let (base, log) = serve(false, |r| {
        if r.contains("X-Role: admin") {
            (200, "secret panel".into())
        } else {
            (403, "no".into())
        }
    })
    .await;
    let run = run_with(|s| s.writes = WritePolicy::Deny);
    let raw = |role: &str| {
        format!("GET /a HTTP/1.1\r\nhOST: 127.0.0.1\r\nX-Role: user\r\nX-Role: {role}\r\n\r\n")
    };
    let send =
        |raw: String| json!({ "requests": [{ "url": format!("{base}/a"), "raw_wire": raw }] });
    let (out, ok) = call(&run, "raw_http", send(raw("admin"))).await;
    assert!(ok && out.contains("secret panel"), "{out}");
    assert_eq!(log.lock().unwrap()[0], raw("admin"));
    call(&run, "raw_http", send(raw("guest"))).await;

    let (out, ok) = call(
        &run,
        "record_finding",
        json!({
            "title": "Duplicate role header is trusted", "severity": "high", "vuln_type": "misconfiguration",
            "host": "127.0.0.1", "url": format!("{base}/a"), "description": "d", "reproduction": "r",
            "request_ids": ["r1"], "quotes": ["secret panel"], "control_request_id": "r2"
        }),
    )
    .await;
    assert!(ok && out.contains("CONFIRMED"), "{out}");
    assert_eq!(
        log.lock().unwrap().len(),
        4,
        "proof and control were sent again"
    );

    // Several requests share a connection, and each keeps its own path.
    let two =
        json!({ "requests": [{ "url": format!("{base}/x") }, { "url": format!("{base}/y") }] });
    assert!(call(&run, "raw_http", two).await.1);
    assert!(log.lock().unwrap()[5].starts_with("GET /y HTTP/1.1\r\n"));

    // The scope and the write policy hold for raw bytes too.
    let sent = log.lock().unwrap().len();
    for bad in [
        json!({ "requests": [{ "url": format!("{base}/a"), "raw_wire": "GET / HTTP/1.1\r\nHost: other.example.org\r\n\r\n" }] }),
        json!({ "requests": [{ "url": format!("{base}/a"), "raw_wire": "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nPOST /b HTTP/1.1\r\n\r\n" }] }),
        json!({ "requests": [{ "url": format!("{base}/a"), "method": "POST" }] }),
        json!({ "requests": [{ "url": "http://other.example.org/" }] }),
        json!({ "requests": [{ "url": format!("{base}/a") }], "tls_server_name": "other.example.org" }),
        json!({ "requests": [] }),
    ] {
        let (out, ok) = call(&run, "raw_http", bad.clone()).await;
        assert!(!ok, "{bad} was sent: {out}");
    }
    assert_eq!(log.lock().unwrap().len(), sent);
}

#[tokio::test]
async fn desync_probe_tells_a_split_request_from_a_sound_server() {
    let probe = |base: &str| {
        json!({ "desync_probe": {
            "carrier": { "url": format!("{base}/") },
            "smuggled": { "url": format!("{base}/hidden") },
            "follower": { "url": format!("{base}/home") },
            "variants": ["cl_te", "te_obf_tab"]
        }, "timeout_ms": 500 })
    };
    let page = |r: &str| {
        if r.starts_with("GET /hidden") {
            (404, "nothing here".to_string())
        } else {
            (200, "a long and ordinary home page".to_string())
        }
    };
    let (base, log) = serve(true, page).await;
    let run = run_with(|_| {});
    let (out, ok) = call(&run, "raw_http", probe(&base)).await;
    assert!(
        ok && out.contains("- cl_te") && out.matches("DEVIATION").count() == 2,
        "{out}"
    );
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("GET /hidden"))
    );

    let (base, log) = serve(false, page).await;
    let (out, ok) = call(&run, "raw_http", probe(&base)).await;
    assert!(ok && !out.contains("DEVIATION"), "{out}");
    let denied = run_with(|s| s.writes = WritePolicy::Deny);
    let before = log.lock().unwrap().len();
    assert!(!call(&denied, "raw_http", probe(&base)).await.1);
    assert_eq!(log.lock().unwrap().len(), before);
}

#[tokio::test]
async fn waf_differential_names_the_forms_that_get_through() {
    // The filter looks for the text; the application decodes JSON.
    let (base, _) = serve(false, |r| {
        let body = r.split("\r\n\r\n").nth(1).unwrap_or("");
        if body.contains("<script>") {
            return (403, "blocked by the filter".into());
        }
        match serde_json::from_str::<Value>(body) {
            Ok(v) => (
                200,
                format!("results for {}", v["q"].as_str().unwrap_or("?")),
            ),
            Err(_) => (400, "bad json".into()),
        }
    })
    .await;
    let run = run_with(|_| {});
    let req = |q: &str| {
        json!({ "method": "POST", "url": format!("{base}/s"), "body": json!({ "q": q }).to_string(),
                "headers": [{ "name": "Content-Type", "value": "application/json" }] })
    };
    let ask = |a: &str, b: &str| json!({ "waf_differential": { "benign_baseline": req(a), "blocked_probe": req(b) } });
    let (out, ok) = call(&run, "raw_http", ask("lamp", "<script>")).await;
    assert!(ok, "{out}");
    assert!(
        out.contains("Candidates: json_escaped_values, json_escaped_all"),
        "{out}"
    );
    assert!(
        out.contains("json_escaped_keys: r") && out.contains(": blocked"),
        "{out}"
    );
    let (out, _) = call(&run, "raw_http", ask("lamp", "lamps")).await;
    assert!(out.contains("no filter to compare"), "{out}");
}

#[tokio::test]
async fn races_mix_requests_and_repeat_in_rounds() {
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    let (base, log) = serve(false, move |r| {
        let k = count.fetch_add(1, Ordering::SeqCst);
        if r.starts_with("POST /a") {
            (200, format!("order {k}"))
        } else {
            (404, "none".into())
        }
    })
    .await;
    let run = run_with(|_| {});
    let post = |p: &str| json!({ "method": "POST", "url": format!("{base}{p}"), "body": "x=1" });
    let (out, ok) = call(
        &run,
        "race_requests",
        json!({ "requests": [post("/a"), post("/a"), post("/b")], "rounds": 2, "between_rounds": post("/reset") }),
    )
    .await;
    assert!(ok, "{out}");
    assert!(
        out.contains("6 copies of POST") && out.contains("2 round(s)"),
        "{out}"
    );
    assert!(out.contains("4 bodies that differ"), "{out}");
    let rare = out.find("- 2 x 404").expect("the rare outcome is shown");
    assert!(rare < out.find("- 4 x 200").unwrap(), "and first");
    let log = log.lock().unwrap().clone();
    assert_eq!(log.len(), 7);
    assert!(log[3].starts_with("POST /reset"));

    for bad in [
        json!({ "requests": [post("/a")] }),
        json!({ "url": format!("{base}/a"), "copies": 33 }),
        json!({ "url": format!("{base}/a"), "copies": 32, "rounds": 9 }),
        json!({ "url": format!("{base}/a"), "copies": 2, "mode": "h3" }),
        json!({ "requests": [post("/a"), { "url": "http://other.example.org/" }] }),
    ] {
        assert!(!call(&run, "race_requests", bad.clone()).await.1, "{bad}");
    }
    let (url, log) = coupon_server().await;
    let denied = run_with(|s| s.writes = WritePolicy::Deny);
    let race =
        json!({ "requests": [{ "url": url }, { "url": format!("{url}/r"), "method": "POST" }] });
    let (out, ok) = call(&denied, "race_requests", race).await;
    assert!(
        !ok && out.contains("state-changing requests are disabled"),
        "{out}"
    );
    assert_eq!(log.lock().unwrap().accepted, 0);
}

/// A target that fetches whatever URL it is given, or only pretends to.
async fn fetcher(fetches: usize) -> String {
    let left = Arc::new(AtomicUsize::new(fetches));
    let (base, _) = serve(false, move |r| {
        let path = r.split(' ').nth(1).unwrap_or("").to_string();
        if let Some(u) = path.strip_prefix("/hook?u=")
            && left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok()
        {
            let u = url::Url::parse(u).unwrap();
            tokio::spawn(async move {
                let addr = format!("{}:{}", u.host_str().unwrap(), u.port().unwrap());
                let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                let r = format!("GET {}?leak=hunter2 HTTP/1.1\r\nHost: x\r\nUser-Agent: hook/1\r\nConnection: close\r\n\r\n", u.path());
                s.write_all(r.as_bytes()).await.unwrap();
                let _ = s.read_to_end(&mut Vec::new()).await;
            });
        }
        (200, "queued".into())
    })
    .await;
    base
}

#[tokio::test]
async fn a_blind_bug_is_proved_by_a_fresh_callback() {
    // The base URL must name the port, so take a free one first.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);
    let (oob, _) = crate::oob::Oob::start(addr, &format!("http://{addr}"))
        .await
        .unwrap();
    let run = run_with(|s| {
        s.oob = Some(oob.clone());
        s.writes = WritePolicy::Deny;
    });
    let base = fetcher(usize::MAX).await;

    let (out, ok) = call(&run, "oob_probe", json!({ "label": "webhook" })).await;
    assert!(ok, "{out}");
    let url = out
        .lines()
        .next()
        .unwrap()
        .strip_prefix("callback URL: ")
        .unwrap()
        .to_string();
    let token = url.rsplit('/').next().unwrap().to_string();
    let (out, _) = call(&run, "oob_check", json!({ "token": token, "wait_secs": 0 })).await;
    assert!(out.contains("no callback yet"));

    let get = json!({ "method": "GET", "url": format!("{base}/hook?u={url}") });
    assert!(call(&run, "http_request", get).await.1);
    let (out, _) = call(
        &run,
        "oob_check",
        json!({ "token": token, "wait_secs": 10 }),
    )
    .await;
    assert!(
        out.contains("CALLBACK RECEIVED") && out.contains("r1") && out.contains("hook/1"),
        "{out}"
    );
    assert!(!out.contains("hunter2"), "what the target sent is not kept");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let facts = serde_json::to_string(&*run.graph.lock().unwrap()).unwrap();
    assert!(
        facts.contains("Out-of-band callback received for probe webhook"),
        "{facts}"
    );

    let finding = |token: &str, base: &str, id: &str| {
        json!({
            "title": format!("SSRF at {base}"), "severity": "high", "vuln_type": "ssrf",
            "host": "127.0.0.1", "url": format!("{base}/hook"), "description": "d",
            "reproduction": "r", "request_ids": [id], "callback_token": token
        })
    };
    let (out, ok) = call(&run, "record_finding", finding(&token, &base, "r1")).await;
    assert!(
        ok && out.contains("CONFIRMED") && out.contains("fresh callback URL"),
        "{out}"
    );
    let again = run.ledger.all().last().unwrap().url.clone();
    assert!(
        again.contains("/hook?u=") && !again.contains(&token),
        "{again}"
    );

    // Fetching the callback URL oneself proves nothing.
    assert!(
        call(&run, "http_request", json!({ "method": "GET", "url": url }))
            .await
            .1
    );
    let own = run.ledger.all().last().unwrap().id.clone();
    let (out, _) = call(
        &run,
        "record_finding",
        finding(&token, "http://127.0.0.1", &own),
    )
    .await;
    assert!(out.contains("UNVERIFIED"), "{out}");

    // Another run cannot see the token, and a resumed one can.
    let other = run_with(|s| s.oob = Some(oob.clone()));
    assert!(!call(&other, "oob_check", json!({ "token": token })).await.1);
    let saved = oob.saved(&run);
    assert_eq!(saved.len(), 1, "the check's own token is not kept");
    oob.restore(&other, saved);
    assert!(
        call(&other, "oob_check", json!({ "token": token }))
            .await
            .0
            .contains("RECEIVED")
    );

    // Without the listener there are no such tools.
    let none = run_with(|_| {});
    assert!(!call(&none, "oob_probe", json!({ "label": "x" })).await.1);
}

#[tokio::test]
async fn half_configured_callbacks_are_refused() {
    let s = |v: &str| Some(v.to_string());
    let from = crate::oob::Oob::from_settings;
    assert!(from(None, s(" ")).await.unwrap().is_none());
    assert!(from(s("127.0.0.1:0"), None).await.is_err());
    assert!(from(s("127.0.0.1:0"), s("ftp://x")).await.is_err());
    assert!(
        from(s("127.0.0.1:0"), s("https://cb.example.net"))
            .await
            .unwrap()
            .is_some()
    );
}

/// A stand-in relay: healthy, and every job gets `answer`.
async fn relay(answer: Value) -> (String, Log) {
    serve(false, move |r| {
        if r.starts_with("GET") {
            let caps = json!({ "ok": true, "features": ["scope_rules"] });
            (200, caps.to_string())
        } else {
            (200, answer.to_string())
        }
    })
    .await
}

#[tokio::test]
async fn the_browser_runs_in_the_sandbox_as_an_account() {
    let page = json!({
        "steps": [["goto", true, "status 200"]], "url": "http://127.0.0.1/app", "title": "App",
        "text": "hello sess-0123456789", "text_length": 21,
        "elements": [["button", "", "#go", "Go", ""]], "dialogs": ["alert: 1"], "console": [], "error": null
    });
    let (url, log) = relay(json!({
        "ok": true, "exit_code": 0, "stdout": page.to_string(), "stderr": "",
        "exchanges": [{
            "request": { "method": "GET", "url": "http://127.0.0.1/app",
                         "headers": { "Cookie": "sid=sess-0123456789", "Accept": "*/*" }, "body": "", "length": 0 },
            "response": { "status": 200, "url": "http://127.0.0.1/app", "headers": {}, "elapsed_s": 0.1,
                          "body": "hi", "length": 2, "truncated": false }
        }],
        "exchanges_dropped": 0, "requests_sent": 1
    }))
    .await;
    let run = run_with(|s| {
        s.writes = WritePolicy::Deny;
        s.sandbox = Some(crate::sandbox::SandboxClient::new(url, RELAY_TOKEN).unwrap());
        s.identities = serde_json::from_value(json!([
            { "name": "alice", "cookies": { "sid": "sess-0123456789" } }
        ]))
        .unwrap();
    });
    let goto =
        |u: &str| json!({ "steps": [{ "action": "goto", "url": u }], "as_identity": "alice" });
    assert!(
        !call(&run, "browser", goto("http://other.example.org/"))
            .await
            .1
    );
    let (out, ok) = call(&run, "browser", goto("http://127.0.0.1/app")).await;
    assert!(
        ok && out.contains("alert: 1") && out.contains("- #go | button | Go"),
        "{out}"
    );
    assert!(!out.contains("sess-0123456789"), "{out}");

    let all = run.ledger.all();
    assert_eq!(all.len(), 2);
    assert!(
        !serde_json::to_string(&all)
            .unwrap()
            .contains("sess-0123456789")
    );
    assert_eq!(all[0].identity.as_deref(), Some("alice"));
    assert!(
        all[0].replay.is_some(),
        "the request can be sent again as alice"
    );
    assert_eq!(all[1].method, "BROWSER");

    let log = log.lock().unwrap();
    let jobs: Vec<Value> = log
        .iter()
        .filter(|r| r.starts_with("POST"))
        .map(|r| serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap())
        .collect();
    assert_eq!(jobs.len(), 1, "a page out of scope starts no job");
    assert_eq!(jobs[0]["browser"], true);
    assert!(jobs[0].get("command").is_none());
    assert!(
        jobs[0]["script"]
            .as_str()
            .unwrap()
            .contains("prowl_browser")
    );
    assert!(jobs[0]["workspace"].as_str().unwrap().starts_with("db-"));
}

#[tokio::test]
async fn scanners_get_the_larger_limits() {
    let (url, log) = relay(
        json!({ "ok": true, "exit_code": 0, "stdout": "", "stderr": "",
        "exchanges": [], "exchanges_dropped": 0, "requests_sent": 0 }),
    )
    .await;
    let run = run_with(|s| {
        s.sandbox = Some(crate::sandbox::SandboxClient::new(url, RELAY_TOKEN).unwrap());
    });
    let (out, ok) = call(
        &run,
        "run_command",
        json!({ "command": "nuclei -u http://127.0.0.1" }),
    )
    .await;
    assert!(!ok && out.contains("-proxy"), "{out}");
    for c in [
        "nuclei -u http://127.0.0.1 -proxy \"$HTTPS_PROXY\"",
        "curl http://127.0.0.1",
    ] {
        let (out, ok) = call(
            &run,
            "run_command",
            json!({ "command": c, "timeout_sec": 500.0 }),
        )
        .await;
        assert!(ok, "{out}");
    }
    let log = log.lock().unwrap();
    let jobs: Vec<Value> = log
        .iter()
        .filter(|r| r.starts_with("POST"))
        .map(|r| serde_json::from_str(r.split_once("\r\n\r\n").unwrap().1).unwrap())
        .collect();
    assert_eq!(jobs[0]["scanner"], true);
    assert_eq!(jobs[0]["timeout_sec"], 500.0);
    assert!(jobs[1].get("scanner").is_none());
    assert_eq!(jobs[1]["timeout_sec"], 120.0);
}

#[tokio::test]
async fn traffic_is_analysed_without_sending_anything() {
    let (base, log) = serve(false, |r| {
        let q = r
            .split(' ')
            .nth(1)
            .unwrap_or("")
            .rsplit('=')
            .next()
            .unwrap_or("")
            .to_string();
        (200, format!("<p>{q}</p>"))
    })
    .await;
    let run = run_with(|_| {});
    for q in ["banana7", "banana8"] {
        let get = json!({ "method": "GET", "url": format!("{base}/s?q={q}") });
        assert!(call(&run, "http_request", get).await.1);
    }
    let sent = log.lock().unwrap().len();
    for (input, want) in [
        (
            json!({ "kind": "signals" }),
            "reflected_parameter GET /s: parameter q",
        ),
        (
            json!({ "kind": "surface", "host": "127.0.0.1" }),
            "GET /s x2",
        ),
        (json!({ "kind": "object_flow" }), "no object ids"),
        (json!({ "kind": "ai_surface" }), "no AI endpoints"),
        (
            json!({ "kind": "blind_diff", "baseline_ids": ["r1"], "probe_ids": ["r2"], "canary": "banana8" }),
            "CANARY reflected",
        ),
    ] {
        let (out, ok) = call(&run, "analyze_traffic", input).await;
        assert!(ok && out.contains(want), "{want}: {out}");
    }
    assert!(
        !call(&run, "analyze_traffic", json!({ "kind": "x" }))
            .await
            .1
    );
    assert_eq!(log.lock().unwrap().len(), sent);
}

/// Runs the browser through a real probe-egress and probe-runner. Set
/// DAVID_TEST_RELAY_URL and DAVID_TEST_RELAY_TOKEN to run it; the relay must
/// allow private targets.
#[tokio::test]
async fn the_browser_works_through_the_real_relay() {
    let var = |n: &str| std::env::var(n).ok();
    let (Some(relay), Some(token)) = (var("DAVID_TEST_RELAY_URL"), var("DAVID_TEST_RELAY_TOKEN"))
    else {
        return;
    };
    let (base, log) = serve(false, |r| {
        let me = r.contains("sid=sess-0123456789");
        let page = "<p id=n></p><button onclick=\"localStorage.n=(+localStorage.n||0)+1;n.innerText='count '+localStorage.n;fetch('/save',{method:'POST',body:'a=1'})\">Go</button>";
        (200, format!("{page}<i>alice {me}</i>"))
    })
    .await;
    let run = run_with(|s| {
        s.writes = WritePolicy::Deny;
        s.sandbox = Some(crate::sandbox::SandboxClient::new(relay, &token).unwrap());
        s.identities = serde_json::from_value(json!([
            { "name": "alice", "cookies": { "sid": "sess-0123456789" } }
        ]))
        .unwrap();
    });
    let click = json!({ "action": "click", "selector": "text=Go" });
    let first =
        json!({ "as_identity": "alice", "steps": [{ "action": "goto", "url": base }, click] });
    let (out, ok) = call(&run, "browser", first).await;
    assert!(
        ok && out.contains("count 1") && out.contains("alice true"),
        "{out}"
    );
    let next = json!({ "as_identity": "alice", "steps": [click] });
    let (out, ok) = call(&run, "browser", next).await;
    assert!(
        ok && out.contains("count 2") && out.contains("alice true"),
        "{out}"
    );
    let log = log.lock().unwrap();
    assert!(
        log.len() >= 2 && log.iter().all(|r| r.starts_with("GET")),
        "no write got out: {log:?}"
    );
    let all = run.ledger.all();
    assert!(
        all.iter()
            .any(|e| e.method == "GET" && e.identity.as_deref() == Some("alice"))
    );
    assert!(
        !serde_json::to_string(&all)
            .unwrap()
            .contains("sess-0123456789")
    );
}
