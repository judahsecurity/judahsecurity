//! Runs the program against a real Chromium, through a stand-in for the
//! sandbox's proxy that demands the job's credentials. Needs DAVID_CHROMIUM;
//! without it these tests say so and pass, except in CI, where it is required.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use david_browser::{Frame, Job, Report, Session, Step};
use serde_json::json;

/// (method, URL, body, head) of every request that carried the credentials.
type Seen = Arc<Mutex<Vec<(String, String, String, String)>>>;

fn page(url: &str, body: &str) -> (&'static str, String) {
    let path = url
        .splitn(4, '/')
        .nth(3)
        .map_or(url.to_string(), |p| format!("/{p}"));
    let html = match path.split('?').next().unwrap_or_default() {
        "/" => {
            "<title>Home</title><h1>Welcome</h1><a id=tab href=/popup target=_blank>pop</a>
             <a href=/dom>dom</a><form id=f method=post action=/login>
             <input name=user><input name=pw type=password><input name=n type=number>
             <input name=keep type=checkbox value=y><select name=role><option>user<option>admin</select>
             <input type=hidden name=csrf value=t0k3n><button>Sign in</button></form>
             <button id=hid style=display:none>h</button>"
        }
        "/login" => return ("200 OK", format!("<title>In</title><p id=got>{body}</p>")),
        "/popup" => "<title>Popup</title><script>alert('from popup')</script>",
        "/dom" => {
            "<title>Dom</title><div id=x></div>
             <script>x.innerHTML = decodeURIComponent(location.hash.slice(1))</script>"
        }
        "/late" => {
            "<title>Late</title><script>setTimeout(() => {
               document.body.innerHTML = '<p id=late>arrived</p>' }, 700)</script>"
        }
        "/noisy" => {
            "<title>Noisy</title><script>console.error('bad thing'); nope()</script>
             <script>while (!confirm('again?') && (window.n = (window.n || 0) + 1) < 3);</script>"
        }
        "/csp" => {
            "<title>Csp</title><meta http-equiv=Content-Security-Policy content=\"script-src 'none'\">
             <img src=x onerror=alert(1)>"
        }
        "/sign-in" => {
            "<title>In</title><input id=who name=q><input id=pw type=password
              style='position:fixed;top:50%;left:0;width:100%;height:50%'><script>
             pw.onkeydown = e => { if (e.key === 'Enter') { localStorage.auth = 'token-' + pw.value;
               document.cookie = 'plain=by-script'; document.body.textContent = 'hello'; } }</script>"
        }
        "/spa" => {
            "<title>Spa</title><p id=who>signed out</p><script>
             if (localStorage.token) {
               const h = { 'x-csrf-token': (document.cookie.match(/csrf=([^;]*)/) || [])[1] };
               if (localStorage.own) h.authorization = 'Bearer ' + localStorage.token;
               fetch('http://api.test/me', { headers: h, credentials: 'include' })
                 .then(r => r.text()).then(t => { who.textContent = 'signed in';
                   localStorage.token = 'token-2'; });
             }</script>"
        }
        "/renew" | "/renew-domain" | "/logout" => "<title>Ok</title>",
        "/me" => "alice",
        "/auth" => return ("401 Unauthorized", "<title>Denied</title>".into()),
        "/frame" => "<title>Frame</title><iframe src=http://other.test/popup></iframe>
             <iframe src=/popup></iframe>",
        _ => return ("404 Not Found", "nothing".into()),
    };
    ("200 OK", format!("<!doctype html>{html}"))
}

fn serve(mut sock: TcpStream, seen: &Seen) -> Option<()> {
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    let (head, body) = loop {
        let n = sock.read(&mut buf).ok().filter(|n| *n > 0)?;
        data.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&data).to_string();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let len = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")?
                        .parse()
                        .ok()
                })
                .unwrap_or(0usize);
            if body.len() >= len {
                break (head.to_string(), body.to_string());
            }
        }
    };
    let mut first = head.lines().next()?.split(' ');
    let (method, url) = (first.next()?, first.next()?);
    // job:secret+1
    let known = head
        .to_ascii_lowercase()
        .contains(&"proxy-authorization: basic am9iOnNlY3JldCsx".to_ascii_lowercase());
    let (status, extra, out) = if known {
        seen.lock()
            .unwrap()
            .push((method.into(), url.into(), body.clone(), head.clone()));
        let (status, out) = page(url, &body);
        let extra = if status.starts_with("401") {
            "WWW-Authenticate: Basic realm=\"x\"\r\n"
        } else if url.ends_with("/renew") {
            "Set-Cookie: sid=renewed-1; Path=/; HttpOnly\r\nSet-Cookie: _ga=x\r\n"
        } else if url.ends_with("/renew-domain") {
            "Set-Cookie: sid=renewed-2; Domain=lab.test; Path=/; HttpOnly\r\n"
        } else if url.ends_with("/logout") {
            "Set-Cookie: sid=; Path=/; Max-Age=0\r\n"
        } else if url.starts_with("http://api.test/") {
            "Access-Control-Allow-Origin: http://lab.test\r\n\
             Access-Control-Allow-Headers: x-csrf-token, authorization\r\n\
             Access-Control-Allow-Credentials: true\r\n"
        } else {
            ""
        };
        (status, extra, out)
    } else {
        (
            "407 Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"probe\"\r\n",
            String::new(),
        )
    };
    write!(
        sock,
        "HTTP/1.1 {status}\r\n{extra}Content-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{out}",
        out.len()
    )
    .ok()
}

/// Runs the steps, or returns `None` when there is no Chromium to test with.
fn run(steps: serde_json::Value, timeout_sec: f64) -> Option<(Report, Seen, bool)> {
    run_as(steps, timeout_sec, None)
}

fn run_as(
    steps: serde_json::Value,
    timeout_sec: f64,
    session: Option<Session>,
) -> Option<(Report, Seen, bool)> {
    run_with(steps, timeout_sec, session, None)
}

/// Starts a browser and does one step.
fn start_with(chromium: &str) -> Report {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("dbs-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let job = dir.join("job.json");
    let steps = json!([{ "action": "eval", "expression": "6 * 7" }]);
    std::fs::write(
        &job,
        json!({ "steps": steps, "timeout_sec": 60 }).to_string(),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_david-browser"))
        .arg(&job)
        .env("TMPDIR", &dir)
        .env("HOME", &dir)
        .env("REAL_CHROMIUM", std::env::var("DAVID_CHROMIUM").unwrap())
        .env("DAVID_CHROMIUM", chromium)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    serde_json::from_slice(&out.stdout).unwrap()
}

/// Starting may take longer than any one step.
#[test]
fn a_browser_that_starts_late_still_runs() {
    if std::env::var("DAVID_CHROMIUM").is_ok_and(|c| !c.is_empty()) {
        let r = start_with(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/slow-chromium.sh"
        ));
        assert_eq!(r.error, None);
        assert_eq!(r.steps[0].result, "42");
    }
}

/// What a person does in a live run, given the program's two ends.
type Person = fn(&mut dyn FnMut(serde_json::Value) -> Option<Frame>);

fn run_with(
    steps: serde_json::Value,
    timeout_sec: f64,
    session: Option<Session>,
    person: Option<Person>,
) -> Option<(Report, Seen, bool)> {
    let chromium = std::env::var("DAVID_CHROMIUM").unwrap_or_default();
    if chromium.is_empty() {
        assert!(std::env::var("CI").is_err(), "CI must set DAVID_CHROMIUM");
        eprintln!("skipped: set DAVID_CHROMIUM to a Chromium binary");
        return None;
    }
    // Once by itself, so that the tests' browsers do not all start from a cold disk.
    static WARM: std::sync::Once = std::sync::Once::new();
    WARM.call_once(|| {
        let r = start_with(&chromium);
        assert_eq!(r.error, None);
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        for sock in listener.incoming().flatten() {
            let seen = seen2.clone();
            std::thread::spawn(move || serve(sock, &seen));
        }
    });
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("dbt-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let job = dir.join("job.json");
    let steps: Vec<Step> = serde_json::from_value(steps).unwrap();
    std::fs::write(
        &job,
        serde_json::to_string(&Job {
            steps,
            session,
            timeout_sec,
            live: person.is_some(),
        })
        .unwrap(),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_david-browser"))
        .arg(&job)
        .env(
            "HTTPS_PROXY",
            format!("http://job:secret%2B1@127.0.0.1:{port}"),
        )
        .env("TMPDIR", &dir)
        .env("HOME", &dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(person) = person {
        let mut to = child.stdin.take().unwrap();
        let mut from = BufReader::new(child.stdout.as_mut().unwrap());
        person(&mut |ask| {
            writeln!(to, "{ask}").unwrap();
            if ask["end"] == true {
                return None;
            }
            let mut line = String::new();
            from.read_line(&mut line).unwrap();
            assert!(line.starts_with("{\"frame\""), "{line}");
            Some(serde_json::from_str(&line).unwrap())
        });
        assert!(from.buffer().is_empty());
    }
    let out = child.wait_with_output().unwrap();
    std::fs::remove_file(&job).unwrap();
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .filter(|n| {
            let n = n.to_string_lossy();
            n.starts_with("db-") || n.contains("hromium")
        })
        .collect();
    assert!(left.is_empty(), "the profile was left behind: {left:?}");
    // Every Chromium process had this run's directory on its command line.
    let alive = std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| std::fs::read(e.path().join("cmdline")).ok())
        .filter(|c| String::from_utf8_lossy(c).contains(&*dir.to_string_lossy()))
        .count();
    assert_eq!(alive, 0, "Chromium processes were left running");
    let _ = std::fs::remove_dir_all(&dir);
    let text = String::from_utf8(out.stdout).unwrap();
    let report = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{e}: {text} {}", String::from_utf8_lossy(&out.stderr)));
    Some((report, seen, out.status.success()))
}

#[test]
fn dom_xss_fires_and_names_its_page() {
    let Some((r, _, ok)) = run(
        json!([
            { "action": "open", "url": "http://lab.test/dom" },
            { "action": "open", "url": "http://lab.test/dom#<b>safe</b>" },
            { "action": "open", "url": "http://lab.test/dom?1#<img src=x onerror=alert(document.domain)>" },
            { "action": "read", "selector": "#x", "html": true }
        ]),
        30.0,
    ) else {
        return;
    };
    assert!(ok, "{}", r.steps_text());
    assert_eq!(r.dialogs.len(), 1, "{}", r.steps_text());
    let d = &r.dialogs[0];
    assert_eq!(
        (d.kind.as_str(), d.message.as_str(), d.step),
        ("alert", "lab.test", 3)
    );
    assert!(d.url.starts_with("http://lab.test/dom"));
    assert!(r.steps[3].result.contains("onerror"));
    assert_eq!(r.title, "Dom");
}

#[test]
fn a_form_is_found_filled_and_sent() {
    let Some((r, seen, ok)) = run(
        json!([
            { "action": "open", "url": "http://lab.test/" },
            { "action": "elements" },
            { "action": "fill", "selector": "input[name=user]", "text": "old" },
            { "action": "fill", "selector": "input[name=user]", "text": "ann'\"<é>" },
            { "action": "fill", "selector": "input[name=pw]", "text": "pw" },
            { "action": "fill", "selector": "input[name=n]", "text": "7" },
            { "action": "fill", "selector": "input[name=keep]", "text": "true" },
            { "action": "fill", "selector": "select", "text": "admin" },
            { "action": "click", "selector": "#f button" },
            { "action": "read", "selector": "#got" }
        ]),
        40.0,
    ) else {
        return;
    };
    assert!(ok, "{}", r.steps_text());
    let list = &r.steps[1].result;
    for want in [
        "post http://lab.test/login",
        "#tab",
        "type=password",
        "value=\"t0k3n\"",
    ] {
        assert!(list.contains(want), "{want} not in {list}");
    }
    let seen = seen.lock().unwrap();
    let post = seen
        .iter()
        .find(|s| s.0 == "POST")
        .expect("the form was sent");
    assert_eq!(
        post.2,
        "user=ann%27%22%3C%C3%A9%3E&pw=pw&n=7&keep=y&role=admin&csrf=t0k3n"
    );
    assert_eq!(r.url, "http://lab.test/login");
    assert!(r.steps[9].result.contains("role=admin"));
}

#[test]
fn enter_submits_and_popups_are_followed() {
    let Some((r, seen, ok)) = run(
        json!([
            { "action": "open", "url": "http://lab.test/" },
            { "action": "click", "selector": "#tab" },
            { "action": "read" },
            { "action": "eval", "expression": "window.close()" },
            { "action": "click", "selector": "input[name=user]" },
            { "action": "press", "key": "z" },
            { "action": "press", "key": "Enter" },
            { "action": "read", "selector": "#got" }
        ]),
        40.0,
    ) else {
        return;
    };
    // After the new tab closes itself, steps act on the first one again.
    assert_eq!(r.dialogs[0].message, "from popup", "{}", r.steps_text());
    assert!(r.dialogs[0].url.ends_with("/popup"));
    assert!(r.steps[1].result.contains("new tab"));
    assert!(seen.lock().unwrap().iter().any(|s| s.1.ends_with("/popup")));
    assert!(ok, "{}", r.steps_text());
    assert!(
        r.steps[7].result.starts_with("user=z&"),
        "{}",
        r.steps_text()
    );
}

#[test]
fn waits_dialog_loops_errors_and_logins_do_not_hang() {
    let Some((r, seen, ok)) = run(
        json!([
            { "action": "open", "url": "http://lab.test/late" },
            { "action": "wait", "selector": "#late" },
            { "action": "read", "selector": "#late" },
            { "action": "open", "url": "http://lab.test/noisy" },
            { "action": "open", "url": "http://lab.test/auth" },
            { "action": "open", "url": "http://lab.test/csp" },
            { "action": "open", "url": "http://lab.test/frame" },
            { "action": "eval", "expression": "(() => { throw new Error('mine') })()" },
            { "action": "read" }
        ]),
        40.0,
    ) else {
        return;
    };
    assert!(!ok);
    assert_eq!(r.steps[2].result, "arrived");
    assert_eq!(r.dialogs.iter().filter(|d| d.kind == "confirm").count(), 3);
    let console = r.console.join("\n");
    for want in [
        "bad thing",
        "nope is not defined",
        "Content Security Policy",
    ] {
        assert!(console.contains(want), "{want} not in {console}");
    }
    // Chromium drops alerts from another site's frame, but the frame loads.
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|s| s.1 == "http://other.test/popup")
    );
    let framed = r.dialogs.last().unwrap();
    assert_eq!(
        (framed.step, framed.message.as_str()),
        (7, "from popup"),
        "{}",
        r.steps_text()
    );
    assert!(!r.steps[7].ok && r.steps[7].result.contains("mine"));
    assert_eq!((r.steps.len(), r.not_run), (8, 1));
}

#[test]
fn failures_name_the_cause_and_time_limits_hold() {
    for (step, want) in [
        (
            json!({ "action": "click", "selector": "#nope" }),
            "no element matches",
        ),
        (
            json!({ "action": "click", "selector": "#hid" }),
            "not visible",
        ),
        (
            json!({ "action": "click", "selector": "a[" }),
            "not a valid selector",
        ),
        (
            json!({ "action": "eval", "expression": "while(true){}" }),
            "in time",
        ),
    ] {
        let start = std::time::Instant::now();
        let Some((r, _, ok)) = run(
            json!([{ "action": "open", "url": "http://lab.test/" }, step]),
            8.0,
        ) else {
            return;
        };
        assert!(
            !ok && r.steps[1].result.contains(want),
            "{want}: {}",
            r.steps_text()
        );
        assert!(
            start.elapsed().as_secs_f64() < 9.0,
            "{want}: {:?}",
            start.elapsed()
        );
    }
}

fn session(local_storage: &[(&str, &str)]) -> Session {
    let pairs = |p: &[(&str, &str)]| {
        p.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    Session {
        headers: vec![("Authorization".into(), "Bearer account".into())],
        cookies: pairs(&[
            ("sid", "first"),
            ("csrf", "c5rf"),
            ("__Host-x", "https-only"),
        ]),
        local_storage: pairs(local_storage),
        signing_in: false,
    }
}

/// The value of a header in the last request for a URL.
fn sent(seen: &Seen, url: &str, header: &str) -> Vec<String> {
    let seen = seen.lock().unwrap();
    let head = &seen
        .iter()
        .rfind(|s| s.1 == url && s.0 != "OPTIONS")
        .unwrap_or_else(|| panic!("{url} was not requested"))
        .3;
    head.lines()
        .filter_map(|l| l.split_once(": "))
        .filter(|(k, _)| k.eq_ignore_ascii_case(header))
        .map(|(_, v)| v.to_string())
        .collect()
}

#[test]
fn an_account_is_signed_in_from_the_first_request() {
    let steps = json!([
        { "action": "open", "url": "http://lab.test/spa" },
        { "action": "eval", "expression":
            "new Promise(r => { const t = setInterval(() => { if (!localStorage.token || localStorage.token === 'token-2') { clearInterval(t); r() } }, 20) })" },
        { "action": "read", "selector": "#who" },
        { "action": "eval", "expression": "document.cookie" },
        { "action": "open", "url": "http://lab.test/popup" }
    ]);
    let Some((r, seen, ok)) = run_as(steps.clone(), 30.0, Some(session(&[("token", "token-1")])))
    else {
        return;
    };
    assert!(ok, "{}", r.steps_text());
    assert_eq!(r.steps[2].result, "signed in");
    // Scripts see the anti-forgery cookie and not the session.
    assert_eq!(r.steps[3].result, "csrf=c5rf");
    let page = "http://lab.test/spa";
    assert_eq!(sent(&seen, page, "cookie"), ["csrf=c5rf; sid=first"]);
    assert_eq!(sent(&seen, page, "authorization"), ["Bearer account"]);
    let api = "http://api.test/me";
    assert_eq!(sent(&seen, api, "authorization"), ["Bearer account"]);
    assert_eq!(sent(&seen, api, "x-csrf-token"), ["c5rf"]);
    let changes = r.session.unwrap();
    assert!(changes.cookies.is_empty() && changes.removed.is_empty());
    assert_eq!(changes.local_storage["token"], "token-2");

    // An app that sends the token it keeps goes on doing so.
    let own = session(&[("token", "token-1"), ("own", "1")]);
    let (_, seen, _) = run_as(steps.clone(), 30.0, Some(own)).unwrap();
    assert_eq!(sent(&seen, api, "authorization"), ["Bearer token-1"]);

    // Without an account, nothing is added.
    let (r, seen, _) = run(steps, 30.0).unwrap();
    assert_eq!(r.steps[2].result, "signed out");
    assert!(
        sent(&seen, page, "cookie").is_empty() && sent(&seen, page, "authorization").is_empty()
    );
    assert!(r.session.is_none());
}

#[test]
fn renewed_and_ended_sessions_are_reported() {
    let go = |paths: &[&str]| {
        let steps: Vec<_> = paths
            .iter()
            .map(|p| json!({ "action": "open", "url": format!("http://lab.test{p}") }))
            .collect();
        run_as(json!(steps), 20.0, Some(session(&[])))
    };
    let Some((r, seen, _)) = go(&["/renew", "/dom"]) else {
        return;
    };
    let changes = r.session.unwrap();
    assert_eq!(changes.cookies, [("sid".into(), "renewed-1".into())].into());
    let page = "http://lab.test/dom";
    assert_eq!(
        sent(&seen, page, "cookie"),
        ["csrf=c5rf; sid=renewed-1; _ga=x"]
    );

    // Renewed for the whole domain: the old value is not sent beside it.
    let (r, seen, _) = go(&["/renew-domain", "/dom"]).unwrap();
    assert_eq!(sent(&seen, page, "cookie"), ["csrf=c5rf; sid=renewed-2"]);
    assert_eq!(r.session.unwrap().cookies["sid"], "renewed-2");

    let (r, seen, _) = go(&["/logout", "/dom"]).unwrap();
    assert_eq!(sent(&seen, page, "cookie"), ["csrf=c5rf"]);
    assert_eq!(r.session.unwrap().removed, ["sid"]);
}

/// A run that signs an account in reports all that the site stored, and types
/// the password into password fields only.
#[test]
fn signing_in_reports_the_new_session() {
    let fresh = Session {
        signing_in: true,
        ..Session::default()
    };
    let go = |selector: &str| {
        run_as(
            json!([
                { "action": "open", "url": "http://lab.test/sign-in" },
                { "action": "fill", "selector": format!(":is({selector})[type=password]"), "text": "x1" },
                { "action": "press", "key": "Enter" },
            ]),
            20.0,
            Some(fresh.clone()),
        )
    };
    let Some((r, _, _)) = go("#pw, #who") else {
        return;
    };
    assert_eq!(r.text, "hello");
    let session = r.session.unwrap();
    assert_eq!(
        session.local_storage,
        [("auth".into(), "token-x1".into())].into()
    );
    assert_eq!(session.cookies["plain"], "by-script");

    let (r, _, _) = go("#who").unwrap();
    assert!(!r.steps[1].ok && r.steps[1].result.contains("no element"));
}

/// A person signs in with mouse and keyboard, and sees pictures.
#[test]
fn a_person_drives_the_browser() {
    let person: Person = |ask| {
        let first = ask(json!({})).unwrap();
        assert!(first.frame.starts_with("/9j/"), "a JPEG");
        assert_eq!((&*first.title, first.tabs), ("In", 1));
        assert!(first.seconds_left > 5 && first.problem.is_none());
        // The password field fills the lower half of the page.
        let at = json!([
            { "do": "move", "x": 0.4, "y": 0.7 },
            { "do": "down", "x": 0.5, "y": 0.75 }, { "do": "up", "x": 0.5, "y": 0.75 },
            { "do": "text", "text": "x12" }, { "do": "key", "key": "Backspace" },
            { "do": "scroll", "x": 0.5, "y": 0.5, "dy": 100.0 },
        ]);
        let typed = ask(json!({ "inputs": at })).unwrap();
        assert_eq!(typed.problem, None);
        assert_ne!(typed.frame, first.frame);
        let odd = json!({ "inputs": [{ "do": "key", "key": "F13" }] });
        assert!(ask(odd).unwrap().problem.is_some());
        assert!(ask(json!({ "what": 1 })).unwrap().problem.is_some());
        let open = json!({ "inputs": [{ "do": "open", "url": "file:///etc/passwd" }] });
        assert!(ask(open).unwrap().problem.unwrap().contains("http"));
        ask(json!({ "inputs": [{ "do": "key", "key": "Enter" }] })).unwrap();
        ask(json!({ "end": true }));
    };
    let fresh = Session {
        signing_in: true,
        ..Session::default()
    };
    let steps = json!([{ "action": "open", "url": "http://lab.test/sign-in" }]);
    let Some((r, _, ok)) = run_with(steps.clone(), 30.0, Some(fresh.clone()), Some(person)) else {
        return;
    };
    assert!(ok && r.left.is_none());
    let session = r.session.unwrap();
    assert_eq!(
        session.local_storage,
        [("auth".into(), "token-x1".into())].into()
    );

    // Somebody who goes away ends it.
    let away: Person = |ask| {
        ask(json!({}));
    };
    let (r, _, _) = run_with(steps, 30.0, Some(fresh), Some(away)).unwrap();
    assert!(r.left.unwrap().contains("closed"));
}

/// However a tab opens, it has the account's session before its first script.
#[test]
fn popups_are_signed_in_too() {
    for (host, features) in [
        ("lab.test", ""),
        ("other.test", ""),
        ("lab.test", "noopener"),
        ("other.test", "noopener"),
    ] {
        let open = format!("void window.open('http://{host}/spa', '_blank', '{features}')");
        let steps = json!([
            { "action": "open", "url": "http://lab.test/dom" },
            { "action": "eval", "expression": open },
            { "action": "wait", "selector": "#who" },
            { "action": "eval", "expression":
                "location.host + ' ' + sessionStorage.getItem('david-session') + ' ' + !!localStorage.token" }
        ]);
        let Some((r, seen, ok)) = run_as(steps, 30.0, Some(session(&[("token", "token-1")])))
        else {
            return;
        };
        assert!(ok, "{host} {features}: {}", r.steps_text());
        assert_eq!(r.steps[3].result, format!("{host} 1 true"), "{features}");
        let page = format!("http://{host}/spa");
        assert_eq!(sent(&seen, &page, "cookie"), ["csrf=c5rf; sid=first"]);
        assert_eq!(sent(&seen, &page, "authorization"), ["Bearer account"]);
    }
}
