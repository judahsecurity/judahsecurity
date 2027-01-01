use serde_json::{Value, json};

use super::*;

const AT: &str = "https://a.example.com";

/// One recorded request with an HTML answer.
fn ex(id: usize, method: &str, path: &str, status: u16, body: &str) -> Value {
    json!({
        "id": format!("r{id}"), "intent": null, "method": method, "url": format!("{AT}{path}"),
        "host": "a.example.com", "request_raw": format!("{method} {path} HTTP/1.1"),
        "status": status, "response_head": "HTTP/1.1 200\ncontent-type: text/html",
        "response_body": body, "body_truncated": false, "error": null, "elapsed_ms": 1,
        "at": "2026-01-01T00:00:00Z"
    })
}

fn with(mut v: Value, more: Value) -> Value {
    for (k, m) in more.as_object().unwrap() {
        v[k] = m.clone();
    }
    v
}

fn post(id: usize, path: &str, kind: &str, body: &str, status: u16) -> Value {
    with(
        ex(id, "POST", path, status, "ok"),
        json!({ "replay": { "headers": [["Content-Type", kind]], "body": body } }),
    )
}

fn site(named: &[(&str, &str, &[&str])]) -> EndpointMap {
    let mut m = EndpointMap::default();
    let found = named
        .iter()
        .map(|(method, url, params)| crate::endpoints::Found {
            method: Some(method.to_string()),
            url: url.to_string(),
            params: params.iter().map(|p| p.to_string()).collect(),
        });
    m.add(&Url::parse(AT).unwrap(), found.collect(), |_| true);
    m
}

fn check(all: Vec<Value>, map: &EndpointMap, findings: &[Finding]) -> Checklist {
    let all = all.into_iter().map(|v| serde_json::from_value(v).unwrap());
    let ledger = TrafficLedger::from_exchanges(all.collect());
    let scope = Scope::new(["a.example.com"], Vec::<String>::new()).unwrap();
    collect(&ledger, map, findings, &scope)
}

fn input<'a>(c: &'a Checklist, name: &str) -> &'a Entry {
    let names: Vec<_> = c.inputs.iter().map(|e| &e.name).collect();
    let mut all = c.inputs.iter().filter(|e| e.name == name);
    let one = all.next().unwrap_or_else(|| panic!("{name} in {names:?}"));
    assert!(all.next().is_none(), "{name} twice");
    one
}

fn state(c: &Checklist, name: &str, class: &str) -> State {
    let e = input(c, name);
    let found = e.checks.get(class);
    found
        .unwrap_or_else(|| panic!("{class} in {:?}", e.checks.keys()))
        .state
}

fn finding(class: &str, ids: &[&str], verification: Value) -> Finding {
    serde_json::from_value(json!({
        "node": 1, "intent": null, "title": format!("a {class}"), "severity": "high",
        "vuln_type": class, "cwe_id": null, "host": "a.example.com", "url": null,
        "description": "", "reproduction": "", "remediation": null, "request_ids": ids,
        "quotes": [], "verification": verification, "at": "2026-01-01T00:00:00Z"
    }))
    .unwrap()
}

#[test]
fn inputs_are_found_in_every_place_with_their_classes() {
    let map = site(&[
        ("GET", "/search", &["q", "next"]),
        ("POST", "/api/orders", &["note", "id", "items"]),
        ("PUT", "/api/notes/{id}", &["text"]),
    ]);
    let order = r#"{"note":"hello there","items":[{"id":7}],"csrf_token":"abc"}"#;
    let all = vec![
        ex(
            1,
            "GET",
            "/search?q=shoes&utm_source=x",
            200,
            "results for shoes",
        ),
        post(2, "/api/orders", "application/json", order, 200),
    ];
    let c = check(all, &map, &[]);
    let names: Vec<String> = c
        .inputs
        .iter()
        .map(|e| format!("{} {} {}", e.url.trim_start_matches(AT), e.place, e.name))
        .collect();
    assert_eq!(
        names,
        [
            // Only named by the site, so nobody knows the form of the body.
            "/api/notes/{id} path notes/{id}",
            "/api/notes/{id} body text",
            "/api/orders JSON items[].id",
            "/api/orders JSON note",
            "/search query next",
            "/search query q",
        ]
    );
    let classes = |n: &str| input(&c, n).checks.keys().cloned().collect::<Vec<_>>();
    // It comes back in the page.
    assert_eq!(classes("q"), ["sqli", "ssti", "xss"]);
    assert_eq!(classes("next"), ["open-redirect", "sqli", "xss"]);
    assert_eq!(classes("items[].id"), ["idor", "nosqli", "sqli"]);
    assert_eq!(classes("note"), ["nosqli", "sqli", "xss"]);
    assert_eq!(classes("notes/{id}"), ["idor", "sqli", "xss"]);
    assert_eq!(input(&c, "q").normal.as_deref(), Some("shoes"));
    assert!(
        c.inputs
            .iter()
            .flat_map(|e| e.checks.values())
            .all(|c| c.state == State::Untested)
    );
    assert!(
        c.summary()
            .unwrap()
            .contains("6 inputs were not tested for anything")
    );
}

#[test]
fn how_an_input_behaves_counts_as_much_as_its_name() {
    let map = site(&[
        ("GET", "/go", &["z"]),
        ("GET", "/show", &["y"]),
        ("GET", "/get", &["x"]),
    ]);
    let moved = with(
        ex(1, "GET", "/go?z=/account", 302, ""),
        json!({ "response_head": "HTTP/1.1 302\nlocation: /account" }),
    );
    let all = vec![
        moved,
        ex(
            2,
            "GET",
            "/show?y=https%3A%2F%2Fb.example.com%2Fa",
            200,
            "x",
        ),
        ex(3, "GET", "/get?x=manual.pdf", 200, "x"),
    ];
    let c = check(all, &map, &[]);
    assert_eq!(state(&c, "z", "open-redirect"), State::Untested);
    assert_eq!(state(&c, "y", "ssrf"), State::Untested);
    assert_eq!(state(&c, "x", "lfi"), State::Untested);
}

#[test]
fn only_answered_values_of_a_class_count_as_a_test() {
    let map = site(&[("GET", "/s", &["q"])]);
    let sql = ["1'", "1' AND '1'='1", "1' AND SLEEP(3)-- -"];
    let run = |status: &dyn Fn(usize) -> u16, n: usize, normal: bool| {
        let mut all = Vec::new();
        if normal {
            all.push(ex(1, "GET", "/s?q=1", 200, "one"));
        }
        for (i, v) in sql.iter().take(n).enumerate() {
            let v: String = url::form_urlencoded::byte_serialize(v.as_bytes()).collect();
            all.push(ex(10 + i, "GET", &format!("/s?q={v}"), status(i), "none"));
        }
        check(all, &map, &[])
    };
    let c = run(&|_| 200, 3, true);
    assert_eq!(state(&c, "q", "sqli"), State::Tested);
    let done = &input(&c, "q").checks["sqli"];
    assert_eq!((done.sent, done.requests.len()), (3, 3));
    // Quotes say nothing about script or templates.
    assert_eq!(state(&c, "q", "xss"), State::Untested);

    assert_eq!(
        state(&run(&|_| 200, 2, true), "q", "sqli"),
        State::Inconclusive
    );
    // A filter, a rate limit and a gateway answer for the application.
    for s in [403, 406, 429, 502] {
        assert_eq!(
            state(&run(&|_| s, 3, true), "q", "sqli"),
            State::Blocked,
            "{s}"
        );
    }
    let mixed = run(&|i| if i == 0 { 200 } else { 403 }, 3, true);
    assert_eq!(state(&mixed, "q", "sqli"), State::Inconclusive);
    // Without one normal answer nobody knows whether the value was read.
    assert_eq!(
        state(&run(&|_| 500, 3, false), "q", "sqli"),
        State::Inconclusive
    );
    // The same value again is no second test.
    let same = (0..5)
        .map(|i| ex(i, "GET", "/s?q=1%27", 200, "x"))
        .collect();
    assert_eq!(
        state(&check(same, &map, &[]), "q", "sqli"),
        State::Inconclusive
    );
}

#[test]
fn a_sign_in_that_says_no_has_read_the_values() {
    let map = site(&[("POST", "/login", &["email", "password"])]);
    let all = ["a' OR 1=1--", "a'", "a''"].iter().enumerate();
    let all = all.map(|(i, v)| {
        let body = json!({ "email": v, "password": "guess" }).to_string();
        post(i, "/login", "application/json", &body, 401)
    });
    let c = check(all.collect(), &map, &[]);
    assert_eq!(state(&c, "email", "sqli"), State::Tested);
    // What was typed as a password is not shown.
    assert_eq!(input(&c, "password").normal, None);
}

#[test]
fn values_are_told_apart_by_class() {
    let of = |v: &str| {
        tests(Place::Query, v, "a.example.com")
            .into_iter()
            .collect::<Vec<_>>()
    };
    for (v, want) in [
        ("1' || '1'='1", &["sqli"][..]),
        ("1 AND 1=1", &["sqli"]),
        ("1; WAITFOR DELAY '0:0:5'--", &["sqli"]),
        ("%27", &["sqli"]),
        ("<img src=x onerror=alert(1)>", &["xss"]),
        ("{{7*7}}", &["ssti"]),
        ("${7*7}", &["ssti"]),
        ("../../etc/passwd", &["lfi"]),
        ("..%2f..%2fwin.ini", &["lfi"]),
        ("8.8.8.8;id", &["rce"]),
        ("x | sleep 5", &["rce"]),
        ("$(whoami)", &["rce"]),
        ("[$ne=1", &["nosqli"]),
        (r#"{"$gt":""}"#, &["nosqli"]),
        ("http://169.254.169.254/latest", &["open-redirect", "ssrf"]),
        ("//evil.example.net", &["open-redirect"]),
        // Harmless ones.
        ("https://a.example.com/next", &[]),
        ("salt & pepper", &[]),
        ("cats and dogs", &[]),
        ("a|b", &[]),
        ("2026-01-01", &[]),
        ("jane+test@example.com", &[]),
        ("", &[]),
    ] {
        assert_eq!(of(v), want, "{v}");
    }
    let file = |v| tests(Place::File, v, "").len();
    assert_eq!(
        (file("cat.png"), file("cat.php"), file("cat.php.png")),
        (0, 1, 1)
    );
}

#[test]
fn what_seems_to_have_worked_stays_open() {
    let map = site(&[("GET", "/s", &["q"])]);
    let script = "/s?q=%3Cb%20onclick%3Dx%3E";
    let mut all = vec![ex(1, "GET", script, 200, "you: <b onclick=x>")];
    for (i, v) in ["%3Ca%3E", "%3Ci%3E", "%3Cu%3E"].iter().enumerate() {
        all.push(ex(10 + i, "GET", &format!("/s?q={v}"), 200, "you: ?"));
    }
    let c = check(all.clone(), &map, &[]);
    assert_eq!(state(&c, "q", "xss"), State::Inconclusive);
    let note = input(&c, "q").checks["xss"].note.clone().unwrap();
    assert!(
        note.starts_with("the answer to r1 looks as if it worked"),
        "{note}"
    );
    assert_eq!(
        state(&check(all.split_off(1), &map, &[]), "q", "xss"),
        State::Tested
    );
}

/// One tag with a word of its own settles reflected XSS if the page shows
/// nothing of it.
#[test]
fn a_page_that_shows_nothing_has_no_reflected_xss() {
    let map = site(&[("GET", "/s", &["q"]), ("POST", "/s", &["q"])]);
    let at = "/s?q=%3Cdv1234567%20x%3E";
    let of = |status, body: &str| {
        let normal = ex(1, "GET", "/s?q=1", 200, "x");
        let c = check(vec![normal, ex(2, "GET", at, status, body)], &map, &[]);
        c.inputs
            .iter()
            .find(|e| e.method.as_deref() == Some("GET"))
            .unwrap()
            .checks["xss"]
            .state
    };
    assert_eq!(of(200, "nothing"), State::Tested);
    assert_eq!(of(200, "&lt;dv1234567 x&gt;"), State::Inconclusive);
    assert_eq!(of(500, "error"), State::Inconclusive);
    // Stored, it may be shown somewhere else.
    let form = "application/x-www-form-urlencoded";
    let c = check(
        vec![post(1, "/s", form, "q=%3Cdv1234567%20x%3E", 200)],
        &map,
        &[],
    );
    assert!(
        c.inputs
            .iter()
            .all(|e| e.checks["xss"].state != State::Tested)
    );
}

/// The request a sweep starts from is the recorded one with one value replaced.
#[test]
fn one_input_is_replaced_and_the_rest_stays() {
    let of = |v: Value, path: &str, place, name: &str| {
        let ex: Exchange = serde_json::from_value(v).unwrap();
        inputs::template(&ex, path, place, name).map(|(t, had)| (t.url, t.body, had))
    };
    let get = |path: &str| {
        let replay = json!({ "replay": { "headers": [], "body": null } });
        with(ex(1, "GET", path, 200, ""), replay)
    };
    let (url, _, had) = of(get("/a?x=1%2B2&y=%20b&y=c"), "/a", Place::Query, "y").unwrap();
    assert_eq!(
        (url, had.as_str()),
        (format!("{AT}/a?x=1%2B2&y={{{{value}}}}&y=c"), " b")
    );
    let path = "/u/{id}/o/{id}";
    let (url, _, had) = of(get("/u/5/o/9?z=1"), path, Place::Path, "o/{id}").unwrap();
    assert_eq!(
        (url, had.as_str()),
        (format!("{AT}/u/5/o/{{{{value}}}}?z=1"), "9")
    );
    let body = r#"{"a":{"n":5,"ok":true},"l":[{"s":"x"}]}"#;
    let order = || post(1, "/o", "application/json", body, 200);
    let (_, body, had) = of(order(), "/o", Place::Json, "a.n").unwrap();
    assert!(body.unwrap().contains(r#""n":{{value}}"#) && had == "5");
    let (_, body, had) = of(order(), "/o", Place::Json, "l[].s").unwrap();
    assert!(body.unwrap().contains(r#""s":"{{value}}""#) && had == "x");
    assert!(of(order(), "/o", Place::Json, "a.ok").is_none());
    assert!(of(ex(1, "GET", "/a?x=1", 200, ""), "/a", Place::Query, "x").is_none());
}

/// What David's own tests send is recognised as what it is.
#[test]
fn davids_own_tests_count() {
    use david_core::probe::{CONTEXTS, Runs, calculations, condition};
    for (context, _) in CONTEXTS {
        let v = condition("1", context, true, 5).unwrap();
        assert!(tests(Place::Query, &v, "").contains("sqli"), "{v}");
    }
    for (kind, class) in [(Runs::Template, "ssti"), (Runs::Command, "rce")] {
        let (values, _) = calculations(kind, "1", 5);
        let hit = |v: &&String| tests(Place::Query, v, "").contains(class);
        let missed: Vec<_> = values.iter().filter(|v| !hit(v)).collect();
        assert!(
            values.len() - missed.len() >= enough(class),
            "{class}: {missed:?}"
        );
    }
}

#[test]
fn markers_of_a_repeat_are_not_values() {
    let map = site(&[("POST", "/ping", &["ip", "to"])]);
    let body = r#"{"ip":"1;sleep {{seconds}}","to":"{{callback_url}}"}"#;
    let mut one = post(1, "/ping", "application/json", body, 200);
    one["timed"] = json!({ "url": "", "headers": [], "body": null, "seconds": 5 });
    one["callback"] = json!({ "token": "t", "url": "http://cb.example.net/t", "host": null });
    let c = check(vec![one], &map, &[]);
    let ip = input(&c, "ip");
    assert_eq!(ip.checks["rce"].tried, ["1;sleep 5"]);
    assert!(!ip.checks.contains_key("ssti"));
    // One request with a callback address is a whole test.
    assert_eq!(state(&c, "to", "ssrf"), State::Tested);
    assert_eq!(ip.checks["rce"].state, State::Inconclusive);
}

#[test]
fn a_payload_in_the_path_belongs_to_its_endpoint() {
    let mut all = vec![ex(1, "GET", "/items/5", 200, "five")];
    for (i, v) in ["5%27", "5%27%27", "5%20AND%201=1"].iter().enumerate() {
        all.push(ex(10 + i, "GET", &format!("/items/{v}"), 404, "no"));
    }
    let c = check(all, &EndpointMap::default(), &[]);
    assert_eq!(c.inputs.len(), 1);
    assert_eq!(state(&c, "items/{id}", "sqli"), State::Tested);
}

#[test]
fn names_david_made_up_do_not_count_until_something_shows_them() {
    let none = EndpointMap::default();
    let all = vec![
        ex(1, "GET", "/a?debug=1", 200, "same"),
        ex(2, "GET", "/a?debug=2", 200, "same"),
        // Repeating the address is not reading it.
        ex(3, "GET", "/b?trace=1", 200, "you asked for /b?trace=1"),
        ex(4, "GET", "/b?trace=2", 200, "you asked for /b?trace=2"),
        // Another answer each time, whatever is sent.
        ex(5, "GET", "/c?x9=1", 200, "at 10:01"),
        ex(6, "GET", "/c?x9=1", 200, "at 10:02"),
        ex(7, "GET", "/c?x9=2", 200, "at 10:03"),
        // Another answer for another value.
        ex(8, "GET", "/d?item=1", 200, "shoe"),
        ex(9, "GET", "/d?item=2", 200, "hat"),
        // A form names it.
        ex(10, "GET", "/e?colour=red", 200, "x"),
        ex(11, "GET", "/f", 200, "<input name=\"colour\">"),
    ];
    let c = check(all, &none, &[]);
    let names: Vec<_> = c.inputs.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["item", "colour"]);
    assert_eq!(c.guessed.len(), 3, "{:?}", c.guessed);
}

#[test]
fn access_needs_two_accounts() {
    let map = site(&[("GET", "/orders/{id}", &[])]);
    let by = |id, who: &str, order| {
        let one = ex(id, "GET", &format!("/orders/{order}"), 200, "x");
        with(one, json!({ "identity": who }))
    };
    let nobody = |id| ex(id, "GET", "/orders/1", 401, "no");
    let own = check(vec![by(1, "alice", 1), by(2, "bob", 2)], &map, &[]);
    assert_eq!(state(&own, "orders/{id}", "idor"), State::Untested);
    let half = check(vec![by(1, "alice", 1), nobody(2)], &map, &[]);
    assert_eq!(state(&half, "orders/{id}", "idor"), State::Inconclusive);
    let both = check(vec![by(1, "alice", 1), by(2, "bob", 1)], &map, &[]);
    assert_eq!(state(&both, "orders/{id}", "idor"), State::Tested);
    assert_eq!(
        input(&both, "orders/{id}").checks["idor"].requests,
        ["r1", "r2"]
    );
}

#[test]
fn findings_mark_the_input_they_are_about() {
    let map = site(&[("GET", "/s", &["q", "page"])]);
    let all = || {
        vec![
            ex(1, "GET", "/s?q=a&page=1", 200, "x"),
            ex(2, "GET", "/s?q=a%27&page=1", 500, "sql"),
        ]
    };
    let sure = finding("SQL injection", &["r2"], json!({ "status": "verified" }));
    let c = check(all(), &map, &[sure]);
    assert_eq!(state(&c, "q", "sqli"), State::Found);
    assert_eq!(state(&c, "page", "sqli"), State::Untested);
    let report = c.report().unwrap();
    assert!(report.contains("**q** (query): sqli (found)"), "{report}");
    assert!(report.contains("| sqli | 1 | 0 | 0 | 0 | 1 |"), "{report}");

    let unsure = finding(
        "SQL injection",
        &["r2"],
        json!({ "status": "unverified", "reason": "no" }),
    );
    let c = check(all(), &map, &[unsure]);
    assert_eq!(state(&c, "q", "sqli"), State::Inconclusive);
}

#[test]
fn an_object_in_the_path_is_the_one_a_finding_is_about() {
    let map = site(&[
        ("PUT", "/items/{id}", &["quantity"]),
        ("POST", "/take", &["item"]),
    ]);
    let put = with(
        post(1, "/items/7", "application/json", r#"{"quantity":5}"#, 200),
        json!({ "method": "PUT" }),
    );
    let all = vec![
        put,
        post(2, "/take", "application/json", r#"{"item":5}"#, 200),
    ];
    let idor = finding("idor", &["r1", "r2"], json!({ "status": "verified" }));
    let c = check(all, &map, &[idor]);
    assert_eq!(state(&c, "items/{id}", "idor"), State::Found);
    assert!(!input(&c, "quantity").checks.contains_key("idor"));
    assert_eq!(state(&c, "item", "idor"), State::Found);
}

#[test]
fn bodies_of_every_form_are_read() {
    let names = |kind: &str, body: &str| -> Vec<String> {
        let all = inputs::in_body(kind, body);
        all.iter()
            .map(|i| format!("{} {}={}", i.place, i.name, i.value))
            .collect()
    };
    assert_eq!(
        names(
            "application/x-www-form-urlencoded",
            "a=1&user[$ne]=x&b=c%20d"
        ),
        ["form a=1", "form user=[$ne]=x", "form b=c d"]
    );
    let parts = "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n--XyZ\r\n\
                 Content-Disposition: form-data; name=\"f\"; filename=\"a.php\"\r\n\
                 Content-Type: image/png\r\n\r\nPNG\r\n--XyZ--\r\n";
    assert_eq!(
        names("multipart/form-data; boundary=XyZ", parts),
        ["form title=hi", "file f=a.php"]
    );
    assert_eq!(
        names("", r#"{"a":{"b":[1,"x"]},"p":{"$gt":""}}"#),
        ["JSON a.b[]=1", "JSON a.b[]=x", r#"JSON p={"$gt":""}"#]
    );
    let query =
        r#"{"query":"query Q($n: ID!) { user(id: 5, name: \"a'\") { x } }","variables":{"n":"7"}}"#;
    assert_eq!(
        names("application/json", query),
        ["JSON id=5", "JSON name=a'", "JSON variables.n=7"]
    );
    assert_eq!(names("text/xml", "<a/>"), ["XML body=<a/>"]);
    assert!(names("image/png", "a=b").is_empty());
    assert!(names("application/json", "{broken").is_empty());
}

/// Twenty thousand requests take well under a second in a release build.
#[test]
#[ignore = "a measurement"]
fn speed() {
    let map = site(&[("GET", "/s", &["q"]), ("GET", "/items/{id}", &[])]);
    let page = "<p>some words of a page</p>".repeat(400);
    let all: Vec<Value> = (0..20_000)
        .map(|i| match i % 3 {
            0 => ex(i, "GET", &format!("/s?q={i}%27&p{}=1", i % 50), 200, &page),
            1 => ex(i, "GET", &format!("/items/{i}%27"), 404, "no"),
            _ => ex(i, "GET", &format!("/dir{}/page{i}?a=1", i % 90), 200, &page),
        })
        .collect();
    let all = all.into_iter().map(|v| serde_json::from_value(v).unwrap());
    let ledger = TrafficLedger::from_exchanges(all.collect());
    let scope = Scope::new(["a.example.com"], Vec::<String>::new()).unwrap();
    let t = std::time::Instant::now();
    let c = collect(&ledger, &map, &[], &scope);
    eprintln!("{} inputs in {:?}", c.inputs.len(), t.elapsed());
}
