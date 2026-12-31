use super::*;

/// One recorded exchange. `more` replaces fields.
fn ex(id: usize, method: &str, url: &str, status: u16, body: &str) -> serde_json::Value {
    let host = Url::parse(url).unwrap().host_str().unwrap().to_string();
    serde_json::json!({
        "id": format!("r{id}"), "intent": null, "method": method, "url": url, "host": host,
        "request_raw": format!("{method} {url}"), "status": status,
        "response_head": "HTTP/1.1 200\ncontent-type: text/html", "response_body": body,
        "body_truncated": false, "error": null, "elapsed_ms": 1, "at": "2026-01-01T00:00:00Z"
    })
}

fn ledger(all: Vec<serde_json::Value>) -> TrafficLedger {
    let all = all.into_iter().map(|v| serde_json::from_value(v).unwrap());
    TrafficLedger::from_exchanges(all.collect())
}

fn scope() -> Scope {
    Scope::new(["a.example.com", "10.0.0.5"], ["none.example.com"]).unwrap()
}

fn named(found: &[(Option<&str>, &str)]) -> EndpointMap {
    let mut m = EndpointMap::default();
    let found = found
        .iter()
        .map(|(method, url)| crate::endpoints::Found {
            method: method.map(str::to_string),
            url: url.to_string(),
            params: BTreeSet::new(),
        })
        .collect();
    m.add(&Url::parse("https://a.example.com/").unwrap(), found, |h| {
        scope().allows(h)
    });
    m
}

fn lines(d: &Discoveries) -> Vec<String> {
    let mut all: Vec<String> = d
        .hosts
        .iter()
        .flat_map(|h| &h.endpoints)
        .map(|e| {
            let params: Vec<&str> = e.params.iter().map(String::as_str).collect();
            format!(
                "{} {} ({}) {}",
                e.method.as_deref().unwrap_or("?"),
                e.url.trim_start_matches("https://a.example.com"),
                params.join(","),
                e.status.map_or("-".into(), |s| s.to_string())
            )
        })
        .collect();
    all.sort();
    all
}

#[test]
fn endpoints_come_from_the_site_and_not_from_guesses() {
    let at = |p: &str| format!("https://a.example.com{p}");
    let map = named(&[
        (Some("GET"), "/api/orders/{id}?page=1"),
        (Some("POST"), "/api/orders"),
        (Some("GET"), "/api/gone"),
        (Some("DELETE"), "/api/users/{id}"),
    ]);
    let mut all = vec![
        ex(1, "GET", &at("/"), 200, "home"),
        ex(
            2,
            "GET",
            &at("/api/orders/77?page=2&debug=1"),
            200,
            "order 77",
        ),
        ex(3, "GET", &at("/api/gone"), 404, "no"),
        ex(4, "GET", &at("/admin"), 403, "no"),
        ex(5, "GET", &at("/hidden"), 200, "hidden page"),
        ex(6, "GET", &at("/a%27%20OR%201"), 200, "x"),
        ex(7, "GET", &at("/logo.png"), 200, "png"),
        ex(8, "GET", &at("/broken"), 500, "x"),
        ex(9, "GET", &at("/reset/tok3n-abcdefghijklmnop"), 200, "reset"),
        ex(10, "OPTIONS", &at("/options"), 200, "o"),
    ];
    let d = collect(&ledger(all.clone()), &map, &scope());
    let want = [
        "DELETE /api/users/{id} () -",
        "GET / () 200",
        "GET /admin () 403",
        "GET /api/orders/{id} (page) 200",
        "GET /hidden () 200",
        "GET /reset/{id} () 200",
        "POST /api/orders () -",
    ];
    assert_eq!(lines(&d), want);

    // The same page for anything, and a rule that refuses anything.
    for n in 0..9 {
        all.push(ex(20 + n, "GET", &at(&format!("/guess{n}x")), 200, "app"));
        all.push(ex(40 + n, "GET", &at(&format!("/deny{n}x")), 403, "no"));
    }
    let d = collect(&ledger(all), &map, &scope());
    let less: Vec<&str> = want.into_iter().filter(|l| !l.contains("/admin")).collect();
    assert_eq!(lines(&d), less);
}

#[test]
fn an_accounts_answer_is_not_a_visitors() {
    let mut mine = ex(1, "GET", "https://a.example.com/me", 200, "alice");
    mine["identity"] = "alice".into();
    let d = collect(
        &ledger(vec![mine.clone()]),
        &EndpointMap::default(),
        &scope(),
    );
    assert_eq!(lines(&d), ["GET /me () -"]);
    let anyone = ex(2, "GET", "https://a.example.com/me", 401, "no");
    let d = collect(
        &ledger(vec![mine, anyone]),
        &EndpointMap::default(),
        &scope(),
    );
    assert_eq!(lines(&d), ["GET /me () 401"]);
}

#[test]
fn hosts_products_logins_and_names() {
    let form = r#"<form method="post" action="/in"><input name="user"><input type="password" name="p"></form>
        <a href="https://new.example.com/x">n</a> <a href="https://a.example.com/">a</a>
        "https:\/\/cdn.example.com\/y" <a href="//evil.net/">e</a> <a href="https://sent.example.com/">s</a>"#;
    let mut login = ex(
        1,
        "GET",
        "https://a.example.com:8443/login?next=sent.example.com",
        200,
        form,
    );
    login["response_head"] =
        "HTTP/1.1 200\nserver: nginx/1.18.0 (Ubuntu)\nx-powered-by: Acme Secret\n\
                              content-type: text/html\nset-cookie: laravel_session=abc"
            .into();
    let other = ex(2, "GET", "http://10.0.0.5/", 200, "x");
    let outside = ex(3, "GET", "https://b.example.com/", 200, "x");
    let mut silent = ex(4, "GET", "https://a.example.com/", 200, "x");
    silent["status"] = serde_json::Value::Null;
    let d = collect(
        &ledger(vec![login, other, outside, silent]),
        &EndpointMap::default(),
        &scope(),
    );
    let hosts: Vec<&str> = d.hosts.iter().map(|h| h.host.as_str()).collect();
    assert_eq!(hosts, ["10.0.0.5", "a.example.com"]);
    let a = &d.hosts[1];
    assert_eq!(
        a.origins.iter().collect::<Vec<_>>(),
        ["https://a.example.com:8443"]
    );
    assert_eq!(a.login_pages, ["https://a.example.com:8443/login"]);
    let tech: Vec<_> = a
        .technologies
        .iter()
        .map(|t| (t.name.as_str(), t.version.as_deref()))
        .collect();
    assert_eq!(tech, [("Laravel", None), ("nginx", Some("1.18.0"))]);
    assert_eq!(d.named_hosts, ["cdn.example.com", "new.example.com"]);
}

#[test]
fn nothing_answered_means_nothing_found() {
    let map = named(&[(Some("GET"), "/api/x")]);
    assert!(collect(&ledger(vec![]), &map, &scope()).is_empty());
}

/// A big run: reading it must not hold up its end.
#[test]
fn a_big_run_is_read_quickly() {
    let named_paths: Vec<String> = (0..1_000).map(|n| format!("/api/p{n}/{{id}}/x")).collect();
    let list: Vec<_> = named_paths.iter().map(|p| (None, p.as_str())).collect();
    let map = named(&list);
    let body = "<a href=\"https://c.example.com/\">x</a> ".repeat(250);
    let all = (0..600)
        .map(|n| {
            ex(
                n,
                "GET",
                &format!("https://a.example.com/api/p{}/{n}/x", n % 1_500),
                200,
                &format!("{n}{body}"),
            )
        })
        .collect();
    let all = ledger(all);
    let t0 = std::time::Instant::now();
    let d = collect(&all, &map, &scope());
    assert_eq!(d.hosts[0].endpoints.len(), PER_HOST);
    assert!(t0.elapsed().as_secs() < 30);
}
