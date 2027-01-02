use super::*;

fn template(url: &str, headers: &[(&str, &str)], body: Option<&str>) -> Template {
    Template {
        url: url.into(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: body.map(str::to_string),
        through: None,
    }
}

fn answer(status: u16, body: &str) -> Exchange {
    Exchange {
        id: "r1".into(),
        intent: None,
        method: "GET".into(),
        url: "https://a.example.com/item".into(),
        host: "a.example.com".into(),
        request_raw: String::new(),
        status: Some(status),
        response_head: "HTTP/1.1 200 OK\n".into(),
        response_body: body.into(),
        body_truncated: false,
        error: None,
        elapsed_ms: 1,
        identity: None,
        replay: None,
        visit: None,
        callback: None,
        received: None,
        timed: None,
        probe: None,
        desync: None,
        race: None,
        at: Utc::now(),
    }
}

#[test]
fn a_value_is_encoded_for_its_place() {
    let odd = "1' AND \"a\"&b;";
    let t = template(
        "https://a.example.com/x?id={{value}}",
        &[("Cookie", "s={{value}}"), ("X-Id", "{{value}}")],
        None,
    );
    assert_eq!(t.marks(), 3);
    assert!(t.fill_raw("%2e").unwrap().0.ends_with("id=%2e"));
    let (url, headers, _) = t.fill(odd).unwrap();
    assert!(url.ends_with("id=1%27%20AND%20%22a%22%26b%3B"), "{url}");
    assert_eq!(headers[0].1, "s=1%27%20AND%20%22a%22%26b%3B");
    assert_eq!(headers[1].1, odd);
    assert!(t.fill("a\nb").is_err());

    let body = |kind: &str, body: &str, value: &str| {
        let t = template("https://a/", &[("Content-Type", kind)], Some(body));
        String::from_utf8(t.fill(value).unwrap().2.unwrap()).unwrap()
    };
    let json = "application/json";
    let quoted = body(json, r#"{"id":"x-{{value}}"}"#, odd);
    let v: Value = serde_json::from_str(&quoted).unwrap();
    assert_eq!(v["id"], format!("x-{odd}"));
    assert_eq!(body(json, r#"{"id":{{value}}}"#, "7"), r#"{"id":7}"#);
    let bare: Value = serde_json::from_str(&body(json, r#"{"id":{{value}}}"#, odd)).unwrap();
    assert_eq!(bare["id"], odd);
    let form = "application/x-www-form-urlencoded";
    assert_eq!(body(form, "a={{value}}&b=2", "1&b=3"), "a=1%26b%3D3&b=2");
    assert_eq!(body("text/xml", "<a>{{value}}</a>", "<b>"), "<a><b></a>");
}

#[test]
fn conditions_are_only_ever_added_with_and() {
    for (name, add) in CONTEXTS {
        assert!(!add.contains("OR "), "{add}");
        let yes = condition("7", name, true, 4_321).unwrap();
        let no = condition("7", name, false, 4_321).unwrap();
        assert!(yes.starts_with('7') && yes.contains("5321") && yes != no);
    }
    assert!(condition("7", "nowhere", true, 1).is_none());
}

fn test(answers: &impl Fn(Option<bool>, &str, usize) -> (u16, String)) -> (Outcome, String) {
    let asked: Vec<Asked> = ROUNDS
        .iter()
        .enumerate()
        .map(|(n, truth)| {
            let value = truth.map_or("7".to_string(), |t| {
                condition("7", CONTEXTS[0].0, t, 99 * n as u32).unwrap()
            });
            let (status, body) = answers(*truth, &value, n);
            Asked {
                truth: *truth,
                value,
                repeat: Ok(answer(status, &body)),
            }
        })
        .collect();
    judge(&asked, "7")
}

const PAGE: &str = "<h1>Results for V</h1><li>Red lamp 12 euro</li>";

#[test]
fn only_answers_that_follow_the_condition_show_sql() {
    // The value is shown on the page, escaped, next to a token that changes.
    let page = |v: &str, n: usize| {
        let shown = v.replace('\'', "&#x27;");
        format!("{} t=9f8e7d6c5b4a3f2e1d0c{n}", PAGE.replace('V', &shown))
    };
    let empty = |v: &str| format!("<h1>Results for {v}</h1>nothing found");
    let follows = |t: Option<bool>, v: &str, n: usize| match t {
        Some(false) => (200, empty(v)),
        _ => (200, page(v, n)),
    };
    let (o, why) = test(&follows);
    assert_eq!(o, Outcome::Shown, "{why}");
    let by_status = |t: Option<bool>, _: &str, n| match t {
        Some(false) => (404, "missing".into()),
        _ => (200, page("7", n)),
    };
    assert_eq!(test(&by_status).0, Outcome::Shown);

    // The value is searched as text, or its number is all that is read.
    let as_text = |t: Option<bool>, v: &str, n| match t {
        None => (200, page(v, n)),
        _ => (200, empty(v)),
    };
    assert_eq!(test(&as_text).0, Outcome::Absent);
    assert_eq!(test(&|_, v, n| (200, page(v, n))).0, Outcome::Absent);

    // A filter in front, a page that wavers, a block halfway.
    let wavers = |t: Option<bool>, v: &str, n: usize| match t {
        Some(false) if n < 3 => (200, empty(v)),
        _ => (200, page(v, n)),
    };
    assert_eq!(test(&wavers).0, Outcome::Unclear);
    let random = |_: Option<bool>, _: &str, n: usize| (200, format!("{n} a{n} b{n} c{n} d{n}"));
    assert_eq!(test(&random).0, Outcome::Unclear);
    let blocked = |t: Option<bool>, v: &str, n: usize| match n {
        4.. => (429, String::new()),
        _ => follows(t, v, n),
    };
    assert_eq!(test(&blocked).0, Outcome::Unclear);
    let differ = |t: Option<bool>, v: &str, n: usize| match t {
        Some(false) => (200, format!("event {n} other{n} text{n}")),
        _ => (200, page(v, n)),
    };
    assert_eq!(test(&differ).0, Outcome::Unclear);
}

#[test]
fn a_calculation_shows_only_its_product_when_it_ran() {
    for kind in [Runs::Template, Runs::Command] {
        for n in [0, 12_345, u32::MAX] {
            let (values, product) = calculations(kind, "x", n);
            assert!(product.len() >= 9 && product.parse::<u64>().unwrap() <= i32::MAX as u64);
            for v in values {
                assert!(v.starts_with('x') && !v.contains(&product), "{v}");
                assert!(!v.contains(['A', 'B']), "{v}");
            }
        }
    }
}

#[test]
fn database_errors_are_quoted_as_they_came() {
    let ex = answer(500, "Oops: You have an error in your SQL syntax; check");
    let (product, quote) = database_error(&ex).unwrap();
    assert_eq!(product, "MySQL");
    assert_eq!(quote, "You have an error in your SQL syntax");
    assert!(database_error(&answer(200, "Learn SQL syntax")).is_none());
}

#[test]
fn what_a_condition_finding_must_cite() {
    let probe = |truth| {
        Some(Box::new(Probe {
            template: template("https://a.example.com/item?id={{value}}", &[], None),
            normal: "7".into(),
            context: CONTEXTS[0].0.into(),
            truth,
        }))
    };
    let mut no = answer(200, "nothing found");
    no.probe = probe(Some(false));
    let mut yes = answer(200, "Red lamp costs twelve euro today");
    yes.probe = probe(Some(true));
    let plan = ProbePlan::new(&[no.clone()], Some(yes.clone())).unwrap();
    assert!(ProbePlan::new(&[no.clone()], None).is_err());
    assert!(ProbePlan::new(&[yes.clone()], Some(yes.clone())).is_err());
    assert!(ProbePlan::new(&[no.clone()], Some(no.clone())).is_err());
    let mut other = yes.clone();
    other.identity = Some("alice".into());
    assert!(ProbePlan::new(&[no], Some(other)).is_err());

    let all = |body: &str| -> Vec<Asked> {
        ROUNDS
            .iter()
            .map(|truth| Asked {
                truth: *truth,
                value: "7".into(),
                repeat: Ok(answer(200, body)),
            })
            .collect()
    };
    let fixed = plan.judge(&all(&yes.response_body));
    assert_eq!(fixed.verdict, Verdict::Fixed, "{}", fixed.reason);
    let login = plan.judge(&all("Please sign in with your email address first"));
    assert_eq!(login.verdict, Verdict::Inconclusive, "{}", login.reason);
}

#[test]
fn a_time_in_the_answer_is_no_change() {
    let shape = |body: &str| Shape::of(&answer(201, body), "x", "x");
    let a = shape(r#"{"id":7,"at":"2027-01-01T10:20:30.123Z","by":"2027-01-01 10:20:30 +00:00"}"#);
    let b = shape(r#"{"id":7,"at":"2026-12-31T23:59:59.9Z","by":"2026-12-31 23:59:59 +00:00"}"#);
    assert_eq!(a.distance(&b), 0);
    // A day alone may be what was asked for, and other numbers are kept.
    assert!(shape("born 1999-01-02").distance(&shape("born 1999-03-04")) > 0);
    assert!(shape("12027-01-01t10:20").distance(&shape("12027-01-01t10:21")) > 0);
    assert_eq!(
        shape("é2027-01-01T10:20:30é").distance(&shape("é2027-01-01T10:20:31é")),
        0
    );
}
