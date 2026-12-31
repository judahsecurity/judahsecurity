//! Leads found in traffic that was already recorded. No request is sent and no
//! model is asked: fixed rules look at each response once, and compare the
//! answers of one endpoint with each other.
//!
//! A signal is a reason to test something, never a finding. It disappears once
//! an intent, a dead end or a finding covers the same class and endpoint.

use std::collections::{BTreeMap, BTreeSet};

use crate::dedup::{Target, normalize_class, normalize_endpoint};
use crate::evidence::{Exchange, TrafficLedger};
use crate::inputs::{Input, db_error, inputs, sent};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    /// Strongest first: 0 speaks for a weakness, 2 only for looking.
    pub rank: u8,
    pub class: &'static str,
    pub method: String,
    pub host: String,
    pub endpoint: String,
    pub parameter: Option<String>,
    pub requests: Vec<String>,
    pub note: String,
}

impl Signal {
    pub fn line(&self) -> String {
        let on = match &self.parameter {
            Some(p) => format!(" parameter {p}"),
            None => String::new(),
        };
        format!(
            "- {}: {} {}{}{on}: {} ({})",
            self.class,
            self.method,
            self.host,
            self.endpoint,
            self.note,
            self.requests.join(", ")
        )
    }

    /// Whether work on `t` looks at this already.
    pub fn covered_by(&self, t: &Target) -> bool {
        t.class.as_deref() == Some(self.class)
            && t.host.as_deref() == Some(&self.host)
            && t.endpoint.as_deref() == Some(&self.endpoint)
            && match (&t.parameter, &self.parameter) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                _ => true,
            }
    }
}

/// What is kept of one exchange to compare it with others.
struct Seen {
    id: String,
    method: String,
    host: String,
    endpoint: String,
    party: Option<String>,
    status: u16,
    ms: u64,
    inputs: Vec<Input>,
    is_json: bool,
}

/// Requests named per signal.
const NAMED: usize = 3;
/// An answer this slow, and this many times slower than usual, stands out.
const SLOW_MS: u64 = 3_000;
const SLOW_FACTOR: u64 = 5;

type Key = (&'static str, String, String, Option<String>, &'static str);

#[derive(Default)]
pub struct Signals {
    /// Exchanges of the ledger already read.
    read: usize,
    seen: Vec<Seen>,
    direct: BTreeMap<Key, Signal>,
}

impl Signals {
    /// Reads what was recorded since the last call.
    pub fn read(&mut self, ledger: &TrafficLedger) {
        let from = self.read;
        let mut n = 0;
        ledger.each_from(from, |e| {
            n += 1;
            self.look(e);
        });
        self.read += n;
    }

    /// The signals nothing in `covered` looks at yet, strongest first.
    pub fn open(&self, covered: &[Target]) -> Vec<Signal> {
        let mut all: Vec<Signal> = self.direct.values().cloned().collect();
        all.extend(self.compared());
        all.retain(|s| !covered.iter().any(|t| s.covered_by(t)));
        all.sort_by(|a, b| {
            (a.rank, a.class, &a.endpoint, &a.parameter).cmp(&(
                b.rank,
                b.class,
                &b.endpoint,
                &b.parameter,
            ))
        });
        all
    }

    fn look(&mut self, e: &Exchange) {
        let Some(status) = e.status else { return };
        // A page visit, a callback and a measurement are no plain responses.
        if e.visit.is_some() || e.received.is_some() || e.timing.is_some() {
            return;
        }
        let Some(endpoint) = normalize_endpoint(&e.url) else {
            return;
        };
        let inputs = inputs(&e.url, &sent(e));
        let ctype = e.header("content-type").unwrap_or_default().to_lowercase();
        let script = ctype.contains("javascript") || ctype.contains("text/css");
        let body = e.response_body.as_str();
        let mut add = |rank, class, kind: &'static str, parameter: Option<&str>, note: String| {
            let key = (
                class,
                e.host.clone(),
                endpoint.clone(),
                parameter.map(str::to_string),
                kind,
            );
            let s = self.direct.entry(key).or_insert_with(|| Signal {
                rank,
                class,
                method: e.method.clone(),
                host: e.host.clone(),
                endpoint: endpoint.clone(),
                parameter: parameter.map(str::to_string),
                requests: Vec::new(),
                note,
            });
            if s.requests.len() < NAMED {
                s.requests.push(e.id.clone());
            }
        };

        if !script {
            if let Some(err) = db_error(body) {
                let at = inputs
                    .iter()
                    .find(|i| i.value.contains(['\'', '"', '\\']))
                    .map(|i| i.name.as_str());
                add(
                    0,
                    "sqli",
                    "db-error",
                    at,
                    format!("the answer holds the database error {err:?}; check_sqli settles it"),
                );
            }
            if let Some(what) = stack_trace(body) {
                add(
                    2,
                    "info-disclosure",
                    "trace",
                    None,
                    format!("the answer holds a stack trace or internal error ({what})"),
                );
            }
            if body.contains("<title>Index of /") {
                add(
                    1,
                    "info-disclosure",
                    "listing",
                    None,
                    "a directory listing".into(),
                );
            }
            let json = ctype.contains("json");
            if json && status < 300 && PASSWORD_FIELDS.iter().any(|f| body.contains(f)) {
                add(
                    0,
                    "info-disclosure",
                    "password",
                    None,
                    "the JSON answer has a password or hash field".into(),
                );
            }
        }
        // Secrets matter in scripts too. The value itself is never repeated.
        if let Some(what) = secret(body) {
            add(
                0,
                "info-disclosure",
                "secret",
                None,
                format!("the answer holds what looks like {what}"),
            );
        }
        if ctype.contains("html") {
            for i in inputs.iter().filter(|i| i.value.len() >= 6) {
                let marked = i.value.contains(['<', '"']);
                if body.contains(&i.value)
                    && (marked || i.value.bytes().any(|b| b.is_ascii_digit()))
                {
                    if marked {
                        add(
                            0,
                            "xss",
                            "reflected-raw",
                            Some(&i.name),
                            "a value with < or \" comes back unescaped in an HTML page".into(),
                        );
                    } else {
                        add(
                            2,
                            "xss",
                            "reflected",
                            Some(&i.name),
                            "the value comes back in an HTML page".into(),
                        );
                    }
                }
            }
        }
        if (300..400).contains(&status)
            && let Some(to) = e.header("location")
            && let Some(i) = inputs
                .iter()
                .find(|i| is_absolute(&i.value) && to.starts_with(&i.value))
        {
            add(
                0,
                "open-redirect",
                "location",
                Some(&i.name),
                "the redirect goes where the parameter says, to a full URL".into(),
            );
        }
        for i in &inputs {
            if is_absolute(&i.value) && !(300..400).contains(&status) {
                add(
                    1,
                    "ssrf",
                    "url-value",
                    Some(&i.name),
                    "the parameter takes a full URL; see whether the server fetches it".into(),
                );
            }
        }
        let origin = sent(e)
            .headers
            .into_iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
            .map(|(_, v)| v);
        if let Some(origin) = origin
            && !origin.contains(&e.host)
            && e.header("access-control-allow-origin") == Some(origin.trim())
            && e.header("access-control-allow-credentials") == Some("true")
        {
            add(
                0,
                "cors",
                "origin",
                None,
                "another site's Origin is allowed, with credentials".into(),
            );
        }
        if endpoint.ends_with("/graphql") || body.contains("Must provide query string") {
            add(
                1,
                "graphql",
                "endpoint",
                None,
                "a GraphQL endpoint; check_graphql maps it".into(),
            );
        }
        if !script && jwt_in(body) {
            add(
                1,
                "jwt",
                "issued",
                None,
                "issues a JWT; run check_jwt on a request that needs it".into(),
            );
        }

        self.seen.push(Seen {
            id: e.id.clone(),
            method: e.method.to_ascii_uppercase(),
            host: e.host.clone(),
            endpoint,
            party: e.party().map(str::to_string),
            status,
            ms: e.elapsed_ms,
            inputs,
            is_json: ctype.contains("json"),
        });
    }

    /// Signals that need several answers of one endpoint.
    fn compared(&self) -> Vec<Signal> {
        let mut by: BTreeMap<(&str, &str, &str), Vec<&Seen>> = BTreeMap::new();
        for s in &self.seen {
            by.entry((&s.host, &s.endpoint, &s.method))
                .or_default()
                .push(s);
        }
        let mut out = Vec::new();
        for ((host, endpoint, method), all) in by {
            let mut add = |rank, class, parameter: Option<String>, requests, note: String| {
                out.push(Signal {
                    rank,
                    class,
                    method: method.into(),
                    host: host.into(),
                    endpoint: endpoint.into(),
                    parameter,
                    requests,
                    note,
                });
            };

            // One value makes the server fail where another does not.
            let mut told: BTreeSet<&str> = BTreeSet::new();
            for bad in all.iter().filter(|s| matches!(s.status, 500 | 501)) {
                for good in all.iter().filter(|s| s.status < 400) {
                    if let Some(name) = only_difference(bad, good)
                        && told.insert(name)
                    {
                        add(1, "sqli", Some(name.into()), vec![bad.id.clone(), good.id.clone()],
                            "one value makes the server fail with an internal error, another does not; check_sqli tells whether a query breaks".into());
                    }
                }
            }

            // Objects named by id, seen by one account only.
            let read = |s: &&&Seen| s.status == 200 && s.is_json;
            let parties: BTreeSet<&str> = all.iter().filter_map(|s| s.party.as_deref()).collect();
            let known = all.iter().all(|s| s.party.is_some());
            let id_param = all.iter().filter(read).flat_map(|s| &s.inputs).find(|i| {
                let n = i.name.to_ascii_lowercase();
                (n == "id" || n.ends_with("_id") || i.name.ends_with("Id"))
                    && !i.value.is_empty()
                    && i.value.bytes().all(|b| b.is_ascii_digit())
            });
            if known
                && parties.len() == 1
                && !parties.contains("anonymous")
                && (endpoint.contains("{id}") || id_param.is_some())
                && let Some(s) = all.iter().find(read)
            {
                let who = parties.first().copied().unwrap_or_default();
                add(
                    1,
                    "idor",
                    id_param.map(|i| i.name.clone()),
                    vec![s.id.clone()],
                    format!(
                        "returns an object named by id, and only {who} ever asked; compare_identities shows who else may"
                    ),
                );
            }

            // One answer far slower than the endpoint usually is.
            let mut ms: Vec<u64> = all.iter().map(|s| s.ms).collect();
            ms.sort_unstable();
            let usual = ms[ms.len() / 2].max(1);
            let slow = all.iter().find(|s| {
                s.ms >= SLOW_MS && s.ms >= usual * SLOW_FACTOR && !asks_for_delay(&s.inputs)
            });
            if ms.len() >= 4
                && let Some(s) = slow
                && let Some(i) = s.inputs.first()
            {
                add(
                    2,
                    "sqli",
                    Some(i.name.clone()),
                    vec![s.id.clone()],
                    format!(
                        "took {} ms where {usual} ms is usual; if a payload did that, check_timing measures it",
                        s.ms
                    ),
                );
            }
        }
        out
    }
}

/// The one input in which two requests with the same inputs differ.
fn only_difference<'a>(a: &'a Seen, b: &Seen) -> Option<&'a str> {
    if a.inputs.len() != b.inputs.len() || a.party != b.party {
        return None;
    }
    let mut diff = None;
    for (x, y) in a.inputs.iter().zip(&b.inputs) {
        if x.name != y.name || x.place != y.place {
            return None;
        }
        if x.value != y.value && diff.replace(x.name.as_str()).is_some() {
            return None;
        }
    }
    diff
}

fn is_absolute(v: &str) -> bool {
    v.starts_with("http://") || v.starts_with("https://")
}

fn asks_for_delay(inputs: &[Input]) -> bool {
    inputs.iter().any(|i| {
        let v = i.value.to_ascii_lowercase();
        ["sleep", "waitfor", "benchmark", "randomblob"]
            .iter()
            .any(|w| v.contains(w))
    })
}

const PASSWORD_FIELDS: &[&str] = &[
    "\"password\":\"",
    "\"password\": \"",
    "\"passwordHash\":",
    "\"password_hash\":",
    "\"passwd\":\"",
];

fn stack_trace(body: &str) -> Option<&'static str> {
    [
        ("Traceback (most recent call last)", "Python"),
        ("\tat java.", "Java"),
        ("at org.springframework.", "Java"),
        ("System.NullReferenceException", ".NET"),
        ("Server Error in '/' Application", ".NET"),
        ("/node_modules/express/", "Node.js"),
        ("PHP Fatal error", "PHP"),
        ("goroutine 1 [running]", "Go"),
    ]
    .iter()
    .find(|(t, _)| body.contains(t))
    .map(|(_, l)| *l)
}

/// What kind of secret a text holds, going by formats that mean nothing else.
fn secret(body: &str) -> Option<&'static str> {
    const FORMATS: &[(&str, usize, &str)] = &[
        ("AKIA", 16, "an AWS access key id"),
        ("ghp_", 36, "a GitHub token"),
        ("xoxb-", 20, "a Slack token"),
        ("sk_live_", 20, "a live Stripe key"),
    ];
    if body.contains("-----BEGIN RSA PRIVATE KEY-----")
        || body.contains("-----BEGIN PRIVATE KEY-----")
        || body.contains("-----BEGIN EC PRIVATE KEY-----")
    {
        return Some("a private key");
    }
    FORMATS.iter().find_map(|(prefix, len, what)| {
        body.match_indices(prefix)
            .any(|(at, _)| {
                let rest = &body.as_bytes()[at + prefix.len()..];
                let run = rest
                    .iter()
                    .take_while(|b| b.is_ascii_alphanumeric() || **b == b'-')
                    .count();
                let starts = at == 0 || !body.as_bytes()[at - 1].is_ascii_alphanumeric();
                starts && run >= *len
            })
            .then_some(*what)
    })
}

/// Whether the text holds a JWT: three parts, the first two JSON objects.
fn jwt_in(body: &str) -> bool {
    body.match_indices("eyJ").take(20).any(|(at, _)| {
        let token: &str = body[at..]
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .next()
            .unwrap_or_default();
        let parts: Vec<&str> = token.split('.').collect();
        parts.len() == 3 && parts[1].starts_with("eyJ") && parts[2].len() >= 20
    })
}

/// The target of a finding, to tell which signals it settles.
pub fn target_of(class: &str, host: &str, url: Option<&str>) -> Target {
    Target {
        class: normalize_class(class),
        ..Target::new(None, Some(host), url, None, "")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::Replayable;

    fn ex(method: &str, url: &str, status: u16, ctype: &str, body: &str) -> Exchange {
        Exchange {
            status: Some(status),
            response_head: format!("HTTP/1.1 {status}\ncontent-type: {ctype}\n"),
            response_body: body.into(),
            replay: Some(Replayable::default()),
            ..Exchange::blank(method, url, "a.com")
        }
    }

    fn signals(list: Vec<Exchange>) -> Vec<Signal> {
        let l = TrafficLedger::from_exchanges(vec![]);
        list.into_iter().for_each(|e| {
            l.record(e);
        });
        let mut s = Signals::default();
        s.read(&l);
        s.open(&[])
    }

    fn classes(list: Vec<Exchange>) -> Vec<&'static str> {
        signals(list).iter().map(|s| s.class).collect()
    }

    const HTML: &str = "text/html";
    const JSON: &str = "application/json";

    #[test]
    fn single_answers() {
        let s = signals(vec![ex(
            "GET",
            "https://a.com/i?id=1%27",
            500,
            HTML,
            "Error in your SQL syntax",
        )]);
        assert_eq!(
            (s[0].class, s[0].parameter.as_deref()),
            ("sqli", Some("id"))
        );
        assert_eq!(s[0].requests, ["r1"]);
        // A script that names the error is not one.
        assert!(
            classes(vec![ex(
                "GET",
                "https://a.com/x.js",
                200,
                "text/javascript",
                "'syntax error at or near'"
            )])
            .is_empty()
        );

        let page = "<p>You searched <b>x</b></p>";
        assert_eq!(
            classes(vec![ex(
                "GET",
                "https://a.com/s?q=%3Cb%3Ex%3C/b%3E",
                200,
                HTML,
                page
            )]),
            ["xss"]
        );
        assert!(
            classes(vec![ex(
                "GET",
                "https://a.com/s?q=%3Cb%3Ex%3C/b%3E",
                200,
                JSON,
                page
            )])
            .is_empty()
        );

        let mut r = ex("GET", "https://a.com/go?to=https://b.com/", 302, HTML, "");
        r.response_head.push_str("Location: https://b.com/\n");
        assert_eq!(classes(vec![r]), ["open-redirect"]);
        assert_eq!(
            classes(vec![ex(
                "GET",
                "https://a.com/p?u=https://b.com/",
                200,
                HTML,
                ""
            )]),
            ["ssrf"]
        );

        let mut c = ex("GET", "https://a.com/me", 200, JSON, "{}");
        c.replay = Some(Replayable::new(
            vec![("Origin".into(), "https://evil.test".into())],
            None,
        ));
        c.response_head.push_str("access-control-allow-origin: https://evil.test\naccess-control-allow-credentials: true\n");
        assert_eq!(classes(vec![c]), ["cors"]);
    }

    #[test]
    fn a_secret_is_named_but_not_repeated() {
        let key = "AKIAABCDEFGHIJKLMNOP";
        let s = signals(vec![ex(
            "GET",
            "https://a.com/c.js",
            200,
            "text/javascript",
            &format!("k='{key}'"),
        )]);
        assert_eq!(s.len(), 1);
        assert!(s[0].line().contains("AWS"));
        assert!(!s[0].line().contains(key));
        assert!(
            classes(vec![ex(
                "GET",
                "https://a.com/c",
                200,
                HTML,
                "AKIA is a prefix"
            )])
            .is_empty()
        );
    }

    #[test]
    fn answers_compared() {
        let fails = vec![
            ex("GET", "https://a.com/i?id=1&n=2", 200, JSON, "{}"),
            ex("GET", "https://a.com/i?id=x&n=2", 500, JSON, "{}"),
        ];
        let s = signals(fails);
        let hit = s.iter().find(|s| s.class == "sqli").unwrap();
        assert_eq!(hit.parameter.as_deref(), Some("id"));
        assert_eq!(hit.requests, ["r2", "r1"]);
        // Two values changed: nothing says which one it was.
        assert!(
            !classes(vec![
                ex("GET", "https://a.com/i?a=1&n=2", 200, JSON, "{}"),
                ex("GET", "https://a.com/i?a=x&n=3", 500, JSON, "{}"),
            ])
            .contains(&"sqli")
        );

        let order = |who: &str| Exchange {
            identity: Some(who.into()),
            ..ex("GET", "https://a.com/api/orders/7", 200, JSON, "{}")
        };
        assert_eq!(classes(vec![order("alice")]), ["idor"]);
        assert!(classes(vec![order("alice"), order("bob")]).is_empty());

        let took = |q: &str, ms| Exchange {
            elapsed_ms: ms,
            ..ex("GET", &format!("https://a.com/s?q={q}"), 200, JSON, "{}")
        };
        let mut slow: Vec<Exchange> = (0..4).map(|_| took("a", 50)).collect();
        slow.push(took("b", 5_000));
        assert_eq!(classes(slow.clone()), ["sqli"]);
        slow.pop();
        slow.push(took("sleep(5)", 5_000));
        assert!(classes(slow).is_empty(), "somebody is testing that already");
    }

    #[test]
    fn covered_signals_go_away_and_only_new_traffic_is_read() {
        let l = TrafficLedger::new();
        l.record(ex(
            "GET",
            "https://a.com/i?id=1%27",
            500,
            HTML,
            "Error in your SQL syntax",
        ));
        let mut s = Signals::default();
        s.read(&l);
        s.read(&l);
        assert_eq!(s.open(&[])[0].requests, ["r1"], "read once");
        let t = |c, p| Target::new(Some(c), Some("a.com"), Some("/i"), p, "");
        assert!(s.open(&[t("SQL injection", Some("id"))]).is_empty());
        assert!(s.open(&[t("sqli", None)]).is_empty());
        assert_eq!(s.open(&[t("sqli", Some("other")), t("xss", None)]).len(), 1);
    }
}
