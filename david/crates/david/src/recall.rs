//! What a run already knows from its own work: a search over all recorded
//! traffic, obstacles that will meet the next worker too, and whether the
//! requests cited for a dead end really tested it.

use std::collections::{BTreeMap, HashSet};

use david_core::dedup::normalize_endpoint;
use david_core::{Exchange, Target, TrafficLedger};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::events::clip;
use crate::signals::{inputs, is_request};

const SHOWN: usize = 25;
const SNIPPET: usize = 80;
/// Requests to a host without an answer, in a row, before others are told.
const SILENT: usize = 3;

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SearchTrafficInput {
    /// Text to find in requests and responses, whatever its case. Without it, the other fields
    /// alone select.
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    /// Part of the URL, such as "/api/orders".
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    /// Response status, such as 403, or 5 for every 5xx.
    #[serde(default)]
    pub status: Option<u16>,
    /// Matches to skip, newest first. Default 0.
    #[serde(default)]
    pub offset: usize,
}

/// Position of `what` (lowercase) in `text`, on a character boundary.
fn find(text: &str, what: &str) -> Option<usize> {
    let hay = text.as_bytes();
    let n = what.as_bytes();
    if n.is_empty() || hay.len() < n.len() {
        return None;
    }
    (0..=hay.len() - n.len())
        .find(|&i| hay[i..i + n.len()].eq_ignore_ascii_case(n) && text.is_char_boundary(i))
}

fn snippet(text: &str, at: usize) -> String {
    let mut from = at.saturating_sub(SNIPPET);
    while !text.is_char_boundary(from) {
        from -= 1;
    }
    let part: String = text[from..].chars().take(2 * SNIPPET).collect();
    part.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Matching exchanges, newest first, as lines for the model.
pub fn search(ledger: &TrafficLedger, q: &SearchTrafficInput) -> String {
    let lower = |s: &Option<String>| {
        let s = s.as_deref().unwrap_or_default().trim().to_ascii_lowercase();
        (!s.is_empty()).then_some(s)
    };
    let (text, host, url) = (lower(&q.text), lower(&q.host), lower(&q.url));
    let method = lower(&q.method);
    let mut lines = Vec::new();
    let mut matched = 0;
    for ex in ledger.all().iter().rev() {
        let status = ex.status.unwrap_or(0);
        if host.as_ref().is_some_and(|h| *h != ex.host)
            || url.as_ref().is_some_and(|u| find(&ex.url, u).is_none())
            || method
                .as_ref()
                .is_some_and(|m| !m.eq_ignore_ascii_case(&ex.method))
            || q.status.is_some_and(|s| {
                if s < 10 {
                    status / 100 != s
                } else {
                    status != s
                }
            })
        {
            continue;
        }
        let mut place = String::new();
        if let Some(t) = &text {
            let parts = [
                ("request", &ex.request_raw),
                ("headers", &ex.response_head),
                ("body", &ex.response_body),
            ];
            let hit = parts.iter().find_map(|(n, p)| Some((n, p, find(p, t)?)));
            let Some((name, part, at)) = hit else {
                continue;
            };
            place = format!("\n    {name}: ...{}...", snippet(part, at));
        }
        matched += 1;
        if matched <= q.offset || lines.len() == SHOWN {
            continue;
        }
        let said = match (ex.status, &ex.error) {
            (Some(s), _) => format!("{s}, {} bytes", ex.response_body.len()),
            (None, e) => format!("no response ({})", clip(e.as_deref().unwrap_or("?"), 80)),
        };
        let who = ex.identity.as_deref().map(|i| format!(" as {i}"));
        lines.push(format!(
            "{}: {} {}{} -> {said}{place}",
            ex.id,
            ex.method,
            clip(&ex.url, 200),
            who.unwrap_or_default()
        ));
    }
    if lines.is_empty() {
        return format!("{matched} matching requests, none to show.");
    }
    let until = q.offset + lines.len();
    format!(
        "{matched} matching requests, newest first, {} to {until}:\n{}",
        q.offset + 1,
        lines.join("\n")
    )
}

/// Trouble with the surroundings, not with one test: it will meet the next
/// worker as well. Kept per cause, and gone once the cause is.
#[derive(Default)]
pub struct Obstacles(BTreeMap<String, String>);

impl Obstacles {
    pub fn set(&mut self, cause: &str, what: Option<String>) {
        match what {
            Some(w) => self.0.insert(cause.into(), clip(&w, 300)),
            None => self.0.remove(cause),
        };
    }

    /// Programs the sandbox does not have, from a shell's own words.
    pub fn missing_programs(&mut self, exit_code: Option<i64>, stderr: &str) {
        for line in stderr.lines().take(20) {
            let Some(rest) = line.trim().strip_suffix("not found") else {
                continue;
            };
            let rest = rest.trim_end().trim_end_matches("command");
            let name = rest
                .trim_end()
                .trim_end_matches(':')
                .rsplit([' ', ':'])
                .next();
            let ok = |c: char| c.is_ascii_alphanumeric() || "._+-".contains(c);
            if let Some(n) = name.filter(|n| !n.is_empty() && n.len() < 40 && n.chars().all(ok))
                && (exit_code == Some(127) || line.contains("command not found"))
            {
                self.set(n, Some(format!("the sandbox has no {n}")));
            }
        }
    }

    /// As lines, with the hosts that stopped answering. Those come from the
    /// traffic itself, so a resumed run knows them too.
    pub fn list(&self, ledger: &TrafficLedger) -> Vec<String> {
        let mut out: Vec<String> = self.0.values().cloned().collect();
        let mut silent = BTreeMap::<String, (usize, String)>::new();
        for ex in ledger.all().iter().filter(|e| is_request(e)) {
            match &ex.error {
                Some(e) if ex.status.is_none() => {
                    let s = silent.entry(ex.host.clone()).or_default();
                    s.0 += 1;
                    s.1 = clip(e, 150);
                }
                _ => {
                    silent.remove(&ex.host);
                }
            }
        }
        for (host, (n, e)) in silent {
            if n >= SILENT {
                out.push(format!("{host}: the last {n} requests got no answer ({e})"));
            }
        }
        out
    }
}

/// Whether two paths are the same endpoint. `{id}` and `:id` stand for any
/// one segment.
fn same_endpoint(a: &str, b: &str) -> bool {
    let (Some(a), Some(b)) = (normalize_endpoint(a), normalize_endpoint(b)) else {
        return false;
    };
    let slot = |s: &str| s.starts_with(['{', ':']);
    let (a, b): (Vec<_>, Vec<_>) = (a.split('/').collect(), b.split('/').collect());
    a.len() == b.len() && a.iter().zip(&b).all(|(x, y)| x == y || slot(x) || slot(y))
}

/// Whether the cited requests tested what a dead end says, and if not, why.
pub fn tested(target: &Target, cited: &[Exchange]) -> Result<(), String> {
    let Some(endpoint) = &target.endpoint else {
        return Ok(());
    };
    let at: Vec<&Exchange> = cited
        .iter()
        .filter(|e| same_endpoint(&e.url, endpoint))
        .collect();
    if at.is_empty() {
        return Err(format!("none of the cited requests went to {endpoint}"));
    }
    // A comparison or a race varied its input itself.
    let Some(p) = target
        .parameter
        .as_deref()
        .filter(|_| at.iter().all(|e| is_request(e)))
    else {
        return Ok(());
    };
    let mut values = HashSet::new();
    for ex in &at {
        if let Ok(url) = url::Url::parse(&ex.url) {
            let all = inputs(ex, &url).into_iter();
            values.extend(
                all.filter(|(k, _)| k.eq_ignore_ascii_case(p))
                    .map(|(_, v)| v),
            );
        }
    }
    // In a header, a cookie, nested JSON or the path: only its presence shows.
    let elsewhere = || {
        endpoint.contains('{')
            || at
                .iter()
                .any(|e| find(&e.request_raw, &p.to_ascii_lowercase()).is_some())
    };
    match values.len() {
        0 if !elsewhere() => Err(format!("none of the cited requests sent {p}")),
        1 => Err(format!(
            "every cited request sent the same value for {p}; cite at least two different ones, \
             such as a normal value and the payload"
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::tests::ex as made;

    fn ex(method: &str, url: &str, status: u16, body: &str) -> Exchange {
        let mut e = made(url, status, "", body);
        e.method = method.into();
        e
    }

    fn ledger(all: Vec<Exchange>) -> TrafficLedger {
        let l = TrafficLedger::new();
        for e in all {
            l.record(e);
        }
        l
    }

    #[test]
    fn traffic_is_found_by_text_and_by_kind() {
        let l = ledger(vec![
            ex(
                "GET",
                "https://a.com/one?id=1",
                200,
                "héllo Token=ABC world",
            ),
            ex("POST", "https://a.com/two", 503, "down"),
            ex("GET", "https://b.com/one", 404, "none"),
        ]);
        let by = |q: SearchTrafficInput| search(&l, &q);
        let text = |t: &str| SearchTrafficInput {
            text: Some(t.into()),
            ..Default::default()
        };
        let r = by(text("token=abc"));
        assert!(r.starts_with("1 matching") && r.contains("r1: GET"), "{r}");
        assert!(r.contains("body: ...héllo Token=ABC world..."), "{r}");
        assert!(by(text("absent")).starts_with("0 matching"));
        let r = by(SearchTrafficInput {
            status: Some(5),
            ..Default::default()
        });
        assert!(r.starts_with("1 matching") && r.contains("r2: POST"), "{r}");
        let q = SearchTrafficInput {
            host: Some("a.com".into()),
            url: Some("/ONE".into()),
            method: Some("get".into()),
            ..Default::default()
        };
        assert!(by(q).contains("r1: GET"));
        let r = by(SearchTrafficInput {
            offset: 2,
            ..Default::default()
        });
        assert!(
            r.contains("3 to 3") && r.contains("r1:") && !r.contains("r2:"),
            "{r}"
        );
    }

    #[test]
    fn obstacles_come_and_go() {
        let mut o = Obstacles::default();
        o.missing_programs(Some(127), "sh: 1: sqlmap: not found");
        o.missing_programs(
            Some(1),
            "bash: line 1: jq: command not found\nGET /x: not found",
        );
        o.set("sandbox", Some("run_command did not work: down".into()));
        let mut dead = ex("GET", "https://a.com/", 200, "");
        (dead.status, dead.error) = (None, Some("connection refused".into()));
        let l = ledger(vec![dead.clone(), dead.clone(), dead.clone()]);
        let all = o.list(&l).join("; ");
        assert_eq!(
            all,
            "the sandbox has no jq; run_command did not work: down; the sandbox has no sqlmap; \
             a.com: the last 3 requests got no answer (connection refused)"
        );
        o.set("sandbox", None);
        l.record(ex("GET", "https://a.com/", 200, "back"));
        assert_eq!(o.list(&l).len(), 2);
    }

    #[test]
    fn a_dead_end_needs_requests_that_tested_it() {
        let target = |endpoint: &str, parameter: Option<&str>| {
            Target::new(Some("sqli"), Some("a.com"), Some(endpoint), parameter, "t")
        };
        let get = |url: &str| ex("GET", &format!("https://a.com{url}"), 200, "");
        let (one, two) = (get("/item?id=1"), get("/item?id=1%27"));
        let id = target("/item", Some("id"));
        assert!(tested(&id, &[one.clone(), two.clone()]).is_ok());
        let no = |t: &Target, cited: &[Exchange]| tested(t, cited).unwrap_err();
        assert!(no(&id, &[one.clone(), one.clone()]).contains("same value"));
        assert!(no(&id, &[get("/other?id=1"), get("/other?id=2")]).contains("none of the cited"));
        assert!(no(&target("/item", Some("q")), &[one.clone(), two]).contains("sent q"));
        assert!(tested(&target("/item", None), &[one]).is_ok());
        let order = target("/orders/{id}", Some("id"));
        assert!(tested(&order, &[get("/orders/7")]).is_ok());
        let mut blind = get("/item?id={payload}");
        blind.method = crate::blind::METHOD.into();
        assert!(tested(&id, &[blind]).is_ok());
    }
}
