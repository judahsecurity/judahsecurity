//! Checks that code decides from several answers: whether a delay in a payload
//! delays the response, whether a page follows a condition injected into a
//! parameter, whether a changed token is still accepted, whether more copies
//! of a request succeed at once than one after another, whether two servers in
//! a row disagree about where a request ends.
//!
//! These are the vulnerabilities that no quote from one response can show. A
//! probe is recorded in the ledger as one exchange with a recipe, so it is
//! cited like a request, and the proof check carries out the whole probe
//! again. Its control is part of it. This module holds the judging; it sends
//! nothing.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::dedup::normalize_class;
use crate::evidence::Exchange;

/// Method of a recorded probe.
pub const PROBE: &str = "PROBE";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    Timing,
    Condition,
    Token,
    Race,
    Desync,
}

impl ProbeKind {
    /// Classes a confirmed probe of this kind can stand for.
    fn classes(self) -> &'static [&'static str] {
        match self {
            ProbeKind::Timing => &["sqli", "nosqli", "rce", "ssti", "deserialization"],
            ProbeKind::Condition => &[
                "sqli",
                "nosqli",
                "rce",
                "ssti",
                "xpath-injection",
                "ldap-injection",
            ],
            ProbeKind::Token => &["jwt", "auth-bypass"],
            ProbeKind::Race => &["race"],
            ProbeKind::Desync => &["smuggling"],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeVerdict {
    Confirmed,
    /// The probe worked and the target behaved as it should.
    NotDetected,
    /// A firewall answered in the application's place.
    Filtered,
    Inconclusive,
}

impl ProbeVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeVerdict::Confirmed => "confirmed",
            ProbeVerdict::NotDetected => "not detected",
            ProbeVerdict::Filtered => "filtered",
            ProbeVerdict::Inconclusive => "inconclusive",
        }
    }
}

/// A recorded probe: what to do to carry it out again, and what came of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    pub kind: ProbeKind,
    pub recipe: serde_json::Value,
    /// Whether its requests may change data.
    pub changes_data: bool,
    pub verdict: ProbeVerdict,
    pub reason: String,
    /// Ids of the requests it sent.
    pub requests: Vec<String>,
}

impl Probe {
    /// Why this probe does not prove a finding of the class, if it does not.
    pub fn proves(&self, vuln_type: &str) -> Result<(), String> {
        if self.verdict != ProbeVerdict::Confirmed {
            return Err(format!(
                "the cited probe ended {}: {}",
                self.verdict.as_str(),
                self.reason
            ));
        }
        let class = normalize_class(vuln_type).unwrap_or_default();
        let known = self.kind.classes();
        if known.contains(&class.as_str()) {
            return Ok(());
        }
        Err(format!(
            "the cited probe can show {}, not {vuln_type}",
            known.join(", ")
        ))
    }
}

pub type Judged = (ProbeVerdict, String);

// ---------- timing ----------

/// One answer of a timing probe: the delay asked for, and the time it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timed {
    pub asked_ms: u64,
    pub took_ms: u64,
}

/// The delays of a timing probe, in order. Every delayed request stands
/// between two with no delay, so a target that slows down on the way neither
/// hides a delay nor looks like one. Twice the delay must take twice as long.
pub fn timing_schedule(delay: u64) -> Vec<u64> {
    vec![0, delay, 0, delay, 0, 2 * delay, 0, delay, 0, 2 * delay, 0]
}

pub fn judge_timing(all: &[Timed]) -> Judged {
    let mut once: Vec<f64> = Vec::new();
    let mut twice: Vec<f64> = Vec::new();
    let delay = all.iter().map(|t| t.asked_ms).filter(|d| *d > 0).min();
    let Some(delay) = delay else {
        return (ProbeVerdict::Inconclusive, "nothing was delayed".into());
    };
    let controls: Vec<u64> = all
        .iter()
        .filter(|t| t.asked_ms == 0)
        .map(|t| t.took_ms)
        .collect();
    let noise = controls
        .windows(2)
        .map(|w| w[0].abs_diff(w[1]))
        .max()
        .unwrap_or(u64::MAX);
    if noise.saturating_mul(2) >= delay {
        return (
            ProbeVerdict::Inconclusive,
            format!(
                "answers without a delay differ by up to {noise} ms, too much to see a delay of \
                 {delay} ms; use a longer delay or try later"
            ),
        );
    }
    let mut late = 0;
    for w in all.windows(3) {
        if w[1].asked_ms == 0 {
            continue;
        }
        let normal = (w[0].took_ms + w[2].took_ms) as f64 / 2.0;
        let extra = w[1].took_ms as f64 - normal;
        if extra >= w[1].asked_ms as f64 * 0.8 {
            late += 1;
        }
        if w[1].asked_ms == delay {
            once.push(extra);
        } else {
            twice.push(extra);
        }
    }
    let delayed = once.len() + twice.len();
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len().max(1) as f64;
    let (a, b) = (mean(&once), mean(&twice));
    let figures = format!(
        "a delay of {delay} ms added {a:.0} ms on average and twice that added {b:.0} ms; answers \
         without one differ by up to {noise} ms"
    );
    if late <= delayed / 3 {
        return (
            ProbeVerdict::NotDetected,
            format!("the delay did not run: {figures}"),
        );
    }
    if late < delayed {
        return (
            ProbeVerdict::Inconclusive,
            format!("only {late} of {delayed} delayed answers were late: {figures}"),
        );
    }
    // A sleep that runs once per row takes a multiple, but still doubles.
    if !(1.6..=2.5).contains(&(b / a)) {
        return (
            ProbeVerdict::Inconclusive,
            format!("the time does not grow with the delay: {figures}"),
        );
    }
    (ProbeVerdict::Confirmed, figures)
}

// ---------- comparing pages ----------

/// The words of an answer, counted, without those in `drop`: what was sent
/// comes back in many pages, and that is no difference.
fn words(ex: &Exchange, drop: &BTreeSet<String>) -> BTreeMap<String, usize> {
    let location = ex
        .response_head
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("location:"));
    let mut out = BTreeMap::new();
    for text in location.chain([ex.response_body.as_str()]) {
        for w in split(text).filter(|w| !drop.contains(w)) {
            *out.entry(w).or_default() += 1;
        }
    }
    out
}

fn split(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
}

/// What escaped quotes, spaces and equals signs leave behind as words.
const ESCAPES: &[&str] = &[
    "39", "039", "x27", "27", "u0027", "34", "034", "x22", "22", "u0022", "quot", "apos", "amp",
    "20", "3d", "25", "28", "29", "7c", "26", "lt", "gt", "nbsp",
];

/// Words that say nothing about the page because they may be the payload.
pub fn sent_words(payloads: &[String]) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = payloads.iter().flat_map(|p| split(p)).collect();
    out.extend(ESCAPES.iter().map(|w| w.to_string()));
    out
}

/// In how many words two answers differ. Another status is another answer.
pub fn difference(a: &Exchange, b: &Exchange, drop: &BTreeSet<String>) -> usize {
    if a.status != b.status {
        return 100_000;
    }
    let (a, b) = (words(a, drop), words(b, drop));
    a.keys()
        .chain(b.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|w| {
            let of = |m: &BTreeMap<String, usize>| m.get(w).copied().unwrap_or(0);
            of(&a).abs_diff(of(&b))
        })
        .sum()
}

/// Whether a page follows a condition. `normal` are answers to the unchanged
/// request; the two sides differ in one digit of what was sent and in nothing
/// else, so a filter or a text search treats them alike.
pub fn judge_condition(
    normal: &[Exchange],
    yes: &[Exchange],
    no: &[Exchange],
    drop: &BTreeSet<String>,
) -> Judged {
    let within = |v: &[&Exchange]| {
        let mut max = 0;
        for (i, a) in v.iter().enumerate() {
            for b in &v[i + 1..] {
                max = max.max(difference(a, b, drop));
            }
        }
        max
    };
    let normal: Vec<&Exchange> = normal.iter().collect();
    let yes: Vec<&Exchange> = yes.iter().collect();
    let no: Vec<&Exchange> = no.iter().collect();
    let noise = within(&normal).max(within(&yes)).max(within(&no));
    let gap = yes
        .iter()
        .flat_map(|a| no.iter().map(|b| difference(a, b, drop)))
        .min()
        .unwrap_or(0);
    // One of the sides is the unchanged page: true for `AND`, false for `OR`.
    let near = |side: &[&Exchange]| {
        normal
            .iter()
            .flat_map(|a| side.iter().map(|b| difference(a, b, drop)))
            .max()
            .unwrap_or(usize::MAX)
    };
    let figures = format!(
        "answers to a true and to a false condition differ in at least {gap} words, answers to \
         the same condition in at most {noise}"
    );
    if gap == 0 {
        return (
            ProbeVerdict::NotDetected,
            "a true and a false condition get the same answer".into(),
        );
    }
    if gap <= 2 * noise {
        return (
            ProbeVerdict::Inconclusive,
            format!("the page changes too much by itself: {figures}"),
        );
    }
    if near(&yes).min(near(&no)) > 2 * noise {
        return (
            ProbeVerdict::Inconclusive,
            format!("neither side is like the unchanged page: {figures}"),
        );
    }
    (ProbeVerdict::Confirmed, figures)
}

// ---------- tokens ----------

/// How a target treats a changed token. `refused` are the answers without a
/// token and with one that is nonsense; `changed` those to the changed one.
pub fn judge_token(normal: &[Exchange], refused: &[Exchange], changed: &[Exchange]) -> Judged {
    let none = BTreeSet::new();
    if normal.len() < 2 || refused.is_empty() || changed.is_empty() {
        return (ProbeVerdict::Inconclusive, "an answer is missing".into());
    }
    if !normal.iter().all(|e| matches!(e.status, Some(200..=299))) {
        return (
            ProbeVerdict::Inconclusive,
            "the request with the unchanged token does not get a normal answer; the session may \
             have ended"
                .into(),
        );
    }
    let noise = difference(&normal[0], &normal[1], &none);
    let like = |e: &Exchange| normal.iter().any(|n| difference(n, e, &none) <= 2 * noise);
    if refused.iter().any(like) {
        return (
            ProbeVerdict::Inconclusive,
            "the answer does not depend on the token: without a valid one it is the same. Use a \
             request that only a logged-in user may make"
                .into(),
        );
    }
    if changed.iter().all(like) {
        return (
            ProbeVerdict::Confirmed,
            "the changed token got the normal answer each time; no token and a token of nonsense \
             did not"
                .into(),
        );
    }
    if changed.iter().any(like) {
        return (
            ProbeVerdict::Inconclusive,
            "the changed token was accepted only some of the time".into(),
        );
    }
    (
        ProbeVerdict::NotDetected,
        "the changed token was refused".into(),
    )
}

// ---------- races ----------

/// Whether copies sent together succeed more often than `allowed`, where the
/// same copies sent one after another do not.
pub fn judge_race(allowed: usize, together: &[usize], in_turn: Option<usize>) -> Judged {
    let best = together.iter().copied().max().unwrap_or(0);
    let Some(in_turn) = in_turn else {
        return (
            ProbeVerdict::Inconclusive,
            "the copies sent one after another could not be compared".into(),
        );
    };
    if in_turn > allowed {
        return (
            ProbeVerdict::Inconclusive,
            format!(
                "{in_turn} copies succeed even one after another, more than the {allowed} allowed: \
                 the limit is not enforced at all, or the reset undoes it, so this is no race"
            ),
        );
    }
    if in_turn == 0 {
        return (
            ProbeVerdict::Inconclusive,
            "no copy succeeded when sent one after another: check success_text and the reset \
             request"
                .into(),
        );
    }
    if best > allowed {
        return (
            ProbeVerdict::Confirmed,
            format!(
                "{best} copies succeeded when sent together, {in_turn} when sent one after \
                 another; a correct server allows {allowed}"
            ),
        );
    }
    (
        ProbeVerdict::NotDetected,
        format!("at most {best} copies succeeded together; {allowed} are allowed"),
    )
}

// ---------- request smuggling ----------

/// Whether two servers in a row disagree about where a request ends. Both
/// lists hold how long an answer took, in the order they were sent: `clear`
/// for requests whose length is the same however it is read, `unclear` for
/// the same bytes with a length that is not. A server that waits for the rest
/// of the second kind has been handed only a part of it.
pub fn judge_desync(clear: &[u64], unclear: &[u64], hang_ms: u64) -> Judged {
    let slowest = clear.iter().copied().max().unwrap_or(u64::MAX);
    let late = unclear.iter().filter(|t| **t >= hang_ms).count();
    let figures = format!(
        "{late} of {} requests with two different lengths were left waiting for {hang_ms} ms or \
         more; the same bytes with one length took at most {slowest} ms",
        unclear.len()
    );
    if slowest >= hang_ms / 2 {
        return (
            ProbeVerdict::Inconclusive,
            format!("the server is slow to answer such requests anyway: {figures}"),
        );
    }
    match late {
        0 => (ProbeVerdict::NotDetected, figures),
        n if n == unclear.len() && n >= 3 => (ProbeVerdict::Confirmed, figures),
        _ => (ProbeVerdict::Inconclusive, figures),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn page(status: u16, body: &str) -> Exchange {
        Exchange {
            id: String::new(),
            intent: None,
            method: "GET".into(),
            url: "https://a.example.com/".into(),
            host: "a.example.com".into(),
            request_raw: String::new(),
            status: Some(status),
            response_head: format!("HTTP/1.1 {status}"),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: None,
            replay: None,
            visit: None,
            probe: None,
            callback: None,
            received: None,
            at: Utc::now(),
        }
    }

    fn timed(extra: impl Fn(usize, u64) -> u64) -> Judged {
        let all: Vec<Timed> = timing_schedule(2000)
            .into_iter()
            .enumerate()
            .map(|(i, d)| Timed {
                asked_ms: d,
                took_ms: extra(i, d),
            })
            .collect();
        judge_timing(&all)
    }

    #[test]
    fn a_delay_must_run_every_time_and_grow() {
        let is = |v, j: Judged| assert_eq!(j.0, v, "{}", j.1);
        is(ProbeVerdict::Confirmed, timed(|_, d| 80 + d));
        is(ProbeVerdict::Confirmed, timed(|_, d| 80 + 3 * d));
        // The target slows down steadily, which is no delay and hides none.
        is(
            ProbeVerdict::Confirmed,
            timed(|i, d| 80 + 300 * i as u64 + d),
        );
        is(ProbeVerdict::NotDetected, timed(|i, _| 80 + 300 * i as u64));
        is(ProbeVerdict::NotDetected, timed(|_, _| 80));
        // Slow whatever the number is, as when the payload costs a timeout.
        is(
            ProbeVerdict::Inconclusive,
            timed(|_, d| if d > 0 { 5000 } else { 80 }),
        );
        is(
            ProbeVerdict::Inconclusive,
            timed(|i, d| d + (i as u64 % 4) * 900),
        );
        is(
            ProbeVerdict::Inconclusive,
            timed(|i, d| if i == 3 { 80 } else { 80 + d }),
        );
    }

    #[test]
    fn a_page_must_follow_the_condition() {
        let sent = sent_words(&["' AND '71'='71".into(), "' AND '71'='72".into()]);
        let j = |n: [&str; 2], y: [&str; 2], f: [&str; 2]| {
            let p = |v: [&str; 2]| v.map(|b| page(200, b));
            judge_condition(&p(n), &p(y), &p(f), &sent).0
        };
        let (hit, miss) = ("Welcome back, lamp in stock", "Welcome, no result");
        assert_eq!(j([hit; 2], [hit; 2], [miss; 2]), ProbeVerdict::Confirmed);
        assert_eq!(j([miss; 2], [hit; 2], [miss; 2]), ProbeVerdict::Confirmed);
        // Only what was sent comes back, escaped.
        assert_eq!(
            j(
                ["results for x"; 2],
                ["results for x&#39; AND &#39;71&#39;=&#39;71"; 2],
                ["results for x&#39; AND &#39;71&#39;=&#39;72"; 2]
            ),
            ProbeVerdict::NotDetected
        );
        // A page that is another one every time.
        assert_eq!(
            j([hit, "a b c d e"], [hit, "f g"], [miss, "h i j"]),
            ProbeVerdict::Inconclusive
        );
        assert_eq!(
            j([hit; 2], ["one error"; 2], ["another fault entirely"; 2]),
            ProbeVerdict::Inconclusive
        );
    }

    #[test]
    fn a_token_must_matter_before_a_forged_one_counts() {
        let (me, no) = (page(200, "account of alice"), page(401, "log in"));
        let two = |e: &Exchange| vec![e.clone(), e.clone()];
        let v = |n: &Exchange, r: &Exchange, c: &Exchange| judge_token(&two(n), &two(r), &two(c)).0;
        assert_eq!(v(&me, &no, &me), ProbeVerdict::Confirmed);
        assert_eq!(v(&me, &no, &no), ProbeVerdict::NotDetected);
        assert_eq!(v(&me, &me, &me), ProbeVerdict::Inconclusive, "public page");
        assert_eq!(v(&no, &no, &no), ProbeVerdict::Inconclusive, "expired");
        // Some sites answer 200 to everyone and only the text differs.
        let guest = page(200, "please log in first");
        assert_eq!(v(&me, &guest, &guest), ProbeVerdict::NotDetected);
        assert_eq!(v(&me, &guest, &me), ProbeVerdict::Confirmed);
    }

    #[test]
    fn a_race_needs_a_limit_that_works_in_turn() {
        assert_eq!(judge_race(1, &[1, 4], Some(1)).0, ProbeVerdict::Confirmed);
        assert_eq!(judge_race(1, &[1, 1], Some(1)).0, ProbeVerdict::NotDetected);
        assert_eq!(judge_race(1, &[5], Some(3)).0, ProbeVerdict::Inconclusive);
        assert_eq!(judge_race(1, &[5], Some(0)).0, ProbeVerdict::Inconclusive);
        assert_eq!(judge_race(1, &[5], None).0, ProbeVerdict::Inconclusive);
    }

    #[test]
    fn a_hang_counts_only_against_the_same_bytes_answered_at_once() {
        let v = |c: &[u64], u: &[u64]| judge_desync(c, u, 6000).0;
        assert_eq!(v(&[90, 80, 95], &[6000; 3]), ProbeVerdict::Confirmed);
        assert_eq!(v(&[90, 80, 95], &[90; 3]), ProbeVerdict::NotDetected);
        assert_eq!(
            v(&[90, 80, 95], &[6000, 90, 6000]),
            ProbeVerdict::Inconclusive
        );
        assert_eq!(v(&[90, 6000, 95], &[6000; 3]), ProbeVerdict::Inconclusive);
        assert_eq!(v(&[90], &[6000]), ProbeVerdict::Inconclusive, "seen once");
    }

    #[test]
    fn a_probe_proves_only_its_own_classes() {
        let mut p = Probe {
            kind: ProbeKind::Timing,
            recipe: serde_json::Value::Null,
            changes_data: false,
            verdict: ProbeVerdict::Confirmed,
            reason: "r".into(),
            requests: vec![],
        };
        assert!(p.proves("SQL injection").is_ok());
        assert!(p.proves("idor").unwrap_err().contains("not idor"));
        p.verdict = ProbeVerdict::NotDetected;
        assert!(p.proves("sqli").unwrap_err().contains("not detected"));
    }
}
