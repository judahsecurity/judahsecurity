//! Whether a vulnerability can be shown again, and whether a harmless request
//! behaves differently.
//!
//! A finding is confirmed only when its cited requests, sent a second time,
//! give the same result while a control request does not. The same check run
//! later is a retest: it tells a vulnerability that is still there from one
//! that is fixed. This module plans the check and judges the responses; it
//! sends nothing and asks no model.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::evidence::{Exchange, TrafficLedger};
use crate::finding::Verification;

/// Requests of one finding that are sent again. Each one costs the target a
/// request, and a proof that needs more is not a specific one.
pub const MAX_PROOF_REQUESTS: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// Shown again, and the control behaved differently.
    Reproduced,
    /// Not shown any more, while the control still works.
    Fixed,
    /// The check could not tell.
    Inconclusive,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Reproduced => "reproduced",
            Verdict::Fixed => "fixed",
            Verdict::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Proof,
    Control,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// The response shows the vulnerability.
    Shown,
    /// A usable response that does not show it.
    Absent,
    /// No usable response.
    Unclear,
}

/// One request sent again and what came back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub role: Role,
    /// The recorded request that was repeated.
    pub request: String,
    /// Id of the repeat, if it was sent.
    pub repeat: Option<String>,
    pub identity: Option<String>,
    pub status: Option<u16>,
    pub outcome: Outcome,
    pub note: String,
}

/// The result of one check, kept with the finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub verdict: Verdict,
    pub reason: String,
    pub checks: Vec<Check>,
    /// Who asked for a retest; `None` for the check made during the run.
    #[serde(default)]
    pub by: Option<String>,
    pub at: DateTime<Utc>,
}

impl Receipt {
    pub fn inconclusive(reason: impl Into<String>) -> Self {
        Self {
            verdict: Verdict::Inconclusive,
            reason: reason.into(),
            checks: Vec::new(),
            by: None,
            at: Utc::now(),
        }
    }
}

/// A cited request and the quotes its recorded response contains.
#[derive(Debug, Clone)]
pub struct Proof {
    pub original: Exchange,
    pub quotes: Vec<String>,
}

/// What has to be sent to check a finding.
#[derive(Debug, Clone)]
pub struct Plan {
    pub proofs: Vec<Proof>,
    pub control: Exchange,
    /// An access-control finding: the exposure is that two identities get the
    /// same thing, so the owner still getting it is not the vulnerability.
    pub two_identities: bool,
    /// A proof by difference (blind and timing bugs, where no quote shows
    /// the vulnerability): `proofs` is the variant group, with no quotes,
    /// and this the baseline group, `control` being its first request.
    pub baseline: Vec<Exchange>,
}

/// Token-set similarity of two bodies (alphanumeric words of 3+ characters).
pub fn similarity(a: &str, b: &str) -> f64 {
    let tokens = |s: &str| -> BTreeSet<String> {
        s.split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.len() >= 3)
            .map(str::to_ascii_lowercase)
            .collect()
    };
    let (ta, tb) = (tokens(a), tokens(b));
    if ta.is_empty() && tb.is_empty() {
        return if a.trim() == b.trim() { 1.0 } else { 0.0 };
    }
    let inter = ta.intersection(&tb).count() as f64;
    let union = ta.union(&tb).count() as f64;
    inter / union
}

/// Requests in each group of a differential proof, at least: one answer
/// alone cannot tell a difference from noise.
pub const DIFF_MIN_GROUP: usize = 2;
/// Extra time, in ms, every response of the slower group must take.
pub const DIFF_SLOW_MS: u64 = 1_500;
/// How far below the groups' own consistency their similarity must be.
pub const DIFF_MARGIN: f64 = 0.05;

/// How two groups of responses differ: status, content beyond the groups'
/// own variation, or time. `Err` says why they do not differ enough.
pub fn difference(a: &[&Exchange], b: &[&Exchange]) -> Result<String, String> {
    let within = |g: &[&Exchange]| -> f64 {
        let mut m: f64 = 1.0;
        for (i, x) in g.iter().enumerate() {
            for y in &g[i + 1..] {
                m = m.min(similarity(&x.response_body, &y.response_body));
            }
        }
        m
    };
    let consistency = within(a).min(within(b));
    let mut across: f64 = 0.0;
    for x in a {
        for y in b {
            across = across.max(similarity(&x.response_body, &y.response_body));
        }
    }
    let statuses =
        |g: &[&Exchange]| -> BTreeSet<u16> { g.iter().filter_map(|e| e.status).collect() };
    let (sa, sb) = (statuses(a), statuses(b));
    let span = |g: &[&Exchange]| {
        let t = g.iter().map(|e| e.elapsed_ms);
        (t.clone().min().unwrap_or(0), t.max().unwrap_or(0))
    };
    let ((fast_a, slow_a), (fast_b, slow_b)) = (span(a), span(b));
    let mut why = Vec::new();
    if sa.is_disjoint(&sb) {
        why.push(format!("status {sa:?} against {sb:?}"));
    }
    if across < consistency - DIFF_MARGIN {
        why.push(format!(
            "content: at most {across:.2} alike across the groups, at least {consistency:.2} within them"
        ));
    }
    if fast_b >= slow_a + DIFF_SLOW_MS || fast_a >= slow_b + DIFF_SLOW_MS {
        why.push(format!(
            "time: {fast_a}-{slow_a} ms against {fast_b}-{slow_b} ms"
        ));
    }
    if why.is_empty() {
        return Err(format!(
            "the groups are not answered differently enough (status {sa:?} against {sb:?}, \
             {across:.2} alike across against {consistency:.2} within, {fast_a}-{slow_a} ms \
             against {fast_b}-{slow_b} ms)"
        ));
    }
    Ok(why.join("; "))
}

fn contains_all(ex: &Exchange, quotes: &[String]) -> bool {
    quotes.iter().all(|q| ex.contains(q))
}

fn who(ex: &Exchange) -> &str {
    ex.identity.as_deref().unwrap_or("anonymous")
}

fn first_segment(url: &url::Url) -> Option<String> {
    let mut parts = url.path_segments()?.filter(|s| !s.is_empty());
    let first = parts.next()?;
    // A single segment is often the value under test, as in /1001.
    parts.next().is_some().then(|| first.to_string())
}

/// Whether the control exercises the same part of the application.
fn related(proof: &Exchange, control: &Exchange) -> bool {
    let (Ok(p), Ok(c)) = (url::Url::parse(&proof.url), url::Url::parse(&control.url)) else {
        return false;
    };
    p.origin() == c.origin() && (p.path() == c.path() || first_segment(&p) == first_segment(&c))
}

fn same_request(a: &Exchange, b: &Exchange) -> bool {
    a.method == b.method && a.url == b.url && a.identity == b.identity && a.replay == b.replay
}

const NOT_REPEATABLE: &str = "cannot be sent again on its own (it was part of a race, or it was \
                              not recorded exactly as sent)";

impl Plan {
    /// Works out the check, or says why the citations do not allow one.
    pub fn new(
        ledger: &TrafficLedger,
        request_ids: &[String],
        quotes: &[String],
        control: Option<&str>,
        two_identities: bool,
    ) -> Result<Self, String> {
        if let Verification::Unverified(why) = ledger.verify(request_ids, quotes) {
            return Err(why);
        }
        if two_identities {
            ledger.verify_identities(request_ids)?;
        }
        let mut proofs: Vec<Proof> = Vec::new();
        for id in request_ids {
            if proofs.iter().any(|p| p.original.id == *id) {
                continue;
            }
            let original = ledger
                .get(id)
                .ok_or(format!("request {id} does not exist"))?;
            let held: Vec<String> = quotes
                .iter()
                .filter(|q| !q.trim().is_empty() && original.contains(q))
                .cloned()
                .collect();
            if !held.is_empty() {
                proofs.push(Proof {
                    original,
                    quotes: held,
                });
            }
        }
        if proofs.len() > MAX_PROOF_REQUESTS {
            return Err(format!(
                "{} cited responses contain a quote; cite only the requests the proof needs, \
                 at most {MAX_PROOF_REQUESTS}",
                proofs.len()
            ));
        }
        if two_identities {
            let shown: BTreeSet<&str> = proofs.iter().map(|p| who(&p.original)).collect();
            if shown.len() < 2 {
                return Err(
                    "an access-control finding needs a quote that appears in the responses of two \
                     different identities, such as the owner's data in the other account's response"
                        .into(),
                );
            }
        }
        let control = control.map(str::trim).filter(|c| !c.is_empty()).ok_or(
            "no control request cited: give control_request_id, a harmless version of the request \
             whose response does not show the vulnerability",
        )?;
        let control = ledger
            .get(control)
            .ok_or(format!("control request {control} does not exist"))?;
        let id = &control.id;
        if control.status.is_none() {
            return Err(format!("control request {id} got no response"));
        }
        if proofs.iter().any(|p| same_request(&p.original, &control)) {
            return Err(format!(
                "control request {id} is the same request as the proof"
            ));
        }
        if proofs.iter().any(|p| contains_all(&control, &p.quotes)) {
            return Err(format!(
                "the response to control request {id} contains the quoted text too, so the quotes \
                 do not show a vulnerability. Quote something only the vulnerable response has"
            ));
        }
        if !proofs.iter().any(|p| related(&p.original, &control)) {
            return Err(format!(
                "control request {id} goes to a different part of the application; use a harmless \
                 request to the same endpoint"
            ));
        }
        for ex in proofs.iter().map(|p| &p.original).chain([&control]) {
            if ex.replay.is_none() {
                return Err(format!("request {} {NOT_REPEATABLE}", ex.id));
            }
        }
        Ok(Self {
            proofs,
            control,
            two_identities,
            baseline: Vec::new(),
        })
    }

    /// A proof by difference: the `variant` requests (the ones that show the
    /// bug) answered alike, the harmless `baseline` requests alike, and the
    /// two groups differently. For blind and timing bugs, which no quote shows.
    pub fn differential(
        ledger: &TrafficLedger,
        variant: &[String],
        baseline: &[String],
    ) -> Result<Self, String> {
        let get = |ids: &[String], what: &str| -> Result<Vec<Exchange>, String> {
            let mut seen = BTreeSet::new();
            let ids: Vec<&String> = ids.iter().filter(|id| seen.insert(id.as_str())).collect();
            if ids.len() < DIFF_MIN_GROUP {
                return Err(format!(
                    "a proof by difference needs at least {DIFF_MIN_GROUP} {what} requests, so a \
                     one-off answer cannot pass for a difference"
                ));
            }
            ids.into_iter()
                .map(|id| match ledger.get(id) {
                    Some(e) if e.status.is_some() => Ok(e),
                    Some(_) => Err(format!("request {id} got no response")),
                    None => Err(format!("request {id} does not exist")),
                })
                .collect()
        };
        let (v, b) = (get(variant, "variant")?, get(baseline, "baseline")?);
        if v.len() + b.len() > MAX_PROOF_REQUESTS {
            return Err(format!(
                "a proof by difference may cite at most {MAX_PROOF_REQUESTS} requests in all"
            ));
        }
        if let Some(e) = v.iter().find(|e| b.iter().any(|x| x.id == e.id)) {
            return Err(format!("request {} is in both groups", e.id));
        }
        let place = |e: &Exchange| {
            (
                e.host.clone(),
                crate::dedup::normalize_endpoint(&e.url).unwrap_or_default(),
                e.identity.clone(),
            )
        };
        let p0 = place(&v[0]);
        if v.iter().chain(&b).any(|e| place(e) != p0) {
            return Err(
                "the requests of a proof by difference must go to one host and path, as one \
                 identity"
                    .into(),
            );
        }
        difference(&v.iter().collect::<Vec<_>>(), &b.iter().collect::<Vec<_>>())?;
        for ex in v.iter().chain(&b) {
            if ex.replay.is_none() {
                return Err(format!("request {} {NOT_REPEATABLE}", ex.id));
            }
        }
        Ok(Self {
            proofs: v
                .into_iter()
                .map(|original| Proof {
                    original,
                    quotes: Vec::new(),
                })
                .collect(),
            control: b[0].clone(),
            two_identities: false,
            baseline: b,
        })
    }

    /// The plan for a finding's citations: a proof by difference when it
    /// cites baseline requests, otherwise quotes and a control.
    pub fn for_citations(
        ledger: &TrafficLedger,
        request_ids: &[String],
        quotes: &[String],
        control: Option<&str>,
        baseline: &[String],
        two_identities: bool,
    ) -> Result<Self, String> {
        if baseline.is_empty() {
            return Self::new(ledger, request_ids, quotes, control, two_identities);
        }
        if two_identities {
            return Err(
                "an access-control finding is shown by quotes in two identities' responses, not \
                 by difference"
                    .into(),
            );
        }
        Self::differential(ledger, request_ids, baseline)
    }

    pub fn is_differential(&self) -> bool {
        !self.baseline.is_empty()
    }

    /// Every request to send, in order: the proofs, then the control (or the
    /// baseline group).
    pub fn requests(&self) -> impl Iterator<Item = &Exchange> {
        let controls: Vec<&Exchange> = if self.is_differential() {
            self.baseline.iter().collect()
        } else {
            vec![&self.control]
        };
        self.proofs.iter().map(|p| &p.original).chain(controls)
    }

    /// Judges the responses. `repeats` holds, in the order of `requests`, the
    /// recorded repeat, or why it could not be sent.
    pub fn judge(&self, repeats: &[Result<Exchange, String>]) -> Receipt {
        if self.is_differential() {
            return self.judge_difference(repeats);
        }
        assert_eq!(repeats.len(), self.proofs.len() + 1, "one repeat each");
        let (proof_repeats, control_repeat) = repeats.split_at(self.proofs.len());
        let mut checks: Vec<Check> = self
            .proofs
            .iter()
            .zip(proof_repeats)
            .map(|(p, r)| {
                let judged = r.as_ref().map_err(String::clone).map(|r| judge_proof(p, r));
                check(Role::Proof, &p.original, r, judged)
            })
            .collect();
        let control = {
            let r = &control_repeat[0];
            let judged = r
                .as_ref()
                .map_err(String::clone)
                .map(|r| self.judge_control(r));
            check(Role::Control, &self.control, r, judged)
        };
        let (verdict, reason) = self.conclude(&checks, &control);
        checks.push(control);
        Receipt {
            verdict,
            reason,
            checks,
            by: None,
            at: Utc::now(),
        }
    }

    /// A proof by difference sent again: the same difference reproduces it;
    /// usable answers that no longer differ mean fixed.
    fn judge_difference(&self, repeats: &[Result<Exchange, String>]) -> Receipt {
        let originals: Vec<&Exchange> = self.requests().collect();
        assert_eq!(repeats.len(), originals.len(), "one repeat each");
        let n = self.proofs.len();
        let mut checks: Vec<Check> = originals
            .iter()
            .zip(repeats)
            .enumerate()
            .map(|(k, (o, r))| {
                let role = if k < n { Role::Proof } else { Role::Control };
                let judged = r.as_ref().map_err(String::clone).map(|r| {
                    match unusable(r, o.status) {
                        Some(why) => (Outcome::Unclear, why),
                        // A baseline that changed (a block page, a logout) is
                        // no comparison, so nothing reads as fixed through it.
                        None if role == Role::Control && r.status != o.status => (
                            Outcome::Unclear,
                            format!(
                                "answered {}, and {} when it was recorded",
                                code(r.status),
                                code(o.status)
                            ),
                        ),
                        None if role == Role::Proof => (Outcome::Shown, "answered".into()),
                        None => (Outcome::Absent, "answered".into()),
                    }
                });
                check(role, o, r, judged)
            })
            .collect();
        let (verdict, reason) =
            if let Some(c) = checks.iter().find(|c| c.outcome == Outcome::Unclear) {
                (
                    Verdict::Inconclusive,
                    format!("request {} could not be checked: {}", c.request, c.note),
                )
            } else {
                let got: Vec<&Exchange> = repeats.iter().filter_map(|r| r.as_ref().ok()).collect();
                let (v, b) = got.split_at(n);
                match difference(v, b) {
                    Ok(how) => (
                        Verdict::Reproduced,
                        format!("sent again, the two groups still differ: {how}"),
                    ),
                    Err(why) => {
                        for c in checks.iter_mut().take(n) {
                            c.outcome = Outcome::Absent;
                            c.note = "answered like the baseline".into();
                        }
                        (
                            Verdict::Fixed,
                            format!("sent again, the variant requests no longer stand out: {why}"),
                        )
                    }
                }
            };
        Receipt {
            verdict,
            reason,
            checks,
            by: None,
            at: Utc::now(),
        }
    }

    fn judge_control(&self, repeat: &Exchange) -> (Outcome, String) {
        if self.proofs.iter().any(|p| contains_all(repeat, &p.quotes)) {
            return (
                Outcome::Shown,
                "the harmless request shows the quoted text too".into(),
            );
        }
        if let Some(why) = unusable(repeat, self.control.status) {
            return (Outcome::Unclear, why);
        }
        if repeat.status != self.control.status {
            return (
                Outcome::Unclear,
                format!(
                    "answered {}, and {} when it was recorded",
                    code(repeat.status),
                    code(self.control.status)
                ),
            );
        }
        (Outcome::Absent, "answered as before".into())
    }

    fn conclude(&self, checks: &[Check], control: &Check) -> (Verdict, String) {
        let inconclusive = |why: String| (Verdict::Inconclusive, why);
        if let Some(c) = checks.iter().find(|c| c.outcome == Outcome::Unclear) {
            return inconclusive(format!(
                "request {} could not be checked: {}",
                c.request, c.note
            ));
        }
        if control.outcome != Outcome::Absent {
            return inconclusive(format!(
                "control request {} does not serve as a comparison: {}",
                control.request, control.note
            ));
        }
        let (shown, gone): (Vec<&Check>, Vec<&Check>) =
            checks.iter().partition(|c| c.outcome == Outcome::Shown);
        if gone.is_empty() {
            return (
                Verdict::Reproduced,
                format!(
                    "sent again, {} gave the same result, and control request {} did not",
                    ids(&shown),
                    control.request
                ),
            );
        }
        let still_exposed = if self.two_identities {
            let holders: BTreeSet<_> = shown.iter().map(|c| c.identity.as_deref()).collect();
            holders.len() >= 2
        } else {
            !shown.is_empty()
        };
        if still_exposed {
            return inconclusive(format!(
                "only part of the proof still works: {} gave the same result, {} did not",
                ids(&shown),
                ids(&gone)
            ));
        }
        // An expired session or a block looks like a fix. So each account whose
        // request stopped working must have got something else through.
        for g in &gone {
            let works = shown.iter().any(|s| s.identity == g.identity)
                || (control.identity == g.identity
                    && !matches!(control.status, Some(401 | 403 | 407)));
            if !works {
                return inconclusive(format!(
                    "request {} no longer shows it, but nothing else sent as {} got a normal \
                     answer, so an expired session or a block cannot be ruled out",
                    g.request,
                    g.identity.as_deref().unwrap_or("anonymous")
                ));
            }
        }
        (
            Verdict::Fixed,
            format!(
                "{} no longer gave the result, and control request {} still works",
                ids(&gone),
                control.request
            ),
        )
    }
}

fn ids(checks: &[&Check]) -> String {
    checks
        .iter()
        .map(|c| c.request.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn code(status: Option<u16>) -> String {
    status.map_or("no status".into(), |s| s.to_string())
}

fn check(
    role: Role,
    original: &Exchange,
    repeat: &Result<Exchange, String>,
    judged: Result<(Outcome, String), String>,
) -> Check {
    let (outcome, note) = judged.unwrap_or_else(|why| (Outcome::Unclear, why));
    let repeat = repeat.as_ref().ok();
    Check {
        role,
        request: original.id.clone(),
        repeat: repeat.map(|r| r.id.clone()),
        identity: original.identity.clone(),
        status: repeat.and_then(|r| r.status),
        outcome,
        note,
    }
}

/// Why a response says nothing about the application's behaviour.
fn unusable(repeat: &Exchange, recorded: Option<u16>) -> Option<String> {
    let Some(status) = repeat.status else {
        return Some(format!(
            "no response: {}",
            repeat.error.as_deref().unwrap_or("unknown error")
        ));
    };
    if let Some(e) = &repeat.error {
        return Some(e.clone());
    }
    if status == 429 || (status >= 500 && Some(status) != recorded) {
        return Some(format!("the server answered {status}"));
    }
    None
}

fn judge_proof(p: &Proof, repeat: &Exchange) -> (Outcome, String) {
    if contains_all(repeat, &p.quotes) {
        return if repeat.status == p.original.status {
            (
                Outcome::Shown,
                "same status, and every quote is there again".into(),
            )
        } else {
            (
                Outcome::Unclear,
                format!(
                    "the quotes are there again, but with status {} instead of {}",
                    code(repeat.status),
                    code(p.original.status)
                ),
            )
        };
    }
    if let Some(why) = unusable(repeat, p.original.status) {
        return (Outcome::Unclear, why);
    }
    if repeat.body_truncated {
        return (
            Outcome::Unclear,
            "the response is too long to be sure a quote is missing".into(),
        );
    }
    let missing = p.quotes.iter().find(|q| !repeat.contains(q));
    (
        Outcome::Absent,
        format!(
            "answered {} without the quote {:?}",
            code(repeat.status),
            missing.map(String::as_str).unwrap_or_default()
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::Replayable;

    const URL: &str = "https://a.example.com/item?id=1'";
    const SAFE: &str = "https://a.example.com/item?id=1";
    const ERROR: &str = "You have an error in your SQL syntax";

    fn ex(url: &str, status: u16, body: &str, identity: Option<&str>) -> Exchange {
        Exchange {
            id: String::new(),
            intent: None,
            method: "GET".into(),
            url: url.into(),
            host: "a.example.com".into(),
            request_raw: String::new(),
            status: Some(status),
            response_head: format!("HTTP/1.1 {status}\nserver: nginx/1.18.0"),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: identity.map(str::to_string),
            replay: Some(Replayable::default()),
            at: Utc::now(),
        }
    }

    fn plan_of(
        list: Vec<Exchange>,
        proofs: &[&str],
        quote: &str,
        two: bool,
    ) -> Result<Plan, String> {
        let l = TrafficLedger::new();
        let control = format!("r{}", list.len());
        for e in list {
            l.record(e);
        }
        let ids: Vec<String> = proofs.iter().map(|s| s.to_string()).collect();
        Plan::new(&l, &ids, &[quote.to_string()], Some(&control), two)
    }

    fn sqli() -> Plan {
        plan_of(
            vec![ex(URL, 500, ERROR, None), ex(SAFE, 200, "a lamp", None)],
            &["r1"],
            "error in your SQL syntax",
            false,
        )
        .unwrap()
    }

    fn verdict(p: &Plan, repeats: Vec<Exchange>) -> (Verdict, String) {
        let r = p.judge(&repeats.into_iter().map(Ok).collect::<Vec<_>>());
        (r.verdict, r.reason)
    }

    #[test]
    fn reproduced_fixed_and_everything_between() {
        let p = sqli();
        let (bug, ok) = (
            || ex(URL, 500, ERROR, None),
            || ex(SAFE, 200, "a lamp", None),
        );
        assert_eq!(verdict(&p, vec![bug(), ok()]).0, Verdict::Reproduced);
        assert_eq!(
            verdict(&p, vec![ex(URL, 400, "bad id", None), ok()]).0,
            Verdict::Fixed
        );

        let unclear = |repeats: Vec<Exchange>, why: &str| {
            let (v, reason) = verdict(&p, repeats);
            assert_eq!(v, Verdict::Inconclusive, "{reason}");
            assert!(reason.contains(why), "{reason}");
        };
        // The application is down or refuses everything: not a fix.
        unclear(
            vec![ex(URL, 400, "bad id", None), ex(SAFE, 503, "", None)],
            "the server answered 503",
        );
        unclear(
            vec![
                ex(URL, 403, "blocked", None),
                ex(SAFE, 403, "blocked", None),
            ],
            "answered 403, and 200 when it was recorded",
        );
        unclear(vec![ex(URL, 429, "", None), ok()], "answered 429");
        unclear(vec![ex(URL, 502, "", None), ok()], "answered 502");
        // The harmless request shows it too: the page always says that.
        unclear(
            vec![bug(), ex(SAFE, 200, ERROR, None)],
            "harmless request shows the quoted text",
        );
        unclear(vec![ex(URL, 200, ERROR, None), ok()], "with status 200");
        let mut long = ex(URL, 500, "x", None);
        long.body_truncated = true;
        unclear(vec![long, ok()], "too long");
        let mut dead = ex(URL, 500, "", None);
        (dead.status, dead.error) = (None, Some("connection refused".into()));
        unclear(vec![dead, ok()], "connection refused");

        let r = p.judge(&[Err("account bob was not given".into()), Ok(ok())]);
        assert_eq!(r.verdict, Verdict::Inconclusive);
        assert!(r.reason.contains("account bob was not given"));
        assert_eq!(r.checks[0].repeat, None);
    }

    #[test]
    fn citations_that_allow_no_check() {
        let q = "error in your SQL syntax";
        let bug = || ex(URL, 500, ERROR, None);
        let refused = |list: Vec<Exchange>, quote: &str, why: &str| {
            let e = plan_of(list, &["r1"], quote, false).unwrap_err();
            assert!(e.contains(why), "{e}");
        };
        refused(vec![bug(), bug()], q, "same request as the proof");
        refused(
            vec![bug(), ex(SAFE, 200, "ok", None)],
            "nginx/1.18.0",
            "contains the quoted text too",
        );
        let elsewhere = ex("https://a.example.com/shop/cart", 200, "ok", None);
        let deep = ex("https://a.example.com/api/item?id=1'", 500, ERROR, None);
        refused(
            vec![deep.clone(), elsewhere],
            q,
            "different part of the application",
        );
        let mut other_origin = ex(SAFE, 200, "ok", None);
        other_origin.url = "https://a.example.com:8443/item?id=1".into();
        refused(
            vec![bug(), other_origin],
            q,
            "different part of the application",
        );
        let mut race = bug();
        race.replay = None;
        refused(
            vec![race, ex(SAFE, 200, "ok", None)],
            q,
            "cannot be sent again",
        );

        let l = TrafficLedger::new();
        l.record(bug());
        let plan = |c: Option<&str>| Plan::new(&l, &["r1".into()], &[q.into()], c, false);
        assert!(plan(None).unwrap_err().contains("no control request"));
        assert!(plan(Some(" ")).unwrap_err().contains("no control request"));
        assert!(plan(Some("r9")).unwrap_err().contains("does not exist"));
    }

    #[test]
    fn a_fixed_idor_still_shows_the_owner_their_data() {
        const ORDER: &str = "https://a.example.com/orders/1001";
        const OWN: &str = "https://a.example.com/orders/2002";
        const DATA: &str = "order for alice@example.com";
        let (alice, bob) = (Some("alice"), Some("bob"));
        let list = |control| {
            vec![
                ex(ORDER, 200, DATA, alice),
                ex(ORDER, 200, DATA, bob),
                control,
            ]
        };
        let bobs = || ex(OWN, 200, "order for bob", bob);
        let p = plan_of(list(bobs()), &["r1", "r2"], "alice@example.com", true).unwrap();
        assert_eq!(verdict(&p, list(bobs())).0, Verdict::Reproduced);
        let fixed = vec![
            ex(ORDER, 200, DATA, alice),
            ex(ORDER, 403, "not yours", bob),
            bobs(),
        ];
        assert_eq!(verdict(&p, fixed).0, Verdict::Fixed);

        // The control never showed that bob's session works.
        let anon = || ex(ORDER, 401, "log in", None);
        let p = plan_of(list(anon()), &["r1", "r2"], "alice@example.com", true).unwrap();
        assert_eq!(verdict(&p, list(anon())).0, Verdict::Reproduced);
        let (v, why) = verdict(
            &p,
            vec![
                ex(ORDER, 200, DATA, alice),
                ex(ORDER, 401, "log in", bob),
                anon(),
            ],
        );
        assert_eq!(v, Verdict::Inconclusive);
        assert!(why.contains("expired session"), "{why}");

        // The quote has to be in both accounts' responses.
        let e = plan_of(
            vec![
                ex(ORDER, 200, DATA, alice),
                ex(ORDER, 200, "nothing", bob),
                bobs(),
            ],
            &["r1", "r2"],
            "alice@example.com",
            true,
        )
        .unwrap_err();
        assert!(e.contains("two different identities"), "{e}");
    }

    #[test]
    fn half_a_proof_is_neither_reproduced_nor_fixed() {
        let other = "https://a.example.com/item?id=2'";
        let p = plan_of(
            vec![
                ex(URL, 500, ERROR, None),
                ex(other, 500, ERROR, None),
                ex(SAFE, 200, "a lamp", None),
            ],
            &["r1", "r2", "r1"],
            "error in your SQL syntax",
            false,
        )
        .unwrap();
        assert_eq!(p.proofs.len(), 2, "a repeated id counts once");
        let (v, why) = verdict(
            &p,
            vec![
                ex(URL, 500, ERROR, None),
                ex(other, 400, "bad id", None),
                ex(SAFE, 200, "a lamp", None),
            ],
        );
        assert_eq!(v, Verdict::Inconclusive);
        assert!(why.contains("only part"), "{why}");
    }

    const ITEM: &str = "Blue mug ceramic holds 350 ml dishwasher safe ships tomorrow";
    const NONE: &str = "No products match your search try another word";

    fn timed(url: &str, status: u16, body: &str, ms: u64) -> Exchange {
        Exchange {
            elapsed_ms: ms,
            ..ex(url, status, body, None)
        }
    }

    fn ids(l: &TrafficLedger, v: Vec<Exchange>) -> Vec<String> {
        v.into_iter().map(|e| l.record(e)).collect()
    }

    const TRUE1: &str = "https://a.example.com/item?id=1%20and%201=1";
    const TRUE2: &str = "https://a.example.com/item?id=1%20and%202=2";
    const FALSE1: &str = "https://a.example.com/item?id=1%20and%201=2";
    const FALSE2: &str = "https://a.example.com/item?id=1%20and%202=3";

    /// Boolean blind: true conditions show the item, false ones do not.
    fn blind(l: &TrafficLedger) -> (Vec<String>, Vec<String>) {
        let v = ids(
            l,
            vec![timed(TRUE1, 200, ITEM, 40), timed(TRUE2, 200, ITEM, 50)],
        );
        let b = ids(
            l,
            vec![timed(FALSE1, 200, NONE, 45), timed(FALSE2, 200, NONE, 42)],
        );
        (v, b)
    }

    #[test]
    fn a_difference_is_a_proof_only_when_it_is_consistent_and_large() {
        let l = TrafficLedger::new();
        let (v, b) = blind(&l);
        let p = Plan::differential(&l, &v, &b).unwrap();
        assert!(p.is_differential());
        assert_eq!(p.requests().count(), 4);
        assert!(
            difference(
                &p.proofs.iter().map(|p| &p.original).collect::<Vec<_>>(),
                &p.baseline.iter().collect::<Vec<_>>()
            )
            .unwrap()
            .starts_with("content")
        );

        let refused = |v: &[String], b: &[String], why: &str| {
            let e = Plan::differential(&l, v, b).unwrap_err();
            assert!(e.contains(why), "{e}");
        };
        // One answer each could be noise.
        refused(&v[..1], &b, "at least 2 variant");
        refused(&v, &[b[0].clone(), b[0].clone()], "at least 2 baseline");
        // Answered alike.
        let alike = ids(
            &l,
            vec![timed(FALSE1, 200, ITEM, 40), timed(FALSE2, 200, ITEM, 41)],
        );
        refused(&v, &alike, "not answered differently enough");
        // Another endpoint is no comparison.
        let elsewhere = ids(
            &l,
            vec![
                timed("https://a.example.com/search?q=1", 200, NONE, 1),
                timed("https://a.example.com/search?q=2", 200, NONE, 1),
            ],
        );
        refused(&v, &elsewhere, "one host and path");
        // A request in both groups.
        refused(&v, &[v[0].clone(), b[0].clone()], "in both groups");
        // Time and status count as differences too.
        let slow = ids(
            &l,
            vec![
                timed(TRUE1, 200, NONE, 5_100),
                timed(TRUE2, 200, NONE, 5_050),
            ],
        );
        assert!(Plan::differential(&l, &slow, &b).is_ok());
        let errors = ids(
            &l,
            vec![timed(TRUE1, 500, NONE, 40), timed(TRUE2, 500, NONE, 40)],
        );
        assert!(Plan::differential(&l, &errors, &b).is_ok());
        // Quotes and a control are not needed, and access control is refused.
        assert!(
            Plan::for_citations(&l, &v, &[], None, &b, false)
                .unwrap()
                .is_differential()
        );
        assert!(
            Plan::for_citations(&l, &v, &[], None, &b, true)
                .unwrap_err()
                .contains("not by difference")
        );
    }

    #[test]
    fn a_difference_sent_again_is_reproduced_fixed_or_unclear() {
        let l = TrafficLedger::new();
        let (v, b) = blind(&l);
        let p = Plan::differential(&l, &v, &b).unwrap();
        let send = |bodies: [(u16, &str); 4]| {
            let urls = [TRUE1, TRUE2, FALSE1, FALSE2];
            let repeats: Vec<Result<Exchange, String>> = urls
                .iter()
                .zip(bodies)
                .map(|(u, (s, body))| Ok(timed(u, s, body, 40)))
                .collect();
            p.judge(&repeats)
        };
        let r = send([(200, ITEM), (200, ITEM), (200, NONE), (200, NONE)]);
        assert_eq!(r.verdict, Verdict::Reproduced, "{}", r.reason);
        assert_eq!(r.checks.len(), 4);
        assert_eq!(r.checks[2].role, Role::Control);

        let r = send([(200, NONE), (200, NONE), (200, NONE), (200, NONE)]);
        assert_eq!(r.verdict, Verdict::Fixed, "{}", r.reason);
        assert!(r.checks[..2].iter().all(|c| c.outcome == Outcome::Absent));

        // A block page for everything is not a fix: the baseline changed.
        let r = send([
            (403, "blocked"),
            (403, "blocked"),
            (403, "blocked"),
            (403, "blocked"),
        ]);
        assert_eq!(r.verdict, Verdict::Inconclusive, "{}", r.reason);
        // Neither is a server that is down.
        let r = send([(200, ITEM), (503, "down"), (200, NONE), (200, NONE)]);
        assert_eq!(r.verdict, Verdict::Inconclusive, "{}", r.reason);
        let mut repeats: Vec<Result<Exchange, String>> = vec![Ok(timed(TRUE1, 200, ITEM, 1)); 3];
        repeats.push(Err("timed out".into()));
        assert_eq!(p.judge(&repeats).verdict, Verdict::Inconclusive);
    }
}
