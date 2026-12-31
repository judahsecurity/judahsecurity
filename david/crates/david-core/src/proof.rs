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

use crate::dedup::{is_access_control, normalize_class};
use crate::evidence::{Exchange, FILE, MIN_QUOTE_LEN, TrafficLedger};
use crate::finding::Verification;
use crate::probe::ProbeVerdict;
use crate::shown::{class_is_shown, control_says_nothing};
use crate::signals;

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
    /// `None` for a probe, which holds its own control.
    pub control: Option<Exchange>,
    /// An access-control finding: the exposure is that two identities get the
    /// same thing, so the owner still getting it is not the vulnerability.
    pub two_identities: bool,
}

/// Whether a response shows what the proof does: every quote, and injected
/// script that ran or a callback that came, if the proof is that.
fn shows(p: &Proof, ex: &Exchange) -> bool {
    p.quotes.iter().all(|q| ex.contains(q))
        && (!p.original.script_ran() || ex.script_ran())
        && p.original.received.is_some() == ex.received.is_some()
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
    // Callback addresses always differ, which does not make it another request.
    let (url, replay) = match (&a.callback, &b.callback) {
        (Some(from), Some(to)) => (
            from.swap(to, &a.url),
            a.replay
                .as_ref()
                .and_then(|r| from.swap_request(to, r).ok()),
        ),
        _ => (a.url.clone(), a.replay.clone()),
    };
    a.sent_method() == b.sent_method()
        && url == b.url
        && a.identity == b.identity
        && replay == b.replay
        && a.visit.as_ref().map(|v| &v.recipe) == b.visit.as_ref().map(|v| &v.recipe)
}

const NOT_REPEATABLE: &str = "cannot be sent again on its own (it was part of a race, or it was \
                              not recorded exactly as sent). For a race, cite a check_race probe";

impl Plan {
    /// The check for a finding of this vulnerability class.
    pub fn for_class(
        ledger: &TrafficLedger,
        request_ids: &[String],
        quotes: &[String],
        control: Option<&str>,
        vuln_type: &str,
    ) -> Result<Self, String> {
        // Parts of files explain a finding to its reader; the proof is in what
        // the target answered.
        let (files, sent): (Vec<_>, Vec<_>) = request_ids
            .iter()
            .cloned()
            .partition(|id| ledger.get(id).is_some_and(|e| e.method == FILE));
        if !files.is_empty() && sent.is_empty() {
            let real = |q: &&String| {
                q.len() >= MIN_QUOTE_LEN
                    && files
                        .iter()
                        .any(|id| ledger.get(id).is_some_and(|e| e.contains(q)))
            };
            return Err(match quotes.iter().find(|q| !real(q)) {
                _ if quotes.is_empty() => "no quote from the cited file".into(),
                Some(q) => format!("quote {q:?} is not in the cited file"),
                None => "the supplied file does say this, but nothing the target answered shows \
                         it. If the target runs, send a request that does and cite that too"
                    .into(),
            });
        }
        let request_ids = &sent[..];
        // A line of the source is not expected in an answer.
        let in_files = |q: &String| {
            files
                .iter()
                .any(|id| ledger.get(id).is_some_and(|e| e.contains(q)))
        };
        let quotes: Vec<String> = quotes.iter().filter(|q| !in_files(q)).cloned().collect();
        let quotes = &quotes[..];
        // A probe carries its own comparison. Requests cited next to it are
        // there for the reader.
        let probe = request_ids
            .iter()
            .filter_map(|id| ledger.get(id))
            .find(|e| e.probe.is_some());
        if let Some(original) = probe {
            if let Some(p) = &original.probe {
                p.proves(vuln_type)?;
            }
            return Ok(Self {
                proofs: vec![Proof {
                    original,
                    quotes: Vec::new(),
                }],
                control: None,
                two_identities: false,
            });
        }
        let bypass = normalize_class(vuln_type).as_deref() == Some("auth-bypass")
            && ledger.shows_auth_bypass(request_ids, control);
        let two_identities = is_access_control(vuln_type) && !bypass;
        let plan = Self::new(ledger, request_ids, quotes, control, two_identities)?;
        class_is_shown(ledger, &plan.proofs, vuln_type)?;
        Ok(plan)
    }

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
            let shown: BTreeSet<&str> = proofs.iter().filter_map(|p| p.original.party()).collect();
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
        if proofs.iter().any(|p| p.original.received.is_some()) {
            let came = ledger.map(|e| e.received.as_ref().is_some_and(|r| r.request == *id));
            if control.received.is_some() || came.contains(&true) {
                return Err(format!(
                    "control request {id} led to a callback too, so the callback does not show a \
                     vulnerability. Use a version whose payload cannot work"
                ));
            }
        }
        if proofs.iter().any(|p| shows(p, &control)) {
            return Err(format!(
                "the response to control request {id} contains the quoted text too, so the quotes \
                 do not show a vulnerability. Quote something only the vulnerable response has"
            ));
        }
        if let Some(why) = control_says_nothing(&proofs, &control) {
            return Err(format!(
                "control request {id} shows nothing: {why}. Use the same method with a normal \
                 value or, for something exposed to everyone, a path next to it that does not exist"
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
            control: Some(control),
            two_identities,
        })
    }

    /// Every request to send, in order: the proofs, then the control.
    pub fn requests(&self) -> impl Iterator<Item = &Exchange> {
        self.proofs.iter().map(|p| &p.original).chain(&self.control)
    }

    /// Judges the responses. `repeats` holds, in the order of `requests`, the
    /// recorded repeat, or why it could not be sent.
    pub fn judge(&self, repeats: &[Result<Exchange, String>]) -> Receipt {
        assert_eq!(repeats.len(), self.requests().count(), "one repeat each");
        let Some(original) = &self.control else {
            return self.judge_probe(&repeats[0]);
        };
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
                .map(|r| self.judge_control(original, r));
            check(Role::Control, original, r, judged)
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

    /// A probe judged itself when it was carried out again.
    fn judge_probe(&self, repeat: &Result<Exchange, String>) -> Receipt {
        let judged = repeat.as_ref().map_err(String::clone).and_then(|r| {
            let p = r.probe.as_ref().ok_or("the probe was not carried out")?;
            let outcome = match p.verdict {
                ProbeVerdict::Confirmed => Outcome::Shown,
                ProbeVerdict::NotDetected => Outcome::Absent,
                ProbeVerdict::Filtered | ProbeVerdict::Inconclusive => Outcome::Unclear,
            };
            Ok((outcome, p.reason.clone()))
        });
        let c = check(Role::Proof, &self.proofs[0].original, repeat, judged);
        let (verdict, how) = match c.outcome {
            Outcome::Shown => (
                Verdict::Reproduced,
                "carried out again, gave the same result",
            ),
            Outcome::Absent => (Verdict::Fixed, "no longer gives the result"),
            Outcome::Unclear => (Verdict::Inconclusive, "could not tell this time"),
        };
        Receipt {
            verdict,
            reason: format!("probe {} {how}: {}", c.request, c.note),
            checks: vec![c],
            by: None,
            at: Utc::now(),
        }
    }

    fn judge_control(&self, control: &Exchange, repeat: &Exchange) -> (Outcome, String) {
        if self.proofs.iter().any(|p| shows(p, repeat)) {
            return (
                Outcome::Shown,
                "the harmless request shows the quoted text too".into(),
            );
        }
        if repeat.received.is_some() {
            return (
                Outcome::Shown,
                "the harmless request led to a callback too".into(),
            );
        }
        if let Some(why) = unusable(repeat, control.status) {
            return (Outcome::Unclear, why);
        }
        if repeat.status != control.status {
            return (
                Outcome::Unclear,
                format!(
                    "answered {}, and {} when it was recorded",
                    code(repeat.status),
                    code(control.status)
                ),
            );
        }
        if let Some(why) = control_says_nothing(&self.proofs, repeat) {
            return (Outcome::Unclear, why);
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
    if let Some(w) = signals::waf(repeat) {
        return Some(format!(
            "{}, so this is not the application's answer",
            w.describe()
        ));
    }
    if status == 429 || (status >= 500 && Some(status) != recorded) {
        return Some(format!("the server answered {status}"));
    }
    None
}

fn judge_proof(p: &Proof, repeat: &Exchange) -> (Outcome, String) {
    if p.original.received.is_some() {
        // The answer to the request does not matter, only what came back. No
        // callback is never called a fix: the target may not reach the server.
        return if shows(p, repeat) {
            (
                Outcome::Shown,
                "sent again with a new address, and a callback came to that one".into(),
            )
        } else if repeat.received.is_some() {
            (
                Outcome::Unclear,
                "a callback came again, but without every quote".into(),
            )
        } else {
            (
                Outcome::Unclear,
                format!(
                    "sent again with a new address, answered {}, and no callback came. It may be \
                     fixed, or the target may not reach the callback server",
                    code(repeat.status)
                ),
            )
        };
    }
    if shows(p, repeat) {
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
    if p.original.script_ran() && !repeat.script_ran() {
        return (
            Outcome::Absent,
            "opened again, no injected script ran".into(),
        );
    }
    // An application may be fixed this way, and a new firewall looks the same.
    if signals::payload_turned_away(repeat) && !signals::payload_turned_away(&p.original) {
        return (
            Outcome::Unclear,
            format!(
                "the payload was refused with {}, by a filter or by the application; it does not \
                 say whether the weakness behind it is gone",
                code(repeat.status)
            ),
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
            visit: None,
            probe: None,
            callback: None,
            received: None,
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
    fn a_refused_payload_is_no_fix() {
        let url = "https://a.example.com/item?id=1%27%20OR%20%271%27=%271";
        let first = vec![ex(url, 500, ERROR, None), ex(SAFE, 200, "a lamp", None)];
        let p = plan_of(first, &["r1"], "error in your SQL syntax", false).unwrap();
        let again = |status| {
            let list = vec![
                ex(url, status, "Forbidden", None),
                ex(SAFE, 200, "a lamp", None),
            ];
            verdict(&p, list)
        };
        assert_eq!(again(403).0, Verdict::Inconclusive, "{}", again(403).1);
        assert_eq!(again(400).0, Verdict::Fixed);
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
}
