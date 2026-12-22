//! Retest mode: is a known finding still there, fixed, or impossible to tell?
//!
//! 1. **Replay.** When the finding carries David's recorded proof (the exact
//!    request and the quotes that proved it) and it can be sent safely (a
//!    read, or writes allowed, and no test account's session is needed), the
//!    request is sent again:
//!    - every quote is back: **reproduced**;
//!    - a normal answer without any of the quotes, twice in a row (one reply
//!      can be a fluke): **fixed**;
//!    - anything else (no answer, a server error, a rate limit, some quotes
//!      but not all, two replies that disagree): inconclusive.
//! 2. **Retester.** Without a usable proof, or after an inconclusive replay,
//!    one worker retests the finding from its write-up and ends with
//!    `retest_verdict`. Code checks the claim:
//!    - reproduced needs the same verified evidence as a new finding (quotes
//!      in responses from this retest, two identities for access control);
//!    - fixed needs at least two new requests to the finding's host and path
//!      that got normal answers, none containing the original evidence;
//!    - otherwise the verdict is inconclusive.
//!
//! The result maps onto Judah's validation verdicts like the backend's own
//! recorded-proof replay: reproduced and fixed are `confirmed` (still open or
//! not), inconclusive is `needs_more_evidence`.

use std::sync::Arc;

use david_core::{ExplorationGraph, Verification};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::llm::Affinity;
use crate::net::HttpCall;
use crate::run::{Run, is_safe_method};

/// David's recorded proof, as Judah stores it on the finding.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct DavidProof {
    pub method: String,
    pub url: String,
    /// The request as recorded, secrets already replaced by labels.
    #[serde(default)]
    pub request_raw: Option<String>,
    #[serde(default)]
    pub quotes: Vec<String>,
}

/// The finding to retest.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct RetestFinding {
    #[serde(default)]
    pub id: Option<Value>,
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Vulnerability class, such as idor or sqli; inferred from the title if absent.
    #[serde(default)]
    pub vuln_type: Option<String>,
    #[serde(default)]
    pub cwe_id: Option<String>,
    /// URL or host the finding is about.
    pub target: String,
    #[serde(default)]
    pub steps_to_reproduce: Option<String>,
    #[serde(default)]
    pub proof_of_concept: Option<String>,
    #[serde(default)]
    pub evidence: Option<String>,
    #[serde(default)]
    pub david_proof: Option<DavidProof>,
}

impl RetestFinding {
    pub fn host(&self) -> Option<String> {
        let t = self.target.trim();
        let with_scheme = if t.contains("://") {
            t.to_string()
        } else {
            format!("http://{t}")
        };
        url::Url::parse(&with_scheme).ok()?.host_str().map(|h| {
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase()
        })
    }

    /// The path the finding is about, ids collapsed, if the target is a URL.
    pub fn path(&self) -> Option<String> {
        let url = self
            .david_proof
            .as_ref()
            .map(|p| p.url.clone())
            .unwrap_or_else(|| self.target.clone());
        if !url.contains("://") {
            return None;
        }
        david_core::dedup::normalize_endpoint(&url).filter(|p| p != "/")
    }

    pub fn class(&self) -> Option<String> {
        self.vuln_type
            .as_deref()
            .and_then(david_core::dedup::normalize_class)
            .or_else(|| david_core::dedup::infer_class(&self.title))
    }

    fn quotes(&self) -> Vec<String> {
        self.david_proof
            .as_ref()
            .map(|p| {
                p.quotes
                    .iter()
                    .filter(|q| q.trim().len() >= 8)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// What the retester is told about the finding.
    pub fn brief(&self) -> String {
        let mut s = format!(
            "Finding to retest: {}\nTarget: {}\n",
            self.title, self.target
        );
        if let Some(c) = self.class() {
            s.push_str(&format!("Class: {c}\n"));
        }
        for (label, v) in [
            ("Description", &self.description),
            ("Steps to reproduce", &self.steps_to_reproduce),
            ("Proof of concept", &self.proof_of_concept),
            ("Evidence", &self.evidence),
        ] {
            if let Some(t) = v.as_deref().filter(|t| !t.trim().is_empty()) {
                let clipped: String = t.chars().take(3_000).collect();
                s.push_str(&format!("{label}:\n{clipped}\n"));
            }
        }
        if let Some(p) = &self.david_proof {
            s.push_str(&format!("Original proof request: {} {}\n", p.method, p.url));
            if !p.quotes.is_empty() {
                s.push_str(&format!(
                    "Original evidence quotes: {}\n",
                    p.quotes.join(" | ")
                ));
            }
        }
        s
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Replay {
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub request_id: String,
    pub verdict: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Outcome {
    /// reproduced, fixed or inconclusive.
    pub verdict: String,
    pub reason: String,
    /// "replay" or "retester".
    pub by: String,
    pub request_ids: Vec<String>,
    pub replays: Vec<Replay>,
}

impl Outcome {
    fn inconclusive(reason: impl Into<String>, by: &str) -> Self {
        Self {
            verdict: "inconclusive".into(),
            reason: reason.into(),
            by: by.into(),
            request_ids: vec![],
            replays: vec![],
        }
    }
}

/// A recorded request: method, headers, body.
pub type RecordedRequest = (String, Vec<(String, String)>, Option<String>);

/// The request recorded in a proof: (method, headers, body). Refuses a proof
/// that needed a test account's session (its headers carry redaction labels).
pub fn parse_request_raw(raw: &str) -> Result<RecordedRequest, String> {
    let (head, body) = match raw.split_once("\n\n") {
        Some((h, b)) => (h, b),
        None => (raw, ""),
    };
    let mut lines = head.lines();
    let first = lines.next().ok_or("empty request")?;
    let method = first
        .split_whitespace()
        .next()
        .ok_or("no method in the recorded request")?
        .to_ascii_uppercase();
    let mut headers = Vec::new();
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if v.contains(": ") && v.contains('[') && v.contains(']') {
            return Err(format!(
                "the proof was sent with a test account's session ({k}); it cannot be replayed \
                 without that account"
            ));
        }
        headers.push((k.to_string(), v.to_string()));
    }
    let body = (!body.trim().is_empty()).then(|| body.to_string());
    Ok((method, headers, body))
}

fn judge(ex: &david_core::Exchange, quotes: &[String]) -> (String, String) {
    let Some(status) = ex.status else {
        return (
            "inconclusive".into(),
            format!("no response: {}", ex.error.as_deref().unwrap_or("unknown")),
        );
    };
    let text = format!("{}\n{}", ex.response_head, ex.response_body);
    let present = quotes.iter().filter(|q| text.contains(q.as_str())).count();
    // A SQL error is often a 500: the quotes decide a reproduction whatever
    // the status. Only a normal answer can show a fix.
    if present == quotes.len() {
        (
            "reproduced".into(),
            format!("all {present} original quotes are back (status {status})"),
        )
    } else if status >= 500 || status == 429 || status == 408 {
        (
            "inconclusive".into(),
            format!("status {status} says nothing about the flaw"),
        )
    } else if present == 0 {
        (
            "fixed".into(),
            format!("none of the original quotes appear (status {status})"),
        )
    } else {
        (
            "inconclusive".into(),
            format!("{present} of {} quotes appear", quotes.len()),
        )
    }
}

/// Replays the recorded proof. `None` when there is no proof that can be sent.
async fn replay(run: &Run, f: &RetestFinding) -> Option<Result<Outcome, String>> {
    let proof = f.david_proof.as_ref()?;
    let quotes = f.quotes();
    if quotes.is_empty() {
        return Some(Err("the recorded proof has no usable quotes".into()));
    }
    let (method, headers, body) = match proof.request_raw.as_deref() {
        Some(raw) => match parse_request_raw(raw) {
            Ok(r) => r,
            Err(e) => return Some(Err(e)),
        },
        None => (proof.method.to_ascii_uppercase(), vec![], None),
    };
    if !is_safe_method(&method) && run.approver.policy() == crate::run::WritePolicy::Deny {
        return Some(Err(format!(
            "the proof is a {method} request and writes are not allowed for this retest"
        )));
    }
    let mut replays = Vec::new();
    for _ in 0..2 {
        let call = HttpCall {
            method: method.clone(),
            url: proof.url.clone(),
            headers: headers.clone(),
            body: body.clone(),
            redact: vec![],
        };
        let ex = match run.net.send(&call, None).await {
            Ok(ex) => ex,
            Err(e) => return Some(Err(e)),
        };
        let (verdict, reason) = judge(&ex, &quotes);
        let rid = run.ledger.record(ex.clone());
        replays.push(Replay {
            method: method.clone(),
            url: proof.url.clone(),
            status: ex.status,
            request_id: rid,
            verdict: verdict.clone(),
            reason,
        });
        // A reproduction needs no second look; a fix needs two agreeing replies.
        if verdict != "fixed" {
            break;
        }
    }
    let verdicts: Vec<&str> = replays.iter().map(|r| r.verdict.as_str()).collect();
    let (verdict, reason) = match verdicts.as_slice() {
        ["reproduced", ..] => (
            "reproduced",
            "the original request still triggers the flaw".to_string(),
        ),
        ["fixed", "fixed"] => (
            "fixed",
            "the original request no longer triggers the flaw, in two agreeing replies".to_string(),
        ),
        _ => (
            "inconclusive",
            replays
                .iter()
                .map(|r| r.reason.clone())
                .collect::<Vec<_>>()
                .join("; "),
        ),
    };
    Some(Ok(Outcome {
        verdict: verdict.into(),
        reason,
        by: "replay".into(),
        request_ids: replays.iter().map(|r| r.request_id.clone()).collect(),
        replays,
    }))
}

/// Checks the retester's claim against the recorded traffic.
pub fn check_verdict(
    run: &Run,
    f: &RetestFinding,
    claim: &str,
    request_ids: &[String],
    quotes: &[String],
    reason: &str,
) -> Outcome {
    let mk = |verdict: &str, why: String| Outcome {
        verdict: verdict.into(),
        reason: why,
        by: "retester".into(),
        request_ids: request_ids.to_vec(),
        replays: vec![],
    };
    match claim.trim().to_ascii_lowercase().as_str() {
        "reproduced" | "still_reproducible" => {
            match run.ledger.verify(request_ids, quotes) {
                Verification::Verified => {}
                Verification::Unverified(why) => {
                    return mk("inconclusive", format!("claimed reproduced, but {why}"));
                }
            }
            if f.class()
                .is_some_and(|c| david_core::dedup::is_access_control(&c))
                && let Err(why) = run.ledger.verify_identities(request_ids)
            {
                return mk("inconclusive", format!("claimed reproduced, but {why}"));
            }
            mk("reproduced", reason.to_string())
        }
        "fixed" => {
            let host = f.host();
            let path = f.path();
            let original = f.quotes();
            let mut good = 0;
            let mut seen = std::collections::BTreeSet::new();
            // The same request cited twice is still one request.
            for id in request_ids.iter().filter(|id| seen.insert(id.as_str())) {
                let Some(ex) = run.ledger.get(id) else {
                    return mk(
                        "inconclusive",
                        format!("claimed fixed, but request {id} does not exist"),
                    );
                };
                let normal = ex.status.is_some_and(|s| s < 500 && s != 429 && s != 408);
                let same_host = host.as_deref().is_none_or(|h| ex.host == h);
                let same_path = path.as_deref().is_none_or(|p| {
                    david_core::dedup::normalize_endpoint(&ex.url).as_deref() == Some(p)
                });
                let text = format!("{}\n{}", ex.response_head, ex.response_body);
                let clean = original.iter().all(|q| !text.contains(q.as_str()));
                if normal && same_host && same_path && clean {
                    good += 1;
                }
            }
            if good >= 2 {
                mk("fixed", reason.to_string())
            } else {
                mk(
                    "inconclusive",
                    format!(
                        "claimed fixed, but only {good} cited request(s) hit the finding's host and \
                         path, answered normally and lacked the original evidence; two are needed"
                    ),
                )
            }
        }
        _ => mk("inconclusive", reason.to_string()),
    }
}

/// Runs the retest: replay first, then the retester if needed.
pub async fn execute(run: Arc<Run>) -> Outcome {
    let f = run.retest.as_ref().expect("retest run").finding.clone();
    let mut replay_note = None;
    match replay(&run, &f).await {
        Some(Ok(o)) if o.verdict != "inconclusive" => return o,
        Some(Ok(o)) => {
            replay_note = Some((o.reason.clone(), o.replays.clone(), o.request_ids.clone()))
        }
        Some(Err(why)) => replay_note = Some((why, vec![], vec![])),
        None => {}
    }

    // The retester: one worker on one intent.
    let intent = {
        let mut g = run.graph.lock().expect("graph poisoned");
        let id = g
            .add_intent(
                ExplorationGraph::GOAL,
                &format!("Retest: {}", f.title),
                "Decide whether the finding is still reproducible, fixed, or cannot be confirmed.",
                f.host(),
            )
            .expect("goal exists");
        g.claim_next();
        id
    };
    let affinity: Affinity = run.llm.next_worker_affinity();
    let outcome = crate::worker::run_intent(run.clone(), intent, affinity).await;
    let claimed = run
        .retest
        .as_ref()
        .and_then(|r| r.outcome.lock().expect("retest poisoned").clone());
    let mut result = claimed.unwrap_or_else(|| {
        Outcome::inconclusive(
            format!(
                "the retester ended without a verdict ({:?}): {}",
                outcome.status, outcome.summary
            ),
            "retester",
        )
    });
    if let Some((why, replays, ids)) = replay_note {
        if result.verdict == "inconclusive" {
            result.reason = format!("{}; replay: {why}", result.reason);
        }
        let mut all = replays;
        all.extend(result.replays);
        result.replays = all;
        let mut rids = ids;
        rids.extend(result.request_ids);
        result.request_ids = rids;
    }
    result
}

/// The verdict in the backend's validation format, like its recorded-proof replay.
pub fn to_validation(f: &RetestFinding, o: &Outcome, run: &Run) -> Value {
    let evidence: Vec<String> = o
        .request_ids
        .iter()
        .filter_map(|id| run.ledger.get(id))
        .map(|e| {
            format!(
                "{} {} {} -> {}",
                e.id,
                e.method,
                e.url,
                e.status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "no response".into())
            )
        })
        .collect();
    let (verdict, confidence, still_open) = match o.verdict.as_str() {
        "reproduced" => ("confirmed", "high", json!(true)),
        "fixed" if o.by == "replay" => ("confirmed", "high", json!(false)),
        "fixed" => ("confirmed", "medium", json!(false)),
        _ => ("needs_more_evidence", "low", Value::Null),
    };
    json!({
        "verdict": verdict,
        "confidence": confidence,
        "still_open": still_open,
        "method": "david_retest",
        "reasoning": format!("David retest ({}): {} — {}", o.by, o.verdict, o.reason),
        "evidence": evidence.join("\n"),
        "retest": {
            "verdict": o.verdict,
            "reason": o.reason,
            "by": o.by,
            "proofs": o.replays.iter().map(|r| json!({
                "method": r.method, "url": r.url, "status": r.status,
                "verdict": r.verdict, "reason": r.reason,
            })).collect::<Vec<_>>(),
        },
        "finding_id": f.id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_recorded_requests() {
        let raw = "POST /cart?x=1 HTTP/1.1\nhost: shop.example.com\nContent-Type: application/json\nContent-Length: 9\n\n{\"a\": 1}";
        let (m, h, b) = parse_request_raw(raw).unwrap();
        assert_eq!(m, "POST");
        assert_eq!(
            h,
            vec![("Content-Type".to_string(), "application/json".to_string())]
        );
        assert_eq!(b.as_deref(), Some("{\"a\": 1}"));
        let (m, h, b) = parse_request_raw("GET /item?id=1' HTTP/1.1\nhost: a.com\n\n").unwrap();
        assert_eq!((m.as_str(), h.len(), b), ("GET", 0, None));
        let e = parse_request_raw("GET / HTTP/1.1\nAuthorization: [alice: Authorization]\n\n")
            .unwrap_err();
        assert!(e.contains("test account"));
    }

    #[test]
    fn finding_host_path_class() {
        let f = RetestFinding {
            title: "SQL injection in item id".into(),
            target: "https://App.example.com/item/42?id=1".into(),
            ..Default::default()
        };
        assert_eq!(f.host().as_deref(), Some("app.example.com"));
        assert_eq!(f.path().as_deref(), Some("/item/{id}"));
        assert_eq!(f.class().as_deref(), Some("sqli"));
        let bare = RetestFinding {
            title: "x".into(),
            target: "app.example.com".into(),
            ..Default::default()
        };
        assert_eq!(bare.host().as_deref(), Some("app.example.com"));
        assert_eq!(bare.path(), None);
    }
}
