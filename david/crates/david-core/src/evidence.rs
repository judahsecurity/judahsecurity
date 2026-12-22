//! Every request David sends, and the response it got, kept so a finding can
//! point at the exact exchange that proves it.
//!
//! A finding cites request ids and quotes. It counts as verified only when
//! every quote appears verbatim in a response that it cites; the model's
//! description of the response is never enough on its own.

use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::finding::Verification;
use crate::graph::NodeId;

/// Shortest quote that counts as evidence. Shorter strings match too easily.
pub const MIN_QUOTE_LEN: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Exchange {
    pub id: String,
    pub intent: Option<NodeId>,
    pub method: String,
    pub url: String,
    pub host: String,
    /// The request as sent: request line, headers, body.
    pub request_raw: String,
    pub status: Option<u16>,
    /// Status line and response headers.
    pub response_head: String,
    /// Response body as text (lossy UTF-8), capped when stored.
    pub response_body: String,
    pub body_truncated: bool,
    pub error: Option<String>,
    pub elapsed_ms: u64,
    /// The test account the request was sent as; `None` is anonymous.
    #[serde(default)]
    pub identity: Option<String>,
    pub at: DateTime<Utc>,
}

impl Exchange {
    fn contains(&self, quote: &str) -> bool {
        self.response_head.contains(quote) || self.response_body.contains(quote)
    }
}

#[derive(Debug, Default)]
pub struct TrafficLedger {
    inner: Mutex<Vec<Exchange>>,
    /// Passive signals found in the recorded traffic.
    signals: Mutex<crate::signals::SignalBook>,
}

impl TrafficLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores an exchange and returns its id (`r1`, `r2`, ...). Any id already
    /// set on `exchange` is replaced.
    pub fn record(&self, mut exchange: Exchange) -> String {
        let mut v = self.inner.lock().expect("ledger poisoned");
        exchange.id = format!("r{}", v.len() + 1);
        let id = exchange.id.clone();
        self.signals
            .lock()
            .expect("signals poisoned")
            .scan(&exchange);
        v.push(exchange);
        id
    }

    /// Signals first seen in this exchange.
    pub fn signals_for(&self, id: &str) -> Vec<crate::signals::Signal> {
        self.signals
            .lock()
            .expect("signals poisoned")
            .signals
            .iter()
            .filter(|s| s.request_id == id)
            .cloned()
            .collect()
    }

    /// Every signal so far, oldest first.
    pub fn signals(&self) -> Vec<crate::signals::Signal> {
        self.signals
            .lock()
            .expect("signals poisoned")
            .signals
            .clone()
    }

    /// Replaces the contents with exchanges saved by an earlier process,
    /// keeping their ids. New exchanges continue the numbering.
    pub fn restore(&self, exchanges: Vec<Exchange>) {
        let mut v = self.inner.lock().expect("ledger poisoned");
        *v = exchanges;
        let mut book = self.signals.lock().expect("signals poisoned");
        book.clear();
        for (i, e) in v.iter_mut().enumerate() {
            e.id = format!("r{}", i + 1);
            book.scan(e);
        }
    }

    pub fn get(&self, id: &str) -> Option<Exchange> {
        let v = self.inner.lock().expect("ledger poisoned");
        v.iter().find(|e| e.id == id).cloned()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("ledger poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn all(&self) -> Vec<Exchange> {
        self.inner.lock().expect("ledger poisoned").clone()
    }

    /// For an access-control finding: the cited requests must have been made
    /// as at least two different identities (anonymous counts as one), since
    /// one account's view alone cannot show that another's data is exposed.
    pub fn verify_identities(&self, request_ids: &[String]) -> Result<(), String> {
        let mut seen: Vec<String> = Vec::new();
        for id in request_ids {
            if let Some(e) = self.get(id) {
                let who = e.identity.clone().unwrap_or_else(|| "anonymous".into());
                if !seen.contains(&who) {
                    seen.push(who);
                }
            }
        }
        if seen.len() >= 2 {
            Ok(())
        } else {
            Err(format!(
                "an access-control finding must cite requests made as two different identities \
                 (anonymous counts as one); the cited requests were all made as {}",
                seen.first().map(String::as_str).unwrap_or("nobody")
            ))
        }
    }

    /// Checks a finding's citations against the stored traffic.
    pub fn verify(&self, request_ids: &[String], quotes: &[String]) -> Verification {
        if request_ids.is_empty() {
            return Verification::Unverified("no request cited".into());
        }
        let mut cited = Vec::new();
        for id in request_ids {
            match self.get(id) {
                Some(e) if e.status.is_some() => cited.push(e),
                Some(_) => {
                    return Verification::Unverified(format!("request {id} got no response"));
                }
                None => return Verification::Unverified(format!("request {id} does not exist")),
            }
        }
        let quotes: Vec<&str> = quotes
            .iter()
            .map(|q| q.as_str())
            .filter(|q| !q.trim().is_empty())
            .collect();
        if quotes.is_empty() {
            return Verification::Unverified("no quote from a cited response".into());
        }
        for q in &quotes {
            if q.len() < MIN_QUOTE_LEN {
                return Verification::Unverified(format!(
                    "quote {q:?} is shorter than {MIN_QUOTE_LEN} characters"
                ));
            }
            if !cited.iter().any(|e| e.contains(q)) {
                return Verification::Unverified(format!(
                    "quote {q:?} does not appear in any cited response"
                ));
            }
        }
        Verification::Verified
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(body: &str, status: Option<u16>) -> Exchange {
        Exchange {
            id: String::new(),
            intent: None,
            method: "GET".into(),
            url: "https://app.example.com/".into(),
            host: "app.example.com".into(),
            request_raw: "GET / HTTP/1.1".into(),
            status,
            response_head: "HTTP/1.1 200 OK\nserver: nginx/1.18.0".into(),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: None,
            at: Utc::now(),
        }
    }

    #[test]
    fn verified_only_with_real_quotes() {
        let l = TrafficLedger::new();
        let id = l.record(exchange(
            "You have an error in your SQL syntax near '''",
            Some(500),
        ));
        assert_eq!(id, "r1");
        let ids = vec![id];
        assert_eq!(
            l.verify(&ids, &["error in your SQL syntax".into()]),
            Verification::Verified
        );
        assert_eq!(
            l.verify(&ids, &["nginx/1.18.0".into()]),
            Verification::Verified
        );
        assert!(matches!(
            l.verify(&ids, &["ORA-00933: SQL command".into()]),
            Verification::Unverified(_)
        ));
        assert!(matches!(l.verify(&ids, &[]), Verification::Unverified(_)));
        assert!(matches!(
            l.verify(&ids, &["SQL".into()]),
            Verification::Unverified(_)
        ));
        assert!(matches!(
            l.verify(&["r9".into()], &["error in your SQL syntax".into()]),
            Verification::Unverified(_)
        ));
    }

    #[test]
    fn failed_request_is_not_evidence() {
        let l = TrafficLedger::new();
        let id = l.record(exchange("", None));
        assert!(matches!(
            l.verify(&[id], &["anything at all".into()]),
            Verification::Unverified(_)
        ));
    }

    #[test]
    fn access_control_needs_two_identities() {
        let l = TrafficLedger::new();
        let mut a = exchange("order 1001 for alice@example.com", Some(200));
        a.identity = Some("alice".into());
        let mut b = a.clone();
        b.identity = Some("bob".into());
        let anon = exchange("order 1001 for alice@example.com", Some(200));
        let (ra, rb, rn) = (l.record(a.clone()), l.record(b), l.record(anon));
        let ra2 = l.record(a);
        assert!(l.verify_identities(&[ra.clone(), rb]).is_ok());
        assert!(
            l.verify_identities(&[ra.clone(), rn]).is_ok(),
            "anonymous counts"
        );
        let e = l.verify_identities(&[ra, ra2]).unwrap_err();
        assert!(e.contains("all made as alice"), "{e}");
        assert!(l.verify_identities(&[]).is_err());
    }
}

/// Token-set similarity of two bodies (alphanumeric words of 3+ characters).
pub fn similarity(a: &str, b: &str) -> f64 {
    let tokens = |s: &str| -> std::collections::BTreeSet<String> {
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

/// Extra time, in ms, the slowest-responding group must take to count as slower.
const DIFF_SLOW_MS: u64 = 1_500;
/// How far apart the groups must be below their own consistency.
const DIFF_MARGIN: f64 = 0.05;

impl TrafficLedger {
    /// SHA-256 receipts of the given exchanges.
    pub fn receipts(&self, ids: &[String]) -> Vec<crate::finding::Receipt> {
        use sha2::{Digest, Sha256};
        ids.iter()
            .filter_map(|id| self.get(id))
            .map(|e| {
                let mut h = Sha256::new();
                h.update(e.request_raw.as_bytes());
                h.update(b"\n\n");
                h.update(e.response_head.as_bytes());
                h.update(b"\n\n");
                h.update(e.response_body.as_bytes());
                crate::finding::Receipt {
                    request_id: e.id.clone(),
                    sha256: h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
                }
            })
            .collect()
    }

    /// Whether the receipts still match the ledger.
    pub fn receipts_hold(&self, receipts: &[crate::finding::Receipt]) -> bool {
        let ids: Vec<String> = receipts.iter().map(|r| r.request_id.clone()).collect();
        self.receipts(&ids) == receipts
    }

    /// Checks a differential proof: each group answered consistently, the
    /// two groups differently (content beyond their own variation, status,
    /// or time), same host and path. Ok carries what differed.
    pub fn verify_differential(
        &self,
        baseline: &[String],
        variant: &[String],
    ) -> Result<String, String> {
        if baseline.len() < 2 || variant.len() < 2 {
            return Err(
                "a differential proof needs at least two requests in each group, so a \
                        one-off answer cannot pass for a difference"
                    .into(),
            );
        }
        let get = |ids: &[String]| -> Result<Vec<Exchange>, String> {
            ids.iter()
                .map(|id| match self.get(id) {
                    Some(e) if e.status.is_some() => Ok(e),
                    Some(_) => Err(format!("request {id} got no response")),
                    None => Err(format!("request {id} does not exist")),
                })
                .collect()
        };
        let (a, b) = (get(baseline)?, get(variant)?);
        let place = |e: &Exchange| {
            (
                e.host.clone(),
                crate::dedup::normalize_endpoint(&e.url).unwrap_or_default(),
            )
        };
        let p0 = place(&a[0]);
        if a.iter().chain(b.iter()).any(|e| place(e) != p0) {
            return Err("the requests of a differential proof must go to one host and path".into());
        }
        let within = |g: &[Exchange]| -> f64 {
            let mut m: f64 = 1.0;
            for (i, x) in g.iter().enumerate() {
                for y in &g[i + 1..] {
                    m = m.min(similarity(&x.response_body, &y.response_body));
                }
            }
            m
        };
        let (wa, wb) = (within(&a), within(&b));
        let mut across: f64 = 0.0;
        for x in &a {
            for y in &b {
                across = across.max(similarity(&x.response_body, &y.response_body));
            }
        }
        let sa: std::collections::BTreeSet<u16> = a.iter().filter_map(|e| e.status).collect();
        let sb: std::collections::BTreeSet<u16> = b.iter().filter_map(|e| e.status).collect();
        let slow_a = a.iter().map(|e| e.elapsed_ms).max().unwrap_or(0);
        let fast_b = b.iter().map(|e| e.elapsed_ms).min().unwrap_or(0);
        let slow_b = b.iter().map(|e| e.elapsed_ms).max().unwrap_or(0);
        let fast_a = a.iter().map(|e| e.elapsed_ms).min().unwrap_or(0);
        let mut why = Vec::new();
        if sa.is_disjoint(&sb) {
            why.push(format!("status {sa:?} vs {sb:?}"));
        }
        if across < wa.min(wb) - DIFF_MARGIN {
            why.push(format!(
                "content: similarity across the groups at most {across:.2}, within them at least {:.2}",
                wa.min(wb)
            ));
        }
        if fast_b >= slow_a + DIFF_SLOW_MS || fast_a >= slow_b + DIFF_SLOW_MS {
            why.push(format!(
                "time: {}-{} ms vs {}-{} ms",
                fast_a, slow_a, fast_b, slow_b
            ));
        }
        if why.is_empty() {
            return Err(format!(
                "the two groups are not answered differently enough (status {sa:?} vs {sb:?}, \
                 similarity across {across:.2} vs within {:.2}, {fast_a}-{slow_a} ms vs \
                 {fast_b}-{slow_b} ms)",
                wa.min(wb)
            ));
        }
        Ok(why.join("; "))
    }
}

#[cfg(test)]
mod verifier_tests {
    use super::*;

    fn ex(path: &str, status: u16, body: &str, ms: u64) -> Exchange {
        Exchange {
            id: String::new(),
            intent: None,
            method: "GET".into(),
            url: format!("https://shop.example.com{path}"),
            host: "shop.example.com".into(),
            request_raw: format!("GET {path} HTTP/1.1\n\n"),
            status: Some(status),
            response_head: format!("HTTP/1.1 {status} X"),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: ms,
            identity: None,
            at: chrono::Utc::now(),
        }
    }

    const ITEM: &str = "Blue mug ceramic holds 350 ml dishwasher safe ships tomorrow";
    const NONE: &str = "No products match your search try another word";

    fn ids(l: &TrafficLedger, v: Vec<Exchange>) -> Vec<String> {
        v.into_iter().map(|e| l.record(e)).collect()
    }

    #[test]
    fn differential_proofs() {
        let l = TrafficLedger::new();
        let t = ids(
            &l,
            vec![
                ex("/item?id=1", 200, ITEM, 40),
                ex("/item?id=1", 200, ITEM, 50),
            ],
        );
        let f = ids(
            &l,
            vec![
                ex("/item?id=2", 200, NONE, 45),
                ex("/item?id=3", 200, NONE, 42),
            ],
        );
        let ok = l.verify_differential(&t, &f).unwrap();
        assert!(ok.starts_with("content"), "{ok}");

        let same = ids(
            &l,
            vec![
                ex("/item?id=4", 200, ITEM, 40),
                ex("/item?id=5", 200, ITEM, 40),
            ],
        );
        assert!(
            l.verify_differential(&t, &same)
                .unwrap_err()
                .contains("not answered differently")
        );
        assert!(
            l.verify_differential(&t[..1], &f)
                .unwrap_err()
                .contains("at least two")
        );
        let elsewhere = ids(
            &l,
            vec![
                ex("/search?q=1", 200, NONE, 1),
                ex("/search?q=2", 200, NONE, 1),
            ],
        );
        assert!(
            l.verify_differential(&t, &elsewhere)
                .unwrap_err()
                .contains("one host and path")
        );

        let slow = ids(
            &l,
            vec![
                ex("/item?id=6", 200, ITEM, 5_100),
                ex("/item?id=7", 200, ITEM, 5_050),
            ],
        );
        assert!(
            l.verify_differential(&t, &slow)
                .unwrap()
                .starts_with("time")
        );
        let err = ids(
            &l,
            vec![
                ex("/item?id=8", 500, ITEM, 40),
                ex("/item?id=9", 500, ITEM, 40),
            ],
        );
        assert!(
            l.verify_differential(&t, &err)
                .unwrap()
                .starts_with("status")
        );
    }

    #[test]
    fn receipts_show_tampering() {
        let l = TrafficLedger::new();
        let id = l.record(ex("/item?id=1", 200, ITEM, 1));
        let r = l.receipts(std::slice::from_ref(&id));
        assert_eq!(r[0].sha256.len(), 64);
        assert!(l.receipts_hold(&r));
        let mut forged = r.clone();
        forged[0].sha256.replace_range(0..2, "00");
        assert!(!l.receipts_hold(&forged));
    }
}
