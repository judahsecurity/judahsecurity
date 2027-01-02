//! Stopping repeated work.
//!
//! Three rules, each decided by code rather than by the model:
//!
//! 1. **No duplicate intents in flight.** A new intent is refused while an
//!    equivalent one is queued or running. Equivalence is a fingerprint (the
//!    vulnerability class, host, endpoint with ids collapsed, and parameter)
//!    when the intent names those; otherwise a strict title-similarity check
//!    on the same host.
//! 2. **Dead ends stay dead.** A worker records what it disproved. The record
//!    must be specific enough to fingerprint and must cite real responses
//!    from that host, so an untested or overbroad "nothing here" is refused.
//!    An intent matching a dead end is refused unless it gives a reason and
//!    new evidence the dead end did not cite.
//! 3. **One state-changing worker per host.** The first non-read request an
//!    intent makes to a host takes that host's lease until the intent ends.
//!
//! A fingerprint is computed only when the class, host and endpoint are all
//! known. When any is unclear it is `None`, so nothing is ever matched by
//! guesswork.

use std::collections::{BTreeSet, HashMap, VecDeque};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::graph::NodeId;

// ---------- normalization ----------

/// Known vulnerability classes and the words that name them. The first entry
/// of each row is the canonical name.
const CLASSES: &[&[&str]] = &[
    &[
        "sqli",
        "sql injection",
        "sql-injection",
        "sqlinjection",
        "sql",
    ],
    &["nosqli", "nosql injection", "nosql"],
    &[
        "xss",
        "cross-site scripting",
        "cross site scripting",
        "reflected xss",
        "stored xss",
        "dom xss",
    ],
    &[
        "idor",
        "bola",
        "insecure direct object reference",
        "broken object level authorization",
        "object reference",
    ],
    &[
        "ssrf",
        "server-side request forgery",
        "server side request forgery",
    ],
    &[
        "lfi",
        "local file inclusion",
        "path traversal",
        "directory traversal",
        "file inclusion",
    ],
    &[
        "rce",
        "remote code execution",
        "command injection",
        "os command injection",
        "code execution",
    ],
    &[
        "ssti",
        "server-side template injection",
        "template injection",
    ],
    &["xxe", "xml external entity"],
    &["open-redirect", "open redirect", "unvalidated redirect"],
    &[
        "csrf",
        "cross-site request forgery",
        "cross site request forgery",
    ],
    &[
        "auth-bypass",
        "authentication bypass",
        "auth bypass",
        "login bypass",
        "broken authentication",
    ],
    &[
        "access-control",
        "broken access control",
        "privilege escalation",
        "authorization bypass",
        "bfla",
    ],
    &["jwt", "json web token", "jwt alg"],
    &[
        "oauth",
        "oidc",
        "openid connect",
        "oauth misconfiguration",
        "oidc misconfiguration",
    ],
    &["cors", "cors misconfiguration"],
    &["race", "race condition", "toctou"],
    &["deserialization", "insecure deserialization"],
    &["file-upload", "file upload", "unrestricted upload"],
    &[
        "info-disclosure",
        "information disclosure",
        "info disclosure",
        "sensitive data exposure",
        "stack trace",
    ],
    &["misconfig", "misconfiguration", "security misconfiguration"],
    &["graphql", "graphql introspection"],
    &[
        "smuggling",
        "request smuggling",
        "http request smuggling",
        "desync",
    ],
    &["cache-poisoning", "cache poisoning", "web cache poisoning"],
    &["prototype-pollution", "prototype pollution"],
    &[
        "vulnerable-component",
        "vulnerable component",
        "vulnerable dependency",
        "vulnerable library",
        "outdated component",
        "outdated library",
    ],
];

/// Canonical class for an explicit class name, such as `"SQL Injection"` -> `sqli`.
/// Unknown names are kept, lowercased and hyphenated, so a class the table
/// does not know still matches itself.
pub fn normalize_class(raw: &str) -> Option<String> {
    let r = raw.trim().to_ascii_lowercase().replace('_', "-");
    if r.is_empty() {
        return None;
    }
    for row in CLASSES {
        if row
            .iter()
            .any(|alias| r == *alias || r.replace('-', " ") == *alias)
        {
            return Some(row[0].to_string());
        }
    }
    Some(r.split_whitespace().collect::<Vec<_>>().join("-"))
}

/// Class named in free text, such as a title. Only returns a class when
/// exactly one known class is named, so a title mentioning two never guesses.
pub fn infer_class(text: &str) -> Option<String> {
    let t = format!(
        " {} ",
        text.to_ascii_lowercase()
            .replace(['-', '_', '/', ',', '(', ')', ':'], " ")
    );
    let mut found: BTreeSet<&str> = BTreeSet::new();
    for row in CLASSES {
        for alias in row.iter().skip(1).chain(std::iter::once(&row[0])) {
            let a = alias.replace('-', " ");
            // Bare "sql" alone is too loose to infer from prose.
            if a == "sql" {
                continue;
            }
            if t.contains(&format!(" {a} ")) {
                found.insert(row[0]);
            }
        }
    }
    if found.len() == 1 {
        found.into_iter().next().map(str::to_string)
    } else {
        None
    }
}

pub(crate) fn is_id_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    let all_digits = seg.chars().all(|c| c.is_ascii_digit());
    let uuid = seg.len() == 36 && seg.chars().filter(|c| *c == '-').count() == 4;
    let long_hex = seg.len() >= 12 && seg.chars().all(|c| c.is_ascii_hexdigit());
    all_digits || uuid || long_hex
}

/// Path with the query and fragment dropped, ids collapsed to `{id}`, lowercase,
/// no trailing slash. Accepts a full URL or a path.
pub fn normalize_endpoint(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.split_once("://").map(|x| x.1) {
        s = rest.find('/').map(|i| &rest[i..]).unwrap_or("/");
    }
    let s = s.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<String> = s
        .split('/')
        .filter(|p| !p.is_empty())
        .map(|p| {
            if is_id_segment(p) {
                "{id}".to_string()
            } else {
                p.to_ascii_lowercase()
            }
        })
        .collect();
    Some(format!("/{}", segs.join("/")))
}

/// What an intent or dead end is about.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub class: Option<String>,
    pub host: Option<String>,
    pub endpoint: Option<String>,
    pub parameter: Option<String>,
    /// The test account the work is done as; part of the fingerprint, so a
    /// dead end found as one identity does not close the others.
    #[serde(default)]
    pub identity: Option<String>,
}

impl Target {
    /// Builds a target from explicit fields, inferring the class from `title`
    /// only when no class is given.
    pub fn new(
        class: Option<&str>,
        host: Option<&str>,
        endpoint: Option<&str>,
        parameter: Option<&str>,
        title: &str,
    ) -> Self {
        let class = class
            .and_then(normalize_class)
            .or_else(|| infer_class(title));
        Self {
            class,
            host: host
                .map(crate::scope::normalize_host)
                .filter(|h| !h.is_empty()),
            endpoint: endpoint.and_then(normalize_endpoint),
            parameter: parameter
                .map(|p| p.trim().to_ascii_lowercase())
                .filter(|p| !p.is_empty()),
            identity: None,
        }
    }

    /// Sets the identity the work is done as ("anonymous" means none).
    pub fn with_identity(mut self, identity: Option<&str>) -> Self {
        self.identity = identity
            .map(|i| i.trim().to_ascii_lowercase())
            .filter(|i| !i.is_empty() && i != "anonymous");
        self
    }

    /// `class|host|endpoint|parameter`, plus `|as:<identity>` when the work is
    /// done as a test account; `None` unless class, host and endpoint are all
    /// known.
    pub fn fingerprint(&self) -> Option<String> {
        let mut fp = format!(
            "{}|{}|{}|{}",
            self.class.as_ref()?,
            self.host.as_ref()?,
            self.endpoint.as_ref()?,
            self.parameter.as_deref().unwrap_or("")
        );
        if let Some(id) = &self.identity {
            fp.push_str(&format!("|as:{id}"));
        }
        Some(fp)
    }
}

// ---------- title similarity ----------

const STOPWORDS: &[&str] = &[
    "the",
    "and",
    "for",
    "with",
    "from",
    "into",
    "via",
    "test",
    "tests",
    "testing",
    "check",
    "checks",
    "try",
    "probe",
    "look",
    "see",
    "whether",
    "any",
    "all",
    "its",
    "this",
    "that",
    "using",
    "against",
    "parameter",
    "param",
    "endpoint",
    "on",
    "of",
    "in",
    "to",
    "a",
    "an",
];

fn tokens(title: &str) -> BTreeSet<String> {
    title
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| {
            if is_id_segment(w) {
                "#".to_string()
            } else {
                w.to_string()
            }
        })
        .filter(|w| w.len() >= 2 && !STOPWORDS.contains(&w.as_str()))
        .collect()
}

/// Jaccard similarity of two titles' content words.
pub fn title_similarity(a: &str, b: &str) -> f64 {
    let (ta, tb) = (tokens(a), tokens(b));
    if ta.is_empty() || tb.is_empty() {
        return 0.0;
    }
    let inter = ta.intersection(&tb).count() as f64;
    let union = ta.union(&tb).count() as f64;
    inter / union
}

/// Titles at or above this similarity on the same host are the same intent.
pub const SIMILAR_TITLE: f64 = 0.8;

/// Classes whose findings are about who may see or do what, and so need
/// evidence from more than one identity.
pub fn is_access_control(class: &str) -> bool {
    matches!(
        normalize_class(class).as_deref(),
        Some("idor" | "access-control" | "auth-bypass")
    )
}

/// Whether two intents are the same work. Fingerprints decide when both have
/// one; otherwise near-identical titles on the same host.
pub fn same_work(a: &Target, a_title: &str, b: &Target, b_title: &str) -> bool {
    match (a.fingerprint(), b.fingerprint()) {
        (Some(x), Some(y)) => x == y,
        _ => a.host == b.host && title_similarity(a_title, b_title) >= SIMILAR_TITLE,
    }
}

// ---------- dead ends ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadEnd {
    pub id: usize,
    pub target: Target,
    pub fingerprint: String,
    /// What was disproved, in the worker's words.
    pub claim: String,
    pub reason: String,
    /// Request ids that show the testing happened.
    pub evidence: Vec<String>,
    pub intent: NodeId,
    /// Set when an intent was let through with new evidence.
    pub reopened_by: Option<NodeId>,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeadEnds {
    pub items: Vec<DeadEnd>,
}

/// Why a dead end was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeadEndError {
    TooBroad(String),
    NoEvidence(String),
}

impl std::fmt::Display for DeadEndError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeadEndError::TooBroad(m) | DeadEndError::NoEvidence(m) => f.write_str(m),
        }
    }
}

impl DeadEnds {
    /// Records a dead end. `evidence_ok` says whether each cited request
    /// exists, got a response, and went to the dead end's host; `refused`
    /// whether that response only turned the request away.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        target: Target,
        claim: &str,
        reason: &str,
        evidence: Vec<String>,
        intent: NodeId,
        evidence_ok: impl Fn(&str, &str) -> bool,
        refused: impl Fn(&str) -> bool,
    ) -> Result<&DeadEnd, DeadEndError> {
        let Some(fingerprint) = target.fingerprint() else {
            let mut missing = Vec::new();
            if target.class.is_none() {
                missing.push("the vulnerability class");
            }
            if target.host.is_none() {
                missing.push("the host");
            }
            if target.endpoint.is_none() {
                missing.push("the endpoint");
            }
            return Err(DeadEndError::TooBroad(format!(
                "a dead end must name {}; a claim that broad cannot close anything",
                missing.join(" and ")
            )));
        };
        let host = target.host.clone().unwrap_or_default();
        if evidence.is_empty() {
            return Err(DeadEndError::NoEvidence(
                "cite the request ids that tested this; untested is not disproved".into(),
            ));
        }
        if let Some(bad) = evidence.iter().find(|id| !evidence_ok(id, &host)) {
            return Err(DeadEndError::NoEvidence(format!(
                "request {bad} does not exist, got no response, or did not go to {host}"
            )));
        }
        // A refusal is not an answer to the test: nothing behind it was reached.
        // For access control the refusal is the answer.
        let class = target.class.clone().unwrap_or_default();
        if !is_access_control(&class) && evidence.iter().all(|id| refused(id)) {
            return Err(DeadEndError::NoEvidence(format!(
                "every response cited is a refusal (401, 403 or 405), so {class} was not tested, \
                 only turned away. Cite a request that got through, such as one with a valid \
                 session, or use record_case with blocked_reason to say what is missing"
            )));
        }
        let id = self.items.len() + 1;
        self.items.push(DeadEnd {
            id,
            target,
            fingerprint,
            claim: claim.trim().to_string(),
            reason: reason.trim().to_string(),
            evidence,
            intent,
            reopened_by: None,
            at: Utc::now(),
        });
        Ok(self.items.last().expect("just pushed"))
    }

    /// The live (not reopened) dead end matching `target`, if any.
    pub fn matching(&self, target: &Target) -> Option<&DeadEnd> {
        let fp = target.fingerprint()?;
        self.items
            .iter()
            .rev()
            .find(|d| d.reopened_by.is_none() && d.fingerprint == fp)
    }

    /// Decides whether an intent may reopen a dead end. `new_evidence` must
    /// hold at least one id that exists (`exists`) and that the dead end did
    /// not already cite.
    pub fn check_reopen(
        dead: &DeadEnd,
        reopen_reason: Option<&str>,
        new_evidence: &[String],
        exists: impl Fn(&str) -> bool,
    ) -> Result<(), String> {
        let reason_ok = reopen_reason.is_some_and(|r| r.trim().len() >= 10);
        let fresh: Vec<&String> = new_evidence
            .iter()
            .filter(|e| !dead.evidence.contains(e) && exists(e))
            .collect();
        if reason_ok && !fresh.is_empty() {
            return Ok(());
        }
        Err(format!(
            "this repeats dead end d{} ({}), disproved by {}: {}. To reopen it, give \
             reopen_reason and new_evidence: request or fact ids that it did not cite",
            dead.id,
            dead.fingerprint,
            dead.evidence.join(", "),
            dead.claim
        ))
    }

    pub fn mark_reopened(&mut self, dead_id: usize, by: NodeId) {
        if let Some(d) = self.items.iter_mut().find(|d| d.id == dead_id) {
            d.reopened_by = Some(by);
        }
    }

    pub fn live(&self) -> impl Iterator<Item = &DeadEnd> {
        self.items.iter().filter(|d| d.reopened_by.is_none())
    }
}

// ---------- mutation leases ----------

/// Turns with writes in a row after which a holder lets others go first.
pub const LEASE_TURNS: u32 = 4;

/// How the holder of a lease has used it. Not kept across restarts: a resumed
/// intent has one turn to look at what its last write did.
#[derive(Debug, Clone, Copy, Default)]
struct Hold {
    /// Turns that ended while the lease was held.
    turns: u32,
    /// Whether the turn now running took the lease for a write.
    wrote: bool,
}

/// Which intent may change state on each host, and which wait for their turn.
///
/// A lease covers a write and the turn after it, so the holder sees what its
/// write did before another intent changes the host. It ends with the first
/// turn that writes nothing. A holder that writes in every turn gives way to
/// waiting intents after [`LEASE_TURNS`] turns, at its next write, so that its
/// last write still gets its look.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MutationLeases {
    holders: HashMap<String, NodeId>,
    /// Intents that have held each host's lease, the latest last.
    #[serde(default)]
    past: HashMap<String, Vec<NodeId>>,
    #[serde(skip)]
    holds: HashMap<String, Hold>,
    #[serde(skip)]
    waiting: HashMap<String, VecDeque<NodeId>>,
    /// Intent -> a host it got back after another intent had its lease.
    #[serde(skip)]
    news: HashMap<NodeId, (String, NodeId)>,
}

/// What came of asking for a lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lease {
    /// The intent held it already.
    Kept,
    /// The intent has it now.
    Taken,
    /// The intent is in the queue behind this one.
    Wait(NodeId),
}

impl MutationLeases {
    /// Asks for the host's lease for a write by `intent`. Leases go out in the
    /// order they were asked for; an intent told to wait stays in the queue
    /// until it gets the lease or calls [`Self::stop_waiting`].
    pub fn acquire(&mut self, host: &str, intent: NodeId) -> Lease {
        let host = crate::scope::normalize_host(host);
        let queue = self.waiting.entry(host.clone()).or_default();
        let ahead = match self.holders.get(&host) {
            Some(&h) if h == intent => {
                let hold = self.holds.entry(host).or_default();
                hold.wrote = true;
                return Lease::Kept;
            }
            Some(&h) => Some(h),
            None => queue.front().copied().filter(|&first| first != intent),
        };
        if let Some(ahead) = ahead {
            if !queue.contains(&intent) {
                queue.push_back(intent);
            }
            return Lease::Wait(ahead);
        }
        queue.retain(|&i| i != intent);
        self.holders.insert(host.clone(), intent);
        self.holds.insert(
            host.clone(),
            Hold {
                turns: 0,
                wrote: true,
            },
        );
        let past = self.past.entry(host.clone()).or_default();
        if let Some(&last) = past.last()
            && last != intent
            && past.contains(&intent)
        {
            self.news.insert(intent, (host, last));
        }
        past.retain(|&i| i != intent);
        past.push(intent);
        Lease::Taken
    }

    /// The host `intent` got back after another intent could write to it, and
    /// the last such intent. Told once.
    pub fn take_news(&mut self, intent: NodeId) -> Option<(String, NodeId)> {
        self.news.remove(&intent)
    }

    /// Before another write: gives the lease up if `intent` has had it for
    /// long enough and others wait. Returns whether it did.
    pub fn give_way(&mut self, host: &str, intent: NodeId) -> bool {
        let host = crate::scope::normalize_host(host);
        let due = self.holders.get(&host) == Some(&intent)
            && self
                .holds
                .get(&host)
                .is_some_and(|h| h.turns >= LEASE_TURNS)
            && self.waited_for(&host);
        if due {
            self.drop_lease(&host);
        }
        due
    }

    /// A turn of `intent` is over: its leases end unless the turn wrote.
    /// Returns whether any ended.
    pub fn end_turn(&mut self, intent: NodeId) -> bool {
        let mut over = Vec::new();
        for (host, _) in self.holders.iter().filter(|(_, h)| **h == intent) {
            let hold = self.holds.entry(host.clone()).or_default();
            if hold.wrote {
                hold.wrote = false;
                hold.turns += 1;
            } else {
                over.push(host.clone());
            }
        }
        for host in &over {
            self.drop_lease(host);
        }
        !over.is_empty()
    }

    /// Whether any intent is in the queue for `host`.
    pub fn waited_for(&self, host: &str) -> bool {
        self.waiting
            .get(&crate::scope::normalize_host(host))
            .is_some_and(|q| !q.is_empty())
    }

    /// Takes `intent` out of the queue for `host`.
    pub fn stop_waiting(&mut self, host: &str, intent: NodeId) {
        let host = crate::scope::normalize_host(host);
        if let Some(q) = self.waiting.get_mut(&host) {
            q.retain(|&i| i != intent);
        }
    }

    fn drop_lease(&mut self, host: &str) {
        self.holders.remove(host);
        self.holds.remove(host);
    }

    /// Drops the leases of every intent `keep` rejects.
    pub fn retain(&mut self, keep: impl Fn(NodeId) -> bool) {
        self.holders.retain(|_, h| keep(*h));
        let holders = &self.holders;
        self.holds.retain(|host, _| holders.contains_key(host));
    }

    /// Releases every lease `intent` holds. Returns whether it held any.
    pub fn release_all(&mut self, intent: NodeId) -> bool {
        let before = self.holders.len();
        self.retain(|h| h != intent);
        self.holders.len() != before
    }

    pub fn holder(&self, host: &str) -> Option<NodeId> {
        self.holders
            .get(&crate::scope::normalize_host(host))
            .copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_normalize() {
        assert_eq!(normalize_class("SQL Injection").as_deref(), Some("sqli"));
        assert_eq!(normalize_class("sqli").as_deref(), Some("sqli"));
        assert_eq!(normalize_class("Path Traversal").as_deref(), Some("lfi"));
        assert_eq!(normalize_class("BOLA").as_deref(), Some("idor"));
        assert_eq!(
            normalize_class("weird thing").as_deref(),
            Some("weird-thing")
        );
        assert_eq!(normalize_class("  "), None);
    }

    #[test]
    fn class_inferred_only_when_unambiguous() {
        assert_eq!(
            infer_class("Test id for SQL injection").as_deref(),
            Some("sqli")
        );
        assert_eq!(
            infer_class("Check /api/orders for IDOR").as_deref(),
            Some("idor")
        );
        assert_eq!(infer_class("SQL injection or XSS in search"), None);
        assert_eq!(infer_class("Map the login flow"), None);
        assert_eq!(infer_class("Run a sql query audit"), None);
    }

    #[test]
    fn endpoints_collapse_ids() {
        assert_eq!(
            normalize_endpoint("https://app.example.com/API/orders/1234/items?x=1").as_deref(),
            Some("/api/orders/{id}/items")
        );
        assert_eq!(
            normalize_endpoint("/users/3f2a9c1e-1b2c-4d5e-8f90-123456789abc/").as_deref(),
            Some("/users/{id}")
        );
        assert_eq!(normalize_endpoint("https://x.com").as_deref(), Some("/"));
        assert_eq!(normalize_endpoint(""), None);
    }

    #[test]
    fn fingerprint_needs_class_host_endpoint() {
        let t = Target::new(
            Some("sqli"),
            Some("App.Example.com"),
            Some("/item?id=1"),
            Some("ID"),
            "",
        );
        assert_eq!(
            t.fingerprint().as_deref(),
            Some("sqli|app.example.com|/item|id")
        );
        let no_endpoint = Target::new(Some("sqli"), Some("a.com"), None, None, "");
        assert_eq!(no_endpoint.fingerprint(), None);
        let inferred = Target::new(
            None,
            Some("a.com"),
            Some("/x"),
            None,
            "Test x for SQL injection",
        );
        assert_eq!(inferred.fingerprint().as_deref(), Some("sqli|a.com|/x|"));
    }

    #[test]
    fn same_work_by_fingerprint_or_title() {
        let a = Target::new(Some("sqli"), Some("a.com"), Some("/item/1"), Some("id"), "");
        let b = Target::new(
            Some("SQL injection"),
            Some("A.com"),
            Some("/item/2"),
            Some("id"),
            "",
        );
        let other_param = Target::new(
            Some("sqli"),
            Some("a.com"),
            Some("/item/1"),
            Some("name"),
            "",
        );
        assert!(same_work(&a, "x", &b, "y"));
        assert!(!same_work(&a, "x", &other_param, "x"));

        let h = Target::new(None, Some("a.com"), None, None, "");
        let h2 = Target::new(None, Some("b.com"), None, None, "");
        assert!(same_work(
            &h,
            "Map the login flow on the app",
            &h,
            "map the LOGIN flow of the app"
        ));
        assert!(!same_work(
            &h,
            "Map the login flow",
            &h,
            "Map the password reset flow"
        ));
        assert!(!same_work(
            &h,
            "Map the login flow",
            &h2,
            "Map the login flow"
        ));
    }

    #[test]
    fn a_refusal_rules_out_only_access() {
        let mut d = DeadEnds::default();
        let mut record = |class: &str, evidence: &[&str]| {
            let t = Target::new(Some(class), Some("a.com"), Some("/admin"), None, "");
            let ids = evidence.iter().map(|e| e.to_string()).collect();
            // r1 answered 403, r2 answered 200.
            d.record(t, "no", "", ids, 1, |_, _| true, |id| id == "r1")
                .map(|d| d.id)
        };
        let err = record("jwt", &["r1"]).unwrap_err().to_string();
        assert!(err.contains("was not tested"), "{err}");
        assert!(record("jwt", &["r1", "r2"]).is_ok());
        assert!(record("idor", &["r1"]).is_ok());
    }

    #[test]
    fn dead_end_requires_specific_claim_and_real_evidence() {
        let mut d = DeadEnds::default();
        let ok = |id: &str, host: &str| id == "r1" && host == "a.com";
        let broad = Target::new(Some("sqli"), Some("a.com"), None, None, "");
        assert!(matches!(
            d.record(broad, "no sqli", "", vec!["r1".into()], 1, ok, |_| false),
            Err(DeadEndError::TooBroad(_))
        ));
        let t = Target::new(Some("sqli"), Some("a.com"), Some("/item"), Some("id"), "");
        assert!(matches!(
            d.record(t.clone(), "no sqli", "", vec![], 1, ok, |_| false),
            Err(DeadEndError::NoEvidence(_))
        ));
        assert!(matches!(
            d.record(t.clone(), "no sqli", "", vec!["r9".into()], 1, ok, |_| {
                false
            }),
            Err(DeadEndError::NoEvidence(_))
        ));
        let de = d
            .record(
                t.clone(),
                "no sqli in id",
                "parameterized",
                vec!["r1".into()],
                1,
                ok,
                |_| false,
            )
            .unwrap();
        assert_eq!(de.id, 1);
        assert!(d.matching(&t).is_some());
    }

    #[test]
    fn reopen_needs_reason_and_fresh_evidence() {
        let mut d = DeadEnds::default();
        let t = Target::new(Some("sqli"), Some("a.com"), Some("/item"), None, "");
        d.record(
            t.clone(),
            "no sqli",
            "",
            vec!["r1".into()],
            1,
            |_, _| true,
            |_| false,
        )
        .unwrap();
        let dead = d.matching(&t).unwrap().clone();
        let exists = |id: &str| matches!(id, "r1" | "r5" | "n7");
        assert!(DeadEnds::check_reopen(&dead, None, &["r5".into()], exists).is_err());
        assert!(
            DeadEnds::check_reopen(
                &dead,
                Some("found a second-order sink"),
                &["r1".into()],
                exists
            )
            .is_err()
        );
        assert!(
            DeadEnds::check_reopen(
                &dead,
                Some("found a second-order sink"),
                &["r99".into()],
                exists
            )
            .is_err()
        );
        assert!(
            DeadEnds::check_reopen(
                &dead,
                Some("found a second-order sink"),
                &["n7".into()],
                exists
            )
            .is_ok()
        );
        d.mark_reopened(dead.id, 9);
        assert!(d.matching(&t).is_none());
        assert_eq!(d.live().count(), 0);
    }

    #[test]
    fn leases() {
        let mut l = MutationLeases::default();
        assert_eq!(l.acquire("A.com", 1), Lease::Taken);
        assert_eq!(l.acquire("a.com", 1), Lease::Kept);
        assert_eq!(l.acquire("a.com", 2), Lease::Wait(1));
        assert_eq!(l.acquire("b.com", 2), Lease::Taken);
        assert_eq!(l.holder("a.com"), Some(1));
        assert!(l.release_all(1));
        assert!(!l.release_all(1));
        assert_eq!(l.acquire("a.com", 2), Lease::Taken);
    }

    #[test]
    fn a_lease_covers_the_write_and_the_turn_after_it() {
        let mut l = MutationLeases::default();
        l.acquire("a.com", 1);
        assert!(!l.end_turn(1), "the turn that wrote");
        assert_eq!(l.acquire("a.com", 2), Lease::Wait(1));
        assert!(!l.end_turn(2), "another intent's turn changes nothing");
        assert!(l.end_turn(1), "the look at the result");
        assert_eq!(l.acquire("a.com", 2), Lease::Taken);
        l.end_turn(2);
        l.end_turn(2);
        assert_eq!(l.take_news(2), None, "it has not written here before");
        assert_eq!(l.acquire("a.com", 1), Lease::Taken);
        assert_eq!(l.take_news(1), Some(("a.com".into(), 2)));
        assert_eq!(l.take_news(1), None);
    }

    #[test]
    fn a_steady_writer_gives_way_only_when_others_wait() {
        let mut l = MutationLeases::default();
        for _ in 0..LEASE_TURNS + 3 {
            assert!(!l.give_way("a.com", 1));
            l.acquire("a.com", 1);
            l.end_turn(1);
        }
        assert_eq!(l.acquire("a.com", 2), Lease::Wait(1));
        assert_eq!(l.holder("a.com"), Some(1), "its last write gets its look");
        assert!(l.give_way("a.com", 1));
        assert_eq!(l.acquire("a.com", 1), Lease::Wait(2), "behind the other");
        assert_eq!(l.acquire("a.com", 2), Lease::Taken);
        // A new hold starts its count again.
        l.end_turn(2);
        assert!(!l.give_way("a.com", 2));
    }

    #[test]
    fn leases_go_out_in_order() {
        let mut l = MutationLeases::default();
        l.acquire("a.com", 1);
        l.acquire("a.com", 2);
        l.acquire("a.com", 3);
        l.release_all(1);
        assert_eq!(l.acquire("a.com", 3), Lease::Wait(2));
        l.stop_waiting("a.com", 2);
        assert_eq!(l.acquire("a.com", 3), Lease::Taken);
    }

    #[test]
    fn a_restored_lease_lasts_one_look() {
        // As saved before leases had a queue.
        let mut l: MutationLeases = serde_json::from_str(r#"{"holders":{"a.com":1}}"#).unwrap();
        assert_eq!(l.acquire("a.com", 2), Lease::Wait(1));
        assert!(l.end_turn(1));
        assert_eq!(l.acquire("a.com", 2), Lease::Taken);
    }

    #[test]
    fn identity_is_part_of_the_fingerprint() {
        let base = Target::new(
            Some("idor"),
            Some("a.com"),
            Some("/orders/7"),
            Some("id"),
            "",
        );
        let alice = base.clone().with_identity(Some("Alice"));
        let anon = base.clone().with_identity(Some("anonymous"));
        assert_eq!(
            alice.fingerprint().as_deref(),
            Some("idor|a.com|/orders/{id}|id|as:alice")
        );
        assert_eq!(
            anon.fingerprint(),
            base.fingerprint(),
            "anonymous is no identity"
        );
        let mut d = DeadEnds::default();
        d.record(
            alice.clone(),
            "alice cannot read others' orders",
            "",
            vec!["r1".into()],
            1,
            |_, _| true,
            |_| false,
        )
        .unwrap();
        assert!(d.matching(&alice).is_some());
        let bob = base.with_identity(Some("bob"));
        assert!(
            d.matching(&bob).is_none(),
            "a dead end as alice leaves bob open"
        );
    }

    #[test]
    fn access_control_classes() {
        assert!(is_access_control("IDOR"));
        assert!(is_access_control("broken access control"));
        assert!(is_access_control("auth bypass"));
        assert!(!is_access_control("sqli"));
    }
}
