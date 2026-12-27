//! Vulnerabilities that show nothing in the response: the target calls back to
//! a host that only this request named, or it answers later by the number of
//! seconds that this request asked for.
//!
//! Such a request is written with a marker in place of the value that changes:
//! `{{CALLBACK}}` for a host name, `{{SECONDS}}` for a delay. The marked form
//! is kept with the exchange, so a repeat gets a new host or another delay. A
//! callback to an old host proves nothing about the repeat, and a page that is
//! merely slow does not follow the number.
//!
//! This module fills the markers in, plans the check and judges what came
//! back; it sends nothing and asks no model.

use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::dedup::{is_access_control, normalize_class};
use crate::evidence::{Exchange, TrafficLedger};
use crate::graph::NodeId;
use crate::proof::{
    Check, MAX_PROOF_REQUESTS, Outcome, Plan, Receipt, Role, Verdict, code, related,
};

pub const CALLBACK: &str = "{{CALLBACK}}";
pub const SECONDS: &str = "{{SECONDS}}";

/// The delays a timing test asks for besides 0. The longer one is kept short:
/// each one holds a connection, and often a database thread, of the target.
pub const SHORT_DELAY: u32 = 2;
pub const LONG_DELAY: u32 = 5;
/// The delays of one timing test, in order. The first request only warms the
/// target up. Then slow and fast alternate, so a target that slows down
/// halfway does not look like a delay.
pub const SCHEDULE: [u32; 8] = [0, 0, SHORT_DELAY, 0, LONG_DELAY, 0, LONG_DELAY, SHORT_DELAY];
/// How many times over a delay may run. One that runs once per row of a large
/// table would tie up the target's database.
const MAX_FACTOR: f64 = 3.5;
/// Requests sent once the first delay has been tried.
pub const FIRST_DELAY: usize = 3;

/// Interactions kept per callback host, and bytes kept of each.
const MAX_HITS: usize = 20;
const MAX_DETAIL: usize = 2_000;
/// `used_in` of a host that David contacts itself to test the server.
pub const SELF_TEST: &str = "a test of the callback server";

// ---------- markers ----------

/// What a marker stood for in one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fill {
    /// The host name that was put in.
    Callback(String),
    /// The seconds that were put in.
    Delay(u32),
}

impl Fill {
    fn marker(&self) -> &'static str {
        match self {
            Fill::Callback(_) => CALLBACK,
            Fill::Delay(_) => SECONDS,
        }
    }

    fn value(&self) -> String {
        match self {
            Fill::Callback(host) => host.clone(),
            Fill::Delay(s) => s.to_string(),
        }
    }
}

/// A request as it was written, with the marker still in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Template {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub fill: Fill,
}

/// The marker as it is, and as a URL or a form encodes it.
fn spellings(marker: &str) -> [String; 3] {
    let name = marker.trim_matches(['{', '}']);
    [
        marker.to_string(),
        format!("%7B%7B{name}%7D%7D"),
        format!("%7b%7b{name}%7d%7d"),
    ]
}

fn has(text: &str, marker: &str) -> bool {
    spellings(marker).iter().any(|m| text.contains(m))
}

fn put(text: &str, marker: &str, value: &str) -> String {
    spellings(marker)
        .iter()
        .fold(text.to_string(), |t, m| t.replace(m, value))
}

/// Whether any part of a request holds `marker`.
pub fn marked(marker: &str, url: &str, headers: &[(String, String)], body: Option<&str>) -> bool {
    has(url, marker)
        || headers.iter().any(|(_, v)| has(v, marker))
        || body.is_some_and(|b| has(b, marker))
}

impl Template {
    /// The request with the marker replaced: URL, headers and body.
    pub fn filled(&self) -> (String, Vec<(String, String)>, Option<String>) {
        let (m, v) = (self.fill.marker(), self.fill.value());
        (
            put(&self.url, m, &v),
            self.headers
                .iter()
                .map(|(k, h)| (k.clone(), put(h, m, &v)))
                .collect(),
            self.body.as_deref().map(|b| put(b, m, &v)),
        )
    }

    pub fn with(&self, fill: Fill) -> Self {
        Self {
            fill,
            ..self.clone()
        }
    }

    fn same_text(&self, other: &Self) -> bool {
        self.url == other.url && self.headers == other.headers && self.body == other.body
    }

    /// Whether the marker is the whole of a parameter, as in `?wait={{SECONDS}}`.
    /// A target that waits then does what it was asked, which is a feature.
    pub fn delay_is_a_plain_value(&self) -> bool {
        const N: u32 = 918_273;
        let (url, headers, body) = self.with(Fill::Delay(N)).filled();
        let n = N.to_string();
        let plain = |t: &str| t.trim().trim_matches(['"', '\'']) == n;
        let in_url = url::Url::parse(&url).is_ok_and(|u| {
            u.query_pairs().any(|(_, v)| plain(&v))
                || u.path_segments().is_some_and(|mut s| s.any(plain))
        });
        let in_body = body.is_some_and(|b| match serde_json::from_str(&b) {
            Ok(json) => json_has(&json, &plain),
            Err(_) => url::form_urlencoded::parse(b.as_bytes()).any(|(_, v)| plain(&v)),
        });
        in_url || in_body || headers.iter().any(|(_, v)| plain(v))
    }
}

fn json_has(v: &serde_json::Value, plain: &impl Fn(&str) -> bool) -> bool {
    use serde_json::Value::*;
    match v {
        Number(n) => plain(&n.to_string()),
        String(s) => plain(s),
        Array(a) => a.iter().any(|v| json_has(v, plain)),
        Object(o) => o.values().any(|v| json_has(v, plain)),
        _ => false,
    }
}

// ---------- callbacks ----------

/// One contact with a callback host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hit {
    /// Such as `dns`, `http` or `smtp`.
    pub protocol: String,
    pub from: String,
    pub at: DateTime<Utc>,
    /// Time from handing out the host to the contact.
    pub after_ms: u64,
    /// The request or query as received: text the target controls.
    pub detail: String,
}

impl Hit {
    /// A name lookup only shows that something resolved the host.
    pub fn is_lookup(&self) -> bool {
        self.protocol == "dns"
    }

    /// Protocol, source and delay, safe to show outside the boundary.
    pub fn summary(&self) -> String {
        let clean = |t: &str, more: &str| -> String {
            t.chars()
                .filter(|c| c.is_ascii_alphanumeric() || more.contains(*c))
                .take(60)
                .collect()
        };
        format!(
            "{} from {} after {:.1} s",
            clean(&self.protocol, "-"),
            clean(&self.from, ".:[]"),
            self.after_ms as f64 / 1000.0
        )
    }
}

/// A host handed out for one request, and who contacted it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Callback {
    pub host: String,
    pub intent: Option<NodeId>,
    /// The request that carried it, or what it was handed out for.
    pub used_in: String,
    pub issued_at: DateTime<Utc>,
    pub hits: Vec<Hit>,
    /// Whether a worker or the planner has been told of the hits.
    pub told: bool,
    /// The check of a finding watches this host, so nobody else needs to hear.
    #[serde(default)]
    pub expected: bool,
}

/// Every callback host of a run.
#[derive(Default)]
pub struct Callbacks(Mutex<Vec<Callback>>);

impl Callbacks {
    pub fn restored(list: Vec<Callback>) -> Self {
        Self(Mutex::new(list))
    }

    fn with<T>(&self, f: impl FnOnce(&mut Vec<Callback>) -> T) -> T {
        f(&mut self.0.lock().expect("callbacks poisoned"))
    }

    pub fn issue(&self, host: &str, intent: Option<NodeId>, used_in: &str) {
        self.with(|l| {
            l.push(Callback {
                host: host.into(),
                intent,
                used_in: used_in.into(),
                issued_at: Utc::now(),
                hits: Vec::new(),
                told: false,
                expected: used_in == SELF_TEST,
            })
        })
    }

    /// Notes which request carried a host.
    pub fn used_in(&self, host: &str, request: &str) {
        self.with(|l| {
            if let Some(c) = l.iter_mut().find(|c| c.host == host) {
                c.used_in = request.into();
            }
        })
    }

    /// Files a contact. Contacts with hosts that were not handed out are dropped.
    pub fn hit(&self, host: &str, protocol: &str, from: &str, at: DateTime<Utc>, detail: &str) {
        self.with(|l| {
            let Some(c) = l.iter_mut().find(|c| c.host.eq_ignore_ascii_case(host)) else {
                return;
            };
            // A flood of lookups must not hide the first real request.
            let protocol = protocol.to_ascii_lowercase();
            let same = c.hits.iter().filter(|h| h.protocol == protocol).count();
            if same >= MAX_HITS / 2 || c.hits.len() >= MAX_HITS {
                return;
            }
            // The callback server's clock may differ; a contact cannot come
            // before the host was handed out, nor after now.
            let elapsed = Utc::now() - c.issued_at;
            let after = (at - c.issued_at).clamp(chrono::Duration::zero(), elapsed);
            let end = detail.floor_char_boundary(MAX_DETAIL);
            c.hits.push(Hit {
                protocol,
                from: from.into(),
                at,
                after_ms: after.num_milliseconds().max(0) as u64,
                detail: detail[..end].into(),
            });
            c.told = false;
        })
    }

    pub fn hits(&self, host: &str) -> Vec<Hit> {
        self.with(|l| {
            l.iter()
                .find(|c| c.host == host)
                .map(|c| c.hits.clone())
                .unwrap_or_default()
        })
    }

    pub fn all(&self) -> Vec<Callback> {
        self.with(|l| l.clone())
    }

    /// Contacted hosts among `wanted` that nobody has been told of; from now on
    /// they count as told.
    pub fn take_news(&self, wanted: impl Fn(&Callback) -> bool) -> Vec<Callback> {
        self.with(|l| {
            l.iter_mut()
                .filter(|c| !c.hits.is_empty() && !c.told && !c.expected && wanted(c))
                .map(|c| {
                    c.told = true;
                    c.clone()
                })
                .collect()
        })
    }

    /// Leaves a host out of the news: a check reports what contacts it.
    pub fn expect(&self, host: &str) {
        self.with(|l| {
            if let Some(c) = l.iter_mut().find(|c| c.host == host) {
                c.expected = true;
            }
        })
    }

    pub fn mark_told(&self, host: &str) {
        self.with(|l| {
            if let Some(c) = l.iter_mut().find(|c| c.host == host) {
                c.told = true;
            }
        })
    }
}

// ---------- plans ----------

/// How a finding is checked, chosen by the requests it cites.
#[derive(Debug, Clone)]
pub enum AnyPlan {
    /// Quotes from the response.
    Response(Box<Plan>),
    Callback(Box<CallbackPlan>),
    Delay(Box<DelayPlan>),
}

#[derive(Debug, Clone)]
pub struct CallbackPlan {
    /// Sent in this order, after the control. Those with a marker get a new host.
    pub proofs: Vec<Exchange>,
    pub control: Exchange,
    /// For server-side request forgery a name lookup does not show that the
    /// target sends requests.
    pub needs_request: bool,
    /// How long the first callback took.
    pub took_ms: u64,
}

#[derive(Debug, Clone)]
pub struct DelayPlan {
    pub proof: Exchange,
    pub control: Exchange,
    pub template: Template,
}

fn template(ex: &Exchange) -> Option<&Template> {
    ex.replay.as_ref()?.template.as_ref()
}

fn callback_host(ex: &Exchange) -> Option<&str> {
    match &template(ex)?.fill {
        Fill::Callback(h) => Some(h),
        Fill::Delay(_) => None,
    }
}

fn delay_of(ex: &Exchange) -> Option<u32> {
    match template(ex)?.fill {
        Fill::Delay(s) => Some(s),
        Fill::Callback(_) => None,
    }
}

impl AnyPlan {
    /// Works out the check, or says why the citations do not allow one.
    /// `callbacks` holds what contacted the hosts of the recorded requests.
    pub fn new(
        ledger: &TrafficLedger,
        callbacks: &Callbacks,
        request_ids: &[String],
        quotes: &[String],
        control: Option<&str>,
        vuln_type: &str,
    ) -> Result<Self, String> {
        let cited: Vec<Exchange> = request_ids.iter().filter_map(|id| ledger.get(id)).collect();
        let blind = cited.iter().any(|e| template(e).is_some());
        if !blind || quotes.iter().any(|q| !q.trim().is_empty()) {
            return Plan::new(
                ledger,
                request_ids,
                quotes,
                control,
                is_access_control(vuln_type),
            )
            .map(|p| Self::Response(Box::new(p)))
            .map_err(|why| match blind {
                true => format!("{why}. For a blind vulnerability, leave quotes empty"),
                false => why,
            });
        }
        if is_access_control(vuln_type) {
            return Err(
                "an access-control finding needs quotes from the responses of two identities"
                    .into(),
            );
        }
        if let Some(id) = request_ids.iter().find(|id| ledger.get(id).is_none()) {
            return Err(format!("request {id} does not exist"));
        }
        let control = control.map(str::trim).filter(|c| !c.is_empty());
        let control = match control {
            Some(id) => Some(
                ledger
                    .get(id)
                    .ok_or(format!("control request {id} does not exist"))?,
            ),
            None => None,
        };
        if cited.iter().any(|e| delay_of(e).is_some()) {
            DelayPlan::new(&cited, control).map(|p| Self::Delay(Box::new(p)))
        } else {
            CallbackPlan::new(cited, control, callbacks, vuln_type)
                .map(|p| Self::Callback(Box::new(p)))
        }
    }

    /// The recorded requests that the check repeats, some more than once.
    pub fn requests(&self) -> Vec<&Exchange> {
        match self {
            Self::Response(p) => p.requests().collect(),
            Self::Callback(p) => [&p.control].into_iter().chain(&p.proofs).collect(),
            Self::Delay(p) => vec![&p.proof],
        }
    }
}

const NOT_RECORDED: &str = "was not recorded exactly as sent, so it cannot be sent again";

impl CallbackPlan {
    fn new(
        mut proofs: Vec<Exchange>,
        control: Option<Exchange>,
        callbacks: &Callbacks,
        vuln_type: &str,
    ) -> Result<Self, String> {
        let mut seen = std::collections::BTreeSet::new();
        proofs.retain(|e| seen.insert(e.id.clone()));
        if proofs.len() > MAX_PROOF_REQUESTS {
            return Err(format!("cite at most {MAX_PROOF_REQUESTS} requests"));
        }
        if let Some(e) = proofs.iter().find(|e| e.replay.is_none()) {
            return Err(format!("request {} {NOT_RECORDED}", e.id));
        }
        let needs_request = normalize_class(vuln_type).as_deref() == Some("ssrf");
        let hits: Vec<Hit> = proofs
            .iter()
            .filter_map(callback_host)
            .flat_map(|h| callbacks.hits(h))
            .collect();
        if hits.is_empty() {
            return Err(
                "nothing has contacted the callback host of a cited request; use check_callbacks \
                 and cite the request whose host was contacted"
                    .into(),
            );
        }
        let took_ms = hits
            .iter()
            .filter(|h| !needs_request || !h.is_lookup())
            .map(|h| h.after_ms)
            .min()
            .ok_or(LOOKUP_ONLY)?;
        let control = control.ok_or(
            "no control request cited: give control_request_id, a request to the same endpoint \
             that also carries {{CALLBACK}}, but where or how it should not take effect, such as \
             in an unused parameter or without the characters that break out",
        )?;
        let id = &control.id;
        let host = callback_host(&control).ok_or(format!(
            "control request {id} carries no {CALLBACK}. Without one it cannot show that merely \
             receiving the host name does not cause the callback: put it in an unused parameter, \
             or leave out the characters that break out"
        ))?;
        if control.status.is_none() {
            return Err(format!("control request {id} got no response"));
        }
        let mine = template(&control).expect("it has a callback host");
        if proofs
            .iter()
            .any(|p| p.id == *id || template(p).is_some_and(|t| t.same_text(mine)))
        {
            return Err(format!(
                "control request {id} is the same request as the proof"
            ));
        }
        if !callbacks.hits(host).is_empty() {
            return Err(format!(
                "the callback host of control request {id} was contacted too, so the callback \
                 does not depend on the payload"
            ));
        }
        if !proofs.iter().any(|p| related(p, &control)) {
            return Err(format!(
                "control request {id} goes to a different part of the application"
            ));
        }
        Ok(Self {
            proofs,
            control,
            needs_request,
            took_ms,
        })
    }

    /// Whether these contacts are enough to show the vulnerability.
    pub fn enough(&self, hits: &[Hit]) -> bool {
        hits.iter().any(|h| !self.needs_request || !h.is_lookup())
    }

    /// Judges the repeats. `proofs` is in the order of the plan. `reachable`
    /// says whether the callback server was seen to work after the wait.
    pub fn judge(
        &self,
        control: Sent,
        proofs: Vec<Sent>,
        waited_secs: u64,
        reachable: Result<(), String>,
    ) -> Receipt {
        assert_eq!(proofs.len(), self.proofs.len(), "one repeat each");
        let mut checks = Vec::new();
        for (original, sent) in self.proofs.iter().zip(&proofs) {
            let (outcome, note) = if self.enough(&sent.hits) {
                (Outcome::Shown, format!("its host got {}", list(&sent.hits)))
            } else {
                match &sent.repeat {
                    Err(why) => (Outcome::Unclear, why.clone()),
                    _ if !sent.hits.is_empty() => (Outcome::Unclear, LOOKUP_ONLY.into()),
                    Ok(r) if callback_host(original).is_none() => {
                        (Outcome::Absent, format!("answered {}", code(r.status)))
                    }
                    Ok(r) => match unanswered(r, original.status) {
                        Some(why) => (Outcome::Unclear, why),
                        None => (
                            Outcome::Absent,
                            format!("no contact with its host in {waited_secs} s"),
                        ),
                    },
                }
            };
            checks.push(sent.check(Role::Proof, original, outcome, note));
        }
        let (outcome, note) = match &control.repeat {
            _ if !control.hits.is_empty() => (
                Outcome::Shown,
                format!("the harmless request got {} too", list(&control.hits)),
            ),
            Err(why) => (Outcome::Unclear, why.clone()),
            Ok(r) if r.status != self.control.status || r.error.is_some() => (
                Outcome::Unclear,
                format!(
                    "answered {}, and {} when it was recorded",
                    code(r.status),
                    code(self.control.status)
                ),
            ),
            Ok(_) => (Outcome::Absent, "no contact with its host".into()),
        };
        let control_check = control.check(Role::Control, &self.control, outcome, note);
        let (verdict, reason) = self.conclude(&checks, &control_check, waited_secs, reachable);
        checks.push(control_check);
        receipt(verdict, reason, checks)
    }

    fn conclude(
        &self,
        checks: &[Check],
        control: &Check,
        waited: u64,
        reachable: Result<(), String>,
    ) -> (Verdict, String) {
        let inconclusive = |why: String| (Verdict::Inconclusive, why);
        if control.outcome != Outcome::Absent {
            return inconclusive(format!(
                "control request {} does not serve as a comparison: {}",
                control.request, control.note
            ));
        }
        if let Some(c) = checks.iter().find(|c| c.outcome == Outcome::Shown) {
            return (
                Verdict::Reproduced,
                format!(
                    "sent again with a new callback host, {} caused a callback ({}), and control \
                     request {} with its own host did not",
                    c.request, c.note, control.request
                ),
            );
        }
        if let Some(c) = checks.iter().find(|c| c.outcome == Outcome::Unclear) {
            return inconclusive(format!(
                "request {} could not be checked: {}",
                c.request, c.note
            ));
        }
        if let Err(why) = reachable {
            return inconclusive(format!(
                "no callback came, but the callback server did not record a test either: {why}"
            ));
        }
        (
            Verdict::Fixed,
            format!(
                "no callback came in {waited} s, while the callback server works and control \
                 request {} is answered as before. A firewall that now stops the target's \
                 outgoing traffic would look the same",
                control.request
            ),
        )
    }
}

const LOOKUP_ONLY: &str = "the host was only looked up in DNS. For server-side request forgery \
                           that does not show that the target sends requests";

/// A repeat, and the contacts its callback host got.
#[derive(Debug)]
pub struct Sent {
    pub repeat: Result<Exchange, String>,
    pub hits: Vec<Hit>,
}

impl Sent {
    fn check(&self, role: Role, original: &Exchange, outcome: Outcome, note: String) -> Check {
        let repeat = self.repeat.as_ref().ok();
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
}

fn list(hits: &[Hit]) -> String {
    let mut s: Vec<String> = hits.iter().take(3).map(Hit::summary).collect();
    if hits.len() > 3 {
        s.push(format!("{} more", hits.len() - 3));
    }
    s.join(", ")
}

fn receipt(verdict: Verdict, reason: String, checks: Vec<Check>) -> Receipt {
    Receipt {
        verdict,
        reason,
        checks,
        by: None,
        at: Utc::now(),
    }
}

/// Why the response says nothing about whether the payload ran.
fn unanswered(r: &Exchange, recorded: Option<u16>) -> Option<String> {
    match r.status {
        None => Some(format!(
            "no response: {}",
            r.error.as_deref().unwrap_or("unknown error")
        )),
        Some(s @ (401 | 403 | 407 | 429 | 500..)) if Some(s) != recorded => {
            Some(format!("the server answered {s}"))
        }
        _ => None,
    }
}

// ---------- delays ----------

/// One request of a timing test.
#[derive(Debug, Clone)]
pub struct Sample {
    pub seconds: u32,
    pub repeat: Result<Exchange, String>,
}

/// Judges a timing test: whether the time to answer follows the seconds that
/// were asked for. `usual` is the status that no delay is expected to give.
pub fn judge_delay(samples: &[Sample], usual: Option<u16>) -> (Outcome, String) {
    let unclear = |why: String| (Outcome::Unclear, why);
    let (mut none, mut delayed) = (Vec::new(), Vec::new());
    for s in samples {
        let r = match &s.repeat {
            Ok(r) => r,
            Err(why) => return unclear(why.clone()),
        };
        let Some(status) = r.status.filter(|_| r.error.is_none()) else {
            let why = r.error.as_deref().unwrap_or("no response");
            return unclear(match s.seconds {
                0 => format!("no usable response without a delay: {why}"),
                n => format!(
                    "no usable response when {n} s were asked for: {why}. The delay may run once \
                     per row; use a payload that runs it once"
                ),
            });
        };
        if matches!(status, 429 | 502 | 503 | 504) {
            return unclear(format!("the server answered {status}"));
        }
        if s.seconds == 0 {
            if usual.is_some() && usual != r.status {
                return unclear(format!(
                    "without a delay it answered {status}, and {} when it was recorded",
                    code(usual)
                ));
            }
            none.push(r.elapsed_ms as f64);
        } else {
            delayed.push((s.seconds as f64 * 1000.0, r.elapsed_ms as f64));
        }
    }
    // A first request can be slow because the target had been idle.
    if none.len() > 1 {
        none.remove(0);
    }
    if none.is_empty() || delayed.is_empty() {
        return unclear("too few requests were sent".into());
    }
    none.sort_by(f64::total_cmp);
    let base = none[none.len() / 2];
    let slowest = none[none.len() - 1];
    let times = times(samples);
    let extra: Vec<(f64, f64)> = delayed.iter().map(|(a, t)| (*a, t - base)).collect();
    if extra.iter().all(|(asked, e)| *e < asked * 0.5) {
        return (
            Outcome::Absent,
            format!("the delay did not take effect ({times})"),
        );
    }
    if slowest - none[0] > 1000.0 {
        return unclear(format!(
            "the target's response time varies too much without a delay ({times})"
        ));
    }
    // One shared factor: a delay that runs twice takes twice as long each time.
    let factor = extra.iter().map(|(_, e)| e).sum::<f64>()
        / extra.iter().map(|(asked, _)| asked).sum::<f64>();
    if factor > MAX_FACTOR {
        return unclear(format!(
            "the delay seems to run about {factor:.0} times over ({times}). Use a payload that runs \
             it once"
        ));
    }
    let follows = factor >= 0.9
        && extra.iter().all(|(asked, e)| {
            let expected = asked * factor;
            (e - expected).abs() <= 400.0 + expected * 0.1
        });
    if !follows {
        return unclear(format!(
            "it is slower, but the time does not follow the seconds asked for ({times})"
        ));
    }
    (
        Outcome::Shown,
        format!("the time to answer follows the seconds asked for ({times})"),
    )
}

/// Such as `0 s: 0.02, 0.03; 2 s: 2.03`.
fn times(samples: &[Sample]) -> String {
    let mut by: std::collections::BTreeMap<u32, Vec<String>> = Default::default();
    for s in samples {
        if let Ok(r) = &s.repeat {
            let t = format!("{:.2}", r.elapsed_ms as f64 / 1000.0);
            by.entry(s.seconds).or_default().push(t);
        }
    }
    by.iter()
        .map(|(s, t)| format!("{s} s asked: {} s", t.join(", ")))
        .collect::<Vec<_>>()
        .join("; ")
}

impl DelayPlan {
    fn new(cited: &[Exchange], control: Option<Exchange>) -> Result<Self, String> {
        let proof = cited
            .iter()
            .find(|e| delay_of(e).is_some_and(|s| s > 0))
            .ok_or("cite a request of test_delay that asked for a delay, not only the ones with 0")?
            .clone();
        let template = template(&proof).expect("it has a delay").clone();
        let control = control.ok_or(
            "no control request cited: give control_request_id, the request of the same \
             test_delay that asked for 0 seconds",
        )?;
        let fits = delay_of(&control) == Some(0)
            && control.identity == proof.identity
            && self::template(&control).is_some_and(|t| t.same_text(&template));
        if !fits {
            return Err(format!(
                "control request {} is not the same request asking for 0 seconds; cite the one \
                 that test_delay sent",
                control.id
            ));
        }
        if control.status.is_none() {
            return Err(format!("control request {} got no response", control.id));
        }
        Ok(Self {
            proof,
            control,
            template,
        })
    }

    pub fn judge(&self, samples: &[Sample]) -> Receipt {
        let (outcome, why) = judge_delay(samples, self.control.status);
        let checks = samples
            .iter()
            .map(|s| {
                let (role, original) = match s.seconds {
                    0 => (Role::Control, &self.control),
                    _ => (Role::Proof, &self.proof),
                };
                let note = match &s.repeat {
                    Ok(r) => format!(
                        "asked for {} s, answered after {:.2} s",
                        s.seconds,
                        r.elapsed_ms as f64 / 1000.0
                    ),
                    Err(e) => e.clone(),
                };
                let repeat = s.repeat.as_ref().ok();
                Check {
                    role,
                    request: original.id.clone(),
                    repeat: repeat.map(|r| r.id.clone()),
                    identity: original.identity.clone(),
                    status: repeat.and_then(|r| r.status),
                    // A control that is fast is as it should be.
                    outcome: match (outcome, role) {
                        (Outcome::Shown, Role::Control) => Outcome::Absent,
                        (o, _) => o,
                    },
                    note,
                }
            })
            .collect();
        let verdict = match outcome {
            Outcome::Shown => Verdict::Reproduced,
            Outcome::Absent => Verdict::Fixed,
            Outcome::Unclear => Verdict::Inconclusive,
        };
        receipt(verdict, format!("sent again, {why}"), checks)
    }
}

#[cfg(test)]
#[path = "blind_tests.rs"]
mod tests;
