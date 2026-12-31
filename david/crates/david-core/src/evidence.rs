//! Every request David sends, and the response it got, kept so a finding can
//! point at the exact exchange that proves it.
//!
//! A finding cites request ids and quotes. It counts as verified only when
//! every quote appears verbatim in a response that it cites, and the cited
//! requests give the same result when they are sent again (see `proof`); the
//! model's description of the response is never enough on its own.

use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::callback::{Address, Received};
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
    /// What to send to make this request again; `None` if that is not possible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay: Option<Replayable>,
    /// Set when this is a page opened in a browser and not one request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visit: Option<Visit>,
    /// Set when this is a measurement of how long answers take, and not one
    /// request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<Timing>,
    /// The callback address this request carried. On a recorded callback, the
    /// address that was contacted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback: Option<Address>,
    /// Set when this is a callback and not a response: `url`, `identity`,
    /// `replay` and `status` are those of the request that caused it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received: Option<Received>,
    pub at: DateTime<Utc>,
}

/// Method of a page opened in a browser.
pub const VISIT: &str = "BROWSER";

/// Method of a measurement of response times.
pub const TIMING: &str = "TIMING";

/// A measurement of whether a payload's delay shows in the response time: what
/// to send to make it again, and what it showed. `url` and `replay` of its
/// exchange are those of the request with the delay in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timing {
    pub method: String,
    /// The request before the payload was put in.
    pub url: String,
    pub request: Replayable,
    pub place: crate::inputs::Place,
    pub parameter: String,
    /// Holds `{delay}` where the seconds go.
    pub payload: String,
    pub delay: u64,
    /// The control: the same payload, but only ever with a delay of 0.
    pub control: bool,
    /// The answers were late by the delay each time, and by twice the delay
    /// when it was doubled.
    pub follows: bool,
}

/// A page opened in a browser: what to do to open it again, and whether
/// injected script ran.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Visit {
    /// The steps and settings, as the browser is given them.
    pub recipe: serde_json::Value,
    /// Whether its requests were allowed to change data.
    pub changes_data: bool,
    /// Alerts that showed the result of the run's calculation, which only
    /// script that ran can know.
    pub ran: Vec<String>,
    /// Ids of the requests the page made, as far as they were kept.
    #[serde(default)]
    pub requests: Vec<String>,
}

/// The parts of a request that `method`, `url` and `identity` do not hold. The
/// account's own session is not in it: a repeat takes the current one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replayable {
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// The body instead, when it is not text, such as an uploaded image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_base64: Option<String>,
}

impl Replayable {
    pub fn new(headers: Vec<(String, String)>, body: Option<&[u8]>) -> Self {
        let text = body.map(std::str::from_utf8);
        Self {
            headers,
            body: text.and_then(Result::ok).map(str::to_string),
            body_base64: match text {
                Some(Err(_)) => body.map(|b| STANDARD.encode(b)),
                _ => None,
            },
        }
    }

    /// The body as it was sent.
    pub fn bytes(&self) -> Result<Option<Vec<u8>>, String> {
        match &self.body_base64 {
            Some(b) => STANDARD
                .decode(b)
                .map(Some)
                .map_err(|e| format!("the recorded body cannot be read: {e}")),
            None => Ok(self.body.clone().map(String::into_bytes)),
        }
    }
}

/// Request headers that carry a session or another credential.
const SESSION_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
];

impl Exchange {
    /// Values of the credential headers on this request: the whole header,
    /// without a scheme such as `Bearer`, and each cookie on its own.
    pub fn session_values(&self) -> Vec<String> {
        let headers: Vec<(String, String)> = match &self.replay {
            Some(r) => r.headers.clone(),
            None => self
                .request_raw
                .lines()
                .skip(1)
                .take_while(|l| !l.trim().is_empty())
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        let mut out = Vec::new();
        for (k, v) in &headers {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if v.is_empty() || !SESSION_HEADERS.contains(&k.as_str()) {
                continue;
            }
            if k == "cookie" {
                out.extend(
                    v.split(';')
                        .filter_map(|c| c.split_once('='))
                        .map(|(_, v)| v.trim().to_string())
                        .filter(|v| !v.is_empty()),
                );
            } else {
                out.push(v.rsplit(' ').next().unwrap_or(v).to_string());
            }
        }
        out
    }

    /// Who sent this request: a test account, or anonymous when it carries no
    /// credential. `None` when a credential was set by hand, since nothing
    /// says which account it belongs to.
    pub fn party(&self) -> Option<&str> {
        match self.identity.as_deref() {
            Some(name) => Some(name),
            None => self.session_values().is_empty().then_some("anonymous"),
        }
    }

    /// A response header.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.response_head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    }

    /// Whether this is a measurement that showed the payload's delay.
    pub fn delay_shown(&self) -> bool {
        self.timing.as_ref().is_some_and(|t| t.follows)
    }

    /// An exchange with nothing in it but where it went.
    pub fn blank(method: &str, url: &str, host: &str) -> Self {
        Self {
            id: String::new(),
            intent: None,
            method: method.into(),
            url: url.into(),
            host: host.into(),
            request_raw: String::new(),
            status: None,
            response_head: String::new(),
            response_body: String::new(),
            body_truncated: false,
            error: None,
            elapsed_ms: 0,
            identity: None,
            replay: None,
            visit: None,
            timing: None,
            callback: None,
            received: None,
            at: Utc::now(),
        }
    }

    /// Whether this is a visit in which injected script ran.
    pub fn script_ran(&self) -> bool {
        self.visit.as_ref().is_some_and(|v| !v.ran.is_empty())
    }

    /// Method of the request that a repeat of this sends.
    pub fn sent_method(&self) -> &str {
        match (&self.received, &self.timing) {
            (Some(r), _) => &r.method,
            (_, Some(t)) => &t.method,
            _ => &self.method,
        }
    }

    pub fn contains(&self, quote: &str) -> bool {
        self.response_head.contains(quote) || self.response_body.contains(quote)
    }
}

/// Called with each exchange as it is recorded, in id order.
pub type Journal = Box<dyn Fn(&Exchange) + Send + Sync>;

#[derive(Default)]
pub struct TrafficLedger {
    inner: Mutex<Vec<Exchange>>,
    journal: Option<Journal>,
    /// Put before `r1`, `r2`, ... so ids of a retest differ from the run's.
    prefix: String,
}

impl TrafficLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// A ledger over exchanges that were recorded earlier.
    pub fn from_exchanges(exchanges: Vec<Exchange>) -> Self {
        Self {
            inner: Mutex::new(exchanges),
            ..Self::default()
        }
    }

    /// A ledger whose ids start with `prefix`, such as `t1r1`.
    pub fn prefixed(prefix: &str) -> Self {
        Self {
            prefix: prefix.into(),
            ..Self::default()
        }
    }

    /// A ledger that starts from the exchanges of an earlier part of the run
    /// and passes every new one to `journal` before its id is handed out.
    pub fn journaled(exchanges: Vec<Exchange>, journal: Journal) -> Self {
        Self {
            inner: Mutex::new(exchanges),
            journal: Some(journal),
            prefix: String::new(),
        }
    }

    /// Stores an exchange and returns its id (`r1`, `r2`, ...). Any id already
    /// set on `exchange` is replaced.
    pub fn record(&self, mut exchange: Exchange) -> String {
        let mut v = self.inner.lock().expect("ledger poisoned");
        exchange.id = format!("{}r{}", self.prefix, v.len() + 1);
        let id = exchange.id.clone();
        if let Some(journal) = &self.journal {
            journal(&exchange);
        }
        v.push(exchange);
        id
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

    /// `f` of every exchange, without copying the responses.
    pub fn map<T>(&self, f: impl FnMut(&Exchange) -> T) -> Vec<T> {
        let v = self.inner.lock().expect("ledger poisoned");
        v.iter().map(f).collect()
    }

    /// Calls `f` with every exchange from position `from` on.
    pub fn each_from(&self, from: usize, f: impl FnMut(&Exchange)) {
        let v = self.inner.lock().expect("ledger poisoned");
        v.iter().skip(from).for_each(f);
    }

    /// For an access-control finding: the cited requests must have been made
    /// as at least two different identities (anonymous counts as one), since
    /// one account's view alone cannot show that another's data is exposed.
    /// A request whose session was set by hand belongs to nobody known: two
    /// such tokens may be the same account.
    pub fn verify_identities(&self, request_ids: &[String]) -> Result<(), String> {
        let mut seen: Vec<String> = Vec::new();
        let mut unknown: Vec<&str> = Vec::new();
        for id in request_ids {
            if let Some(e) = self.get(id) {
                match e.party() {
                    Some(who) if seen.iter().any(|s| s == who) => {}
                    Some(who) => seen.push(who.to_string()),
                    None => unknown.push(id),
                }
            }
        }
        if seen.len() >= 2 {
            Ok(())
        } else if !unknown.is_empty() {
            Err(format!(
                "an access-control finding must cite requests made as two different identities, \
                 and {} carried a token or cookie set by hand, so nothing shows whose session it \
                 was. Call save_identity with the login response of each account, send the \
                 requests again with as_identity, and cite those. A forged token is no account: \
                 report it as auth-bypass, cite only requests with it to one path, and give as \
                 control the same request with an invalid token, refused with 401 or 403",
                unknown.join(", ")
            ))
        } else {
            Err(format!(
                "an access-control finding must cite requests made as two different identities \
                 (anonymous counts as one); the cited requests were all made as {}",
                seen.first().map(String::as_str).unwrap_or("nobody")
            ))
        }
    }

    /// Whether the target gave out this value: it was in a response before any
    /// request carried it. A forged token that the target echoes was not.
    pub fn issued(&self, value: &str) -> bool {
        self.inner
            .lock()
            .expect("ledger poisoned")
            .iter()
            .find_map(|e| {
                if e.request_raw.contains(value) {
                    Some(false)
                } else {
                    e.contains(value).then_some(true)
                }
            })
            .unwrap_or(false)
    }

    /// For an authentication bypass, which one party alone can show: the
    /// cited requests got in with no session, or with one the target never
    /// issued (a forged token), where the control on the same path was
    /// refused.
    pub fn shows_auth_bypass(&self, request_ids: &[String], control: Option<&str>) -> bool {
        let path = |e: &Exchange| {
            url::Url::parse(&e.url)
                .ok()
                .map(|u| (u.origin().ascii_serialization(), u.path().to_string()))
        };
        let Some(control) = control.and_then(|c| self.get(c.trim())) else {
            return false;
        };
        let place = path(&control);
        matches!(control.status, Some(401 | 403))
            && place.is_some()
            && !request_ids.is_empty()
            && request_ids.iter().all(|id| {
                self.get(id).is_some_and(|e| {
                    e.identity.is_none()
                        && e.method == control.method
                        && path(&e) == place
                        && matches!(e.status, Some(200..=399))
                        && !e.session_values().iter().any(|v| self.issued(v))
                })
            })
    }

    /// Checks a finding's citations against the stored traffic. `Verified` here
    /// means the quotes are real; a confirmed finding also needs a `Receipt`.
    pub fn verify(&self, request_ids: &[String], quotes: &[String]) -> Verification {
        if request_ids.is_empty() {
            return Verification::Unverified("no request cited".into());
        }
        let mut cited = Vec::new();
        for id in request_ids {
            match self.get(id) {
                Some(e) if e.status.is_some() || e.received.is_some() => cited.push(e),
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
            replay: None,
            visit: None,
            timing: None,
            callback: None,
            received: None,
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

    #[test]
    fn a_repeat_sends_the_same_bytes() {
        for body in [&b"a=1"[..], b"\x89PNG\r\n\x1a\n\x00\xff"] {
            let r = Replayable::new(Vec::new(), Some(body));
            let saved = serde_json::to_string(&r).unwrap();
            let r: Replayable = serde_json::from_str(&saved).unwrap();
            assert_eq!(r.bytes().unwrap().as_deref(), Some(body));
        }
        let old: Replayable = serde_json::from_str(r#"{"headers":[],"body":"a=1"}"#).unwrap();
        assert_eq!(old, Replayable::new(Vec::new(), Some(b"a=1")));
        assert_eq!(Replayable::default().bytes(), Ok(None));
    }

    fn with_auth(value: &str, status: u16) -> Exchange {
        let mut e = exchange("admin@example.com and everyone else", Some(status));
        e.replay = Some(Replayable {
            headers: vec![("Authorization".into(), value.into())],
            ..Default::default()
        });
        e
    }

    #[test]
    fn a_hand_set_session_is_nobody_known() {
        let l = TrafficLedger::new();
        let anon = l.record(exchange("order 1001", Some(200)));
        let one = l.record(with_auth("Bearer token-one", 200));
        let two = l.record(with_auth("Bearer token-two", 200));
        for ids in [vec![one.clone(), two], vec![anon, one]] {
            let e = l.verify_identities(&ids).unwrap_err();
            assert!(e.contains("save_identity"), "{e}");
        }

        let mut c = exchange("", Some(200));
        c.request_raw = "GET / HTTP/1.1\nCookie: lang=en; sid=abc\n\nCookie: body=no".into();
        assert_eq!(c.session_values(), ["en", "abc"]);
        assert_eq!(c.party(), None);
        c.identity = Some("alice".into());
        assert_eq!(c.party(), Some("alice"));
    }

    #[test]
    fn a_forged_token_shows_an_auth_bypass() {
        let l = TrafficLedger::new();
        l.record(exchange("{\"token\":\"real-token\"}", Some(200)));
        let forged = l.record(with_auth("Bearer forged-token", 200));
        let real = l.record(with_auth("Bearer real-token", 200));
        let refused = l.record(with_auth("Bearer junk", 401));
        let open = l.record(exchange("public", Some(200)));
        // The target sets the forged token as a cookie; it still did not issue it.
        let mut echo = with_auth("Bearer forged-token", 200);
        echo.request_raw = "GET / HTTP/1.1\nAuthorization: Bearer forged-token\n".into();
        echo.response_head = "HTTP/1.1 200\nset-cookie: token=forged-token".into();
        l.record(echo);
        assert!(!l.issued("forged-token") && l.issued("real-token"));
        let ok = |id: &String, c: &String| {
            l.shows_auth_bypass(std::slice::from_ref(id), Some(c.as_str()))
        };
        assert!(ok(&forged, &refused));
        assert!(!ok(&real, &refused), "the target issued this one");
        assert!(!ok(&forged, &open), "the control was not refused");
        assert!(!l.shows_auth_bypass(&[forged], None));
    }
}
