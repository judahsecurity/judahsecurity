//! Test accounts for access-control testing.
//!
//! An identity is a named account with session material: headers (such as
//! `Authorization`) and cookies. Workers act as one by name
//! (`as_identity`); the values are applied when the request is sent and never
//! shown to the model. Every recorded request and response has the values
//! replaced with a label such as `[alice: Cookie]`, so they stay out of
//! prompts, reports and what is sent to Judah.
//!
//! Each identity keeps a cookie jar that `Set-Cookie` answers update, so a
//! login performed as an identity keeps its session.
//!
//! Instead of session material an account may have a `login`: David's own code
//! logs it in (see `login`) and the session it gets is kept here.
//!
//! Markers are non-secret strings that belong to one account (its email, an
//! order number it owns). Seeing an account's marker in another account's
//! response is the clearest sign of exposed data, and the model may see them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Result, bail};
use serde::Deserialize;

use crate::login::LoginSpec;

pub const ANONYMOUS: &str = "anonymous";
pub const MAX_IDENTITIES: usize = 10;
/// Secrets shorter than this are not scrubbed: they would match too much.
const MIN_SECRET_LEN: usize = 6;
/// Earlier session values kept hidden per account.
const MAX_RETIRED: usize = 100;

/// One identity as configured.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySpec {
    pub name: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
    /// What the account is, such as "owner of order 1001, normal user".
    #[serde(default)]
    pub notes: String,
    /// Non-secret strings that belong to this account.
    #[serde(default)]
    pub markers: Vec<String>,
    /// How to log the account in.
    #[serde(default)]
    pub login: Option<LoginSpec>,
}

/// What a browser app keeps per origin: `local` and `session` storage.
pub type Storage = BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>;

/// What identifies an account to the target.
#[derive(Clone, Default)]
pub struct Session {
    pub cookies: BTreeMap<String, String>,
    /// Headers learned by logging in, such as `Authorization`.
    pub headers: Vec<(String, String)>,
    pub storage: Storage,
}

/// Where an account's login stands.
#[derive(Clone, Default)]
pub struct LoginState {
    /// Counts sessions, so a request can tell whether its session was replaced.
    pub generation: u64,
    /// When the session was last known to work.
    pub alive_at: Option<Instant>,
    /// Why the account cannot be used. Never text from the target.
    pub failed: Option<String>,
}

pub struct Identity {
    pub name: String,
    /// Headers as configured.
    headers: Vec<(String, String)>,
    /// Cookies as configured, where a new login starts from.
    configured_cookies: BTreeMap<String, String>,
    session: Mutex<Session>,
    /// Earlier session values. They may still work, so they stay hidden.
    retired: Mutex<Vec<(String, String)>>,
    pub login: Option<LoginSpec>,
    pub state: Mutex<LoginState>,
    /// Held while the account is logged in or its session is checked.
    pub gate: tokio::sync::Mutex<()>,
    pub notes: String,
    pub markers: Vec<String>,
}

/// Never prints a value.
impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity({})", self.name)
    }
}

/// Clones share the accounts and their cookie jars.
#[derive(Clone, Debug, Default)]
pub struct Identities {
    list: Arc<Vec<Identity>>,
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn valid_header_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Resolves `env:NAME` when allowed; otherwise the value is used as given.
fn resolve(value: &str, allow_env: bool, what: &str) -> Result<String> {
    let v = value.trim();
    let out = match v.strip_prefix("env:") {
        Some(var) if allow_env => std::env::var(var)
            .map_err(|_| anyhow::anyhow!("{what}: environment variable {var} is not set"))?,
        Some(_) => bail!("{what}: env: references are only allowed in a local identities file"),
        None => v.to_string(),
    };
    if out.is_empty() || out.contains(['\r', '\n']) {
        bail!("{what}: value is empty or contains a line break");
    }
    Ok(out)
}

impl Identities {
    /// Validates and builds the identities. `allow_env` permits `env:NAME`
    /// values (a local file on the operator's machine, never a network request).
    pub fn from_specs(specs: Vec<IdentitySpec>, allow_env: bool) -> Result<Self> {
        if specs.len() > MAX_IDENTITIES {
            bail!("at most {MAX_IDENTITIES} identities");
        }
        let mut list: Vec<Identity> = Vec::new();
        for s in specs {
            let name = s.name.trim().to_ascii_lowercase();
            if !valid_name(&name) || name == ANONYMOUS {
                bail!(
                    "identity name {:?} must be 1-32 of a-z, 0-9, - or _, and not \"anonymous\"",
                    s.name
                );
            }
            if list.iter().any(|i| i.name == name) {
                bail!("identity {name} is listed twice");
            }
            if s.headers.is_empty() && s.cookies.is_empty() && s.login.is_none() {
                bail!("identity {name} has no headers, cookies or login");
            }
            let mut headers = Vec::new();
            for (k, v) in &s.headers {
                if !valid_header_name(k)
                    || k.eq_ignore_ascii_case("host")
                    || k.eq_ignore_ascii_case("cookie")
                {
                    bail!(
                        "identity {name}: header {k:?} is not allowed (put cookies under \"cookies\")"
                    );
                }
                headers.push((
                    k.clone(),
                    resolve(v, allow_env, &format!("identity {name} header {k}"))?,
                ));
            }
            let mut cookies = BTreeMap::new();
            for (k, v) in &s.cookies {
                if k.is_empty() || k.contains(['=', ';', ' ', '\r', '\n']) {
                    bail!("identity {name}: cookie name {k:?} is not valid");
                }
                cookies.insert(
                    k.clone(),
                    resolve(v, allow_env, &format!("identity {name} cookie {k}"))?,
                );
            }
            if s.notes.len() > 500
                || s.markers.len() > 10
                || s.markers.iter().any(|m| m.len() > 200)
            {
                bail!("identity {name}: notes up to 500 characters, up to 10 markers of 200");
            }
            let login = match s.login {
                Some(l) => Some(l.checked(|value, what| {
                    resolve(value, allow_env, &format!("identity {name} login {what}"))
                })?),
                None => None,
            };
            list.push(Identity {
                name,
                headers,
                session: Mutex::new(Session {
                    cookies: cookies.clone(),
                    ..Session::default()
                }),
                configured_cookies: cookies,
                retired: Mutex::default(),
                login,
                state: Mutex::default(),
                gate: tokio::sync::Mutex::new(()),
                notes: s.notes.trim().to_string(),
                markers: s
                    .markers
                    .iter()
                    .map(|m| m.trim().to_string())
                    .filter(|m| !m.is_empty())
                    .collect(),
            });
        }
        Ok(Self {
            list: Arc::new(list),
        })
    }

    /// Reads identities from a JSON file (a list of identities).
    pub fn load_file(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let specs: Vec<IdentitySpec> = serde_json::from_str(&text)?;
        Self::from_specs(specs, true)
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&Identity> {
        let n = name.trim().to_ascii_lowercase();
        self.list.iter().find(|i| i.name == n)
    }

    pub fn names(&self) -> Vec<String> {
        self.list.iter().map(|i| i.name.clone()).collect()
    }

    /// Checks a name given by the model; "anonymous" and empty mean none.
    pub fn resolve_name(&self, name: Option<&str>) -> Result<Option<&Identity>, String> {
        match name.map(|n| n.trim().to_ascii_lowercase()) {
            None => Ok(None),
            Some(n) if n.is_empty() || n == ANONYMOUS => Ok(None),
            Some(n) => {
                let id = self.get(&n).ok_or_else(|| {
                    format!(
                        "no identity named {n}; available: {} (or anonymous)",
                        self.names().join(", ")
                    )
                })?;
                match id.unavailable() {
                    Some(why) => Err(format!("{n} cannot be used: {why}")),
                    None => Ok(Some(id)),
                }
            }
        }
    }

    /// What the model is told: names, notes and markers. Never values.
    pub fn describe(&self) -> String {
        self.list
            .iter()
            .map(|i| {
                let markers = if i.markers.is_empty() {
                    String::new()
                } else {
                    format!(" (its markers: {})", i.markers.join(", "))
                };
                let notes = if i.notes.is_empty() {
                    "no notes".to_string()
                } else {
                    i.notes.clone()
                };
                let state = match (i.unavailable(), &i.login) {
                    (Some(why), _) => format!(" NOT USABLE: {why}."),
                    (None, Some(l)) => format!(" Logged in for you at {}.", l.url),
                    (None, None) => String::new(),
                };
                format!("- {}: {notes}{markers}{state}", i.name)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Every secret value with the label that replaces it, longest first.
    pub fn secrets(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for i in self.list.iter() {
            let session = i.session.lock().expect("session poisoned");
            out.extend(session_secrets(&i.name, &i.headers, &session));
            out.extend(i.retired.lock().expect("retired poisoned").iter().cloned());
            if let Some(l) = &i.login {
                out.extend(l.secrets(&i.name));
            }
        }
        out.retain(|(v, _)| v.len() >= MIN_SECRET_LEN);
        out.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
        out.dedup_by(|a, b| a.0 == b.0);
        out
    }
}

/// The secret values of a session, with their labels.
fn session_secrets(
    name: &str,
    headers: &[(String, String)],
    session: &Session,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in headers.iter().chain(&session.headers) {
        out.push((v.clone(), format!("[{name}: {k}]")));
        // A bearer token also appears without its scheme.
        if let Some((_, tok)) = v.split_once(' ') {
            out.push((tok.to_string(), format!("[{name}: {k}]")));
        }
    }
    for (k, v) in &session.cookies {
        out.push((v.clone(), format!("[{name}: cookie {k}]")));
    }
    let stored = session.storage.values().flat_map(|kinds| kinds.values());
    for (k, v) in stored.flatten() {
        for token in tokens(v) {
            out.push((token.to_string(), format!("[{name}: stored {k}]")));
        }
    }
    out
}

/// Parts of a stored value that look like tokens. Apps also store settings
/// and ids there, which the model may see.
fn tokens(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| !(c.is_ascii_alphanumeric() || "-_.+/=~".contains(c)))
        .filter(|t| t.len() >= 20 && t.bytes().any(|b| b.is_ascii_digit()) && !is_uuid(t))
}

fn is_uuid(t: &str) -> bool {
    t.len() == 36
        && t.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

impl Identity {
    /// Why the account cannot be used now, if so.
    pub fn unavailable(&self) -> Option<String> {
        self.state.lock().expect("state poisoned").failed.clone()
    }

    pub fn generation(&self) -> u64 {
        self.state.lock().expect("state poisoned").generation
    }

    /// What a login starts from: the configured session and nothing newer.
    pub fn fresh_session(&self) -> Session {
        Session {
            cookies: self.configured_cookies.clone(),
            ..Session::default()
        }
    }

    pub fn session(&self) -> Session {
        self.session.lock().expect("session poisoned").clone()
    }

    /// Takes over a new session. The values it replaces stay hidden.
    pub fn adopt(&self, new: Session) {
        let mut session = self.session.lock().expect("session poisoned");
        let old = std::mem::replace(&mut *session, new);
        self.retire(session_secrets(&self.name, &[], &old));
    }

    fn retire(&self, values: Vec<(String, String)>) {
        let mut retired = self.retired.lock().expect("retired poisoned");
        for v in values {
            if !retired.iter().any(|r| r.0 == v.0) {
                retired.push(v);
            }
        }
        let extra = retired.len().saturating_sub(MAX_RETIRED);
        retired.drain(..extra);
    }

    /// Every header that carries the session.
    pub fn session_headers(&self, session: &Session) -> Vec<(String, String)> {
        let mut out = session.headers.clone();
        out.extend(
            self.headers
                .iter()
                .filter(|(k, _)| {
                    !session
                        .headers
                        .iter()
                        .any(|(h, _)| h.eq_ignore_ascii_case(k))
                })
                .cloned(),
        );
        out
    }

    /// Puts this identity's session on a request. Headers the model set that
    /// carry a session (Cookie, Authorization, and any the identity sets) are
    /// replaced, so two sessions are never mixed.
    pub fn apply(&self, headers: &mut Vec<(String, String)>) {
        self.apply_session(&self.session(), headers);
    }

    pub fn apply_session(&self, session: &Session, headers: &mut Vec<(String, String)>) {
        let own = self.session_headers(session);
        headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("cookie")
                && !k.eq_ignore_ascii_case("authorization")
                && !own.iter().any(|(h, _)| h.eq_ignore_ascii_case(k))
        });
        headers.extend(own);
        if !session.cookies.is_empty() {
            let cookie = session
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            headers.push(("Cookie".into(), cookie));
        }
    }

    /// Updates the cookie jar from the `Set-Cookie` lines of a response head.
    pub fn absorb_set_cookie(&self, response_head: &str) {
        let mut session = self.session.lock().expect("session poisoned");
        let old = session.clone();
        session.absorb_set_cookie(response_head);
        if old.cookies != session.cookies {
            self.retire(session_secrets(&self.name, &[], &old));
        }
    }
}

impl Session {
    pub fn absorb_set_cookie(&mut self, response_head: &str) {
        let jar = &mut self.cookies;
        for line in response_head.lines() {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if !name.trim().eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let mut parts = value.split(';');
            let Some((k, v)) = parts.next().and_then(|kv| kv.split_once('=')) else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            if k.is_empty() {
                continue;
            }
            let expired = parts.any(|a| {
                let a = a.trim().to_ascii_lowercase();
                a == "max-age=0" || a.starts_with("max-age=-")
            });
            if expired || v.is_empty() {
                jar.remove(k);
            } else {
                jar.insert(k.to_string(), v.to_string());
            }
        }
    }
}

/// Replaces every secret in `text` with its label.
pub fn scrub(text: &str, secrets: &[(String, String)]) -> String {
    let mut out = text.to_string();
    for (secret, label) in secrets {
        if out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), label);
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, auth: &str, cookie: Option<(&str, &str)>) -> IdentitySpec {
        IdentitySpec {
            name: name.into(),
            headers: [("Authorization".to_string(), auth.to_string())].into(),
            cookies: cookie
                .map(|(k, v)| [(k.to_string(), v.to_string())].into())
                .unwrap_or_default(),
            notes: format!("{name}'s account"),
            markers: vec![format!("{name}@example.com")],
            login: None,
        }
    }

    #[test]
    fn validation() {
        assert!(
            Identities::from_specs(vec![spec("alice", "Bearer aaaaaaaa", None)], false).is_ok()
        );
        assert!(Identities::from_specs(vec![spec("Anonymous", "Bearer x", None)], false).is_err());
        assert!(Identities::from_specs(vec![spec("a b", "Bearer x", None)], false).is_err());
        let dup = vec![spec("a", "Bearer x", None), spec("A", "Bearer y", None)];
        assert!(Identities::from_specs(dup, false).is_err());
        let mut host = spec("h", "Bearer x", None);
        host.headers.insert("Host".into(), "evil.com".into());
        assert!(Identities::from_specs(vec![host], false).is_err());
        let mut nl = spec("n", "Bearer x\r\nX-Evil: 1", None);
        nl.markers.clear();
        assert!(Identities::from_specs(vec![nl], false).is_err());
        let empty = IdentitySpec {
            name: "e".into(),
            headers: Default::default(),
            cookies: Default::default(),
            notes: String::new(),
            markers: vec![],
            login: None,
        };
        assert!(Identities::from_specs(vec![empty], false).is_err());
    }

    #[test]
    fn env_references_only_from_local_files() {
        // SAFETY: tests in this module do not read this variable concurrently.
        unsafe { std::env::set_var("DAVID_TEST_ALICE_TOKEN", "Bearer from-env-123") };
        let s = || vec![spec("alice", "env:DAVID_TEST_ALICE_TOKEN", None)];
        assert!(
            Identities::from_specs(s(), false).is_err(),
            "not over the network"
        );
        let ids = Identities::from_specs(s(), true).unwrap();
        let mut h = vec![];
        ids.get("alice").unwrap().apply(&mut h);
        assert_eq!(
            h,
            vec![(
                "Authorization".to_string(),
                "Bearer from-env-123".to_string()
            )]
        );
    }

    #[test]
    fn apply_replaces_model_sessions_and_builds_cookies() {
        let ids = Identities::from_specs(
            vec![spec(
                "alice",
                "Bearer alice-token-1",
                Some(("sid", "alice-session-1")),
            )],
            false,
        )
        .unwrap();
        let alice = ids.get("ALICE").unwrap();
        let mut h = vec![
            ("Cookie".to_string(), "sid=guess".to_string()),
            ("authorization".to_string(), "Bearer guess".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        alice.apply(&mut h);
        assert_eq!(
            h,
            vec![
                ("Accept".to_string(), "application/json".to_string()),
                (
                    "Authorization".to_string(),
                    "Bearer alice-token-1".to_string()
                ),
                ("Cookie".to_string(), "sid=alice-session-1".to_string()),
            ]
        );
    }

    #[test]
    fn cookie_jar_follows_set_cookie() {
        let ids = Identities::from_specs(
            vec![spec(
                "bob",
                "Bearer bob-token-12",
                Some(("sid", "old-session-1")),
            )],
            false,
        )
        .unwrap();
        let bob = ids.get("bob").unwrap();
        bob.absorb_set_cookie("HTTP/1.1 200\nset-cookie: sid=new-session-2; Path=/; HttpOnly\nSet-Cookie: csrf=tok123456; Path=/\nset-cookie: gone=x; Max-Age=0\n");
        let mut h = vec![];
        bob.apply(&mut h);
        assert_eq!(h.last().unwrap().1, "csrf=tok123456; sid=new-session-2");
        bob.absorb_set_cookie("set-cookie: csrf=; Max-Age=0\n");
        let mut h = vec![];
        bob.apply(&mut h);
        assert_eq!(h.last().unwrap().1, "sid=new-session-2");
    }

    #[test]
    fn secrets_are_scrubbed_with_labels() {
        let ids = Identities::from_specs(
            vec![spec(
                "alice",
                "Bearer alice-token-1",
                Some(("sid", "alice-session-1")),
            )],
            false,
        )
        .unwrap();
        let secrets = ids.secrets();
        let raw = "GET / HTTP/1.1\nAuthorization: Bearer alice-token-1\nCookie: sid=alice-session-1\n\nyour token is alice-token-1";
        let s = scrub(raw, &secrets);
        assert!(
            !s.contains("alice-token-1") && !s.contains("alice-session-1"),
            "{s}"
        );
        assert!(s.contains("Authorization: [alice: Authorization]"));
        assert!(s.contains("Cookie: sid=[alice: cookie sid]"));
        assert!(s.contains("your token is [alice: Authorization]"));
        assert!(!ids.describe().contains("alice-token-1"));
        assert!(ids.describe().contains("alice@example.com"));
    }

    #[test]
    fn body_similarity() {
        assert_eq!(
            similarity("order 1001 for alice", "order 1001 for alice"),
            1.0
        );
        assert!(similarity("order 1001 for alice", "order 1002 for bob") < 0.5);
        assert_eq!(similarity("", ""), 1.0);
        assert_eq!(similarity("", "x"), 0.0);
    }
}
