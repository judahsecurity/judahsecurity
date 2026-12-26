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
//! Markers are non-secret strings that belong to one account (its email, an
//! order number it owns). Seeing an account's marker in another account's
//! response is the clearest sign of exposed data, and the model may see them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use serde::Deserialize;

pub const ANONYMOUS: &str = "anonymous";
pub const MAX_IDENTITIES: usize = 10;
/// Bytes of cookies and local storage one identity may have.
const MAX_SESSION_BYTES: usize = 64 * 1024;
/// Secrets shorter than this are not scrubbed: they would match too much.
const MIN_SECRET_LEN: usize = 6;

/// One identity as configured.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySpec {
    pub name: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
    /// For the browser: localStorage entries, where many single-page apps keep
    /// their token.
    #[serde(default)]
    pub local_storage: BTreeMap<String, String>,
    /// What the account is, such as "owner of order 1001, normal user".
    #[serde(default)]
    pub notes: String,
    /// Non-secret strings that belong to this account.
    #[serde(default)]
    pub markers: Vec<String>,
}

#[derive(Debug)]
pub struct Identity {
    pub name: String,
    headers: Vec<(String, String)>,
    cookies: Mutex<BTreeMap<String, String>>,
    local_storage: Mutex<BTreeMap<String, String>>,
    pub notes: String,
    pub markers: Vec<String>,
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
            if s.headers.is_empty() && s.cookies.is_empty() {
                bail!("identity {name} has no headers or cookies");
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
            let mut local_storage = BTreeMap::new();
            for (k, v) in &s.local_storage {
                local_storage.insert(
                    k.clone(),
                    resolve(v, allow_env, &format!("identity {name} local storage {k}"))?,
                );
            }
            let size = |m: &BTreeMap<String, String>| -> usize {
                m.iter().map(|(k, v)| k.len() + v.len()).sum()
            };
            if size(&cookies) + size(&local_storage) > MAX_SESSION_BYTES {
                bail!(
                    "identity {name}: its cookies and local storage exceed {MAX_SESSION_BYTES} bytes"
                );
            }
            if s.notes.len() > 500
                || s.markers.len() > 10
                || s.markers.iter().any(|m| m.len() > 200)
            {
                bail!("identity {name}: notes up to 500 characters, up to 10 markers of 200");
            }
            list.push(Identity {
                name,
                headers,
                cookies: Mutex::new(cookies),
                local_storage: Mutex::new(local_storage),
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
            Some(n) => self.get(&n).map(Some).ok_or_else(|| {
                format!(
                    "no identity named {n}; available: {} (or anonymous)",
                    self.names().join(", ")
                )
            }),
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
                format!("- {}: {notes}{markers}", i.name)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Every secret value with the label that replaces it, longest first.
    pub fn secrets(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for i in self.list.iter() {
            for (k, v) in &i.headers {
                out.push((v.clone(), format!("[{}: {k}]", i.name)));
                // A bearer token also appears without its scheme.
                if let Some((_, tok)) = v.split_once(' ') {
                    out.push((tok.to_string(), format!("[{}: {k}]", i.name)));
                }
            }
            for (k, v) in i.cookies.lock().expect("jar poisoned").iter() {
                out.push((v.clone(), format!("[{}: cookie {k}]", i.name)));
            }
            for (k, v) in i.local_storage.lock().expect("storage poisoned").iter() {
                let label = format!("[{}: storage {k}]", i.name);
                // Often JSON around a token, which is used on its own elsewhere.
                if let Ok(json) = serde_json::from_str(v) {
                    tokens_in(&json, &mut |t| out.push((t.to_string(), label.clone())));
                }
                out.push((v.clone(), label));
            }
        }
        out.retain(|(v, _)| v.len() >= MIN_SECRET_LEN);
        out.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
        out.dedup_by(|a, b| a.0 == b.0);
        out
    }
}

impl Identity {
    /// Puts this identity's session on a request. Headers the model set that
    /// carry a session (Cookie, Authorization, and any the identity sets) are
    /// replaced, so two sessions are never mixed.
    pub fn apply(&self, headers: &mut Vec<(String, String)>) {
        headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("cookie")
                && !k.eq_ignore_ascii_case("authorization")
                && !self.headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(k))
        });
        headers.extend(self.headers.iter().cloned());
        let jar = self.cookies.lock().expect("jar poisoned");
        if !jar.is_empty() {
            let cookie = jar
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            headers.push(("Cookie".into(), cookie));
        }
    }

    /// Whether a header holds this identity's session.
    pub fn carries(&self, header: &str) -> bool {
        ["cookie", "authorization"]
            .iter()
            .any(|h| header.eq_ignore_ascii_case(h))
            || self
                .headers
                .iter()
                .any(|(h, _)| h.eq_ignore_ascii_case(header))
    }

    /// The session for the sandbox's browser.
    pub fn browser_session(&self) -> david_browser::Session {
        david_browser::Session {
            headers: self.headers.clone(),
            cookies: self.cookies.lock().expect("jar poisoned").clone(),
            local_storage: self.local_storage.lock().expect("storage poisoned").clone(),
        }
    }

    /// Takes over what a browser run that began with `sent` did to the session.
    pub fn absorb_browser(
        &self,
        sent: &david_browser::Session,
        changes: david_browser::SessionChanges,
    ) {
        let usable = |v: &String| !v.contains(['\r', '\n', ';']);
        let mut jar = self.cookies.lock().expect("jar poisoned");
        for name in &changes.removed {
            // Unless another request has renewed it meanwhile.
            if jar.get(name) == sent.cookies.get(name) {
                jar.remove(name);
            }
        }
        jar.extend(changes.cookies.into_iter().filter(|(_, v)| usable(v)));
        let mut storage = self.local_storage.lock().expect("storage poisoned");
        for (k, v) in changes.local_storage {
            if storage.contains_key(&k) {
                storage.insert(k, v);
            }
        }
    }

    /// Replaces the session in an exchange the sandbox recorded, by header, so
    /// that values issued and replaced within one browser run are covered too.
    pub fn label_recorded(&self, raw: &mut serde_json::Value) {
        if let Some(headers) = raw["request"]["headers"].as_object_mut() {
            for (k, v) in headers.iter_mut() {
                if self.carries(k) {
                    *v = format!("[{}: {k}]", self.name).into();
                }
            }
        }
        if let Some(headers) = raw["response"]["headers"].as_object_mut() {
            for (k, v) in headers.iter_mut() {
                if k.eq_ignore_ascii_case("set-cookie")
                    && let Some(line) = v.as_str()
                    && let Some((name, rest)) = line.split_once('=')
                {
                    let flags = rest.find(';').map_or("", |at| &rest[at..]);
                    *v = format!("{name}=[{}: cookie {name}]{flags}", self.name).into();
                }
            }
        }
    }

    /// Updates the cookie jar from the `Set-Cookie` lines of a response head.
    pub fn absorb_set_cookie(&self, response_head: &str) {
        let mut jar = self.cookies.lock().expect("jar poisoned");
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

/// The strings in a JSON value that look like tokens: long and without spaces.
fn tokens_in(v: &serde_json::Value, found: &mut impl FnMut(&str)) {
    use serde_json::Value;
    match v {
        // JSON within JSON is common in stored state.
        Value::String(s) => match serde_json::from_str::<Value>(s) {
            Ok(inner @ (Value::Array(_) | Value::Object(_))) => tokens_in(&inner, found),
            _ if s.len() >= 20 && !s.contains(char::is_whitespace) => found(s),
            _ => {}
        },
        Value::Array(a) => a.iter().for_each(|v| tokens_in(v, found)),
        Value::Object(o) => o.values().for_each(|v| tokens_in(v, found)),
        _ => {}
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
            local_storage: Default::default(),
            notes: format!("{name}'s account"),
            markers: vec![format!("{name}@example.com")],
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
            local_storage: Default::default(),
            notes: String::new(),
            markers: vec![],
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
    fn browser_changes_reach_the_jar_and_stay_secret() {
        let mut s = spec(
            "alice",
            "Bearer alice-token-1",
            Some(("sid", "alice-session-1")),
        );
        s.cookies.insert("gone".into(), "gone-value-1".into());
        s.local_storage.insert(
            "auth".into(),
            r#"{"user":"alice","state":"{\"access\":\"eyJhbGciOi.payload.signature\"}"}"#.into(),
        );
        let ids = Identities::from_specs(vec![s], false).unwrap();
        let alice = ids.get("alice").unwrap();
        assert_eq!(
            scrub(
                "Bearer eyJhbGciOi.payload.signature for alice",
                &ids.secrets()
            ),
            "Bearer [alice: storage auth] for alice"
        );
        let sent = alice.browser_session();
        alice.absorb_browser(
            &sent,
            david_browser::SessionChanges {
                cookies: [("sid".to_string(), "alice-session-2".to_string())].into(),
                removed: vec!["gone".into()],
                local_storage: [("auth".into(), "renewed".into()), ("x".into(), "y".into())].into(),
            },
        );
        let now = alice.browser_session();
        assert_eq!(
            now.cookies,
            [("sid".into(), "alice-session-2".into())].into()
        );
        assert_eq!(
            now.local_storage,
            [("auth".into(), "renewed".into())].into()
        );
        // A second run that began earlier does not undo a newer session.
        alice.absorb_browser(
            &sent,
            david_browser::SessionChanges {
                removed: vec!["sid".into()],
                ..Default::default()
            },
        );
        assert_eq!(alice.browser_session().cookies.len(), 1);

        let mut raw = serde_json::json!({
            "request": { "headers": { "cookie": "sid=mid-run-value", "Accept": "*/*" } },
            "response": { "headers": { "Set-Cookie": "sid=mid-run-value; Path=/; HttpOnly" } }
        });
        alice.label_recorded(&mut raw);
        assert!(!raw.to_string().contains("mid-run-value"), "{raw}");
        assert_eq!(raw["request"]["headers"]["Accept"], "*/*");
        assert_eq!(
            raw["response"]["headers"]["Set-Cookie"],
            "sid=[alice: cookie sid]; Path=/; HttpOnly"
        );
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
