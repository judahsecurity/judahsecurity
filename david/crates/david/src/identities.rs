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
//! An identity can also log in with a username and password (`login`):
//! David does it at the start of the run, keeps the session cookies (and a
//! token, if the login answers with one) and checks the session works. The
//! password is never shown to the model or saved, and is scrubbed from every
//! recorded request. See `login.rs`.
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
    /// What the account is, such as "owner of order 1001, normal user".
    #[serde(default)]
    pub notes: String,
    /// Non-secret strings that belong to this account.
    #[serde(default)]
    pub markers: Vec<String>,
    /// Log in with a username and password instead of (or as well as) a
    /// given session.
    #[serde(default)]
    pub login: Option<LoginSpec>,
}

/// How an identity logs in, as configured.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginSpec {
    /// form and json: the URL the credentials are posted to. browser: the
    /// login page.
    pub url: String,
    pub username: String,
    pub password: String,
    /// form (default), json or browser.
    #[serde(default)]
    pub kind: Option<String>,
    /// form and json: field names (default username and password).
    /// browser: selectors (default the first email/username input and the
    /// password input).
    #[serde(default)]
    pub username_field: Option<String>,
    #[serde(default)]
    pub password_field: Option<String>,
    /// form and json: further fields sent with the credentials.
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
    /// browser: selector of the button to click (default: press Enter in
    /// the password field).
    #[serde(default)]
    pub submit: Option<String>,
    /// Where the session token is: json, a dotted path in the response
    /// (data.token); browser, a localStorage key. Without it, the session is
    /// the cookies the login sets.
    #[serde(default)]
    pub token_path: Option<String>,
    /// Header the token goes in (default Authorization) and its scheme
    /// (default Bearer; empty for none).
    #[serde(default)]
    pub token_header: Option<String>,
    #[serde(default)]
    pub token_scheme: Option<String>,
    /// A page only a logged-in account can see, fetched to check the login.
    #[serde(default)]
    pub check_url: Option<String>,
    /// Text that page must contain (default the account's first marker).
    #[serde(default)]
    pub check_marker: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginKind {
    Form,
    Json,
    Browser,
}

/// A login, validated, with its secrets resolved.
#[derive(Debug, Clone)]
pub struct Login {
    pub kind: LoginKind,
    pub url: String,
    pub username: String,
    pub password: String,
    pub username_field: String,
    pub password_field: String,
    pub extra: Vec<(String, String)>,
    pub submit: Option<String>,
    pub token_path: Option<String>,
    pub token_header: String,
    pub token_scheme: String,
    pub check_url: Option<String>,
    pub check_marker: Option<String>,
}

#[derive(Debug)]
pub struct Identity {
    pub name: String,
    /// Configured headers, then any the login set.
    headers: Mutex<Vec<(String, String)>>,
    /// Header names the login set, removed when it logs in again.
    login_headers: Mutex<Vec<String>>,
    cookies: Mutex<BTreeMap<String, String>>,
    /// Configured cookies, restored before each login.
    base_cookies: BTreeMap<String, String>,
    pub notes: String,
    pub markers: Vec<String>,
    pub login: Option<Login>,
    /// One login at a time per identity.
    pub login_lock: tokio::sync::Mutex<u32>,
}

pub const BROWSER_USERNAME: &str = "input[type=email], input[autocomplete=username], \
input[name*=user i], input[name*=email i], input[name*=login i], input[id*=user i], input[id*=email i]";
pub const BROWSER_PASSWORD: &str = "input[type=password]";

fn http_url(u: &str, what: &str) -> Result<String> {
    let parsed = url::Url::parse(u.trim()).map_err(|e| anyhow::anyhow!("{what}: {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        bail!("{what}: {u:?} is not an http(s) URL");
    }
    Ok(parsed.to_string())
}

fn build_login(name: &str, l: &LoginSpec, markers: &[String], allow_env: bool) -> Result<Login> {
    let what = |f: &str| format!("identity {name} login {f}");
    let kind = match l
        .kind
        .as_deref()
        .map(|k| k.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("") | Some("form") => LoginKind::Form,
        Some("json") => LoginKind::Json,
        Some("browser") => LoginKind::Browser,
        Some(k) => bail!("{}: kind {k:?} must be form, json or browser", what("kind")),
    };
    let field = |v: &Option<String>, form: &str, browser: &str| {
        v.as_deref()
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if kind == LoginKind::Browser {
                    browser
                } else {
                    form
                }
                .to_string()
            })
    };
    let mut extra = Vec::new();
    for (k, v) in &l.extra {
        extra.push((
            k.clone(),
            resolve(v, allow_env, &what(&format!("extra {k}")))?,
        ));
    }
    if extra.len() > 10 {
        bail!("{}: at most 10 extra fields", what("extra"));
    }
    let token_header = l
        .token_header
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .unwrap_or("Authorization")
        .to_string();
    if !valid_header_name(&token_header)
        || token_header.eq_ignore_ascii_case("cookie")
        || token_header.eq_ignore_ascii_case("host")
    {
        bail!("{}: {token_header:?} is not allowed", what("token_header"));
    }
    if kind == LoginKind::Form && l.token_path.is_some() {
        bail!(
            "{}: a form login keeps cookies; use json or browser for a token",
            what("token_path")
        );
    }
    Ok(Login {
        kind,
        url: http_url(&l.url, &what("url"))?,
        username: resolve(&l.username, allow_env, &what("username"))?,
        password: resolve(&l.password, allow_env, &what("password"))?,
        username_field: field(&l.username_field, "username", BROWSER_USERNAME),
        password_field: field(&l.password_field, "password", BROWSER_PASSWORD),
        extra,
        submit: l.submit.clone().filter(|s| !s.trim().is_empty()),
        token_path: l.token_path.clone().filter(|s| !s.trim().is_empty()),
        token_header,
        token_scheme: l
            .token_scheme
            .clone()
            .unwrap_or_else(|| "Bearer".into())
            .trim()
            .to_string(),
        check_url: match &l.check_url {
            Some(u) if !u.trim().is_empty() => Some(http_url(u, &what("check_url"))?),
            _ => None,
        },
        check_marker: l
            .check_marker
            .clone()
            .filter(|m| !m.trim().is_empty())
            .or_else(|| markers.first().cloned()),
    })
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
            let markers: Vec<String> = s
                .markers
                .iter()
                .map(|m| m.trim().to_string())
                .filter(|m| !m.is_empty())
                .collect();
            let login = match &s.login {
                Some(l) => Some(build_login(&name, l, &markers, allow_env)?),
                None => None,
            };
            list.push(Identity {
                name,
                headers: Mutex::new(headers),
                login_headers: Mutex::new(Vec::new()),
                base_cookies: cookies.clone(),
                cookies: Mutex::new(cookies),
                notes: s.notes.trim().to_string(),
                markers,
                login,
                login_lock: tokio::sync::Mutex::new(0),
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

    pub fn all(&self) -> impl Iterator<Item = &Identity> {
        self.list.iter()
    }

    /// Whether any identity logs in with a password.
    pub fn any_login(&self) -> bool {
        self.list.iter().any(|i| i.login.is_some())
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
                let login = if i.login.is_some() {
                    " (David logs it in with a password; call relogin if its session expires)"
                } else {
                    ""
                };
                format!("- {}: {notes}{markers}{login}", i.name)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Every secret value with the label that replaces it, longest first.
    pub fn secrets(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for i in self.list.iter() {
            if let Some(l) = &i.login {
                out.push((l.password.clone(), format!("[{}: password]", i.name)));
                // Form posts and JSON bodies carry it encoded.
                let enc: String =
                    url::form_urlencoded::byte_serialize(l.password.as_bytes()).collect();
                out.push((enc, format!("[{}: password]", i.name)));
                let json = serde_json::to_string(&l.password).unwrap_or_default();
                out.push((
                    json.trim_matches('"').to_string(),
                    format!("[{}: password]", i.name),
                ));
            }
            for (k, v) in i.headers.lock().expect("headers poisoned").iter() {
                out.push((v.clone(), format!("[{}: {k}]", i.name)));
                // A bearer token also appears without its scheme.
                if let Some((_, tok)) = v.split_once(' ') {
                    out.push((tok.to_string(), format!("[{}: {k}]", i.name)));
                }
            }
            for (k, v) in i.cookies.lock().expect("jar poisoned").iter() {
                out.push((v.clone(), format!("[{}: cookie {k}]", i.name)));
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
        let own = self.headers.lock().expect("headers poisoned").clone();
        headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("cookie")
                && !k.eq_ignore_ascii_case("authorization")
                && !own.iter().any(|(h, _)| h.eq_ignore_ascii_case(k))
        });
        headers.extend(own);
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

    /// Before a login: back to the configured session, dropping what an
    /// earlier login set.
    pub fn reset_session(&self) {
        let set: Vec<String> = std::mem::take(&mut *self.login_headers.lock().expect("poisoned"));
        self.headers
            .lock()
            .expect("headers poisoned")
            .retain(|(k, _)| !set.iter().any(|s| s.eq_ignore_ascii_case(k)));
        *self.cookies.lock().expect("jar poisoned") = self.base_cookies.clone();
    }

    /// Sets a session header obtained by logging in.
    pub fn set_login_header(&self, name: &str, value: &str) {
        let mut h = self.headers.lock().expect("headers poisoned");
        h.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        h.push((name.to_string(), value.to_string()));
        self.login_headers
            .lock()
            .expect("poisoned")
            .push(name.to_string());
    }

    /// Adds cookies obtained by logging in (from a browser's jar).
    pub fn set_cookies(&self, cookies: impl IntoIterator<Item = (String, String)>) {
        let mut jar = self.cookies.lock().expect("jar poisoned");
        for (k, v) in cookies {
            if !k.is_empty()
                && !k.contains(['=', ';', ' ', '\r', '\n'])
                && !v.contains(['\r', '\n', ';'])
            {
                jar.insert(k, v);
            }
        }
    }

    /// Cookie names in the jar now.
    pub fn cookie_names(&self) -> Vec<String> {
        self.cookies
            .lock()
            .expect("jar poisoned")
            .keys()
            .cloned()
            .collect()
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
