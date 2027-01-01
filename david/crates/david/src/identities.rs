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
//!
//! Accounts come from the operator, or from the run itself: a worker that
//! logged in names the response (`save_identity`), and code takes the session
//! from it. Two sessions of one account are never two identities, because an
//! access-control finding rests on there being two.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use david_core::Exchange;
use serde::{Deserialize, Serialize};

pub const ANONYMOUS: &str = "anonymous";
pub const MAX_IDENTITIES: usize = 10;
/// Accounts one run may add to the configured ones.
pub const MAX_SAVED: usize = 20;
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
    /// Or a user name and password, to get a session with.
    #[serde(default)]
    pub login: Option<crate::logins::LoginSpec>,
    /// What the account is, such as "owner of order 1001, normal user".
    #[serde(default)]
    pub notes: String,
    /// Non-secret strings that belong to this account.
    #[serde(default)]
    pub markers: Vec<String>,
}

/// An account the run logged into itself. It is kept with the run's state,
/// where the login response already is; a configured one never is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedIdentity {
    pub name: String,
    /// The email or user name it belongs to.
    pub account: String,
    pub headers: Vec<(String, String)>,
    pub cookies: BTreeMap<String, String>,
    pub notes: String,
    pub markers: Vec<String>,
    /// The request that logged it in, to do it again when the session ends.
    #[serde(default)]
    pub login: Option<String>,
}

/// What a worker says about the login it wants kept.
#[derive(Debug, Default)]
pub struct Login<'a> {
    pub name: &'a str,
    pub account: &'a str,
    /// The token, when it is not in a field `sessions::token_in` knows.
    pub token: Option<&'a str>,
    /// Header that carries the token; `Authorization: Bearer` by default.
    pub header: Option<&'a str>,
    /// Cookie that carries the token as well.
    pub cookie: Option<&'a str>,
    pub notes: &'a str,
    pub markers: Vec<String>,
}

#[derive(Debug)]
pub struct Identity {
    pub name: String,
    /// Set for an account the run logged into itself.
    account: Option<String>,
    headers: Vec<(String, String)>,
    cookies: Mutex<BTreeMap<String, String>>,
    pub notes: String,
    pub markers: Vec<String>,
    /// The request that logged it in, if the run did.
    pub login: Option<String>,
    /// How to log in an account the operator gave with a password.
    pub sign_in: Option<Arc<crate::logins::LoginSpec>>,
    /// The headers and cookies the operator gave besides that login.
    given: (Vec<(String, String)>, BTreeMap<String, String>),
    /// Why it has no session, so that it is never used without one.
    pub trouble: Option<String>,
}

/// Clones share the accounts and their cookie jars.
#[derive(Clone, Debug, Default)]
pub struct Identities {
    list: Arc<Mutex<Vec<Arc<Identity>>>>,
    /// See `renew`.
    pub renewals: Arc<tokio::sync::Mutex<crate::renew::Renewals>>,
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
        let mut list: Vec<Arc<Identity>> = Vec::new();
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
            let login = match s.login {
                None => None,
                Some(mut l) => {
                    let what = format!("identity {name} login");
                    l.username = resolve(&l.username, allow_env, &what)?;
                    l.password = resolve(&l.password, allow_env, &what)?;
                    l.check(&name)?;
                    if let Some(h) = &l.header
                        && (!valid_header_name(h)
                            || h.eq_ignore_ascii_case("host")
                            || h.eq_ignore_ascii_case("cookie"))
                    {
                        bail!("identity {name}: login header {h:?} is not allowed");
                    }
                    Some(Arc::new(l))
                }
            };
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
            list.push(Arc::new(Identity {
                name,
                account: None,
                given: (headers.clone(), cookies.clone()),
                trouble: login.as_ref().map(|_| "it was not logged in yet".into()),
                sign_in: login,
                headers,
                cookies: Mutex::new(cookies),
                notes: s.notes.trim().to_string(),
                markers: s
                    .markers
                    .iter()
                    .map(|m| m.trim().to_string())
                    .filter(|m| !m.is_empty())
                    .collect(),
                login: None,
            }));
        }
        Ok(Self {
            list: Arc::new(Mutex::new(list)),
            renewals: Default::default(),
        })
    }

    fn all(&self) -> Vec<Arc<Identity>> {
        self.list.lock().expect("identities poisoned").clone()
    }

    /// Reads identities from a JSON file (a list of identities).
    pub fn load_file(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let specs: Vec<IdentitySpec> = serde_json::from_str(&text)?;
        Self::from_specs(specs, true)
    }

    pub fn is_empty(&self) -> bool {
        self.all().is_empty()
    }

    pub fn get(&self, name: &str) -> Option<Arc<Identity>> {
        let n = name.trim().to_ascii_lowercase();
        self.all().into_iter().find(|i| i.name == n)
    }

    /// The accounts that can be used.
    pub fn names(&self) -> Vec<String> {
        self.all()
            .iter()
            .filter(|i| i.trouble.is_none())
            .map(|i| i.name.clone())
            .collect()
    }

    /// Takes over the session a login gave.
    pub fn signed_in(&self, new: Identity) -> Result<(), String> {
        let mut list = self.list.lock().expect("identities poisoned");
        if let Some(other) = list
            .iter()
            .find(|i| i.name != new.name && i.trouble.is_none() && i.same_account(&new))
        {
            return Err(format!("it is the same account as {}", other.name));
        }
        let old = list.iter_mut().find(|i| i.name == new.name);
        *old.ok_or("there is no such account")? = Arc::new(new);
        Ok(())
    }

    /// Notes why an account has no session.
    pub fn not_signed_in(&self, name: &str, why: &str) {
        let mut list = self.list.lock().expect("identities poisoned");
        if let Some(i) = list.iter_mut().find(|i| i.name == name) {
            let mut new = i.before_login();
            new.trouble = Some(why.to_string());
            *i = Arc::new(new);
        }
    }

    /// Names of the accounts the operator gave.
    pub fn configured(&self) -> Vec<String> {
        self.all()
            .iter()
            .filter(|i| i.account.is_none())
            .map(|i| i.name.clone())
            .collect()
    }

    /// The accounts the run logged into, for its saved state.
    pub fn saved(&self) -> Vec<SavedIdentity> {
        self.all()
            .iter()
            .filter_map(|i| {
                Some(SavedIdentity {
                    name: i.name.clone(),
                    account: i.account.clone()?,
                    headers: i.headers.clone(),
                    cookies: i.cookies.lock().expect("jar poisoned").clone(),
                    notes: i.notes.clone(),
                    markers: i.markers.clone(),
                    login: i.login.clone(),
                })
            })
            .collect()
    }

    /// Puts back accounts an earlier part of the run logged into.
    pub fn restore(&self, saved: Vec<SavedIdentity>) {
        let mut list = self.list.lock().expect("identities poisoned");
        for s in saved {
            if !list.iter().any(|i| i.name == s.name) {
                list.push(Arc::new(s.into()));
            }
        }
    }

    /// Keeps the session that `login`'s response issued under a name. Returns
    /// the name it is known by, which is the earlier one if the account was
    /// already there; its session is then replaced by the new one. `issued`
    /// says whether a value came from the target before it was ever sent.
    pub fn save(
        &self,
        ex: &Exchange,
        login: Login<'_>,
        issued: impl Fn(&str) -> bool,
    ) -> Result<String, String> {
        let name = login.name.trim().to_ascii_lowercase();
        if !valid_name(&name) || name == ANONYMOUS {
            return Err(format!(
                "name {:?} must be 1-32 of a-z, 0-9, - or _, and not \"anonymous\"",
                login.name
            ));
        }
        let account = login.account.trim();
        if account.is_empty() || account.len() > 200 {
            return Err("give the account's email or user name".into());
        }
        if login.notes.len() > 500
            || login.markers.len() > 10
            || login.markers.iter().any(|m| m.len() > 200)
        {
            return Err("notes up to 500 characters, up to 10 markers of 200".into());
        }
        if !matches!(ex.status, Some(200..=399)) {
            return Err(format!("request {} did not log anyone in", ex.id));
        }
        let token = match login.token.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) if t.len() < MIN_SECRET_LEN || t.contains(char::is_whitespace) => {
                return Err("token is too short or contains a space".into());
            }
            // A token the model made or changed belongs to nobody.
            Some(t) if !ex.contains(t) => {
                return Err(format!(
                    "the response to {} does not contain that token; only a session the target \
                     issued can be saved",
                    ex.id
                ));
            }
            Some(t) => Some(t.to_string()),
            None => crate::sessions::token_in(&ex.response_body),
        };
        if token.as_deref().is_some_and(|t| !issued(t)) {
            return Err(format!(
                "the token in {} was sent to the target before the target returned it, so the \
                 target did not issue it. A forged token is not an account: cite the requests \
                 that carried it as an auth-bypass",
                ex.id
            ));
        }
        let header = login
            .header
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .unwrap_or("Authorization");
        if !valid_header_name(header)
            || header.eq_ignore_ascii_case("host")
            || header.eq_ignore_ascii_case("cookie")
        {
            return Err(format!(
                "header {header:?} is not allowed (for a cookie, give cookie_name)"
            ));
        }
        let cookie = login.cookie.map(str::trim).filter(|c| !c.is_empty());
        if cookie.is_some_and(|c| c.contains(['=', ';', ' ', '\r', '\n'])) {
            return Err("cookie_name is not valid".into());
        }
        if token.is_none() && !crate::sessions::sets_cookie(&ex.response_head) {
            return Err(format!(
                "no session found in the response to {}: it sets no cookie, and has no field such \
                 as token or access_token. Give the token itself in token",
                ex.id
            ));
        }
        if !crate::sessions::names_account(ex, token.as_deref(), account) {
            return Err(format!(
                "nothing in request {} or its response names {account}; give the account that \
                 logged in there",
                ex.id
            ));
        }

        let mut markers: Vec<String> = vec![account.to_string()];
        for m in login.markers.iter().map(|m| m.trim()) {
            if !m.is_empty() && !markers.iter().any(|k| k == m) {
                markers.push(m.to_string());
            }
        }
        let headers = token
            .iter()
            .map(|t| {
                let value = if header.eq_ignore_ascii_case("authorization") {
                    format!("Bearer {t}")
                } else {
                    t.clone()
                };
                (header.to_string(), value)
            })
            .collect();
        let cookies = token
            .iter()
            .zip(cookie)
            .map(|(t, c)| (c.to_string(), t.clone()))
            .collect();
        let new = Identity {
            name: name.clone(),
            account: Some(account.to_string()),
            headers,
            cookies: Mutex::new(cookies),
            notes: login.notes.trim().to_string(),
            markers,
            login: Some(ex.id.clone()),
            sign_in: None,
            given: Default::default(),
            trouble: None,
        };
        new.absorb_set_cookie(&ex.response_head);
        let usable = {
            let mut jar = new.cookies.lock().expect("jar poisoned");
            jar.retain(|_, v| issued(v));
            !new.headers.is_empty() || !jar.is_empty()
        };
        if !usable {
            return Err(format!(
                "the cookies in the response to {} only repeat what was sent, so the target did \
                 not issue a session there",
                ex.id
            ));
        }

        let mut list = self.list.lock().expect("identities poisoned");
        if let Some(k) = list.iter().position(|i| i.same_account(&new)) {
            let old = &list[k];
            if old.account.is_none() {
                return Err(format!(
                    "{account} is the configured account {}; use as_identity {} instead",
                    old.name, old.name
                ));
            }
            // The token decided whose account this is, so what the worker
            // called it now is not one of its markers.
            let mut markers = old.markers.clone();
            for m in new.markers.iter().skip(1) {
                if markers.len() <= 10 && !markers.contains(m) {
                    markers.push(m.clone());
                }
            }
            let kept = Identity {
                markers,
                account: old.account.clone(),
                name: old.name.clone(),
                notes: if new.notes.is_empty() {
                    old.notes.clone()
                } else {
                    new.notes.clone()
                },
                ..new
            };
            let known_as = kept.name.clone();
            list[k] = Arc::new(kept);
            return Ok(known_as);
        }
        if list.iter().any(|i| i.name == name) {
            return Err(format!(
                "{name} is already another account; choose another name"
            ));
        }
        if list.iter().filter(|i| i.account.is_some()).count() >= MAX_SAVED {
            return Err(format!(
                "at most {MAX_SAVED} accounts can be saved in a run; use one of: {}",
                list.iter()
                    .map(|i| i.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        list.push(Arc::new(new));
        Ok(name)
    }

    /// Replaces the session of an account the run logged into by the one that
    /// `ex`, its login sent again, gave it.
    pub fn renew(
        &self,
        old: &Identity,
        ex: &Exchange,
        issued: impl Fn(&str) -> bool,
    ) -> Result<(), String> {
        let header = old.headers.first();
        let token = header.map(|(_, v)| v.rsplit(' ').next().unwrap_or(v));
        // The cookie that carried the same token.
        let jar = old.cookies.lock().expect("jar poisoned").clone();
        let cookie = jar.iter().find(|(_, v)| Some(v.as_str()) == token);
        let known_as = self.save(
            ex,
            Login {
                name: &old.name,
                account: old.account.as_deref().unwrap_or_default(),
                token: None,
                header: header.map(|(k, _)| k.as_str()),
                cookie: cookie.map(|(k, _)| k.as_str()),
                notes: &old.notes,
                markers: Vec::new(),
            },
            issued,
        )?;
        if known_as != old.name {
            return Err(format!("it logged in {known_as}"));
        }
        Ok(())
    }

    /// The account whose session these headers carry, if a worker copied it in
    /// by hand and set nothing else that would be lost by naming the account.
    pub fn holder_of(&self, headers: &[(String, String)]) -> Option<Arc<Identity>> {
        if headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        {
            return None;
        }
        self.all().into_iter().find(|i| {
            !i.headers.is_empty()
                && i.headers.iter().all(|(k, v)| {
                    headers
                        .iter()
                        .any(|(hk, hv)| hk.eq_ignore_ascii_case(k) && hv.trim() == v)
                })
        })
    }

    /// Checks a name given by the model; "anonymous" and empty mean none.
    pub fn resolve_name(&self, name: Option<&str>) -> Result<Option<Arc<Identity>>, String> {
        match name.map(|n| n.trim().to_ascii_lowercase()) {
            None => Ok(None),
            Some(n) if n.is_empty() || n == ANONYMOUS => Ok(None),
            Some(n) => match self.get(&n) {
                // Without a session it would pass for an account that is refused.
                Some(i) if i.trouble.is_some() => Err(format!(
                    "{n} cannot be used: {}",
                    i.trouble.as_deref().unwrap_or_default()
                )),
                Some(i) => Ok(Some(i)),
                None => Err(format!(
                    "no identity named {n}; available: {} (or anonymous)",
                    self.names().join(", ")
                )),
            },
        }
    }

    /// What the model is told: names, notes and markers. Never values.
    pub fn describe(&self) -> String {
        self.describe_where(|i| i.account.is_none())
    }

    /// The same for the accounts the run logged into.
    pub fn describe_saved(&self) -> String {
        self.describe_where(|i| i.account.is_some())
    }

    fn describe_where(&self, wanted: impl Fn(&Identity) -> bool) -> String {
        self.all()
            .iter()
            .filter(|i| wanted(i))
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
                let trouble = match &i.trouble {
                    Some(why) => format!(" [CANNOT BE USED: {why}]"),
                    None => String::new(),
                };
                format!("- {}: {notes}{markers}{trouble}", i.name)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Every secret value with the label that replaces it, longest first.
    pub fn secrets(&self) -> Vec<(String, String)> {
        self.secrets_where(|_| true)
    }

    /// Those of the operator's accounts, which must not be stored at all.
    pub fn configured_secrets(&self) -> Vec<(String, String)> {
        self.secrets_where(|i| i.account.is_none())
    }

    fn secrets_where(&self, wanted: impl Fn(&Identity) -> bool) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for i in self.all().iter().filter(|i| wanted(i)) {
            out.extend(i.secrets());
        }
        out.retain(|(v, _)| v.len() >= MIN_SECRET_LEN);
        out.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
        out.dedup_by(|a, b| a.0 == b.0);
        out
    }
}

impl From<SavedIdentity> for Identity {
    fn from(s: SavedIdentity) -> Self {
        Self {
            name: s.name,
            account: Some(s.account),
            headers: s.headers,
            cookies: Mutex::new(s.cookies),
            notes: s.notes,
            markers: s.markers,
            login: s.login,
            sign_in: None,
            given: Default::default(),
            trouble: None,
        }
    }
}

impl Identity {
    /// Its secret values with their labels, also those too short to look for
    /// everywhere.
    pub fn secrets(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (k, v) in &self.headers {
            out.push((v.clone(), format!("[{}: {k}]", self.name)));
            // A bearer token also appears without its scheme.
            if let Some((_, tok)) = v.split_once(' ') {
                out.push((tok.to_string(), format!("[{}: {k}]", self.name)));
            }
        }
        for (k, v) in self.cookies.lock().expect("jar poisoned").iter() {
            out.push((v.clone(), format!("[{}: cookie {k}]", self.name)));
        }
        if let Some(l) = &self.sign_in {
            out.extend(l.secrets(&self.name));
        }
        out.retain(|(v, _)| v.len() >= MIN_SECRET_LEN);
        out
    }

    pub fn cookies(&self) -> BTreeMap<String, String> {
        self.cookies.lock().expect("jar poisoned").clone()
    }

    /// The account with only what the operator gave besides its login.
    pub fn before_login(&self) -> Self {
        Self {
            name: self.name.clone(),
            account: self.account.clone(),
            headers: self.given.0.clone(),
            cookies: Mutex::new(self.given.1.clone()),
            notes: self.notes.clone(),
            markers: self.markers.clone(),
            login: None,
            sign_in: self.sign_in.clone(),
            given: self.given.clone(),
            trouble: self.trouble.clone(),
        }
    }

    pub fn with_token(mut self, token: Option<String>, header: Option<&str>) -> Self {
        if let Some(t) = token.filter(|t| !t.contains(['\r', '\n'])) {
            let header = header.unwrap_or("Authorization");
            self.headers
                .retain(|(k, _)| !k.eq_ignore_ascii_case(header));
            let value = match header.eq_ignore_ascii_case("authorization") {
                true => format!("Bearer {t}"),
                false => t,
            };
            self.headers.push((header.to_string(), value));
        }
        self
    }

    pub fn logged_in_by(mut self, request: &str) -> Self {
        self.login = Some(request.to_string());
        self.trouble = None;
        self
    }

    /// Whether both are one account: the same name on it, the same session, or
    /// tokens that say they belong to the same user.
    fn same_account(&self, other: &Identity) -> bool {
        let named = |a: &Identity, b: &Identity| {
            b.account.as_deref().is_some_and(|b| {
                a.account
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(b))
                    || (a.account.is_none() && a.markers.iter().any(|m| m.eq_ignore_ascii_case(b)))
            })
        };
        let token = |i: &Identity| -> Vec<String> {
            i.headers
                .iter()
                .map(|(_, v)| v.rsplit(' ').next().unwrap_or(v).to_string())
                .collect()
        };
        let (a, b) = (token(self), token(other));
        named(self, other)
            || named(other, self)
            || a.iter().any(|x| {
                b.iter().any(|y| {
                    let who = crate::sessions::subject(x);
                    x == y || (!who.is_empty() && who == crate::sessions::subject(y))
                })
            })
    }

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

    /// Whether a token of this account says itself that its time is over.
    pub fn token_expired(&self) -> bool {
        let jar = self.cookies.lock().expect("jar poisoned");
        let values = self.headers.iter().map(|(_, v)| v).chain(jar.values());
        let mut over = values.filter_map(|v| {
            let end = crate::sessions::expires(v.rsplit(' ').next()?)?;
            Some(end < chrono::Utc::now().timestamp())
        });
        over.next().is_some_and(|first| first && over.all(|o| o))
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
            login: None,
            name: name.into(),
            headers: [("Authorization".to_string(), auth.to_string())].into(),
            cookies: cookie
                .map(|(k, v)| [(k.to_string(), v.to_string())].into())
                .unwrap_or_default(),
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
            login: None,
            name: "e".into(),
            headers: Default::default(),
            cookies: Default::default(),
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

    fn login_response(body: String) -> Exchange {
        Exchange {
            id: "r5".into(),
            intent: None,
            method: "POST".into(),
            url: "http://a.test/login".into(),
            host: "a.test".into(),
            request_raw: "POST /login HTTP/1.1\n\nuser".into(),
            status: Some(200),
            response_head: "HTTP/1.1 200 OK".into(),
            response_body: body,
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: None,
            replay: None,
            visit: None,
            callback: None,
            received: None,
            at: chrono::Utc::now(),
        }
    }

    fn login_as(email: &str, signature: &str) -> Exchange {
        let t = crate::sessions::tests::jwt(serde_json::json!({ "email": email }), signature);
        login_response(serde_json::json!({ "token": t, "email": email }).to_string())
    }

    fn login<'a>(name: &'a str, account: &'a str) -> Login<'a> {
        Login {
            name,
            account,
            ..Login::default()
        }
    }

    #[test]
    fn a_login_becomes_an_identity() {
        let ids = Identities::default();
        let ex = login_as("a@x.test", "first-login");
        assert_eq!(
            ids.save(&ex, login("Ann", "a@x.test"), |_| true).unwrap(),
            "ann"
        );
        let auth = |ids: &Identities| {
            let mut h = vec![];
            ids.get("ann").unwrap().apply(&mut h);
            h
        };
        let first = auth(&ids);
        assert!(first[0].1.starts_with("Bearer ey"));
        assert_eq!(ids.holder_of(&first).unwrap().name, "ann");
        assert!(ids.describe().is_empty() && ids.configured().is_empty());
        assert!(ids.describe_saved().contains("a@x.test"));

        // A second login of the same account is still the same identity.
        let again = login_as("a@x.test", "second-login");
        assert_eq!(
            ids.save(&again, login("other", "a@x.test"), |_| true)
                .unwrap(),
            "ann"
        );
        assert_eq!(ids.names(), ["ann"]);
        assert_ne!(auth(&ids), first, "the newer session is used");

        // Calling it by another name does not help: the token says whose it is.
        let mut renamed = login_as("a@x.test", "third-login");
        renamed.request_raw.push_str(" b@x.test");
        assert_eq!(
            ids.save(&renamed, login("bob", "b@x.test"), |_| true)
                .unwrap(),
            "ann"
        );

        let two = login_as("b@x.test", "x");
        assert!(ids.save(&two, login("ann", "b@x.test"), |_| true).is_err());
        ids.save(&two, login("bob", "b@x.test"), |_| true).unwrap();
        assert_eq!(ids.names(), ["ann", "bob"]);

        let back = Identities::default();
        back.restore(ids.saved());
        assert_eq!(back.saved(), ids.saved());
        assert_eq!(auth(&back), auth(&ids));
    }

    #[test]
    fn only_a_session_the_target_issued_is_saved() {
        let ids = Identities::from_specs(vec![spec("alice", "Bearer alice-token-1", None)], false)
            .unwrap();
        let ex = login_as("a@x.test", "sig");
        let forged = Login {
            token: Some("forged-by-the-model"),
            ..login("ann", "a@x.test")
        };
        assert!(
            ids.save(&ex, forged, |_| true)
                .unwrap_err()
                .contains("does not contain")
        );
        let e = ids
            .save(&ex, login("ann", "z@x.test"), |_| true)
            .unwrap_err();
        assert!(e.contains("names z@x.test"), "{e}");
        let none = login_response("welcome a@x.test".into());
        let e = ids
            .save(&none, login("ann", "a@x.test"), |_| true)
            .unwrap_err();
        assert!(e.contains("no session found"), "{e}");
        let echoed = |_: &str| false;
        let e = ids.save(&ex, login("ann", "a@x.test"), echoed).unwrap_err();
        assert!(e.contains("did not issue it"), "{e}");
        let mut failed = ex.clone();
        failed.status = Some(401);
        assert!(
            ids.save(&failed, login("ann", "a@x.test"), |_| true)
                .is_err()
        );

        // The operator's account stays the operator's.
        let ex = login_as("alice@example.com", "sig");
        let e = ids
            .save(&ex, login("me", "alice@example.com"), |_| true)
            .unwrap_err();
        assert!(e.contains("configured account alice"), "{e}");
        assert_eq!(ids.configured(), ["alice"]);
        assert!(ids.saved().is_empty());

        // Cookie sessions, and a token that also goes in a cookie.
        let mut c = login_response("hello bob".into());
        c.response_head
            .push_str("\nset-cookie: sid=abcdef123456; Path=/");
        let e = ids.save(&c, login("bob", "bob"), echoed).unwrap_err();
        assert!(e.contains("only repeat what was sent"), "{e}");
        ids.save(&c, login("bob", "bob"), |_| true).unwrap();
        let mut h = vec![];
        ids.get("bob").unwrap().apply(&mut h);
        assert_eq!(h, [("Cookie".to_string(), "sid=abcdef123456".to_string())]);
        let both = Login {
            cookie: Some("token"),
            ..login("ann", "a@x.test")
        };
        ids.save(&login_as("a@x.test", "sig"), both, |_| true)
            .unwrap();
        let mut h = vec![];
        ids.get("ann").unwrap().apply(&mut h);
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].1.replace("Bearer ", "token="), h[1].1);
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
