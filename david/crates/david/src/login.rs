//! Logs test accounts in with a username and password.
//!
//! David's own code does it, never the model, which sees neither the
//! credentials nor the exchanges of a login. Three ways: an HTML form, a JSON
//! endpoint, or the sandbox's browser for pages that need one. A login counts
//! only if there is a sign of it: the operator's check page, or a session that
//! was not there before.
//!
//! The operator gave the credentials to be used, so a login may POST even when
//! the run's write policy denies writes, but only to log in.
//!
//! Failed logins can lock an account. Credentials are submitted once per
//! login, and an account whose login failed is not used again in the run.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use david_core::Exchange;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::browser::{learned_headers, refused, run_script, session_spec};
use crate::identities::{Identity, Session};
use crate::net::HttpCall;
use crate::reach::Reach;

/// A session that worked this recently is not checked again.
const TRUST_FOR: Duration = Duration::from_secs(60);
/// Without a check page nothing tells an ended session from a refusal, so a
/// new login is tried no more often than this.
const BLIND_EVERY: Duration = Duration::from_secs(600);
const MAX_REDIRECTS: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The browser if the sandbox has one, else the page's HTML form.
    #[default]
    Auto,
    Form,
    Json,
    Browser,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginSpec {
    /// The login page, or for `json` the endpoint itself.
    pub url: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub mode: Mode,
    /// Base32 secret for six-digit codes that change every 30 seconds.
    #[serde(default)]
    pub totp_secret: Option<String>,
    /// Names of the fields, where they are not the usual ones.
    #[serde(default)]
    pub username_field: Option<String>,
    #[serde(default)]
    pub password_field: Option<String>,
    #[serde(default)]
    pub totp_field: Option<String>,
    /// More fields to send, such as a tenant (`form` and `json`).
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    /// Paths the browser may POST to while logging in even if the run denies
    /// writes. Paths that look like a login are found by themselves.
    #[serde(default)]
    pub post_paths: Vec<String>,
    /// A page only a logged-in account can open, and text only it sees there.
    #[serde(default)]
    pub check_url: Option<String>,
    #[serde(default)]
    pub check_text: Option<String>,
}

/// Never prints a credential.
impl std::fmt::Debug for LoginSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LoginSpec({})", self.url)
    }
}

impl LoginSpec {
    /// Checks the spec, passing each credential through `resolve`.
    pub fn checked(mut self, resolve: impl Fn(&str, &str) -> Result<String>) -> Result<Self> {
        for (what, text) in [
            ("url", Some(&self.url)),
            ("check_url", self.check_url.as_ref()),
        ] {
            let Some(text) = text else { continue };
            match url::Url::parse(text) {
                Ok(u) if matches!(u.scheme(), "http" | "https") && u.username().is_empty() => {}
                _ => bail!("login {what} must be an http or https URL"),
            }
        }
        self.username = resolve(&self.username, "username")?;
        self.password = resolve(&self.password, "password")?;
        if let Some(s) = &self.totp_secret {
            let s = resolve(s, "totp_secret")?;
            if base32(&s).is_none_or(|k| k.len() < 8) {
                bail!("login totp_secret is not a base32 secret");
            }
            self.totp_secret = Some(s);
        }
        if self.post_paths.len() > 10 || self.post_paths.iter().any(|p| !p.starts_with('/')) {
            bail!("login post_paths must be at most 10 paths that start with /");
        }
        let blank = |t: &Option<String>| t.as_deref().is_some_and(|t| t.trim().is_empty());
        if blank(&self.check_text) || (self.check_text.is_some() && self.check_url.is_none()) {
            bail!("login check_text needs a check_url and some text");
        }
        for v in self.fields.values_mut() {
            *v = resolve(v, "field")?;
        }
        if self.mode == Mode::Json && self.totp_secret.is_some() && self.totp_field.is_none() {
            bail!("login in json mode needs totp_field to send a code");
        }
        Ok(self)
    }

    /// The credentials in every form they can appear in traffic.
    pub fn secrets(&self, name: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (value, what) in [
            (Some(&self.password), "password"),
            (self.totp_secret.as_ref(), "totp secret"),
        ] {
            let Some(v) = value else { continue };
            let form: String = url::form_urlencoded::byte_serialize(v.as_bytes()).collect();
            let quoted = json!(v).to_string();
            for t in [v.clone(), form, quoted.trim_matches('"').to_string()] {
                out.push((t, format!("[{name}: {what}]")));
            }
        }
        out
    }

    fn code(&self) -> Option<String> {
        let key = base32(self.totp_secret.as_deref()?)?;
        Some(totp(&key, now() / 30))
    }
}

fn now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

fn base32(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut bits, mut have) = (Vec::new(), 0u32, 0);
    for c in text.chars().filter(|c| !matches!(c, ' ' | '-' | '=')) {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        bits = (bits << 5) | v;
        have += 5;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
            bits &= (1 << have) - 1;
        }
    }
    Some(out)
}

/// RFC 6238, SHA-1, six digits: what authenticator apps use.
fn totp(key: &[u8], counter: u64) -> String {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let t = tag.as_ref();
    let at = (t[19] & 0xf) as usize;
    let n = u32::from_be_bytes([t[at] & 0x7f, t[at + 1], t[at + 2], t[at + 3]]);
    format!("{:06}", n % 1_000_000)
}

// ---------- the page's HTML ----------

struct Tag {
    name: String,
    attrs: BTreeMap<String, String>,
}

fn tags(html: &str, names: &str) -> Vec<Tag> {
    let tag = Regex::new(&format!(
        r#"(?is)<({names})\b((?:[^>"']|"[^"]*"|'[^']*')*)>"#
    ))
    .expect("valid pattern");
    let attr =
        Regex::new(r#"(?s)([A-Za-z_:][-\w:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?"#)
            .expect("valid pattern");
    tag.captures_iter(html)
        .map(|c| Tag {
            name: c[1].to_ascii_lowercase(),
            attrs: attr
                .captures_iter(&c[2])
                .map(|a| {
                    let v = a.get(2).or(a.get(3)).or(a.get(4));
                    (
                        a[1].to_ascii_lowercase(),
                        unescape(v.map_or("", |v| v.as_str())),
                    )
                })
                .collect(),
        })
        .collect()
}

fn unescape(s: &str) -> String {
    let entity = Regex::new(r"&(#[xX]?[0-9a-fA-F]+|amp|lt|gt|quot|apos);").expect("valid pattern");
    entity
        .replace_all(s, |c: &regex::Captures<'_>| {
            let e = &c[1];
            let code = match e.strip_prefix('#') {
                Some(n) => match n.strip_prefix(['x', 'X']) {
                    Some(h) => u32::from_str_radix(h, 16).ok(),
                    None => n.parse().ok(),
                },
                None => {
                    return match e {
                        "amp" => "&",
                        "lt" => "<",
                        "gt" => ">",
                        "quot" => "\"",
                        _ => "'",
                    }
                    .to_string();
                }
            };
            code.and_then(char::from_u32)
                .map_or_else(|| c[0].to_string(), String::from)
        })
        .into_owned()
}

impl Tag {
    fn attr(&self, k: &str) -> &str {
        self.attrs.get(k).map(String::as_str).unwrap_or_default()
    }

    fn kind(&self) -> String {
        self.attr("type").to_ascii_lowercase()
    }

    /// Whether one of the words is in the field's name or id.
    fn hints(&self, words: &[&str]) -> bool {
        let t = format!("{} {}", self.attr("name"), self.attr("id")).to_ascii_lowercase();
        words.iter().any(|w| t.contains(w))
    }
}

fn is_password(t: &Tag) -> bool {
    t.name == "input" && t.kind() == "password"
}

/// A field for a one-time code. A field merely called "code" is taken for one
/// only if the account has codes: it may be a coupon.
fn is_code(t: &Tag, has_codes: bool) -> bool {
    t.name == "input"
        && !matches!(t.kind().as_str(), "hidden" | "password" | "submit")
        && (t.attr("autocomplete") == "one-time-code"
            || t.hints(&["otp", "2fa", "mfa"])
            || (has_codes
                && t.hints(&["code", "token"])
                && !t.hints(&[
                    "promo", "coupon", "discount", "zip", "post", "country", "gift",
                ])))
}

fn has_password_field(html: &str) -> bool {
    tags(html, "input").iter().any(is_password)
}

struct Form {
    action: String,
    post: bool,
    inputs: Vec<Tag>,
}

/// The first form with an input `wanted` accepts.
fn find_form(html: &str, wanted: impl Fn(&Tag) -> bool) -> Option<Form> {
    let form = Regex::new(r"(?is)<form\b.*?</form\s*>").expect("valid pattern");
    form.find_iter(html).find_map(|m| {
        let inputs = tags(m.as_str(), "input|button");
        inputs.iter().any(&wanted).then(|| {
            let head = tags(m.as_str(), "form").into_iter().next();
            let get = |k: &str| {
                head.as_ref()
                    .map(|h| h.attr(k).to_string())
                    .unwrap_or_default()
            };
            Form {
                action: get("action"),
                post: get("method").eq_ignore_ascii_case("post"),
                inputs,
            }
        })
    })
}

impl Form {
    /// The form's own fields as a browser would send them.
    fn values(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut submitted = false;
        for t in &self.inputs {
            let (name, kind) = (t.attr("name"), t.kind());
            let button = t.name == "button" || matches!(kind.as_str(), "submit" | "image");
            let skip = match kind.as_str() {
                "checkbox" | "radio" => !t.attrs.contains_key("checked"),
                "button" | "reset" | "file" => true,
                // Only the button that is pressed is sent.
                _ if button => std::mem::replace(&mut submitted, true),
                _ => false,
            };
            if !name.is_empty() && !skip {
                out.insert(name.to_string(), t.attr("value").to_string());
            }
        }
        out
    }

    fn name_of(&self, wanted: impl Fn(&Tag) -> bool) -> Option<String> {
        let found = self.inputs.iter().find(|t| wanted(t));
        found
            .map(|t| t.attr("name").to_string())
            .filter(|n| !n.is_empty())
    }
}

// ---------- logging in ----------

/// Requests made while logging in, with the session as it grows.
struct Client<'a> {
    cx: &'a Reach<'a>,
    id: &'a Identity,
    session: Session,
}

impl Client<'_> {
    async fn send(
        &mut self,
        method: &str,
        url: &str,
        body: Option<(&str, String)>,
    ) -> Result<Exchange, String> {
        let mut headers = Vec::new();
        if let Some((kind, _)) = &body {
            headers.push(("Content-Type".to_string(), kind.to_string()));
            if let Ok(u) = url::Url::parse(url) {
                headers.push(("Origin".into(), u.origin().ascii_serialization()));
            }
        }
        self.id.apply_session(&self.session, &mut headers);
        let call = HttpCall {
            method: method.into(),
            url: url.into(),
            headers,
            body: body.map(|(_, b)| b),
            redact: Vec::new(),
        };
        let ex = self.cx.net.send(&call, None).await?;
        if ex.status.is_none() {
            return Err(format!("{} did not answer", ex.host));
        }
        self.session.absorb_set_cookie(&ex.response_head);
        Ok(ex)
    }

    /// Follows redirects by reading, as a browser does after a form.
    async fn follow(&mut self, mut ex: Exchange) -> Result<Exchange, String> {
        for _ in 0..MAX_REDIRECTS {
            let Some(next) = redirect(&ex) else {
                return Ok(ex);
            };
            ex = self.send("GET", next.as_str(), None).await?;
        }
        Err("the login redirects without end".into())
    }

    async fn submit(
        &mut self,
        page: &Exchange,
        form: &Form,
        values: BTreeMap<String, String>,
    ) -> Result<Exchange, String> {
        if !form.post {
            return Err("the login form is not sent by POST; use mode browser or json".into());
        }
        let action = url::Url::parse(&page.url)
            .and_then(|u| u.join(&form.action))
            .map_err(|_| "the login form has no usable address")?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(values)
            .finish();
        let kind = "application/x-www-form-urlencoded";
        let ex = self
            .send("POST", action.as_str(), Some((kind, body)))
            .await?;
        refused_status(&ex)?;
        self.follow(ex).await
    }
}

fn redirect(ex: &Exchange) -> Option<url::Url> {
    if !matches!(ex.status, Some(301..=303 | 307 | 308)) {
        return None;
    }
    let to = ex.response_head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("location")
            .then(|| v.trim().to_string())
    })?;
    url::Url::parse(&ex.url).ok()?.join(&to).ok()
}

fn refused_status(ex: &Exchange) -> Result<(), String> {
    match ex.status {
        Some(s) if s >= 400 => Err(format!("the login was answered with status {s}")),
        _ => Ok(()),
    }
}

async fn by_form(c: &mut Client<'_>, l: &LoginSpec) -> Result<(), String> {
    let page = c.send("GET", &l.url, None).await?;
    let page = c.follow(page).await?;
    let form = find_form(&page.response_body, is_password).ok_or(
        "the page has no HTML login form; it may need a browser (mode browser, with the probe \
         sandbox) or its JSON endpoint (mode json)",
    )?;
    let username = l.username_field.clone().or_else(|| {
        let text = |t: &Tag| {
            t.name == "input" && matches!(t.kind().as_str(), "" | "text" | "email" | "tel")
        };
        form.name_of(|t| text(t) && t.hints(&["user", "email", "login"]))
            .or_else(|| form.name_of(text))
    });
    let password = l
        .password_field
        .clone()
        .or_else(|| form.name_of(is_password));
    let (Some(username), Some(password)) = (username, password) else {
        return Err(
            "the login form's fields have no names; set username_field and \
                    password_field, or use mode browser"
                .into(),
        );
    };
    let before = c.session.cookies.clone();
    let mut values = form.values();
    values.extend(l.fields.clone());
    values.insert(username, l.username.clone());
    values.insert(password, l.password.clone());
    let mut after = c.submit(&page, &form, values).await?;
    if has_password_field(&after.response_body) {
        return Err("the site showed the login form again".into());
    }
    let is_code = |t: &Tag| is_code(t, l.totp_secret.is_some());
    if let Some(form) = find_form(&after.response_body, is_code) {
        let code = l
            .code()
            .ok_or("the site asks for a one-time code; give the account's totp_secret")?;
        let field = l.totp_field.clone().or_else(|| form.name_of(is_code));
        let mut values = form.values();
        values.insert(field.ok_or("the one-time code field has no name")?, code);
        after = c.submit(&after, &form, values).await?;
        if find_form(&after.response_body, is_code).is_some() {
            return Err("the site did not accept the one-time code".into());
        }
    }
    refused_status(&after)?;
    if c.session.cookies == before {
        return Err("the site set no session cookie; it may need a browser".into());
    }
    Ok(())
}

/// Names under which login endpoints return the token to use.
const TOKEN_KEYS: &[&str] = &[
    "access_token",
    "accesstoken",
    "id_token",
    "idtoken",
    "auth_token",
    "authtoken",
    "token",
    "jwt",
    "bearer",
];

fn find_token(v: &Value) -> Option<String> {
    TOKEN_KEYS.iter().find_map(|k| token_named(v, k, 0))
}

fn token_named(v: &Value, key: &str, depth: usize) -> Option<String> {
    let o = v.as_object().filter(|_| depth < 4)?;
    o.iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(key))
        .find_map(|(_, v)| v.as_str().filter(|t| t.len() >= 8).map(str::to_string))
        .or_else(|| o.values().find_map(|v| token_named(v, key, depth + 1)))
}

async fn by_json(c: &mut Client<'_>, l: &LoginSpec) -> Result<(), String> {
    let field = |f: &Option<String>, usual: &str| f.clone().unwrap_or_else(|| usual.into());
    let mut body: BTreeMap<String, String> = l.fields.clone();
    body.insert(field(&l.username_field, "username"), l.username.clone());
    body.insert(field(&l.password_field, "password"), l.password.clone());
    if let (Some(f), Some(code)) = (&l.totp_field, l.code()) {
        body.insert(f.clone(), code);
    }
    let before = c.session.cookies.clone();
    let body = json!(body).to_string();
    let ex = c
        .send("POST", &l.url, Some(("application/json", body)))
        .await?;
    refused_status(&ex)?;
    let token = serde_json::from_str::<Value>(&ex.response_body)
        .ok()
        .and_then(|v| find_token(&v));
    match token {
        Some(t) => c
            .session
            .headers
            .push(("Authorization".into(), format!("Bearer {t}"))),
        None if c.session.cookies == before => {
            return Err("the answer holds no token and no session cookie".into());
        }
        None => {}
    }
    Ok(())
}

/// Path names a login posts to. With writes denied, a path is opened only if
/// the login page itself posts to it and it looks like one of these.
fn is_login_path(path: &str) -> bool {
    let re = Regex::new(
        r"(?i)(log-?in|log-?on|sign-?in|session|auth|token|sso|password|identifier|credential|mfa|2fa|otp)",
    )
    .expect("valid pattern");
    re.is_match(path)
}

/// `POST /path ...` as the relay words a refusal under the write policy.
fn refused_post(line: &str) -> Option<&str> {
    let rest = line.split_once(": POST ")?.1;
    rest.split_once(" requires an ").map(|(path, _)| path)
}

async fn by_browser(c: &mut Client<'_>, l: &LoginSpec) -> Result<(), String> {
    let (url, host) = c.cx.net.check_url(&l.url)?;
    c.cx.net.governor().wait_until_clear(&host).await?;
    let mut open = vec![url.path().to_string()];
    open.extend(l.post_paths.iter().cloned());
    let mut rounds = 0;
    let (page, res) = loop {
        rounds += 1;
        let codes: BTreeMap<String, String> = match l.totp_secret.as_deref().and_then(base32) {
            // Enough for a job that waits a while for its turn.
            Some(key) => (0..12)
                .map(|i| now() / 30 + i)
                .map(|n| (n.to_string(), totp(&key, n)))
                .collect(),
            None => BTreeMap::new(),
        };
        let mut spec = session_spec(c.id, &c.session, &url);
        spec["url"] = json!(l.url);
        spec["keep_session"] = json!(true);
        spec["login"] = json!({
            "username": l.username, "password": l.password, "codes": codes,
            "username_field": l.username_field, "password_field": l.password_field,
            "totp_field": l.totp_field, "check_url": l.check_url, "check_text": l.check_text,
        });
        let allow = c.cx.writes == crate::run::WritePolicy::Allow;
        let (page, res) = run_script(c.cx, spec, allow, &open).await?;
        for raw in &res.exchanges {
            let host = raw["request"]["url"]
                .as_str()
                .and_then(|u| url::Url::parse(u).ok())
                .and_then(|u| u.host_str().map(str::to_string));
            if let Some(h) = host {
                c.cx.net.governor().note_burst(&h, 1);
            }
        }
        let blocked: Vec<String> = refused(&res)
            .iter()
            .filter_map(|r| refused_post(r))
            .filter(|p| is_login_path(p) && !open.iter().any(|o| o == p))
            .map(str::to_string)
            .collect();
        // The sandbox stopped the page's own login request, so nothing was
        // submitted yet.
        if blocked.is_empty() || rounds >= 3 {
            break (page, res);
        }
        open.extend(blocked.into_iter().take(4));
    };
    if let Some(e) = page.error {
        // The page's text may be in a browser error: it is only logged.
        tracing::warn!(account = %c.id.name, "browser login: {}", c.clean(&e));
        let known = KNOWN_STOPS.iter().find(|k| e.starts_with(**k));
        return Err(known.map_or("the browser could not log in".into(), |k| k.to_string()));
    }
    if page.form_left || !page.submitted {
        let out: Vec<String> = refused(&res).into_iter().take(3).collect();
        return Err(match out.is_empty() {
            true => "the site still shows the login form".into(),
            false => format!(
                "the site still shows the login form; the sandbox refused requests it made ({}), \
                 which it may need: add a path to the login's post_paths, or a host to the scope",
                out.join("; ")
            ),
        });
    }
    if l.check_url.is_some() {
        let ok = matches!(page.check_status, None | Some(200..=299))
            && !page.check_form
            && (l.check_text.is_none() || page.check_found);
        if !ok {
            return Err("the check page did not show a logged-in account".into());
        }
    } else if !page.session_changed {
        return Err("the site did not start a session".into());
    }
    if let Some(s) = page.session {
        s.merge_into(&mut c.session, &host);
    }
    let own = c.id.session_headers(&c.session);
    c.session.headers.extend(
        learned_headers(&res)
            .into_iter()
            .filter(|(k, v)| !own.iter().any(|(h, o)| h.eq_ignore_ascii_case(k) && o == v)),
    );
    Ok(())
}

/// What `browser.py` says when it stops by itself.
const KNOWN_STOPS: &[&str] = &[
    "no login form appeared on the page",
    "no password field appeared after the username",
    "the site asks for a one-time code; give the account's totp_secret",
    "no one-time code for the current time; check the clocks",
    "the page did not load",
    "the page's session is too large to read back",
    "ran out of time",
];

impl Client<'_> {
    fn clean(&self, t: &str) -> String {
        crate::identities::scrub(t, &self.cx.identities.secrets())
    }
}

/// Whether the check page shows a logged-in account.
fn check_passes(l: &LoginSpec, ex: &Exchange) -> bool {
    matches!(ex.status, Some(200..=299))
        && match &l.check_text {
            Some(t) => ex.response_body.contains(t.as_str()),
            None => !has_password_field(&ex.response_body),
        }
}

/// Confirms a login over HTTP. A check that also passes logged out would call
/// any session good, so it is an error.
async fn confirm(c: &mut Client<'_>, l: &LoginSpec, in_browser: bool) -> Result<(), String> {
    let Some(url) = &l.check_url else {
        return Ok(());
    };
    let anonymous = HttpCall {
        method: "GET".into(),
        url: url.clone(),
        headers: Vec::new(),
        body: None,
        redact: Vec::new(),
    };
    let out = c.cx.net.send(&anonymous, None).await?;
    // A page built by script answers everyone alike until it runs.
    if check_passes(l, &out) && !(in_browser && l.check_text.is_none()) {
        return Err(
            "the check page looks the same logged out, so it proves nothing; give \
                    check_text that only the account sees"
                .into(),
        );
    }
    if in_browser {
        return Ok(()); // The browser has looked at it.
    }
    let ex = c.send("GET", url, None).await?;
    match check_passes(l, &ex) {
        true => Ok(()),
        false => Err("the check page did not show a logged-in account".into()),
    }
}

/// Logs the account in and gives it the new session. The caller holds `gate`.
async fn attempt(cx: &Reach<'_>, id: &Identity, l: &LoginSpec) -> Result<(), String> {
    let mut c = Client {
        cx,
        id,
        session: id.fresh_session(),
    };
    let has_browser = cx.sandbox.is_some_and(|s| s.has_browser());
    let in_browser = match l.mode {
        Mode::Browser => true,
        Mode::Auto => has_browser,
        Mode::Form | Mode::Json => false,
    };
    match l.mode {
        _ if in_browser => by_browser(&mut c, l).await?,
        Mode::Json => by_json(&mut c, l).await?,
        _ => by_form(&mut c, l).await?,
    }
    confirm(&mut c, l, in_browser).await?;
    id.adopt(c.session);
    Ok(())
}

async fn log_in(cx: &Reach<'_>, id: &Identity, l: &LoginSpec) -> bool {
    let result = attempt(cx, id, l).await;
    let mut s = id.state.lock().expect("state poisoned");
    match result {
        Ok(()) => {
            s.generation += 1;
            s.alive_at = Some(Instant::now());
            s.failed = None;
            tracing::info!(account = %id.name, "logged in");
            true
        }
        Err(why) => {
            tracing::warn!(account = %id.name, "login failed: {why}");
            s.failed = Some(format!("its login failed: {why}"));
            false
        }
    }
}

/// Logs in every account that has a login and no session yet. Returns a line
/// per account for the operator.
pub async fn start(cx: &Reach<'_>) -> Vec<String> {
    let mut out = Vec::new();
    for name in cx.identities.names() {
        let Some(id) = cx.identities.get(&name) else {
            continue;
        };
        let Some(l) = &id.login else { continue };
        let _gate = id.gate.lock().await;
        out.push(match log_in(cx, id, l).await {
            true => format!("Logged in as {name}."),
            false => format!(
                "{name} is not available: {}.",
                id.unavailable().unwrap_or_default()
            ),
        });
    }
    out
}

/// Whether `url` is the account's login page.
pub fn is_login_page(id: &Identity, url: &str) -> bool {
    let page = |u: &str| url::Url::parse(u).ok();
    let login = id.login.as_ref().and_then(|l| page(&l.url));
    match (login, page(url)) {
        (Some(l), Some(u)) => l.origin() == u.origin() && l.path() == u.path(),
        _ => false,
    }
}

/// Whether a response could mean that the account's session has ended.
pub fn looks_logged_out(id: &Identity, ex: &Exchange) -> bool {
    if id.login.is_none() || is_login_page(id, &ex.url) {
        return false;
    }
    ex.status == Some(401) || redirect(ex).is_some_and(|to| is_login_page(id, to.as_str()))
}

/// Replaces the account's session if it has ended. `seen` is the generation of
/// the session the refused request used. False means the refusal stands.
pub async fn renew(cx: &Reach<'_>, id: &Identity, seen: u64) -> bool {
    let Some(l) = &id.login else { return false };
    let _gate = id.gate.lock().await;
    let state = id.state.lock().expect("state poisoned").clone();
    if state.generation != seen {
        return true; // Another request noticed first.
    }
    let since = state.alive_at.map(|t| t.elapsed());
    if state.failed.is_some() || since.is_some_and(|d| d < TRUST_FOR) {
        return false;
    }
    match (&l.check_url, crate::login::http_check(cx, id, l).await) {
        (Some(_), Some(true)) => {
            id.state.lock().expect("state poisoned").alive_at = Some(Instant::now());
            return false;
        }
        (Some(_), Some(false)) => {}
        _ if since.is_some_and(|d| d < BLIND_EVERY) => return false,
        _ => {}
    }
    tracing::info!(account = %id.name, "the session has ended; logging in again");
    log_in(cx, id, l).await
}

/// Asks the check page over HTTP whether the session works. `None` if HTTP
/// cannot tell.
async fn http_check(cx: &Reach<'_>, id: &Identity, l: &LoginSpec) -> Option<bool> {
    let mut c = Client {
        cx,
        id,
        session: id.session(),
    };
    let ex = c.send("GET", l.check_url.as_ref()?, None).await.ok()?;
    if check_passes(l, &ex) {
        // Without a text to look for, a page built by script passes for all.
        return l.check_text.is_some().then_some(true);
    }
    (ex.status == Some(401) || redirect(&ex).is_some()).then_some(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_time_codes_match_the_standard() {
        // RFC 6238 appendix B, last six digits.
        let key = base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(key, b"12345678901234567890");
        for (time, code) in [
            (59u64, "287082"),
            (1111111109, "081804"),
            (20000000000, "353130"),
        ] {
            assert_eq!(totp(&key, time / 30), code);
        }
        assert!(base32("not base32!").is_none());
    }

    #[test]
    fn a_form_is_filled_as_a_browser_would() {
        let html = r#"<form action="/search"><input name=q></form>
            <FORM method="POST" action="/do?a=1&amp;b=2">
              <input type=hidden name="csrf" value="a&#34;b>c">
              <input type="email" name="mail"> <input type='password' name='pw'>
              <input type=checkbox name=remember value=1>
              <input type=checkbox name=terms value=1 checked>
              <button name="go" value="login">Go</button><button name="other">x</button>
            </form>"#;
        let f = find_form(html, is_password).unwrap();
        assert!(f.post);
        assert_eq!(f.action, "/do?a=1&b=2");
        let v = f.values();
        assert_eq!(v["csrf"], "a\"b>c");
        assert_eq!(v["terms"], "1");
        assert_eq!(v["go"], "login");
        assert!(!v.contains_key("remember") && !v.contains_key("other"));
        assert_eq!(f.name_of(is_password).unwrap(), "pw");
    }

    #[test]
    fn the_best_token_is_taken() {
        let v = json!({ "refresh_token": "refresh-123", "data": { "token": "t-12345678",
                        "accessToken": "access-123" } });
        assert_eq!(find_token(&v).unwrap(), "access-123");
        assert!(find_token(&json!({ "refresh_token": "refresh-123" })).is_none());
    }

    #[test]
    fn only_login_requests_are_let_through_a_write_ban() {
        let line = "a.com: POST /api/sessions requires an exact operator-approved path";
        assert_eq!(refused_post(line), Some("/api/sessions"));
        assert!(is_login_path("/api/sessions") && !is_login_path("/api/orders"));
        assert_eq!(refused_post("cdn.com: host not in scope"), None);
    }
}
