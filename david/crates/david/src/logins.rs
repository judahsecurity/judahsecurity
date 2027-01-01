//! Logs in the accounts the operator gave with a user name and a password:
//! once when the run starts, and again when the session ends (`renew`).
//!
//! The login page is fetched first. If it holds a form with a password field,
//! that form is sent, with its hidden fields and the cookies the page set;
//! otherwise the credentials go out as JSON. The credentials are only sent to
//! the address the operator named, or to a form target on the same origin.
//!
//! One try, never a second with other field names: a wrong login can lock an
//! account. The password and the session it gives are replaced by labels
//! before anything is recorded.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Result, bail};
use david_core::Exchange;
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::identities::{Identity, scrub};
use crate::net::HttpCall;
use crate::prove::Sender;
use crate::run::Run;

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginSpec {
    /// The page with the login form, or the API address that takes the login.
    pub url: String,
    pub username: String,
    pub password: String,
    /// Names of the fields, when they are not `username` and `password` and
    /// no form says what they are called.
    #[serde(default)]
    pub username_field: Option<String>,
    #[serde(default)]
    pub password_field: Option<String>,
    /// More fields to send, such as a tenant.
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
    /// `json` or `form`, to send it without looking at the page first.
    #[serde(default)]
    pub format: Option<String>,
    /// JSON field of the answer that holds the token, if it has an unusual name.
    #[serde(default)]
    pub token_field: Option<String>,
    /// Header that carries the token; `Authorization: Bearer` by default.
    #[serde(default)]
    pub header: Option<String>,
    /// A page only a logged-in user gets, to tell whether it worked.
    #[serde(default)]
    pub check: Option<String>,
}

// Written by hand, so that no log line can hold the password.
impl std::fmt::Debug for LoginSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LoginSpec({} as {})", self.url, self.username)
    }
}

/// The forms a password takes in a request or a page that repeats it.
fn spellings(password: &str) -> Vec<String> {
    let json = Value::from(password).to_string();
    let html = password
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let mut all = vec![
        password.to_string(),
        json[1..json.len() - 1].to_string(),
        url::form_urlencoded::byte_serialize(password.as_bytes()).collect(),
        html.replace('"', "&quot;").replace('\'', "&#39;"),
        html.replace('"', "&#34;").replace('\'', "&#x27;"),
        html,
    ];
    all.sort_by_key(|s| std::cmp::Reverse(s.len()));
    all.dedup();
    all
}

impl LoginSpec {
    pub fn check(&self, name: &str) -> Result<()> {
        for u in std::iter::once(&self.url).chain(&self.check) {
            if !Url::parse(u).is_ok_and(|u| matches!(u.scheme(), "http" | "https")) {
                bail!("identity {name}: login needs an absolute http or https url");
            }
        }
        if self.username.is_empty() || self.password.is_empty() {
            bail!("identity {name}: login needs a username and a password");
        }
        if !matches!(self.format.as_deref(), None | Some("json" | "form")) {
            bail!("identity {name}: login format must be json or form");
        }
        Ok(())
    }

    /// The password with the label that replaces it, in every spelling.
    pub fn secrets(&self, name: &str) -> Vec<(String, String)> {
        spellings(&self.password)
            .into_iter()
            .map(|s| (s, format!("[{name}: password]")))
            .collect()
    }
}

/// What is sent to log in.
struct Submit {
    url: String,
    kind: &'static str,
    body: String,
}

fn form_body(fields: &[(String, String)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}

/// The login form of a page, filled in.
fn from_page(page: &Exchange, spec: &LoginSpec) -> Result<Option<Submit>, String> {
    let Some(form) = crate::endpoints::password_form(&page.response_body) else {
        return Ok(None);
    };
    let here = Url::parse(&page.url).map_err(|e| e.to_string())?;
    let to = here
        .join(&form.action)
        .map_err(|_| "the login form has no usable address")?;
    // The page decides where its form goes, so this is the line it may not
    // cross with the operator's password.
    if to.origin() != here.origin() {
        return Err(format!(
            "its login form sends the password to another origin ({}), so nothing was sent",
            to.origin().ascii_serialization()
        ));
    }
    if !form.method.eq_ignore_ascii_case("post") {
        return Err("its login form would put the password in the URL".into());
    }
    let user = spec
        .username_field
        .clone()
        .or(form.username)
        .ok_or("the login form has no clear field for the user name; give username_field")?;
    let pass = spec.password_field.clone().unwrap_or(form.password);
    let mut fields: Vec<(String, String)> = form
        .others
        .into_iter()
        .filter(|(k, _)| *k != user && *k != pass && !spec.extra.contains_key(k))
        .collect();
    fields.extend(spec.extra.clone());
    fields.push((user, spec.username.clone()));
    fields.push((pass, spec.password.clone()));
    Ok(Some(Submit {
        url: to.to_string(),
        kind: "application/x-www-form-urlencoded",
        body: form_body(&fields),
    }))
}

fn plain(spec: &LoginSpec) -> Submit {
    let name = |given: &Option<String>, usual: &str| given.clone().unwrap_or(usual.into());
    let mut fields: Vec<(String, String)> = spec.extra.clone().into_iter().collect();
    fields.push((
        name(&spec.username_field, "username"),
        spec.username.clone(),
    ));
    fields.push((
        name(&spec.password_field, "password"),
        spec.password.clone(),
    ));
    let form = spec.format.as_deref() == Some("form");
    Submit {
        url: spec.url.clone(),
        kind: if form {
            "application/x-www-form-urlencoded"
        } else {
            "application/json"
        },
        body: if form {
            form_body(&fields)
        } else {
            let all: serde_json::Map<String, Value> =
                fields.into_iter().map(|(k, v)| (k, v.into())).collect();
            Value::Object(all).to_string()
        },
    }
}

/// Sends one request of the login with the session as far as it goes. What is
/// returned still holds the secrets; only `keep` records it.
async fn step(
    s: &Sender<'_>,
    session: &Identity,
    method: &str,
    url: &str,
    body: Option<(&str, &str)>,
) -> Result<Exchange, String> {
    let mut headers = Vec::new();
    if let Some((kind, _)) = body {
        headers.push(("Content-Type".to_string(), kind.to_string()));
    }
    session.apply(&mut headers);
    let call = HttpCall {
        method: method.into(),
        url: url.into(),
        headers,
        body: body.map(|(_, b)| b.as_bytes().to_vec()),
        redact: Vec::new(),
    };
    let ex = s.net.send(&call, s.intent).await?;
    session.absorb_set_cookie(&ex.response_head);
    Ok(ex)
}

/// Records a request of the login, with the password and the session taken
/// out. It is not kept as something to send again.
fn keep(s: &Sender<'_>, session: &Identity, spec: &LoginSpec, mut ex: Exchange) -> Exchange {
    let mut secrets = spec.secrets(&session.name);
    secrets.extend(session.secrets());
    secrets.extend(s.identities.secrets());
    secrets.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
    ex.request_raw = scrub(&ex.request_raw, &secrets);
    ex.response_head = scrub(&ex.response_head, &secrets);
    ex.response_body = scrub(&ex.response_body, &secrets);
    ex.id = s.ledger.record(ex.clone());
    ex
}

/// Why this answer is not that of a login that worked.
fn refused(ex: &Exchange, tried: &[&str]) -> Option<String> {
    let Some(status) = ex.status else {
        return Some("the login got no answer".into());
    };
    if status >= 400 {
        return Some(format!("the login was answered {status}"));
    }
    if crate::endpoints::password_form(&ex.response_body).is_some() {
        return Some("the login page came back, so the credentials were not taken".into());
    }
    let to = ex.response_head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("location").then(|| v.trim())
    });
    if let Some(to) = to.filter(|_| status >= 300)
        && let Ok(to) = Url::parse(&ex.url).and_then(|u| u.join(to))
    {
        let same = |t: &&str| Url::parse(t).is_ok_and(|t| t.path() == to.path());
        let bad = to
            .query_pairs()
            .any(|(k, _)| matches!(&*k, "error" | "failed" | "failure"));
        if bad || tried.iter().any(same) {
            return Some("it was sent back to the login page".into());
        }
    }
    None
}

/// Logs the account in and replaces its session. Returns the id of the
/// request that did it.
pub async fn log_in(s: &Sender<'_>, name: &str) -> Result<String, String> {
    let old = s.identities.get(name).ok_or("there is no such account")?;
    let spec = old.sign_in.clone().ok_or("it has no login")?;
    let session = old.before_login();
    let submit = match spec.format {
        Some(_) => plain(&spec),
        None => {
            let page = step(s, &session, "GET", &spec.url, None).await?;
            let found = from_page(&page, &spec);
            keep(s, &session, &spec, page);
            found?.unwrap_or_else(|| plain(&spec))
        }
    };
    let before = session.cookies();
    let body = Some((submit.kind, submit.body.as_str()));
    let ex = step(s, &session, "POST", &submit.url, body).await?;
    let token = match &spec.token_field {
        Some(f) => david_core::trial::field(&ex.response_body, f),
        None => crate::sessions::token_in(&ex.response_body),
    };
    let wrong = refused(&ex, &[&spec.url, &submit.url]);
    let redirected = matches!(ex.status, Some(300..=399));
    let has_token = token.is_some();
    let session = session.with_token(token, spec.header.as_deref());
    let id = keep(s, &session, &spec, ex).id;
    if let Some(why) = wrong {
        return Err(format!("{why} (request {id})"));
    }
    let cookies = session.cookies();
    // A server may also turn the cookie of the login page into the session.
    let has_cookie = cookies != before || (!cookies.is_empty() && redirected);
    let Some(page) = &spec.check else {
        if !has_token && !has_cookie {
            return Err(format!(
                "the answer to request {id} has no token and no new cookie. Give token_field, or \
                 check: a page only a logged-in user gets"
            ));
        }
        s.identities.signed_in(session.logged_in_by(&id))?;
        return Ok(id);
    };
    let ex = step(s, &session, "GET", page, None).await?;
    let works = matches!(ex.status, Some(200..=299))
        && crate::endpoints::password_form(&ex.response_body).is_none();
    let status = ex.status.map_or("nothing".into(), |c| c.to_string());
    let checked = keep(s, &session, &spec, ex).id;
    if !works {
        return Err(format!(
            "the check page was answered {status} after the login (requests {id}, {checked})"
        ));
    }
    s.identities.signed_in(session.logged_in_by(&id))?;
    Ok(id)
}

/// Logs in those of the accounts in `names` that have a login and no session.
/// Returns what went wrong, for the operator.
pub async fn log_in_all(s: &Sender<'_>, names: &[String]) -> Vec<String> {
    let mut wrong = Vec::new();
    for name in names {
        let waits = |i: &Arc<Identity>| i.sign_in.is_some() && i.trouble.is_some();
        if !s.identities.get(name).as_ref().is_some_and(waits) {
            continue;
        }
        match log_in(s, name).await {
            Ok(id) => tracing::info!("logged in {name} with {id}"),
            Err(why) => {
                tracing::warn!("{name} could not be logged in: {why}");
                s.identities.not_signed_in(name, &why);
                wrong.push(format!("{name} could not be logged in: {why}"));
            }
        }
    }
    wrong
}

/// Logs in the configured accounts before the first round of a run.
pub async fn start(run: &Arc<Run>) {
    let names = run.identities.configured();
    let sender = crate::prove::Sender {
        intent: None,
        ..run.sender(0)
    };
    for why in log_in_all(&sender, &names).await {
        run.control.events.thinking("planning", &why);
    }
}
