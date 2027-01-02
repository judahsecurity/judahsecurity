//! Signs test accounts in with their user name and password.
//!
//! There are three ways: the form of a sign-in page, a request to an API, and
//! steps in the sandbox's browser for pages that script builds. The model may
//! say how, with `{{username}}` and `{{password}}` where they belong; code puts
//! the values in, sends them, and decides whether somebody is signed in. The
//! password goes to in-scope hosts only and is never shown or recorded.
//!
//! A password that is refused [`TRIES`] times is not sent again in the run, so
//! that David does not lock the account.

use std::sync::Arc;
use std::time::{Duration, Instant};

use david_browser::Step;
use david_core::Exchange;
use david_core::login_form::{asks_captcha, asks_code, asks_password, login_form, says_refused};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::identities::{Identity, LoginSpec, scrub};
use crate::net::HttpCall;
use crate::prove::Sender;
use crate::run::Run;
use crate::tools::LogInInput;

pub const TRIES: u32 = 3;
/// Shortest time between two renewals of a session that a refusal asks for.
const RENEW_EVERY: Duration = Duration::from_secs(5 * 60);
const REDIRECTS: usize = 5;
const USERNAME: &str = "{{username}}";
const PASSWORD: &str = "{{password}}";
/// Steps a visit may take after the password was filled in.
const STEPS_AFTER: usize = 4;
const SEEN: usize = 1_500;

/// Finds the user name field of most sign-in pages.
const USER_FIELD: &str = "input:is([autocomplete~=username],[type=email],[name*=user i],\
[name*=email i],[name*=login i],[id*=user i],[id*=email i],[id*=login i])\
:not([type=hidden],[type=submit],[type=button],[type=password],[type=checkbox],[type=search])";
const PASSWORD_FIELD: &str = "input[type=password]";

/// A way to sign an account in, with placeholders for its values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum How {
    /// The form in this page.
    Form { page: String },
    Request {
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: String,
        #[serde(default)]
        token_field: Option<String>,
        #[serde(default)]
        token_header: Option<String>,
        #[serde(default)]
        token_cookie: Option<String>,
    },
    /// These steps after opening the page; the usual ones if there are none.
    Browser { page: String, steps: Vec<Step> },
}

/// Why nobody is signed in.
struct Failed {
    /// The password was sent and brought no session.
    sent: bool,
    why: String,
    /// What the target showed.
    seen: String,
}

impl Failed {
    fn before(why: impl Into<String>) -> Self {
        Self {
            sent: false,
            why: why.into(),
            seen: String::new(),
        }
    }

    fn refused(why: impl Into<String>, page: &Exchange) -> Self {
        Self {
            sent: true,
            why: why.into(),
            seen: preview(page),
        }
    }
}

struct Done {
    note: String,
    seen: String,
}

/// What the caller tells the model: David's words, then the target's.
pub struct Told {
    pub ok: bool,
    pub text: String,
    pub seen: String,
}

/// A JSON answer without the values that may be a session.
pub fn masked(body: &str) -> String {
    fn mask(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::String(s)
                if s.len() >= 16 && !s.contains([' ', '@']) && !s.contains("://") =>
            {
                *s = format!("[hidden: {} characters]", s.len());
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(mask),
            serde_json::Value::Object(m) => m.values_mut().for_each(mask),
            _ => {}
        }
    }
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(mut v) if v.is_object() || v.is_array() => {
            mask(&mut v);
            v.to_string()
        }
        _ => body.to_string(),
    }
}

/// The token an answer gives out, in the named field or a usual one.
fn issued_token(ex: &Exchange, field: Option<&str>) -> Option<String> {
    match field {
        Some(f) => crate::sessions::token_at(&ex.response_body, f),
        None => crate::sessions::token_in(&ex.response_body),
    }
    .or_else(|| {
        ["authorization", "x-auth-token", "x-access-token"]
            .iter()
            .find_map(|h| header(ex, h))
            .and_then(|v| v.rsplit(' ').next())
            .map(str::to_string)
    })
}

fn preview(ex: &Exchange) -> String {
    let body = masked(&ex.response_body);
    let body = &body[..body.floor_char_boundary(SEEN)];
    format!("{}\n{}\n{body}", ex.url, ex.response_head)
}

fn header<'a>(ex: &'a Exchange, name: &str) -> Option<&'a str> {
    ex.response_head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
}

/// Whether a password belongs at this address. Without this, an instruction
/// planted in a page could have it posted as a comment.
fn signs_in(url: &Url, body: &str) -> bool {
    const WORDS: &[&str] = &[
        "login",
        "logon",
        "signin",
        "signon",
        "auth",
        "session",
        "token",
        "oauth",
        "sso",
        "account/verify",
        "j_security_check",
    ];
    let low = url.path().to_ascii_lowercase().replace(['-', '_'], "");
    let named = |t: &str| WORDS.iter().any(|w| t.contains(&w.replace('_', "")));
    named(&low) || (low.contains("graphql") && named(&body.to_ascii_lowercase()))
}

/// Checks what the model asked for.
fn how(i: LogInInput, login: &LoginSpec) -> Result<Option<How>, String> {
    let page = i
        .url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());
    let known = || {
        page.clone()
            .or_else(|| login.url.clone())
            .ok_or("give url: the page with the sign-in form, or the address of the API")
    };
    let secret = |t: &str| t.contains(PASSWORD) || t.contains(&login.password);
    if page.as_deref().is_some_and(|u| u.contains("{{")) {
        return Err("url may not hold a placeholder: addresses end up in logs".into());
    }
    if !i.steps.is_empty() {
        if i.body.is_some() {
            return Err("give either body or steps, not both".into());
        }
        let fills = |s: &Step| matches!(s, Step::Fill { text, .. } if text.contains(PASSWORD));
        let Some(last) = i.steps.iter().rposition(fills) else {
            return Err(format!("no step fills in {PASSWORD}"));
        };
        if i.steps.len() - last - 1 > STEPS_AFTER {
            return Err(format!(
                "at most {STEPS_AFTER} steps after the password; use open_in_browser with \
                 as_identity once signed in"
            ));
        }
        for s in &i.steps {
            if let Step::Fill { text, .. } = s
                && text.contains(PASSWORD)
                && text != PASSWORD
            {
                return Err(format!("the text of that step must be {PASSWORD} alone"));
            }
            let elsewhere = match s {
                Step::Eval { .. } => return Err("eval is not allowed while signing in".into()),
                Step::Fill { text, .. } if text == PASSWORD => false,
                other => secret(&serde_json::to_string(other).unwrap_or_default()),
            };
            if elsewhere {
                return Err(format!("{PASSWORD} may only be filled into a field"));
            }
        }
        return Ok(Some(How::Browser {
            page: known()?,
            steps: i.steps,
        }));
    }
    if let Some(body) = i.body.filter(|b| !b.trim().is_empty()) {
        let url = known()?;
        let parsed = Url::parse(&url).map_err(|e| format!("{url:?} is not a URL: {e}"))?;
        if !body.contains(PASSWORD) {
            return Err(format!("body does not hold {PASSWORD}"));
        }
        let given = login.url.as_deref().and_then(|u| Url::parse(u).ok());
        if given.as_ref().map(Url::path) != Some(parsed.path()) && !signs_in(&parsed, &body) {
            return Err(format!(
                "{} does not look like a place to sign in, and the password is sent nowhere else",
                parsed.path()
            ));
        }
        let mut headers: Vec<(String, String)> =
            i.headers.into_iter().map(|h| (h.name, h.value)).collect();
        if headers.iter().any(|(_, v)| secret(v)) {
            return Err(format!("{PASSWORD} belongs in the body"));
        }
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        {
            let kind = match body.trim_start().starts_with(['{', '[']) {
                true => "application/json",
                false => "application/x-www-form-urlencoded",
            };
            headers.push(("Content-Type".into(), kind.into()));
        }
        let given = |v: Option<String>| v.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let token_header = given(i.token_header);
        if let Some(name) = &token_header
            && (!name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || ["host", "cookie"]
                    .iter()
                    .any(|h| name.eq_ignore_ascii_case(h)))
        {
            return Err(format!("token_header {name:?} is not allowed"));
        }
        return Ok(Some(How::Request {
            method: given(i.method)
                .unwrap_or("POST".into())
                .to_ascii_uppercase(),
            url,
            headers,
            body,
            token_field: given(i.token_field),
            token_header,
            token_cookie: given(i.token_cookie),
        }));
    }
    Ok(page.map(|page| How::Form { page }))
}

/// The body with the account's values, written as its format needs them.
fn filled(body: &str, kind: &str, login: &LoginSpec) -> String {
    let put = |v: &str| -> String {
        if kind.contains("json") {
            let json = serde_json::Value::from(v).to_string();
            json[1..json.len() - 1].to_string()
        } else if kind.contains("urlencoded") {
            url::form_urlencoded::byte_serialize(v.as_bytes()).collect()
        } else if kind.contains("xml") {
            v.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('"', "&quot;")
        } else {
            v.to_string()
        }
    };
    // The password last, so that nothing in it is taken for a placeholder.
    body.replace(USERNAME, &put(&login.username))
        .replace(PASSWORD, &put(&login.password))
}

/// One sign-in under way: who, and what the target has given it so far.
struct Attempt<'a> {
    s: &'a Sender<'a>,
    login: &'a LoginSpec,
    trial: Arc<Identity>,
}

impl Attempt<'_> {
    /// Sends and records one request. The returned exchange still holds what
    /// the target issued; the recorded one does not.
    async fn send(
        &self,
        method: &str,
        url: &Url,
        mut headers: Vec<(String, String)>,
        body: Option<String>,
    ) -> Result<Exchange, String> {
        self.trial.apply(&mut headers);
        let call = HttpCall {
            method: method.into(),
            url: url.to_string(),
            headers,
            body: body.map(String::into_bytes),
            // Done below: the target may issue the same session again.
            redact: Vec::new(),
        };
        let mut ex = self.s.net.send(&call, self.s.intent).await?;
        self.trial.absorb_set_cookie(&ex.response_head);
        ex.request_raw = self.login.hide(&self.trial.name, &ex.request_raw);
        let mut kept = ex.clone();
        kept.response_body = masked(&kept.response_body);
        let mut secrets = self.trial.secrets();
        secrets.extend(self.s.identities.secrets());
        if let Some(t) = issued_token(&ex, None) {
            secrets.push((t, format!("[{}: token]", self.trial.name)));
        }
        secrets.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
        for part in [
            &mut kept.request_raw,
            &mut kept.response_head,
            &mut kept.response_body,
        ] {
            *part = scrub(part, &secrets);
        }
        // Kept as the account's, but a login is never sent again as a proof.
        kept.identity = Some(self.trial.name.clone());
        ex.id = self.s.ledger.record(kept);
        match (&ex.status, &ex.error) {
            (Some(_), _) => Ok(ex),
            (None, e) => Err(format!(
                "{} did not answer: {}",
                ex.host,
                e.as_deref().unwrap_or("no reason given")
            )),
        }
    }

    /// Follows redirects by GET, as a browser does after a form.
    async fn follow(&self, mut ex: Exchange) -> Result<Exchange, String> {
        for _ in 0..REDIRECTS {
            let Some(to) = redirect(&ex) else {
                return Ok(ex);
            };
            ex = self.send("GET", &to, Vec::new(), None).await?;
        }
        Ok(ex)
    }

    async fn by_form(&self, page: &str) -> Result<Result<Done, Failed>, String> {
        let url = Url::parse(page).map_err(|e| format!("{page:?} is not a URL: {e}"))?;
        let shown = self.send("GET", &url, Vec::new(), None).await?;
        let shown = self.follow(shown).await?;
        // `None`: a browser may still manage.
        let form = login_form(&shown.response_body)
            .ok_or("the page has no sign-in form that a plain request can send")?;
        if asks_captcha(&shown.response_body) {
            return Ok(Err(Failed::before(
                "the page has a CAPTCHA, which David does not solve",
            )));
        }
        let at = Url::parse(&shown.url).map_err(|e| e.to_string())?;
        let to = at
            .join(form.action.as_deref().unwrap_or_default())
            .map_err(|e| format!("the form is sent to an invalid address: {e}"))?;
        if at.scheme() == "https" && to.scheme() != "https" {
            return Ok(Err(Failed::before(
                "the form sends the password without encryption",
            )));
        }
        let body = {
            let mut out = url::form_urlencoded::Serializer::new(String::new());
            for (name, value) in &form.fields {
                let value = match name {
                    n if *n == form.password => &self.login.password,
                    n if *n == form.username => &self.login.username,
                    _ => value,
                };
                out.append_pair(name, value);
            }
            out.finish()
        };
        let headers = vec![
            (
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            ),
            ("Origin".into(), at.origin().ascii_serialization()),
            ("Referer".into(), at.to_string()),
        ];
        let before = self.trial.cookies();
        let sent = match self.send("POST", &to, headers, Some(body)).await {
            Ok(ex) => ex,
            Err(e) => return Ok(Err(Failed::before(e))),
        };
        if matches!(sent.status, Some(404 | 405 | 415 | 501)) {
            return Err("the form is not made to be sent without its script".into());
        }
        Ok(self.judge(sent, &before, None, None, None).await)
    }

    async fn by_request(&self, how: &How) -> Result<Done, Failed> {
        let How::Request {
            method,
            url,
            headers,
            body,
            token_field,
            token_header,
            token_cookie,
        } = how
        else {
            return Err(Failed::before("not a request"));
        };
        let to = Url::parse(url).map_err(|e| Failed::before(format!("{url:?}: {e}")))?;
        let kind = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default();
        let before = self.trial.cookies();
        let sent = self
            .send(
                method,
                &to,
                headers.clone(),
                Some(filled(body, &kind, self.login)),
            )
            .await
            .map_err(Failed::before)?;
        self.judge(
            sent,
            &before,
            token_field.as_deref(),
            token_header.as_deref(),
            token_cookie.as_deref(),
        )
        .await
    }

    /// Whether the answer to the password signed somebody in.
    async fn judge(
        &self,
        sent: Exchange,
        before: &std::collections::BTreeMap<String, String>,
        field: Option<&str>,
        carried_by: Option<&str>,
        cookie: Option<&str>,
    ) -> Result<Done, Failed> {
        let status = sent.status.unwrap_or(0);
        if status >= 400 {
            return Err(Failed::refused(
                format!("the target answered {status}"),
                &sent,
            ));
        }
        let token = issued_token(&sent, field);
        let changed = self.trial.cookies() != *before;
        let landed = match redirect(&sent) {
            Some(to) if self.s.net.check_url(to.as_str()).is_err() => {
                return Err(Failed::refused(
                    format!(
                        "it leads to {}, which is out of scope",
                        to.host_str().unwrap_or("?")
                    ),
                    &sent,
                ));
            }
            Some(_) => self.follow(sent.clone()).await.map_err(|why| Failed {
                sent: true,
                why,
                seen: String::new(),
            })?,
            None => sent.clone(),
        };
        let page = &landed.response_body;
        if asks_password(page) {
            return Err(Failed::refused("the sign-in form came back", &landed));
        }
        if asks_code(page) {
            return Err(Failed::refused(
                "the password was accepted, but the target asks for a second factor, which David \
                 cannot give",
                &landed,
            ));
        }
        let seen = preview(&landed);
        if let Some(t) = token.filter(|_| !says_refused(&sent.response_body)) {
            let name = carried_by.unwrap_or("Authorization");

            let value = match name.eq_ignore_ascii_case("authorization") {
                true => format!("Bearer {t}"),
                false => t.clone(),
            };
            self.trial.set_header(name, value);
            if let Some(c) = cookie.filter(|c| !c.contains(['=', ';', ' ', '\r', '\n'])) {
                self.trial.set_cookie(c, t);
            }
            return Ok(Done {
                note: "with a token".into(),
                seen,
            });
        }
        if !self.trial.has_session() {
            return Err(Failed::refused(
                "the answer holds no session: no cookie, and no field such as token or \
                 access_token (name it in token_field if it is called something else)",
                &landed,
            ));
        }
        // A cookie alone may be one that every visitor gets.
        let visitor = self.visitor_at(&landed).await;
        let ok = |e: &Exchange| matches!(e.status, Some(200..=299));
        let named = |e: &Exchange| {
            let user = self.login.username.to_ascii_lowercase();
            e.response_body.to_ascii_lowercase().contains(&user)
        };
        let closed = |v: &Exchange| !ok(v) || asks_password(&v.response_body);
        let sees_more = visitor.as_ref().is_some_and(|v| {
            ok(&landed) && (closed(v) || (named(&landed) && !named(v) && !says_refused(page)))
        });
        if sees_more {
            return Ok(Done {
                note: "with a cookie; a visitor does not see the page it leads to".into(),
                seen,
            });
        }
        if says_refused(page) {
            return Err(Failed::refused("the answer says that it failed", &landed));
        }
        if !changed {
            return Err(Failed::refused(
                "the target gave no new cookie, and shows a visitor the same page",
                &landed,
            ));
        }
        Ok(Done {
            note: "with a cookie. A visitor sees the same page, so check that a page only the \
                   account can see opens before you rely on it"
                .into(),
            seen,
        })
    }

    /// The page after signing in as a visitor gets it.
    async fn visitor_at(&self, landed: &Exchange) -> Option<Exchange> {
        if landed.method != "GET" {
            return None;
        }
        let call = HttpCall {
            method: "GET".into(),
            url: landed.url.clone(),
            headers: Vec::new(),
            body: None,
            redact: Vec::new(),
        };
        let visitor = self.s.net.send(&call, self.s.intent).await.ok()?;
        self.s.ledger.record(visitor.clone());
        visitor
            .status
            .is_some_and(|s| s < 500 && s != 429)
            .then_some(visitor)
    }

    async fn by_browser(&self, page: &str, steps: &[Step]) -> Result<Done, Failed> {
        let steps = if steps.is_empty() {
            usual_steps()
        } else {
            steps.to_vec()
        };
        let v = crate::browser::sign_in(self.s, page, steps, &self.trial, self.login)
            .await
            .map_err(Failed::before)?;
        let failed = |why: String| Failed {
            sent: v.password_sent,
            why,
            seen: v.shown.clone(),
        };
        if let Some(e) = &v.error {
            return Err(failed(format!(
                "{e}. Look at the page with open_in_browser and give the steps that sign in"
            )));
        }
        if self.trial.token().is_none() {
            if v.password_fields > 0 {
                return Err(failed("the page still asks for the password".into()));
            }
            if !self.trial.has_session() {
                return Err(failed("the page stored no session".into()));
            }
        }
        Ok(Done {
            note: format!("in the browser (visit {})", v.id),
            seen: v.shown,
        })
    }
}

fn usual_steps() -> Vec<Step> {
    let fill = |selector: &str, text: &str| Step::Fill {
        selector: selector.into(),
        text: text.into(),
    };
    let wait = |selector: Option<&str>, ms| Step::Wait {
        selector: selector.map(str::to_string),
        ms: Some(ms),
    };
    vec![
        wait(Some(PASSWORD_FIELD), 10_000),
        fill(USER_FIELD, USERNAME),
        fill(PASSWORD_FIELD, PASSWORD),
        Step::Press {
            key: "Enter".into(),
        },
        wait(None, 3_000),
    ]
}

/// The steps with the account's values in them.
pub fn filled_steps(steps: &[Step], login: &LoginSpec) -> Vec<Step> {
    steps
        .iter()
        .map(|s| match s {
            // Whatever the selector finds, the password goes in no other field.
            Step::Fill { selector, text } if text == PASSWORD => Step::Fill {
                selector: format!(":is({selector})[type=password]"),
                text: login.password.clone(),
            },
            Step::Fill { selector, text } => Step::Fill {
                selector: selector.clone(),
                text: text.replace(USERNAME, &login.username),
            },
            other => other.clone(),
        })
        .collect()
}

/// Where a redirect goes, if a browser would go there by GET.
fn redirect(ex: &Exchange) -> Option<Url> {
    if !matches!(ex.status, Some(301..=303))
        && !(ex.method == "GET" && matches!(ex.status, Some(307 | 308)))
    {
        return None;
    }
    Url::parse(&ex.url).ok()?.join(header(ex, "location")?).ok()
}

/// Signs one account in: as told, as it worked before, or by the form of its
/// sign-in page.
async fn sign_in(s: &Sender<'_>, id: &Arc<Identity>, told: Option<How>) -> Told {
    let _alone = id.signing_in.lock().await;
    sign_in_locked(s, id, told).await
}

async fn sign_in_locked(s: &Sender<'_>, id: &Arc<Identity>, told: Option<How>) -> Told {
    let Some(login) = &id.login else {
        return Told {
            ok: false,
            text: format!("{} has a session and no password; use as_identity", id.name),
            seen: String::new(),
        };
    };
    if login.password.is_empty() {
        return Told {
            ok: false,
            text: format!(
                "{} has no password: only a person can sign it in (ask_to_sign_in)",
                id.name
            ),
            seen: String::new(),
        };
    }
    let (known, failed) = {
        let state = id.sign_in.lock().expect("sign-in poisoned");
        (state.how.clone(), state.failed)
    };
    if failed >= TRIES {
        return Told {
            ok: false,
            text: format!(
                "not sent: {}'s password brought no session {failed} times, and more tries could \
                 lock the account. Go on without it and say so in left_open",
                id.name
            ),
            seen: String::new(),
        };
    }
    let way = told.or(known).or_else(|| {
        let page = login.url.clone()?;
        Some(How::Form { page })
    });
    let Some(mut way) = way else {
        return Told {
            ok: false,
            text: "give url: the page with the sign-in form, or the address of the API with body"
                .into(),
            seen: String::new(),
        };
    };
    let a = Attempt {
        s,
        login,
        trial: Arc::new(id.visitor()),
    };
    let result = match &way {
        How::Form { page } => match a.by_form(page).await {
            Ok(r) => r,
            // Built by script, most likely.
            Err(_) if s.sandbox.is_some() => {
                let page = page.clone();
                let r = a.by_browser(&page, &[]).await;
                way = How::Browser {
                    page,
                    steps: Vec::new(),
                };
                r
            }
            Err(why) => Err(Failed::before(format!(
                "{why}. Find the request that its script sends (map_javascript) and give that as \
                 url and body"
            ))),
        },
        How::Request { .. } => a.by_request(&way).await,
        How::Browser { page, steps } => a.by_browser(page, steps).await,
    };
    let result = result.and_then(|done| {
        s.identities
            .signed_in_as(id, &a.trial)
            .map(|()| done)
            .map_err(Failed::before)
    });
    // What the target showed may hold the session or the password.
    let mut secrets = a.trial.secrets();
    secrets.extend(s.identities.secrets());
    secrets.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
    let clean = |t: &str| login.hide(&id.name, &scrub(t, &secrets));
    let mut state = id.sign_in.lock().expect("sign-in poisoned");
    state.at = Some(Instant::now());
    match result {
        Ok(done) => {
            state.how = Some(way);
            state.failed = 0;
            state.last_error = None;
            tracing::info!("{} is signed in", id.name);
            Told {
                ok: true,
                text: format!("{} is signed in {}.", id.name, done.note),
                seen: clean(&done.seen),
            }
        }
        Err(f) => {
            state.failed += u32::from(f.sent);
            let why = clean(&f.why);
            state.last_error = Some(why.clone());
            tracing::warn!("{} is not signed in: {why}", id.name);
            let left = match f.sent {
                true => format!(
                    " {} of {TRIES} tries are left before David stops, so that the account is \
                     not locked.",
                    TRIES - state.failed.min(TRIES)
                ),
                false => String::new(),
            };
            Told {
                ok: false,
                text: format!("{} is not signed in: {why}.{left}", id.name),
                seen: clean(&f.seen),
            }
        }
    }
}

/// The `log_in` tool.
pub async fn log_in(run: &Run, intent: david_core::NodeId, i: LogInInput) -> Result<Told, String> {
    let id = run
        .identities
        .known(Some(&i.identity))?
        .ok_or("identity must name a test account")?;
    let url = i.url.clone();
    let told = match &id.login {
        Some(l) if !l.password.is_empty() => how(i, l)?,
        _ => None,
    };
    let mut done = sign_in(&run.sender(intent), &id, told).await;
    let page = url.or_else(|| id.login.as_ref()?.url.clone());
    if let Some(page) = page.filter(|_| !done.ok && crate::takeover::possible(run)) {
        crate::takeover::offer(run, &id, &page, &done.text);
        done.text
            .push_str(" A person can sign it in by hand: ask_to_sign_in waits for that.");
    }
    Ok(done)
}

/// Signs in every account whose sign-in page or earlier way is known.
pub async fn at_start(s: &Sender<'_>) {
    let ready = s.identities.ready_to_sign_in();
    for id in &ready {
        sign_in(s, id, None).await;
    }
}

/// Whether the target treated a request with a session like a visitor's.
fn ended(ex: &Exchange) -> bool {
    const WORDS: &[&str] = &["login", "logon", "signin", "signon", "sso"];
    let about = |u: &Url, words: &[&str]| {
        let path = u.path().to_ascii_lowercase().replace(['-', '_'], "");
        words.iter().any(|w| path.contains(w))
    };
    let Ok(url) = Url::parse(&ex.url) else {
        return false;
    };
    if about(&url, WORDS) || about(&url, &["logout", "signout", "logoff"]) {
        return false;
    }
    ex.status == Some(401)
        || (ex.method == "GET" && redirect(ex).is_some_and(|to| about(&to, WORDS)))
}

/// Signs an account in again whose session no longer works. `false` if that
/// was done a short while ago: then the refusal has another reason.
async fn renew(s: &Sender<'_>, id: &Arc<Identity>, sent: Instant) -> bool {
    let _alone = id.signing_in.lock().await;
    {
        let state = id.sign_in.lock().expect("sign-in poisoned");
        if state.how.is_none() || state.failed >= TRIES {
            return false;
        }
        if let Some(at) = state.at {
            // Another worker was faster.
            if at > sent {
                return id.signed_in();
            }
            if at.elapsed() < RENEW_EVERY * (1 << state.useless.min(6)) {
                return false;
            }
        }
    }
    sign_in_locked(s, id, None).await.ok
}

/// Sends a request that carries the session of `id`. If that has ended, David
/// signs in again and repeats the request once; both are recorded.
pub async fn send(
    s: &Sender<'_>,
    id: Option<&Arc<Identity>>,
    mut call: HttpCall,
) -> Result<Exchange, String> {
    let sent = Instant::now();
    let mut ex = s.net.send(&call, s.intent).await?;
    let Some(id) = id.filter(|i| i.login.is_some() && ended(&ex)) else {
        return Ok(ex);
    };
    if !renew(s, id, sent).await {
        return Ok(ex);
    }
    crate::prove::settle_identity(s.identities, id, &mut ex);
    s.ledger.record(ex);
    id.apply(&mut call.headers);
    call.redact = s.identities.secrets();
    let again = s.net.send(&call, s.intent).await?;
    let mut state = id.sign_in.lock().expect("sign-in poisoned");
    state.useless = if ended(&again) { state.useless + 1 } else { 0 };
    Ok(again)
}
