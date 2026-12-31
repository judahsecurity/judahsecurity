//! Checks made of several requests that code carries out and judges: a delay,
//! a condition, a changed token, a race, two servers that disagree about where
//! a request ends.
//!
//! The model says where to look and what to try; the order of the requests,
//! the comparison and the answer are code (`david_core::probe`). Every request
//! is scoped, paced and recorded like any other, and the whole probe is
//! recorded as one exchange that a finding can cite. Confirming the finding,
//! or retesting it later, carries the probe out again from its recipe.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use david_core::probe::{self, Judged, Timed};
use david_core::{Exchange, PROBE, Probe, ProbeKind, ProbeVerdict, signals};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::identities::Identity;
use crate::net::HttpCall;
use crate::prove::{Sender, replayable, settle_identity};
use crate::race::{MAX_COPIES, RaceSpec};
use crate::run::is_safe_method;

const PAYLOAD: &str = "{{payload}}";
const NONCE: &str = "{{nonce}}";
/// Requests that put the target back before each part of a race check.
const MAX_SETUP: usize = 3;
/// Bursts of a race check: one that shows nothing may only have been unlucky.
const RACE_ROUNDS: usize = 3;
/// Rounds of a condition check. Each has numbers of its own.
const CONDITIONS: [u32; 3] = [7341, 5183, 9026];

/// A request with a place for what is tried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Template {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub identity: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recipe {
    Timing {
        request: Template,
        /// Holds `{{delay}}` (seconds) or `{{delay_ms}}`.
        payload: String,
        delay_ms: u64,
    },
    Condition {
        request: Template,
        normal: String,
        /// Holds `{{a}}` and `{{b}}`: equal numbers, or not.
        payload: String,
    },
    Token {
        request: Template,
        /// The one change to try; every one if not set.
        change: Option<Change>,
    },
    Race {
        request: Template,
        /// Sent in order before each part, so that every part starts alike.
        setup: Vec<Template>,
        copies: usize,
        allowed: usize,
        success_text: Option<String>,
        success_status: Option<u16>,
    },
    Desync {
        request: Template,
        /// The one way to try; every one if not set.
        way: Option<Way>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    WrongSignature,
    NoSignature,
    AlgNone,
    WeakSecret,
}

impl Change {
    const ALL: [Change; 4] = [
        Change::WrongSignature,
        Change::NoSignature,
        Change::AlgNone,
        Change::WeakSecret,
    ];

    fn describe(self) -> &'static str {
        match self {
            Change::WrongSignature => "a wrong signature",
            Change::NoSignature => "no signature",
            Change::AlgNone => "the algorithm set to none and no signature",
            Change::WeakSecret => "a new claim, signed with a guessed secret",
        }
    }
}

/// Which length the server in front goes by, and how the other one is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Way {
    pub front_uses_content_length: bool,
    pub header: usize,
}

/// Ways to write the header that some servers read and others do not.
const CHUNKED: [&str; 3] = [
    "Transfer-Encoding: chunked",
    "Transfer-Encoding : chunked",
    "Transfer-Encoding: xchunked",
];

impl Recipe {
    pub fn kind(&self) -> ProbeKind {
        match self {
            Recipe::Timing { .. } => ProbeKind::Timing,
            Recipe::Condition { .. } => ProbeKind::Condition,
            Recipe::Token { .. } => ProbeKind::Token,
            Recipe::Race { .. } => ProbeKind::Race,
            Recipe::Desync { .. } => ProbeKind::Desync,
        }
    }

    pub fn request(&self) -> &Template {
        match self {
            Recipe::Timing { request, .. }
            | Recipe::Condition { request, .. }
            | Recipe::Token { request, .. }
            | Recipe::Race { request, .. }
            | Recipe::Desync { request, .. } => request,
        }
    }

    fn templates(&self) -> impl Iterator<Item = &Template> {
        let setup = match self {
            Recipe::Race { setup, .. } => &setup[..],
            _ => &[],
        };
        setup.iter().chain([self.request()])
    }

    pub fn changes_data(&self) -> bool {
        self.templates().any(|t| !is_safe_method(&t.method))
    }

    /// Refuses what cannot give an answer, before anything is sent.
    pub fn check(&self, s: &Sender<'_>) -> Result<(), String> {
        for t in self.templates() {
            // The place for the payload is not part of a valid host.
            s.net.check_url(&t.url.replace(PAYLOAD, "1"))?;
            s.identities.resolve_name(t.identity.as_deref())?;
            if replayable(
                s.identities,
                &t.headers,
                t.body.as_deref().map(str::as_bytes),
            )
            .is_none()
            {
                return Err("the request holds an account's session; use as_identity".into());
            }
        }
        let place = |t: &Template| {
            let there = t.url.contains(PAYLOAD)
                || t.body.as_ref().is_some_and(|b| b.contains(PAYLOAD))
                || t.headers.iter().any(|(_, v)| v.contains(PAYLOAD));
            there.then_some(()).ok_or(format!(
                "put {PAYLOAD} in the url, a header value or the body, in place of the value \
                 under test"
            ))
        };
        match self {
            Recipe::Timing {
                request,
                payload,
                delay_ms,
            } => {
                place(request)?;
                if !payload.contains("{{delay}}") && !payload.contains("{{delay_ms}}") {
                    return Err(
                        "the payload needs {{delay}} (seconds) or {{delay_ms}} where the length \
                         of the delay goes, such as ' AND SLEEP({{delay}})-- "
                            .into(),
                    );
                }
                if !(1000..=5000).contains(delay_ms) {
                    return Err("delay_seconds must be between 1 and 5".into());
                }
            }
            Recipe::Condition {
                request, payload, ..
            } => {
                place(request)?;
                if !payload.contains("{{a}}") || !payload.contains("{{b}}") {
                    return Err(
                        "the payload needs {{a}} and {{b}}, which are equal numbers in half of \
                         the requests, such as ' AND {{a}}={{b}}-- "
                            .into(),
                    );
                }
            }
            Recipe::Race {
                setup,
                copies,
                allowed,
                success_text,
                success_status,
                ..
            } => {
                if setup.len() > MAX_SETUP {
                    return Err(format!("at most {MAX_SETUP} setup requests"));
                }
                if !(2..=MAX_COPIES).contains(copies) || copies <= allowed || *allowed == 0 {
                    return Err(format!(
                        "copies must be more than allowed and at most {MAX_COPIES}, and allowed \
                         at least 1"
                    ));
                }
                let text = success_text.as_deref().map(str::trim).unwrap_or_default();
                if text.is_empty() && success_status.is_none() {
                    return Err("give success_text or success_status, so copies that \
                                succeeded can be counted"
                        .into());
                }
            }
            Recipe::Token { .. } | Recipe::Desync { .. } => {}
        }
        Ok(())
    }
}

// ---------- sending ----------

fn percent(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Template {
    /// The request with `text` in the marked place, encoded as that place
    /// needs it: the value arrives as written.
    fn with(&self, mark: &str, text: &str) -> Self {
        let kind = self
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.to_ascii_lowercase());
        let in_body = match (&kind, self.body.as_deref().unwrap_or_default().trim()) {
            (Some(k), _) if k.contains("json") => json_text(text),
            (Some(k), _) if k.contains("urlencoded") => percent(text),
            (Some(_), _) => text.to_string(),
            (None, b) if b.starts_with(['{', '[']) => json_text(text),
            (None, _) => percent(text),
        };
        Self {
            url: self.url.replace(mark, &percent(text)),
            headers: self
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.replace(mark, text)))
                .collect(),
            body: self.body.as_ref().map(|b| b.replace(mark, &in_body)),
            ..self.clone()
        }
    }

    fn spec(&self, s: &Sender<'_>) -> Result<(RaceSpec, Option<Arc<Identity>>), String> {
        let (url, host) = s.net.check_url(&self.url)?;
        Ok((
            RaceSpec {
                method: self.method.clone(),
                url,
                host,
                headers: self.headers.clone(),
                body: self.body.clone().map(String::into_bytes),
            },
            s.identities.resolve_name(self.identity.as_deref())?,
        ))
    }
}

fn json_text(text: &str) -> String {
    let quoted = Value::from(text).to_string();
    quoted[1..quoted.len() - 1].to_string()
}

/// The answers of one probe, and what each request was for.
#[derive(Default)]
struct Log {
    lines: Vec<String>,
    ids: Vec<String>,
    last_status: Option<u16>,
}

impl Log {
    fn add(&mut self, what: &str, ex: &Exchange) {
        let status = ex.status.map_or("no answer".into(), |s| s.to_string());
        self.lines.push(format!(
            "{}: {what}: {status}, {} ms, {} bytes",
            ex.id,
            ex.elapsed_ms,
            ex.response_body.len()
        ));
        self.ids.push(ex.id.clone());
        self.last_status = ex.status.or(self.last_status);
    }
}

/// Ends a probe early, with the verdict.
type Stop = Judged;

/// An answer that is not the application's ends the probe.
fn usable(ex: Exchange) -> Result<Exchange, Stop> {
    if let Some(w) = signals::waf(&ex) {
        let verdict = match w.how {
            signals::Interception::RateLimited => ProbeVerdict::Inconclusive,
            _ => ProbeVerdict::Filtered,
        };
        return Err((
            verdict,
            format!("{} ({}), so nothing was learned", w.describe(), ex.id),
        ));
    }
    let why = match (ex.status, &ex.error) {
        (None, e) => format!(
            "request {} got no answer: {}",
            ex.id,
            e.as_deref().unwrap_or("unknown error")
        ),
        (Some(s @ (429 | 502..=504)), _) => format!("request {} was answered {s}", ex.id),
        _ => return Ok(ex),
    };
    Err((ProbeVerdict::Inconclusive, why))
}

fn stop(why: String) -> Stop {
    (ProbeVerdict::Inconclusive, why)
}

/// Sends and records one request of a template.
pub async fn send_one(s: &Sender<'_>, t: &Template) -> Result<Exchange, String> {
    let identity = s.identities.resolve_name(t.identity.as_deref())?;
    let body = t.body.clone().map(String::into_bytes);
    let mut headers = t.headers.clone();
    let replay = replayable(s.identities, &headers, body.as_deref());
    if let Some(id) = &identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: t.method.clone(),
        url: t.url.clone(),
        headers,
        body,
        redact: s.identities.secrets(),
    };
    let mut ex = s.net.send(&call, s.intent).await?;
    if let Some(id) = &identity {
        settle_identity(s.identities, id, &mut ex);
    }
    ex.replay = replay;
    ex.id = s.ledger.record(ex.clone());
    Ok(ex)
}

async fn send(s: &Sender<'_>, log: &mut Log, what: &str, t: &Template) -> Result<Exchange, Stop> {
    let ex = send_one(s, t).await.map_err(stop)?;
    log.add(what, &ex);
    usable(ex)
}

/// Carries out a probe and records it. Returns the recorded exchange.
pub async fn carry_out(s: &Sender<'_>, recipe: &Recipe) -> Result<Exchange, String> {
    recipe.check(s)?;
    let (url, host) = s
        .net
        .check_url(&recipe.request().url.replace(PAYLOAD, "1"))?;
    let started = std::time::Instant::now();
    let mut log = Log::default();
    let mut found = recipe.clone();
    let judged = match &mut found {
        Recipe::Timing {
            request,
            payload,
            delay_ms,
        } => timing(s, &mut log, request, payload, *delay_ms).await,
        Recipe::Condition {
            request,
            normal,
            payload,
        } => condition(s, &mut log, request, normal, payload).await,
        Recipe::Token { request, change } => token(s, &mut log, request, change).await,
        Recipe::Race { .. } => race(s, &mut log, recipe).await,
        Recipe::Desync { request, way } => desync(s, &mut log, request, way).await,
    };
    let (mut verdict, mut reason) = judged.unwrap_or_else(|stopped| stopped);
    // Payloads that a filter refused all look alike, which is no answer.
    if verdict != ProbeVerdict::Confirmed
        && matches!(recipe, Recipe::Timing { .. } | Recipe::Condition { .. })
        && let Some(why) = log.ids.iter().find_map(|id| {
            let ex = s.ledger.get(id)?;
            signals::refused_payload(s.ledger, &ex)?;
            signals::intercepted(s.ledger, &ex)
        })
    {
        (verdict, reason) = (
            ProbeVerdict::Filtered,
            format!("{why}, so nothing was learned"),
        );
    }
    let kind = serde_json::to_value(recipe.kind()).unwrap_or_default();
    let kind = kind.as_str().unwrap_or_default().to_string();
    let recipe = serde_json::to_value(&found).map_err(|e| e.to_string())?;
    let mut ex = Exchange {
        id: String::new(),
        intent: s.intent,
        method: PROBE.into(),
        url: url.into(),
        host,
        request_raw: format!("{PROBE} {kind}\n\n{recipe:#}"),
        status: log.last_status,
        response_head: format!("{kind} probe: {}", verdict.as_str()),
        response_body: format!("{reason}\n\n{}", log.lines.join("\n")),
        body_truncated: false,
        error: None,
        elapsed_ms: started.elapsed().as_millis() as u64,
        identity: found.request().identity.clone(),
        replay: None,
        visit: None,
        probe: Some(Probe {
            kind: found.kind(),
            recipe,
            changes_data: found.changes_data(),
            verdict,
            reason,
            requests: log.ids,
        }),
        callback: None,
        received: None,
        at: Utc::now(),
    };
    ex.id = s.ledger.record(ex.clone());
    Ok(ex)
}

/// Carries out a recorded probe again.
pub async fn again(s: &Sender<'_>, p: &Probe) -> Result<Exchange, String> {
    let recipe: Recipe = serde_json::from_value(p.recipe.clone())
        .map_err(|e| format!("the recorded probe cannot be read: {e}"))?;
    carry_out(s, &recipe).await
}

// ---------- the probes ----------

async fn timing(
    s: &Sender<'_>,
    log: &mut Log,
    request: &Template,
    payload: &str,
    delay: u64,
) -> Result<Judged, Stop> {
    let mut all = Vec::new();
    for ms in probe::timing_schedule(delay) {
        let text = payload
            .replace("{{delay_ms}}", &ms.to_string())
            .replace("{{delay}}", &(ms as f64 / 1000.0).to_string());
        let t = request.with(PAYLOAD, &text);
        let ex = send(s, log, &format!("delay {ms} ms"), &t).await?;
        all.push(Timed {
            asked_ms: ms,
            took_ms: ex.elapsed_ms,
        });
        // Two delays that did nothing are enough of an answer.
        if all.len() == 5 {
            let early = probe::judge_timing(&all);
            if early.0 == ProbeVerdict::NotDetected {
                return Ok(early);
            }
        }
    }
    Ok(probe::judge_timing(&all))
}

async fn condition(
    s: &Sender<'_>,
    log: &mut Log,
    request: &Template,
    normal: &str,
    payload: &str,
) -> Result<Judged, Stop> {
    let mut sent = vec![normal.to_string()];
    let (mut plain, mut yes, mut no) = (Vec::new(), Vec::new(), Vec::new());
    for a in CONDITIONS {
        let with = |b: u32| {
            payload
                .replace("{{a}}", &a.to_string())
                .replace("{{b}}", &b.to_string())
        };
        let t = request.with(PAYLOAD, normal);
        plain.push(send(s, log, "unchanged", &t).await?);
        for (b, name, into) in [(a, "true", &mut yes), (a + 1, "false", &mut no)] {
            let text = with(b);
            into.push(send(s, log, name, &request.with(PAYLOAD, &text)).await?);
            sent.push(text);
        }
        let drop = probe::sent_words(&sent);
        let early = probe::judge_condition(&plain, &yes, &no, &drop);
        if early.0 == ProbeVerdict::NotDetected {
            return Ok(early);
        }
    }
    let drop = probe::sent_words(&sent);
    Ok(probe::judge_condition(&plain, &yes, &no, &drop))
}

static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+").expect("valid pattern")
});

/// Secrets found in tutorials, examples and default settings.
const WEAK_SECRETS: &[&str] = &[
    "secret",
    "secretkey",
    "secret-key",
    "secret_key",
    "secret123",
    "mysecret",
    "my-secret",
    "mysecretkey",
    "my-secret-key",
    "supersecret",
    "super-secret",
    "supersecretkey",
    "super-secret-key",
    "topsecret",
    "jwt",
    "jwtsecret",
    "jwt-secret",
    "jwt_secret",
    "JWT_SECRET",
    "jwt_secret_key",
    "jwtkey",
    "token",
    "tokensecret",
    "key",
    "privatekey",
    "private",
    "password",
    "password123",
    "passw0rd",
    "123456",
    "12345678",
    "1234567890",
    "changeme",
    "change-me",
    "changeit",
    "default",
    "admin",
    "test",
    "testing",
    "dev",
    "development",
    "production",
    "example",
    "example_key",
    "your-256-bit-secret",
    "your-384-bit-secret",
    "your-512-bit-secret",
    "your_jwt_secret",
    "your-secret-key",
    "your_secret_key",
    "yoursecretkey",
    "shhhhh",
    "shhhh",
    "keyboard cat",
    "qwerty",
    "letmein",
    "hello",
    "abc123",
    "s3cr3t",
    "none",
    "null",
    "undefined",
    "",
];

fn algorithm(name: &str) -> Option<hmac::Algorithm> {
    match name {
        "HS256" => Some(hmac::HMAC_SHA256),
        "HS384" => Some(hmac::HMAC_SHA384),
        "HS512" => Some(hmac::HMAC_SHA512),
        _ => None,
    }
}

/// The token with one change made to it; the secret too, if one was guessed.
/// `None` if the change does not apply to it.
fn changed_token(token: &str, change: Change, host: &str) -> Option<(String, Option<String>)> {
    let mut parts = token.split('.');
    let (head, claims, signature) = (parts.next()?, parts.next()?, parts.next()?);
    let json = |part: &str| -> Option<Value> {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
    };
    let encode = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
    match change {
        Change::WrongSignature => {
            let wrong: Vec<u8> = URL_SAFE_NO_PAD
                .decode(signature)
                .ok()?
                .iter()
                .map(|b| b ^ 0x5a)
                .collect();
            let wrong = URL_SAFE_NO_PAD.encode(wrong);
            Some((format!("{head}.{claims}.{wrong}"), None))
        }
        Change::NoSignature => Some((format!("{head}.{claims}."), None)),
        Change::AlgNone => {
            let mut h = json(head)?;
            h["alg"] = "none".into();
            Some((format!("{}.{claims}.", encode(&h)), None))
        }
        Change::WeakSecret => {
            let alg = algorithm(json(head)?["alg"].as_str()?)?;
            let good = URL_SAFE_NO_PAD.decode(signature).ok()?;
            let signed = format!("{head}.{claims}");
            let site = host.split('.').map(str::to_string);
            let secret = WEAK_SECRETS
                .iter()
                .map(|s| s.to_string())
                .chain(site)
                .find(|s| {
                    let key = hmac::Key::new(alg, s.as_bytes());
                    hmac::verify(&key, signed.as_bytes(), &good).is_ok()
                })?;
            let mut c = json(claims)?;
            c.as_object_mut()?
                .insert("jti".into(), "authorized-security-test".into());
            let signed = format!("{head}.{}", encode(&c));
            let key = hmac::Key::new(alg, secret.as_bytes());
            let tag = hmac::sign(&key, signed.as_bytes());
            let new = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()));
            Some((new, Some(secret)))
        }
    }
}

async fn token(
    s: &Sender<'_>,
    log: &mut Log,
    request: &Template,
    change: &mut Option<Change>,
) -> Result<Judged, Stop> {
    let identity = s
        .identities
        .resolve_name(request.identity.as_deref())
        .map_err(stop)?;
    let mut own = request.headers.clone();
    if let Some(id) = &identity {
        id.apply(&mut own);
    }
    let jwt = own
        .iter()
        .find_map(|(_, v)| JWT.find(v))
        .map(|m| m.as_str().to_string())
        .ok_or_else(|| {
            stop("the request carries no JWT: name an account whose session is one".into())
        })?;
    let (_, host) = s.net.check_url(&request.url).map_err(stop)?;

    // Sent on its own: the account's session must not take over cookies from
    // an answer to a token that is not its own.
    let mut secrets = s.identities.secrets();
    let mut with = async |log: &mut Log, what: &str, token: Option<&str>| {
        let headers = own
            .iter()
            .filter(|(_, v)| token.is_some() || !v.contains(&jwt))
            .map(|(k, v)| (k.clone(), v.replace(&jwt, token.unwrap_or_default())))
            .collect();
        if let Some(t) = token.filter(|t| *t != jwt) {
            secrets.insert(0, (t.into(), format!("[token with {what}]")));
        }
        let call = HttpCall {
            method: request.method.clone(),
            url: request.url.clone(),
            headers,
            body: request.body.clone().map(String::into_bytes),
            redact: secrets.clone(),
        };
        let mut ex = s.net.send(&call, s.intent).await.map_err(stop)?;
        ex.id = s.ledger.record(ex.clone());
        log.add(what, &ex);
        usable(ex)
    };
    let mut normal = vec![with(log, "the account's token", Some(&jwt)).await?];
    let refused = vec![
        with(log, "no token", None).await?,
        with(log, "nonsense instead", Some("invalid.invalid.invalid")).await?,
    ];
    normal.push(with(log, "the account's token", Some(&jwt)).await?);

    let mut tried = Vec::new();
    for c in Change::ALL {
        if change.is_some_and(|only| only != c) {
            continue;
        }
        let Some((new, secret)) = changed_token(&jwt, c, &host) else {
            continue;
        };
        let mut got = vec![with(log, c.describe(), Some(&new)).await?];
        let mut judged = probe::judge_token(&normal, &refused, &got);
        if judged.0 == ProbeVerdict::Confirmed {
            got.push(with(log, c.describe(), Some(&new)).await?);
            judged = probe::judge_token(&normal, &refused, &got);
        }
        match judged {
            (ProbeVerdict::NotDetected, _) => tried.push(c.describe()),
            (verdict, why) => {
                if verdict == ProbeVerdict::Confirmed {
                    *change = Some(c);
                }
                let secret = secret.map_or(String::new(), |s| format!(" (the secret is {s:?})"));
                return Ok((
                    verdict,
                    format!("token with {}{secret}: {why}", c.describe()),
                ));
            }
        }
    }
    if tried.is_empty() {
        // What was found once no longer applies, such as a secret changed since.
        return Ok((
            ProbeVerdict::NotDetected,
            "no known secret signs the token any more".into(),
        ));
    }
    Ok((
        ProbeVerdict::NotDetected,
        format!("refused: a token with {}", tried.join("; with ")),
    ))
}

async fn race(s: &Sender<'_>, log: &mut Log, recipe: &Recipe) -> Result<Judged, Stop> {
    let Recipe::Race {
        request,
        setup,
        copies,
        allowed,
        success_text,
        success_status,
    } = recipe
    else {
        return Err(stop("not a race".into()));
    };
    let ok = |ex: &Exchange| {
        success_text
            .as_deref()
            .is_none_or(|t| ex.response_body.contains(t))
            && success_status.is_none_or(|c| ex.status == Some(c))
            && ex.status.is_some()
    };
    // Every part gets a name of its own, for targets that make new objects.
    async fn ready(
        s: &Sender<'_>,
        log: &mut Log,
        setup: &[Template],
        request: &Template,
    ) -> Result<Template, Stop> {
        let nonce = format!("d{:08x}", rand::random::<u32>());
        for t in setup {
            let ex = send(s, log, "setup", &t.with(NONCE, &nonce)).await?;
            if ex.status.is_some_and(|c| c >= 400) {
                return Err(stop(format!(
                    "setup request {} was answered {}",
                    ex.id,
                    ex.status.unwrap_or_default()
                )));
            }
        }
        Ok(request.with(NONCE, &nonce))
    }

    // One after another first: without a limit that works then, there is no
    // race to find, and no burst is needed.
    let t = ready(s, log, setup, request).await?;
    let mut in_turn = 0;
    for _ in 0..(*allowed + 2).min(*copies) {
        in_turn += usize::from(ok(&send(s, log, "in turn", &t).await?));
    }
    let mut together = Vec::new();
    if in_turn > 0 && in_turn <= *allowed {
        for _ in 0..RACE_ROUNDS {
            let t = ready(s, log, setup, request).await?;
            let one = t.spec(s).map_err(stop)?;
            let out = crate::race::burst(s, vec![one; *copies])
                .await
                .map_err(stop)?;
            let what = format!("together, {}", out.how);
            for ex in &out.exchanges {
                log.add(&what, ex);
            }
            together.push(out.exchanges.iter().filter(|e| ok(e)).count());
            if together.last() > Some(allowed) {
                break;
            }
            // A block page or an overloaded server says nothing about the race.
            if !out.exchanges.iter().any(&ok) {
                for ex in out.exchanges {
                    usable(ex)?;
                }
            }
        }
    }
    Ok(probe::judge_race(*allowed, &together, Some(in_turn)))
}

/// How long an answer is waited for, and the wait that counts as a hang.
#[cfg(not(test))]
const HANG: (Duration, u64) = (Duration::from_secs(8), 7_000);
#[cfg(test)]
const HANG: (Duration, u64) = (Duration::from_millis(800), 700);

/// A request with both kinds of length. With `clear`, both end it in the same
/// place; otherwise only one digit of Content-Length differs, and the server
/// behind waits for something that the one in front does not pass on.
///
/// The connection is used for nothing else and closed, so what a server keeps
/// of it is not put before a request of someone else.
fn desync_request(
    url: &url::Url,
    t: &Template,
    headers: &[(String, String)],
    way: Way,
    clear: bool,
) -> String {
    // In the first, the server behind reads chunks and is given one that does
    // not end; read in full, the next one is refused at once. In the second it
    // waits for a sixth byte that comes after the last chunk.
    let (body, length) = match (way.front_uses_content_length, clear) {
        (true, true) => ("1\r\nA\r\nX\r\n\r\n", 11),
        (true, false) => ("1\r\nA\r\nX\r\n\r\n", 4),
        (false, true) => ("0\r\n\r\n", 5),
        (false, false) => ("0\r\n\r\nX", 6),
    };
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        t.method.trim().to_ascii_uppercase(),
        crate::race::path_and_query(url),
        crate::race::host_header(url)
    );
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!(
        "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {length}\r\n{}\r\n\
         Connection: close\r\n\r\n{body}",
        CHUNKED[way.header]
    ));
    out
}

async fn desync(
    s: &Sender<'_>,
    log: &mut Log,
    request: &Template,
    way: &mut Option<Way>,
) -> Result<Judged, Stop> {
    let (url, host) = s.net.check_url(&request.url).map_err(stop)?;
    let addr = crate::race::address(&url, &host, s.net.allow_internal())
        .await
        .map_err(stop)?;
    let identity = s
        .identities
        .resolve_name(request.identity.as_deref())
        .map_err(stop)?;
    let mut headers = request.headers.clone();
    headers.retain(|(k, _)| {
        !["host", "content-length", "content-type", "connection"]
            .iter()
            .any(|h| k.trim().eq_ignore_ascii_case(h))
            && !k.to_ascii_lowercase().contains("transfer-encoding")
    });
    if let Some(id) = &identity {
        id.apply(&mut headers);
    }
    if headers
        .iter()
        .any(|(k, v)| k.contains(['\r', '\n']) || v.contains(['\r', '\n']))
    {
        return Err(stop("a header contains a line break".into()));
    }
    let secrets = s.identities.secrets();
    let gov = s.net.governor();
    let ask = async |log: &mut Log, way: Way, clear: bool| -> Result<u64, Stop> {
        let _ticket = gov.acquire(&host).await.map_err(stop)?;
        let wire = desync_request(&url, request, &headers, way, clear);
        let mut c = crate::race::connect(&url, &host, addr)
            .await
            .map_err(stop)?;
        let started = std::time::Instant::now();
        let at = Utc::now();
        crate::race::write_all(&mut c, wire.as_bytes())
            .await
            .map_err(|e| stop(format!("sending failed: {e}")))?;
        let got = crate::race::read_h1(&mut c, HANG.0).await;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let scrub = |t: &str| crate::identities::scrub(t, &secrets);
        let mut ex = Exchange {
            id: String::new(),
            intent: s.intent,
            method: request.method.trim().to_ascii_uppercase(),
            url: url.to_string(),
            host: host.clone(),
            request_raw: scrub(&wire.replace("\r\n", "\n")),
            status: None,
            response_head: String::new(),
            response_body: String::new(),
            body_truncated: false,
            error: None,
            elapsed_ms,
            identity: identity.as_ref().map(|i| i.name.clone()),
            replay: None,
            visit: None,
            probe: None,
            callback: None,
            received: None,
            at,
        };
        match got {
            Ok((status, head, body)) => {
                ex.status = Some(status);
                ex.response_head = scrub(&head);
                ex.response_body = scrub(&String::from_utf8_lossy(&body));
            }
            Err(e) => ex.error = Some(e),
        }
        gov.record(&host, ex.status, None);
        ex.id = s.ledger.record(ex.clone());
        let what = match (way.front_uses_content_length, clear) {
            (_, true) => "one length",
            (true, false) => "chunks cut short by Content-Length",
            (false, false) => "Content-Length longer than the chunks",
        };
        log.add(&format!("{what}, {:?}", CHUNKED[way.header]), &ex);
        // No answer is what is looked for here; a block page is not.
        if signals::waf(&ex).is_some() || ex.status == Some(429) {
            usable(ex)?;
        }
        Ok(elapsed_ms)
    };

    let mut last = None;
    for (header, written) in CHUNKED.iter().enumerate() {
        for front_uses_content_length in [true, false] {
            let this = Way {
                front_uses_content_length,
                header,
            };
            if way.is_some_and(|only| only != this) {
                continue;
            }
            let (mut clear, mut unclear) = (Vec::new(), Vec::new());
            for round in 0..3 {
                clear.push(ask(log, this, true).await?);
                unclear.push(ask(log, this, false).await?);
                if round == 0 && way.is_none() && unclear[0] < HANG.1 {
                    break;
                }
            }
            let judged = probe::judge_desync(&clear, &unclear, HANG.1);
            if judged.0 != ProbeVerdict::NotDetected {
                if judged.0 == ProbeVerdict::Confirmed {
                    *way = Some(this);
                }
                let front = if front_uses_content_length {
                    "The server in front goes by Content-Length and the one behind by \
                     Transfer-Encoding"
                } else {
                    "The server in front goes by Transfer-Encoding and the one behind by \
                     Content-Length"
                };
                // The other way round would leave a byte on a shared
                // connection of a server that is open to this one.
                return Ok((judged.0, format!("{front}, with {written:?}: {}", judged.1)));
            }
            last = Some(judged);
        }
    }
    let (verdict, why) = last.ok_or_else(|| stop("nothing was sent".into()))?;
    Ok((
        verdict,
        format!("no server waited for the rest of a request; the last try: {why}"),
    ))
}

/// What the worker reads after a probe.
pub fn show(ex: &Exchange) -> String {
    let Some(p) = &ex.probe else {
        return String::new();
    };
    let next = match p.verdict {
        ProbeVerdict::Confirmed => format!(
            "To record it, call record_finding with request_ids [\"{}\"], no quotes and no \
             control: the probe has its own, and is carried out again.",
            ex.id
        ),
        ProbeVerdict::NotDetected => "This rules out only what was sent: this payload, place and \
                                      account. A payload that fits neither the quoting nor the \
                                      database looks the same."
            .into(),
        ProbeVerdict::Filtered => "A block is no answer from the application: it is neither a \
                                   finding nor a dead end."
            .into(),
        ProbeVerdict::Inconclusive => "This is neither a finding nor a dead end.".into(),
    };
    format!(
        "probe {}: {}. {}\n{}\n{next}",
        ex.id,
        p.verdict.as_str().to_uppercase(),
        p.reason,
        ex.response_body
            .split_once("\n\n")
            .map(|(_, l)| l)
            .unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(body: Option<&str>, kind: Option<&str>) -> Template {
        Template {
            method: "POST".into(),
            url: "http://a.example.com/x?q={{payload}}".into(),
            headers: kind
                .map(|k| ("Content-Type".to_string(), k.to_string()))
                .into_iter()
                .collect(),
            body: body.map(str::to_string),
            identity: None,
        }
    }

    #[test]
    fn a_payload_arrives_as_written_wherever_it_is() {
        let p = "a' OR \"1\"=\"1&x";
        let json = t(Some("{\"q\":\"{{payload}}\"}"), None).with(PAYLOAD, p);
        let v: Value = serde_json::from_str(json.body.as_ref().unwrap()).unwrap();
        assert_eq!(v["q"], p);
        let url = url::Url::parse(&json.url).unwrap();
        assert_eq!(url.query_pairs().next().unwrap().1, p);
        let form = t(Some("q={{payload}}"), None).with(PAYLOAD, p);
        assert!(!form.body.as_ref().unwrap().contains('&'));
        let xml = t(Some("<q>{{payload}}</q>"), Some("text/xml")).with(PAYLOAD, p);
        assert_eq!(xml.body.unwrap(), format!("<q>{p}</q>"));
    }

    #[test]
    fn tokens_are_changed_as_said() {
        let head = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let signed = format!("{head}.{}", URL_SAFE_NO_PAD.encode(r#"{"sub":"7"}"#));
        let make = |secret: &str| {
            let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
            let tag = hmac::sign(&key, signed.as_bytes());
            format!("{signed}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
        };
        let jwt = make("changeme");
        let change = |c| changed_token(&jwt, c, "shop.example.com");
        let (wrong, _) = change(Change::WrongSignature).unwrap();
        assert!(wrong.starts_with(&signed) && wrong != jwt);
        assert!(change(Change::NoSignature).unwrap().0.ends_with('.'));
        let (none, _) = change(Change::AlgNone).unwrap();
        let h = URL_SAFE_NO_PAD.decode(none.split('.').next().unwrap());
        assert!(String::from_utf8(h.unwrap()).unwrap().contains("\"none\""));
        let (new, secret) = change(Change::WeakSecret).unwrap();
        assert_eq!(secret.as_deref(), Some("changeme"));
        assert_ne!(new, jwt);
        let site = changed_token(&make("shop"), Change::WeakSecret, "shop.example.com");
        assert_eq!(site.unwrap().1.as_deref(), Some("shop"));
        let strong = make("5f0c2b1e9d7a");
        assert!(changed_token(&strong, Change::WeakSecret, "a").is_none());
    }

    #[test]
    fn only_one_digit_differs_between_the_two_lengths() {
        let url = url::Url::parse("http://a.example.com/x").unwrap();
        let t = t(None, None);
        for front_uses_content_length in [true, false] {
            let way = Way {
                front_uses_content_length,
                header: 0,
            };
            let clear = desync_request(&url, &t, &[], way, true);
            let body = clear.split_once("\r\n\r\n").unwrap().1;
            assert!(clear.contains(&format!("Content-Length: {}\r\n", body.len())));
            let other = desync_request(&url, &t, &[], way, false);
            assert!(other.split_once("\r\n\r\n").unwrap().1.starts_with(body));
        }
    }
}
