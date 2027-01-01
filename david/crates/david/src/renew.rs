//! Sends requests as a test account, and logs the account in again when its
//! session has ended.
//!
//! A session that runs out in the middle of a run looks like good access
//! control: everything is refused, and a worker writes off what it was
//! testing. So when a request of an account the run logged into is refused,
//! code asks again for a page that the session could read before. Only if that
//! is refused too is the session over; the recorded login is then sent once
//! more and the refused request repeated.
//!
//! A login that fails is not tried a second time, since that could lock the
//! account. Accounts the operator gave with a password are logged in again the
//! way they were at the start (`logins`); for one given as a session only, the
//! worker is just told.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use david_core::callback::Address;
use david_core::{Exchange, NodeId};
use regex::Regex;
use url::Url;

use crate::identities::Identity;
use crate::net::HttpCall;
use crate::prove::{replayable, settle_identity};
use crate::run::{Run, is_safe_method};

static LOGIN_PAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(log[-_]?in|sign[-_]?in|/auth\b|session[-_]?expired)").expect("valid")
});
/// A request that makes an account is no login: sent again it fails, or makes
/// another one.
static MAKES_ACCOUNT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(regist|sign[-_]?up|/users/?$|/accounts?/?$|create)").expect("valid")
});

/// A session found alive is not checked again for this long.
const ALIVE_FOR: Duration = Duration::from_secs(60);
/// Renewals of one account in a run. One that ends again at once is not worth
/// more logins.
const RENEWALS_MAX: u32 = 20;

/// What is known about the sessions of the accounts, by name. Held while one
/// is renewed, so that workers do not log in side by side.
#[derive(Default, Debug)]
pub struct Renewals {
    alive: HashMap<String, Instant>,
    count: HashMap<String, u32>,
    /// Accounts whose login did not work again, and why.
    failed: HashMap<String, String>,
}

/// A request before the account's session is put on it.
pub struct Plain {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub callback: Option<Address>,
}

async fn once(
    run: &Arc<Run>,
    intent: NodeId,
    plain: &Plain,
    identity: Option<&Arc<Identity>>,
) -> Result<Exchange, String> {
    let mut headers = plain.headers.clone();
    let replay = replayable(&run.identities, &headers, plain.body.as_deref());
    if let Some(id) = identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: plain.method.to_ascii_uppercase(),
        url: plain.url.clone(),
        headers,
        body: plain.body.clone(),
        redact: run.identities.secrets(),
    };
    let mut ex = run.net.send(&call, Some(intent)).await?;
    ex.replay = replay;
    ex.callback = plain.callback.clone();
    if let Some(id) = identity {
        settle_identity(&run.identities, id, &mut ex);
    }
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    ex.id = run.ledger.record(ex.clone());
    run.sameness.see(&ex);
    Ok(ex)
}

/// Sends and records one request as `identity`. If the session turns out to
/// have ended, renews it and sends the request again; the note says so, and
/// the exchange is then the second one.
pub async fn send_as(
    run: &Arc<Run>,
    intent: NodeId,
    plain: &Plain,
    identity: Option<&Arc<Identity>>,
) -> Result<(Exchange, Option<String>), String> {
    let ex = once(run, intent, plain, identity).await?;
    let Some(id) = identity.filter(|_| looks_ended(&ex)) else {
        return Ok((ex, None));
    };
    let name = &id.name;
    match renew(run, intent, id, &ex).await {
        Renewed::Alive => Ok((ex, None)),
        Renewed::Not(why) => {
            let note = format!(
                "[David: the session of {name} has ended, so this answer says nothing about \
                 access control. {why}]"
            );
            Ok((ex, Some(note)))
        }
        // A refused write changed nothing, but a redirect may come after it.
        Renewed::Done(login) if ex.status != Some(401) && !is_safe_method(&plain.method) => {
            let note = format!(
                "[David: the session of {name} had ended and was renewed by {login}. Send this \
                 request again if it did not take effect.]"
            );
            Ok((ex, Some(note)))
        }
        Renewed::Done(login) => {
            let now = run.identities.get(name).ok_or("the account is gone")?;
            let again = once(run, intent, plain, Some(&now)).await?;
            let note = format!(
                "[David: the session of {name} had ended ({} was refused). It was renewed by \
                 {login}, and the request was sent again.]",
                ex.id
            );
            Ok((again, Some(note)))
        }
    }
}

/// Whether the answer is what a request without a session gets.
fn looks_ended(ex: &Exchange) -> bool {
    match ex.status {
        Some(401 | 419 | 440) => true,
        Some(301 | 302 | 303 | 307 | 308) => {
            // A login page that sends its visitor on to itself is no sign.
            let own = Url::parse(&ex.url).is_ok_and(|u| LOGIN_PAGE.is_match(u.path()));
            !own && ex.response_head.lines().any(|l| {
                l.split_once(':').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("location") && LOGIN_PAGE.is_match(v)
                })
            })
        }
        _ => false,
    }
}

enum Renewed {
    /// The session works: the refusal was about this request.
    Alive,
    /// It has ended, and why it was not renewed.
    Not(String),
    /// The request that logged the account in again.
    Done(String),
}

async fn renew(
    run: &Arc<Run>,
    intent: NodeId,
    identity: &Arc<Identity>,
    refused: &Exchange,
) -> Renewed {
    let name = &identity.name;
    let mut state = run.identities.renewals.lock().await;
    let Some(now) = run.identities.get(name) else {
        return Renewed::Alive;
    };
    if !Arc::ptr_eq(&now, identity) {
        // Another worker renewed it while this one waited.
        return Renewed::Done(now.login.clone().unwrap_or_default());
    }
    let recent = |at: &Instant| at.elapsed() < ALIVE_FOR;
    if state.alive.get(name).is_some_and(recent) {
        return Renewed::Alive;
    }
    if let Some(why) = state.failed.get(name) {
        return Renewed::Not(why.clone());
    }
    match ended(run, intent, identity, refused).await {
        Some(true) => {}
        // Nothing it read before: the refusal is taken as it is.
        None => return Renewed::Alive,
        Some(false) => {
            state.alive.insert(name.clone(), Instant::now());
            return Renewed::Alive;
        }
    }
    let count = state.count.entry(name.clone()).or_default();
    *count += 1;
    let result = if *count > RENEWALS_MAX {
        Err(format!("It was renewed {RENEWALS_MAX} times already."))
    } else {
        login(run, intent, identity).await
    };
    match result {
        Ok(rid) => {
            tracing::info!("the session of {name} had ended; logged in again with {rid}");
            Renewed::Done(rid)
        }
        Err(why) => {
            let why = format!(
                "It was not renewed: {why} Log in yourself and call save_identity, if you can."
            );
            state.failed.insert(name.clone(), why.clone());
            Renewed::Not(why)
        }
    }
}

/// Asks for a page again that this account could read. `None` if there is none.
async fn ended(
    run: &Arc<Run>,
    intent: NodeId,
    identity: &Arc<Identity>,
    refused: &Exchange,
) -> Option<bool> {
    if identity.token_expired() {
        return Some(true);
    }
    if let Some(page) = identity.sign_in.as_ref().and_then(|l| l.check.as_ref()) {
        let page = Plain {
            method: "GET".into(),
            url: page.clone(),
            headers: Vec::new(),
            body: None,
            callback: None,
        };
        let ex = once(run, intent, &page, Some(identity)).await.ok()?;
        return Some(looks_ended(&ex));
    }
    // The newest page on this host it got, best one that is refused without
    // a session: a public page always answers.
    let mut pages: Vec<(String, bool)> = Vec::new();
    let mut closed: Vec<String> = Vec::new();
    for (url, mine) in run
        .ledger
        .map(|e| {
            let read = e.method == "GET" && e.visit.is_none() && e.received.is_none();
            if !read || e.host != refused.host || e.url == refused.url {
                return None;
            }
            match e.party() {
                Some("anonymous") if looks_ended(e) || e.status == Some(403) => {
                    Some((e.url.clone(), false))
                }
                Some(who) if who == identity.name && e.status == Some(200) => {
                    Some((e.url.clone(), true))
                }
                _ => None,
            }
        })
        .into_iter()
        .flatten()
    {
        if mine {
            pages.retain(|(u, _)| *u != url);
            pages.push((url, false));
        } else {
            closed.push(url);
        }
    }
    for p in &mut pages {
        p.1 = closed.contains(&p.0);
    }
    // Stable: the newest of the best comes last.
    pages.sort_by_key(|(_, private)| *private);
    for (url, private) in pages.iter().rev().take(2) {
        let page = Plain {
            method: "GET".into(),
            url: url.clone(),
            headers: Vec::new(),
            body: None,
            callback: None,
        };
        let ex = once(run, intent, &page, Some(identity)).await.ok()?;
        if looks_ended(&ex) {
            return Some(true);
        }
        if *private {
            return Some(false);
        }
    }
    (!pages.is_empty()).then_some(false)
}

/// Sends the recorded login again and keeps the session it gives.
async fn login(run: &Arc<Run>, intent: NodeId, identity: &Arc<Identity>) -> Result<String, String> {
    if identity.sign_in.is_some() {
        let done = crate::logins::log_in(&run.sender(intent), &identity.name).await;
        if let Err(why) = &done {
            run.identities.not_signed_in(&identity.name, why);
        }
        run.get_cache.lock().expect("cache poisoned").clear();
        return done.map_err(|e| format!("{e}."));
    }
    let Some(from) = &identity.login else {
        return Err("no login of this account is recorded.".into());
    };
    let old = run
        .ledger
        .get(from)
        .ok_or("its login is no longer recorded.")?;
    let path = Url::parse(&old.url).map_err(|_| "its login has no URL.")?;
    if MAKES_ACCOUNT.is_match(path.path()) {
        return Err(format!("{from} made the account and is no login."));
    }
    let recipe = old
        .replay
        .clone()
        .ok_or("its login cannot be sent again.")?;
    if !is_safe_method(&old.method) {
        // Without the host's lock: a login clashes with nothing, and whoever
        // has the lock may be waiting for this very session.
        run.approver
            .approve(format!(
                "worker n{intent}: log {} in again with {} {}",
                identity.name, old.method, old.url
            ))
            .await?;
    }
    let call = HttpCall {
        method: old.method.clone(),
        url: old.url.clone(),
        headers: recipe.headers.clone(),
        body: recipe.bytes()?,
        // The response holds the new session, which is not a known one yet.
        redact: run.identities.secrets(),
    };
    let mut ex = run.net.send(&call, Some(intent)).await?;
    ex.replay = Some(recipe);
    ex.id = run.ledger.record(ex.clone());
    run.identities
        .renew(identity, &ex, |v| run.ledger.issued(v))
        .map_err(|e| format!("the login was sent again as {}, but {e}.", ex.id))?;
    // Refusals of the old session are no answer for the new one.
    run.get_cache.lock().expect("cache poisoned").clear();
    Ok(ex.id)
}
