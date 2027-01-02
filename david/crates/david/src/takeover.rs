//! A person signs an account in by hand, in the sandbox's browser.
//!
//! Some sign-ins need a person: a second factor, a CAPTCHA, a password nobody
//! wants to give David. The page shows the browser as pictures and sends back
//! what the person does. The browser is the one `open_in_browser` uses, behind
//! the same relay, so it reaches nothing outside the scope.
//!
//! David keeps the session the site issued, not what was typed: the bodies of
//! the person's requests are recorded without their values, no picture is
//! stored, and the model gets neither. Whether the account is signed in is
//! decided by code, as for a password.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use david_browser::{Ask, Input};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::identities::Identity;
use crate::run::Run;
use crate::tools::AskToSignInInput;

/// How long a person has the browser. The program itself gives it back after
/// three minutes without input.
pub const SECONDS: f64 = 600.0;
/// How long a worker waits for somebody to come.
const COME: Duration = Duration::from_secs(5 * 60);
const WHY_MAX: usize = 300;

struct Offer {
    url: String,
    why: String,
}

struct Active {
    /// The relay's name for this browser. Never leaves David.
    live: String,
    identity: String,
    /// Whether the session is to be kept, once the person has ended it.
    keep: Option<bool>,
}

#[derive(Default)]
struct State {
    offers: BTreeMap<String, Offer>,
    active: Option<Active>,
    /// Accounts a worker already waited for in vain.
    in_vain: BTreeSet<String>,
    /// How the last one ended.
    last: Option<(bool, String)>,
}

#[derive(Default)]
pub struct Takeovers {
    state: Mutex<State>,
    changed: Notify,
}

/// What the page may ask for.
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status,
    Open {
        identity: String,
        #[serde(default)]
        url: Option<String>,
        /// Who asked, as the backend records it.
        by: String,
    },
    Act {
        #[serde(default)]
        inputs: Vec<Input>,
    },
    Close {
        /// The person is signed in, and the account is to use the session.
        keep: bool,
    },
    /// Nobody will sign this account in.
    Decline {
        identity: String,
    },
}

fn clip(text: &str) -> &str {
    &text[..text.floor_char_boundary(WHY_MAX)]
}

impl Takeovers {
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().expect("takeovers poisoned"))
    }
}

/// Whether a page may be there to show a browser.
pub fn possible(run: &Run) -> bool {
    run.sandbox.is_some() && run.control.events.is_live()
}

fn event(run: &Run, state: &str, identity: &str, more: Value) {
    let mut v = json!({ "type": "david_takeover", "state": state, "identity": identity });
    if let (Some(v), Some(more)) = (v.as_object_mut(), more.as_object()) {
        v.extend(more.clone());
    }
    run.control.events.emit(v);
}

/// Tells the page that a person could sign this account in.
pub fn offer(run: &Run, id: &Identity, url: &str, why: &str) {
    if !possible(run) || !id.is_configured() || run.net.check_url(url).is_err() {
        return;
    }
    let (url, why) = (url.to_string(), clip(why).to_string());
    event(
        run,
        "offered",
        &id.name,
        json!({ "url": url, "reason": why }),
    );
    run.takeovers
        .with(|s| s.offers.insert(id.name.clone(), Offer { url, why }));
}

/// Offers every account that David could not sign in by itself.
pub fn offer_missing(run: &Run) {
    for id in run.identities.unsigned() {
        let Some(url) = id.login.as_ref().and_then(|l| l.url.clone()) else {
            continue;
        };
        let state = id.sign_in.lock().expect("sign-in poisoned").clone();
        let why = state
            .last_error
            .unwrap_or_else(|| "no password was given".into());
        offer(run, &id, &url, &why);
    }
}

/// Answers the page.
pub async fn handle(run: &Arc<Run>, req: Request) -> Result<Value, String> {
    match req {
        Request::Status => Ok(status(run)),
        Request::Open { identity, url, by } => open(run, &identity, url, &by).await,
        Request::Act { inputs } => act(run, inputs).await,
        Request::Close { keep } => close(run, keep).await,
        Request::Decline { identity } => {
            run.takeovers.with(|s| {
                s.offers.remove(&identity);
                s.in_vain.insert(identity.clone());
            });
            run.takeovers.changed.notify_waiters();
            event(run, "withdrawn", &identity, json!({}));
            Ok(status(run))
        }
    }
}

fn status(run: &Run) -> Value {
    run.takeovers.with(|s| {
        let offers: Vec<Value> = s
            .offers
            .iter()
            .map(|(name, o)| json!({ "identity": name, "url": o.url, "reason": o.why }))
            .collect();
        json!({
            "state": if s.active.is_some() { "open" } else { "closed" },
            "identity": s.active.as_ref().map(|a| &a.identity),
            "offers": offers,
            "accounts": run.identities.configured(),
            "possible": possible(run),
            "ok": s.last.as_ref().map(|l| l.0),
            "message": s.last.as_ref().map(|l| &l.1),
        })
    })
}

async fn open(run: &Arc<Run>, name: &str, url: Option<String>, by: &str) -> Result<Value, String> {
    let sandbox = run
        .sandbox
        .as_ref()
        .ok_or("this run has no sandbox, and so no browser")?;
    let id = run
        .identities
        .known(Some(name))?
        .filter(|i| i.is_configured())
        .ok_or("choose one of the test accounts given for this run")?;
    let url = url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .or_else(|| {
            run.takeovers
                .with(|s| s.offers.get(&id.name).map(|o| o.url.clone()))
        })
        .or_else(|| id.login.as_ref()?.url.clone())
        .ok_or("give the address of the sign-in page")?;
    run.net.check_url(&url)?;
    if by.trim().is_empty() {
        return Err("it must be recorded who opens the browser".into());
    }
    if run.control.stopping() {
        return Err("the run is stopping".into());
    }
    sandbox.can_be_driven().await?;
    let live = format!("{:032x}", rand::random::<u128>());
    run.takeovers.with(|s| {
        if s.active.is_some() {
            return Err("a browser is already open in this run");
        }
        s.last = None;
        s.active = Some(Active {
            live: live.clone(),
            identity: id.name.clone(),
            keep: None,
        });
        Ok(())
    })?;
    let what = format!(
        "{} opened a browser to sign {} in at {url}",
        by.trim(),
        id.name
    );
    tracing::info!(run = %run.id, "{what}");
    run.control.events.thinking("testing", &what);
    event(run, "open", &id.name, json!({ "url": url }));
    let run2 = run.clone();
    tokio::spawn(async move {
        let (ok, message) = match drive(&run2, &id, &url, &live).await {
            Ok(note) => (true, note),
            Err(why) => (false, format!("{} is not signed in: {why}", id.name)),
        };
        finished(&run2, &id.name, ok, message);
    });
    Ok(status(run))
}

fn finished(run: &Run, name: &str, ok: bool, message: String) {
    run.takeovers.with(|s| {
        s.active = None;
        s.last = Some((ok, message.clone()));
        if ok {
            s.offers.remove(name);
            s.in_vain.remove(name);
        }
    });
    run.takeovers.changed.notify_waiters();
    tracing::info!(run = %run.id, "takeover ended: {message}");
    event(run, "closed", name, json!({ "ok": ok, "message": message }));
    if ok {
        run.control.steer(&format!(
            "{message} Plan what needs this account with as_identity {name}."
        ));
    }
}

/// Holds the browser until the person ends it, then takes over the session.
async fn drive(run: &Run, id: &Arc<Identity>, url: &str, live: &str) -> Result<String, String> {
    let trial = Arc::new(id.visitor());
    let sender = crate::prove::Sender {
        intent: None,
        ..run.sender(0)
    };
    let v = crate::browser::by_person(&sender, url, &trial, live).await?;
    let keep = run
        .takeovers
        .with(|s| s.active.as_ref().and_then(|a| a.keep));
    match (keep, v.error, v.left) {
        (Some(false), ..) => return Err("the browser was closed without keeping it".into()),
        (_, Some(e), _) | (_, None, Some(e)) => return Err(e),
        (None, None, None) => return Err("the browser ended by itself".into()),
        (Some(true), None, None) => {}
    }
    if !trial.has_session() {
        return Err("the site stored no session: no cookie and no token".into());
    }
    if v.password_fields > 0 && trial.token().is_none() {
        return Err("the page still asked for the password".into());
    }
    let _alone = id.signing_in.lock().await;
    run.identities.signed_in_as(id, &trial)?;
    let mut state = id.sign_in.lock().expect("sign-in poisoned");
    state.at = Some(Instant::now());
    state.last_error = None;
    Ok(format!(
        "A person signed {} in by hand (visit {}).",
        id.name, v.id
    ))
}

async fn act(run: &Run, inputs: Vec<Input>) -> Result<Value, String> {
    let Some(live) = run
        .takeovers
        .with(|s| s.active.as_ref().map(|a| a.live.clone()))
    else {
        return Ok(status(run));
    };
    let sandbox = run.sandbox.as_ref().ok_or("this run has no sandbox")?;
    match sandbox.drive(&live, &Ask { inputs, end: false }).await? {
        Some(frame) => {
            let mut v = serde_json::to_value(frame).map_err(|e| e.to_string())?;
            v["state"] = json!("open");
            Ok(v)
        }
        // It has not started yet, or has just ended.
        None => {
            tokio::time::sleep(Duration::from_millis(400)).await;
            let mut v = status(run);
            if v["state"] == "open" {
                v["state"] = json!("starting");
            }
            Ok(v)
        }
    }
}

async fn close(run: &Run, keep: bool) -> Result<Value, String> {
    let Some(live) = run.takeovers.with(|s| {
        let a = s.active.as_mut()?;
        a.keep = Some(keep);
        Some(a.live.clone())
    }) else {
        return Ok(status(run));
    };
    let sandbox = run.sandbox.as_ref().ok_or("this run has no sandbox")?;
    let ask = Ask {
        inputs: Vec::new(),
        end: true,
    };
    let over = Instant::now() + Duration::from_secs(25);
    let mut told = false;
    // Until it is known what became of the account.
    while run.takeovers.with(|s| s.active.is_some()) && Instant::now() < over {
        // One that has not started yet cannot be told to end.
        if !told {
            told = sandbox.drive(&live, &ask).await?.is_some();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(status(run))
}

/// The `ask_to_sign_in` tool: waits for a person, but not for ever, and only
/// once for each account.
pub async fn ask_to_sign_in(run: &Run, i: AskToSignInInput) -> Result<String, String> {
    if !possible(run) {
        return Err("nobody can be asked in this run".into());
    }
    let id = run
        .identities
        .known(Some(&i.identity))?
        .filter(|i| i.is_configured())
        .ok_or("identity must name a test account given for this run")?;
    let url = i
        .url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .or_else(|| id.login.as_ref()?.url.clone())
        .ok_or("give url: the sign-in page")?;
    run.net.check_url(&url)?;
    let nobody = format!(
        "nobody signed {} in. Go on without the account and say so in left_open; a person may \
         still do it later, and the planner is told then",
        id.name
    );
    if run.takeovers.with(|s| s.in_vain.contains(&id.name)) {
        return Err(nobody);
    }
    let started = Instant::now();
    offer(run, &id, &url, &i.why);
    loop {
        let changed = run.takeovers.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let (offered, declined, busy) = run.takeovers.with(|s| {
            (
                s.offers.contains_key(&id.name),
                s.in_vain.contains(&id.name),
                s.active.is_some(),
            )
        });
        if declined {
            return Err(nobody);
        }
        if !offered {
            return Ok(format!(
                "{} is signed in: a person did it. Use as_identity.",
                id.name
            ));
        }
        let left = COME.saturating_sub(started.elapsed());
        if left.is_zero() && !busy {
            run.takeovers.with(|s| s.in_vain.insert(id.name.clone()));
            return Err(nobody);
        }
        let wait = if busy { Duration::from_secs(5) } else { left };
        let _ = tokio::time::timeout(wait, changed).await;
    }
}
