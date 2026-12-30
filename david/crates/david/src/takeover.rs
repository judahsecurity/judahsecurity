//! A person takes the browser: for a second factor, a CAPTCHA, or a sign-in
//! David must not see the password of. The browser runs in Judah's sandbox and
//! is shown on the /agent page. When the person is done, code takes the
//! session from it and workers use it as a test account, by name.
//!
//! What the person types and the pages they see are not recorded and never
//! reach a model. The run keeps the session in memory only.
//!
//! While a person drives, and only then, the browser may also reach the hosts
//! that show CAPTCHAs, and sign-in hosts that the person names. Workers never
//! may.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::identities::OperatorLogin;
use crate::run::Run;
use crate::sandbox::Live;

const SCRIPT: &str = include_str!("live.py");
/// How long one takeover may last.
pub const TIME_MAX: Duration = Duration::from_secs(900);
/// The page asks for a picture every second or so while it is shown.
const IDLE_MAX: Duration = Duration::from_secs(90);
/// How long a worker waits for a person.
pub const WAIT_MAX: Duration = Duration::from_secs(600);
/// Hosts named by the person for one sign-in.
const HOSTS_MAX: usize = 10;

/// What CAPTCHA services need: exact hosts, and domains with their subdomains.
const CAPTCHA_HOSTS: &[&str] = &[
    "www.google.com",
    "www.gstatic.com",
    "www.recaptcha.net",
    "hcaptcha.com",
    "challenges.cloudflare.com",
];
const CAPTCHA_DOMAINS: &[&str] = &["hcaptcha.com", "arkoselabs.com", "funcaptcha.com"];

/// What a worker asks a person to do.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Ask {
    pub url: String,
    pub reason: String,
    pub name: String,
    pub account: String,
}

#[derive(Default)]
struct State {
    ask: Option<Ask>,
    /// How the last request ended, for the worker that waits.
    answer: Option<Result<String, String>>,
    live: Option<Arc<Live>>,
    /// Being opened: one at a time.
    opening: bool,
}

#[derive(Default)]
pub struct Takeover {
    state: Mutex<State>,
    changed: Notify,
}

/// What the page sends.
#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum Command {
    Start {
        url: String,
        /// Hosts of a sign-in service that is not in scope.
        #[serde(default)]
        sign_in_hosts: Vec<String>,
    },
    Input {
        #[serde(default)]
        events: Vec<Value>,
    },
    Save {
        name: String,
        account: String,
    },
    /// Ends it without keeping anything, or turns the request down.
    Close,
}

impl Takeover {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("takeover poisoned")
    }

    fn live(&self) -> Result<Arc<Live>, String> {
        self.lock()
            .live
            .clone()
            .ok_or("no browser is open; start one first".into())
    }

    fn is(&self, live: &Arc<Live>) -> bool {
        self.lock()
            .live
            .as_ref()
            .is_some_and(|l| Arc::ptr_eq(l, live))
    }

    /// Whether a person has the browser, which leaves none for workers.
    pub fn busy(&self) -> bool {
        let s = self.lock();
        s.live.is_some() || s.opening
    }

    fn end(&self, answer: Result<String, String>) {
        let mut s = self.lock();
        s.live = None;
        if s.ask.take().is_some() {
            s.answer = Some(answer);
        }
        drop(s);
        self.changed.notify_waiters();
    }
}

/// Whether a person can be asked: someone watches, and there is a browser.
pub fn available(run: &Run) -> bool {
    run.sandbox.is_some() && run.control.events.is_live()
}

/// Asks the person at the page and waits. The other workers go on.
pub async fn ask(run: &Arc<Run>, ask: Ask) -> Result<String, String> {
    if !available(run) {
        return Err("nobody is watching this run who could sign in".into());
    }
    run.net.check_url(&ask.url)?;
    {
        let mut s = run.takeover.lock();
        if s.ask.is_some() {
            return Err("a person is being asked for something else already; go on without".into());
        }
        s.answer = None;
        s.ask = Some(ask.clone());
    }
    run.control
        .events
        .emit(json!({ "type": "browser_needed", "ask": ask }));
    let deadline = tokio::time::Instant::now() + WAIT_MAX;
    loop {
        let changed = run.takeover.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if let Some(answer) = run.takeover.lock().answer.take() {
            return answer;
        }
        tokio::select! {
            _ = &mut changed => {}
            _ = run.control.stopped() => return Err("the run is being stopped".into()),
            _ = tokio::time::sleep_until(deadline) => {
                run.takeover.lock().ask = None;
                run.control.events.emit(json!({ "type": "browser_needed", "ask": null }));
                return Err("nobody signed in within 10 minutes. Go on with what needs no \
                            sign-in, and note what stayed untested".into());
            }
        }
    }
}

fn host_name(h: &str) -> Option<String> {
    let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = h.contains('.')
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    ok.then_some(h)
}

/// Carries out what the page asks for.
pub async fn command(run: &Arc<Run>, c: Command) -> Result<Value, String> {
    match c {
        Command::Start { url, sign_in_hosts } => start(run, &url, &sign_in_hosts).await,
        Command::Input { events } => {
            let live = run.takeover.live()?;
            *live.used.lock().expect("live poisoned") = std::time::Instant::now();
            match live.ask(&json!({ "do": "input", "events": events })).await {
                Ok(frame) => Ok(frame),
                Err(e) => {
                    // Not if it was closed to open another.
                    if run.takeover.is(&live) {
                        run.takeover.end(Err(format!("the browser ended: {e}")));
                    }
                    Err(e)
                }
            }
        }
        Command::Save { name, account } => save(run, name, account).await,
        Command::Close => {
            let live = run.takeover.lock().live.clone();
            if let Some(live) = live {
                let _ = live.end(false).await;
            }
            run.takeover
                .end(Err("the person did not sign in. Go on without it".into()));
            Ok(json!({ "closed": true }))
        }
    }
}

async fn start(run: &Arc<Run>, url: &str, sign_in_hosts: &[String]) -> Result<Value, String> {
    let sandbox = run
        .sandbox
        .as_ref()
        .ok_or("this needs the browser of the sandbox, which is not configured")?;
    let (page, _) = run.net.check_url(url)?;
    if sign_in_hosts.len() > HOSTS_MAX {
        return Err(format!("at most {HOSTS_MAX} sign-in hosts"));
    }
    let mut rules = run.scope.sandbox_rules();
    for h in sign_in_hosts {
        rules
            .exact
            .push(host_name(h).ok_or_else(|| format!("{h:?} is not a host name"))?);
    }
    rules
        .exact
        .extend(CAPTCHA_HOSTS.iter().map(|h| h.to_string()));
    rules
        .subdomains
        .extend(CAPTCHA_DOMAINS.iter().map(|h| h.to_string()));
    let previous = {
        let mut s = run.takeover.lock();
        if s.opening {
            return Err("the browser is being opened already".into());
        }
        s.opening = true;
        s.live.take()
    };
    // Opened again, such as with another sign-in host.
    if let Some(old) = previous {
        let _ = old.end(false).await;
    }
    let job = json!({ "url": page.as_str() });
    let script = SCRIPT.replace("@JOB@", &STANDARD.encode(job.to_string()));
    let opened = sandbox.live(&script, &rules, TIME_MAX).await;
    let mut s = run.takeover.lock();
    s.opening = false;
    let live = Arc::new(opened?);
    s.live = Some(live.clone());
    drop(s);
    tokio::spawn(watch(Arc::downgrade(run), live));
    let also = match sign_in_hosts {
        [] => String::new(),
        h => format!(", also on {}", h.join(", ")),
    };
    run.control
        .events
        .thinking("testing", &format!("A person took the browser{also}"));
    Ok(json!({ "open": true, "seconds": TIME_MAX.as_secs() }))
}

/// Gives the browser back when nobody looks at it any more.
async fn watch(run: std::sync::Weak<Run>, live: Arc<Live>) {
    let opened = std::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let idle = live.used.lock().expect("live poisoned").elapsed();
        let run = run.upgrade();
        let over = idle > IDLE_MAX || opened.elapsed() > TIME_MAX;
        match &run {
            Some(r) if !r.takeover.is(&live) => return,
            Some(_) if !over => continue,
            _ => {}
        }
        let _ = live.end(false).await;
        if let Some(r) = run {
            r.takeover
                .end(Err("the person left the browser without signing in".into()));
        }
        return;
    }
}

/// What `live.py` prints at the end.
#[derive(Deserialize)]
struct Session {
    /// The page the sign-in began on, then the other sites still open.
    sites: Vec<Site>,
    /// The last `Authorization` a page sent, by the origin it went to.
    tokens: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct Site {
    origin: String,
    cookies: Vec<(String, String)>,
    storage: Vec<(String, String)>,
}

impl Session {
    /// The parts that belong to hosts in scope: a sign-in service's own
    /// session is not kept.
    fn login(self, name: String, account: String, scope: &david_core::Scope) -> OperatorLogin {
        let ours = |origin: &str| {
            url::Url::parse(origin)
                .ok()
                .and_then(|u| u.host_str().map(|h| scope.allows(h)))
                .unwrap_or(false)
        };
        let token = self.tokens.into_iter().rfind(|(o, _)| ours(o));
        let mut login = OperatorLogin {
            name,
            account,
            headers: token
                .map(|(_, v)| ("Authorization".to_string(), v))
                .into_iter()
                .collect(),
            cookies: Vec::new(),
            storage: Default::default(),
        };
        for site in self.sites.into_iter().filter(|s| ours(&s.origin)) {
            login.cookies.extend(site.cookies);
            if !site.storage.is_empty() || login.storage.0.is_empty() {
                login.storage = (site.origin, site.storage);
            }
        }
        login
    }
}

async fn save(run: &Arc<Run>, name: String, account: String) -> Result<Value, String> {
    let live = run.takeover.live()?;
    // Checked before the browser closes, so a typing error costs no sign-in.
    if name.trim().is_empty() || account.trim().is_empty() {
        return Err("give a name for the account, and its email or user name".into());
    }
    let ended = live.end(true).await;
    let kept = ended.and_then(|v| {
        let s: Session = serde_json::from_value(v)
            .map_err(|_| "the browser did not hand over the session".to_string())?;
        run.identities
            .add_operator(s.login(name, account, &run.scope))
    });
    match kept {
        Ok(name) => {
            run.takeover.end(Ok(format!(
                "a person signed in. Act as that account with as_identity {name}, also in the \
                 browser"
            )));
            run.control.steer(&format!(
                "A person signed in; the account can be used as {name}."
            ));
            Ok(json!({ "saved": name }))
        }
        Err(e) => {
            run.takeover.end(Err(format!("no session was kept: {e}")));
            Err(e)
        }
    }
}
