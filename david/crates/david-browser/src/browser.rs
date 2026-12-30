//! Launches Chromium behind the job's proxy and runs the steps.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use url::Url;

use crate::cdp::Cdp;
use crate::{
    Dialog, Job, MAX_RESULT_BYTES, MAX_WAIT_MS, Report, Session, SessionChanges, Step, StepResult,
    clip,
};

/// How long Chromium may take to start; from a cold disk it takes a while.
const START_WAIT: Duration = Duration::from_secs(45);
/// How long one step waits for a page or element.
const STEP_WAIT: Duration = Duration::from_secs(15);
/// Quiet time after an action, for the scripts it started.
const SETTLE: Duration = Duration::from_millis(400);
/// How long the page is watched after the last step, for alerts and content
/// that come late.
const WATCH: Duration = Duration::from_millis(1_500);
/// Kept back so the report is printed before the sandbox kills the job.
const RESERVE: Duration = Duration::from_secs(3);
const MAX_DIALOGS: usize = 20;
const MAX_CONSOLE: usize = 20;

const ARGS: &[&str] = &[
    "--headless=new",
    "--remote-debugging-pipe",
    // The job's container has no user namespaces; the container is the sandbox.
    "--no-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--mute-audio",
    "--no-first-run",
    "--no-default-browser-check",
    // Chromium's own traffic would count as requests to the target.
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-default-apps",
    "--disable-extensions",
    "--disable-sync",
    "--allow-browser-signin=false",
    "--disable-features=OptimizationHints,MediaRouter,Translate,IsolateOrigins,site-per-process",
    // Frames stay in the page's process, so one session sees all their events.
    "--disable-site-isolation-trials",
    "--window-size=1280,900",
];

struct Proxy {
    server: String,
    user: String,
    password: String,
}

/// The job's proxy, which is the sandbox's only way out.
fn proxy_from(raw: &str) -> Result<Option<Proxy>, String> {
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let url = Url::parse(raw).map_err(|e| format!("the proxy setting is not a URL: {e}"))?;
    let host = url.host_str().ok_or("the proxy setting has no host")?;
    let port = url.port_or_known_default().unwrap_or(3128);
    Ok(Some(Proxy {
        server: format!("{}://{host}:{port}", url.scheme()),
        user: decode(url.username()),
        password: decode(url.password().unwrap_or_default()),
    }))
}

fn decode(s: &str) -> String {
    // A form parser also turns '+' into a space, which user info does not mean.
    url::form_urlencoded::parse(format!("v={}", s.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

fn chromium() -> Result<String, String> {
    if let Some(p) = std::env::var("DAVID_CHROMIUM")
        .ok()
        .filter(|p| !p.is_empty())
    {
        return Ok(p);
    }
    ["/usr/bin/chromium", "/usr/bin/google-chrome"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .map(str::to_string)
        .ok_or_else(|| "no Chromium is installed; set DAVID_CHROMIUM".into())
}

/// A profile directory of its own, removed afterwards: every job starts logged out.
struct Profile(PathBuf);

impl Profile {
    fn new() -> Result<Self, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let dir = std::env::temp_dir().join(format!("db-{}-{nanos:x}", std::process::id()));
        // Short, because Chromium puts a socket in here and those paths are
        // limited to 108 bytes. Fails if it exists, so another user's directory is never used.
        // Private, because it holds the session.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("no profile directory: {e}"))?;
        Ok(Self(dir))
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        // Chromium's last processes may still be writing for a moment.
        for _ in 0..10 {
            if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

struct Page {
    session: String,
    target: String,
    loading: bool,
    /// Setup commands Chromium has not confirmed yet. A page loaded sooner can
    /// be in a new process that lacks them, so the first tab goes nowhere until
    /// then, and requests of a popup that shares its opener's process are held.
    setup: HashSet<u64>,
    /// Whether this is such a popup. Any other has no process until its page
    /// has loaded: Chromium keeps its setup back, and applies it first.
    shares_opener: bool,
}

pub(crate) struct Browser {
    // Declared before the profile so that Chromium is stopped first.
    pub(crate) cdp: Cdp,
    _profile: Profile,
    proxy: Option<Proxy>,
    /// Open tabs, the current one last.
    pages: Vec<Page>,
    /// Requests whose proxy login was already answered once.
    answered: HashSet<String>,
    session: Option<Session>,
    /// (host, cookie name) of session cookies already given to the browser.
    seeded: HashSet<(String, String)>,
    /// Cookies being set: command id to (host, cookie name).
    setting: HashMap<u64, (String, String)>,
    /// Requests that wait for their tab's setup or their host's cookies:
    /// (session, event).
    held: Vec<(String, Value)>,
    dialogs: Vec<Dialog>,
    console: Vec<String>,
    /// Status of the document last loaded in a tab.
    status: Option<u16>,
    step: usize,
    pub(crate) deadline: Instant,
    /// What a person asked for in a live run and was not done yet.
    pub(crate) asks: VecDeque<Value>,
}

/// Runs a job. Never panics on what a page does; failures are in the report.
pub fn run(job: &Job) -> Report {
    let mut report = Report::default();
    let bad = crate::violations(&job.steps);
    if !bad.is_empty() {
        report.error = Some(bad.join("; "));
        report.not_run = job.steps.len();
        return report;
    }
    let budget = Duration::try_from_secs_f64(job.timeout_sec).unwrap_or(Duration::from_secs(60));
    let deadline = Instant::now() + budget.saturating_sub(RESERVE).max(Duration::from_secs(2));
    let mut b = match Browser::launch(deadline, job.session.clone()) {
        Ok(b) => b,
        Err(e) => {
            report.error = Some(e);
            report.not_run = job.steps.len();
            return report;
        }
    };
    for (n, step) in job.steps.iter().enumerate() {
        b.step = n + 1;
        let res = if b.left().is_zero() {
            Err("the time limit was reached".to_string())
        } else {
            b.perform(step)
        };
        let ok = res.is_ok();
        report.steps.push(StepResult {
            step: step.label(),
            ok,
            result: clip(&res.unwrap_or_else(|e| e), MAX_RESULT_BYTES),
        });
        if !ok {
            break;
        }
    }
    report.not_run = job.steps.len() - report.steps.len();
    if job.live {
        // Also when the page did not open: the person sees that and may try another.
        report.left = b.live().err();
    }
    let watch = b.until(WATCH);
    while matches!(b.pump(watch), Ok(true)) {}
    // A little of the reserve, so a job that ran out of time still names its page.
    b.deadline = b.deadline.max(Instant::now() + Duration::from_secs(1));
    let place = b
        .eval_json("[location.href, document.title]")
        .unwrap_or_default();
    report.url = place[0].as_str().unwrap_or_default().into();
    report.title = place[1].as_str().unwrap_or_default().into();
    report.text = b
        .read(None, false)
        .map_or_else(|_| String::new(), |t| clip(&t, MAX_RESULT_BYTES));
    report.elements = b
        .elements()
        .map_or_else(|_| String::new(), |t| clip(t.trim(), MAX_RESULT_BYTES));
    report.status = b.status;
    report.session = b.session_changes();
    report.dialogs = std::mem::take(&mut b.dialogs);
    report.console = std::mem::take(&mut b.console);
    report
}

impl Browser {
    fn launch(deadline: Instant, session: Option<Session>) -> Result<Self, String> {
        let proxy = proxy_from(
            &std::env::var("HTTPS_PROXY")
                .or_else(|_| std::env::var("https_proxy"))
                .unwrap_or_default(),
        )?;
        let profile = Profile::new()?;
        let mut args: Vec<String> = ARGS.iter().map(|a| a.to_string()).collect();
        args.push(format!("--user-data-dir={}", profile.0.display()));
        if let Some(p) = &proxy {
            args.push(format!("--proxy-server={}", p.server));
            // Not even loopback goes around the proxy.
            args.push("--proxy-bypass-list=<-loopback>".into());
            // The proxy signs HTTPS again with its own CA and checks the real
            // certificate itself.
            args.push("--ignore-certificate-errors".into());
        }
        args.push("about:blank".into());
        let mut b = Self {
            cdp: Cdp::launch(&chromium()?, &args, &profile.0)?,
            _profile: profile,
            proxy,
            pages: Vec::new(),
            answered: Default::default(),
            session,
            seeded: Default::default(),
            setting: Default::default(),
            held: Vec::new(),
            dialogs: Vec::new(),
            console: Vec::new(),
            status: None,
            step: 0,
            deadline,
            asks: VecDeque::new(),
        };
        // Every tab, popups included, is held until its session is set up, so
        // no request or dialog of its first script is missed.
        let until = b.until(START_WAIT);
        b.call_until(
            until,
            "",
            "Target.setAutoAttach",
            json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
        )?
        .ok_or("Chromium did not start in time")?;
        let until = b.until(STEP_WAIT);
        while b.pages.last().is_none_or(|p| !p.setup.is_empty()) {
            if !b.pump(until)? {
                return Err("Chromium did not open a page in time".into());
            }
        }
        Ok(b)
    }

    fn left(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub(crate) fn tabs(&self) -> usize {
        self.pages.len()
    }

    pub(crate) fn until(&self, wait: Duration) -> Instant {
        (Instant::now() + wait).min(self.deadline)
    }

    pub(crate) fn session(&self) -> Result<String, String> {
        self.pages
            .last()
            .map(|p| p.session.clone())
            .ok_or_else(|| "the page was closed".into())
    }

    /// Handles one message that is not a reply. False once `until` has passed.
    pub(crate) fn pump(&mut self, until: Instant) -> Result<bool, String> {
        match self.cdp.next(until)? {
            Some(msg) => self.event(&msg).map(|()| true),
            None => Ok(false),
        }
    }

    /// Sends a command and waits for its reply, handling events meanwhile: an
    /// alert blocks the page's reply until it is answered.
    pub(crate) fn call(
        &mut self,
        session: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        self.call_until(self.until(STEP_WAIT), session, method, params)?
            .ok_or_else(|| "the page did not answer in time".into())
    }

    /// The same with its own time limit; `None` once it has passed.
    fn call_until(
        &mut self,
        until: Instant,
        session: &str,
        method: &str,
        params: Value,
    ) -> Result<Option<Value>, String> {
        let id = self.cdp.send(session, method, params)?;
        loop {
            let Some(mut msg) = self.cdp.next(until)? else {
                return Ok(None);
            };
            if msg["id"].as_u64() != Some(id) {
                self.event(&msg)?;
                // A click can close the tab it was sent to.
                if !session.is_empty() && !self.pages.iter().any(|p| p.session == session) {
                    return Err("the page was closed".into());
                }
                continue;
            }
            if let Some(e) = msg["error"]["message"].as_str() {
                return Err(clip(e, 300));
            }
            return Ok(Some(msg["result"].take()));
        }
    }

    fn event(&mut self, msg: &Value) -> Result<(), String> {
        if let Some(ask) = msg.get(crate::live::ASK) {
            self.asks.push_back(ask.clone());
            return Ok(());
        }
        if let Some(id) = msg["id"].as_u64() {
            if let Some(page) = self.pages.iter_mut().find(|p| p.setup.contains(&id)) {
                page.setup.remove(&id);
                if let Some(e) = msg["error"]["message"].as_str() {
                    return Err(format!("a tab could not be set up: {e}"));
                }
                return self.release_held();
            }
            return self.cookie_set(id, msg);
        }
        let session = msg["sessionId"].as_str().unwrap_or_default().to_string();
        let p = &msg["params"];
        match msg["method"].as_str().unwrap_or_default() {
            "Target.attachedToTarget" => self.attached(p)?,
            "Target.detachedFromTarget" => {
                self.pages
                    .retain(|x| Some(x.session.as_str()) != p["sessionId"].as_str());
            }
            // A page's main frame has the same id as its target.
            m @ ("Page.frameStartedLoading" | "Page.frameStoppedLoading") => {
                if let Some(page) = self.pages.iter_mut().find(|x| x.session == session)
                    && p["frameId"].as_str() == Some(page.target.as_str())
                {
                    page.loading = m == "Page.frameStartedLoading";
                }
            }
            "Network.responseReceived" if p["type"] == "Document" => {
                let page = self.pages.iter().find(|x| x.session == session);
                if page.is_some_and(|x| p["frameId"].as_str() == Some(x.target.as_str())) {
                    self.status = p["response"]["status"]
                        .as_u64()
                        .and_then(|s| s.try_into().ok());
                }
            }
            "Page.javascriptDialogOpening" => {
                let kind = p["type"].as_str().unwrap_or_default();
                // Leaving a page is allowed; anything a page asks is declined.
                let accept = kind == "beforeunload";
                if !accept && self.dialogs.len() < MAX_DIALOGS {
                    self.dialogs.push(Dialog {
                        kind: kind.into(),
                        message: clip(p["message"].as_str().unwrap_or_default(), 500),
                        url: clip(p["url"].as_str().unwrap_or_default(), 1_000),
                        step: self.step,
                    });
                }
                self.cdp.send(
                    &session,
                    "Page.handleJavaScriptDialog",
                    json!({ "accept": accept }),
                )?;
            }
            "Fetch.requestPaused" => {
                self.request_paused(&session, p)?;
            }
            "Fetch.authRequired" => {
                let id = p["requestId"].as_str().unwrap_or_default();
                let from_proxy = p["authChallenge"]["source"].as_str() == Some("Proxy");
                // The credentials go to the proxy only, and once per request.
                let answer = match &self.proxy {
                    Some(proxy)
                        if from_proxy && self.answered.insert(format!("{session}/{id}")) =>
                    {
                        json!({ "response": "ProvideCredentials",
                                "username": proxy.user, "password": proxy.password })
                    }
                    _ => json!({ "response": "CancelAuth" }),
                };
                self.cdp.send(
                    &session,
                    "Fetch.continueWithAuth",
                    json!({ "requestId": id, "authChallengeResponse": answer }),
                )?;
            }
            "Network.responseReceivedExtraInfo" => self.cookies_received(&p["headers"])?,
            "Runtime.exceptionThrown" => {
                let d = &p["exceptionDetails"];
                let text = d["exception"]["description"]
                    .as_str()
                    .or(d["text"].as_str());
                self.note(text.unwrap_or("script error"));
            }
            "Runtime.consoleAPICalled" if p["type"] == "error" => {
                let parts: Vec<String> = p["args"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|a| match a["value"].as_str() {
                        Some(s) => s.to_string(),
                        None => a["description"].as_str().unwrap_or_default().to_string(),
                    })
                    .collect();
                self.note(&parts.join(" "));
            }
            "Log.entryAdded" if p["entry"]["level"] == "error" => {
                self.note(p["entry"]["text"].as_str().unwrap_or_default());
            }
            _ => {}
        }
        Ok(())
    }

    /// Lets a request go on, with the account's session on it.
    fn request_paused(&mut self, session: &str, p: &Value) -> Result<(), String> {
        let setting_up = |t: &Page| t.session == session && t.shares_opener && !t.setup.is_empty();
        if self.pages.iter().any(setting_up) {
            self.held.push((session.into(), p.clone()));
            return Ok(());
        }
        let request = &p["request"];
        let url = Url::parse(request["url"].as_str().unwrap_or_default()).ok();
        let host = url.as_ref().and_then(|u| u.host_str().map(str::to_string));
        if let (Some(url), Some(host)) = (&url, &host) {
            self.seed_cookies(host, url.scheme() == "https")?;
            if self.setting.values().any(|(h, _)| h == host) {
                self.held.push((session.into(), p.clone()));
                return Ok(());
            }
        }
        let mut go = json!({ "requestId": p["requestId"] });
        // A preflight carries no credentials.
        if let Some(s) = &self.session
            && !s.headers.is_empty()
            && request["method"] != "OPTIONS"
        {
            let mut headers: Vec<(String, String)> = request["headers"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                .collect();
            for (k, v) in &s.headers {
                let own = headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(k));
                if own && !s.local_storage.is_empty() {
                    continue;
                }
                headers.retain(|(h, _)| !h.eq_ignore_ascii_case(k));
                headers.push((k.clone(), v.clone()));
            }
            go["headers"] = headers
                .into_iter()
                .map(|(name, value)| json!({ "name": name, "value": value }))
                .collect();
        }
        self.cdp.send(session, "Fetch.continueRequest", go)?;
        Ok(())
    }

    /// Gives the browser the account's cookies for a host it is about to contact.
    fn seed_cookies(&mut self, host: &str, https: bool) -> Result<(), String> {
        let Some(s) = &self.session else {
            return Ok(());
        };
        for (name, value) in &s.cookies {
            let key = (host.to_string(), name.clone());
            // Browsers take these names over HTTPS only.
            let https_only = name.starts_with("__Host-") || name.starts_with("__Secure-");
            if (https_only && !https) || !self.seeded.insert(key.clone()) {
                continue;
            }
            let mut cookie = json!({
                "name": name, "value": value, "path": "/", "secure": https,
                "url": format!("{}://{host}/", if https { "https" } else { "http" }),
                // Scripts have no need to read a session, but they copy
                // anti-forgery cookies into their requests.
                "httpOnly": !is_csrf(name),
            });
            if https {
                // Also sent to the app's API on another host.
                cookie["sameSite"] = json!("None");
            }
            // To the browser rather than a tab, which may close meanwhile.
            let id = self
                .cdp
                .send("", "Storage.setCookies", json!({ "cookies": [cookie] }))?;
            self.setting.insert(id, key);
        }
        Ok(())
    }

    /// A reply nobody waits for, which may be to a cookie being set.
    fn cookie_set(&mut self, id: u64, msg: &Value) -> Result<(), String> {
        let Some((host, name)) = self.setting.remove(&id) else {
            return Ok(());
        };
        if msg.get("error").is_some() {
            self.seeded.remove(&(host.clone(), name.clone()));
            self.note(&format!("the account's cookie {name} could not be set"));
            // Not tried again: it would fail for every request.
            if let Some(s) = &mut self.session {
                s.cookies.remove(&name);
            }
        }
        self.release_held()
    }

    /// Lets held requests go on; those that still have to wait are held again.
    fn release_held(&mut self) -> Result<(), String> {
        for (session, p) in std::mem::take(&mut self.held) {
            self.request_paused(&session, &p)?;
        }
        Ok(())
    }

    /// When a site renews a session cookie for its whole domain, the one set
    /// for the host alone would still be sent beside it, so that one goes.
    fn cookies_received(&mut self, headers: &Value) -> Result<(), String> {
        let lines = headers
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .filter_map(|(_, v)| v.as_str())
            .flat_map(str::lines);
        for line in lines {
            let mut parts = line.split(';');
            let name = parts
                .next()
                .and_then(|p| p.split_once('='))
                .map(|p| p.0.trim());
            let domain = parts.filter_map(|p| p.split_once('=')).find_map(|(k, v)| {
                k.trim()
                    .eq_ignore_ascii_case("domain")
                    .then(|| v.trim().trim_start_matches('.').to_ascii_lowercase())
            });
            let (Some(name), Some(domain)) = (name, domain) else {
                continue;
            };
            let hosts: Vec<String> = self
                .seeded
                .iter()
                .filter(|(h, n)| n == name && (*h == domain || h.ends_with(&format!(".{domain}"))))
                .map(|(h, _)| h.clone())
                .collect();
            let Some(session) = self.pages.last().map(|p| p.session.clone()) else {
                return Ok(());
            };
            for host in hosts {
                self.cdp.send(
                    &session,
                    "Network.deleteCookies",
                    json!({ "name": name, "domain": host, "path": "/" }),
                )?;
            }
        }
        Ok(())
    }

    /// What the run did to the account's session, if it had one.
    fn session_changes(&mut self) -> Option<SessionChanges> {
        let session = self.session.clone()?;
        let mut out = SessionChanges::default();
        let reply = self.call("", "Storage.getCookies", json!({})).ok()?;
        let mut now: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for c in reply["cookies"].as_array().into_iter().flatten() {
            let name = c["name"].as_str().unwrap_or_default();
            // Analytics cookies and the like are not part of a session.
            if session.signing_in
                || session.cookies.contains_key(name)
                || c["httpOnly"] == true
                || is_csrf(name)
            {
                now.entry(name)
                    .or_default()
                    .push(c["value"].as_str().unwrap_or_default());
            }
        }
        for (name, values) in &now {
            let old = session.cookies.get(*name).map(String::as_str);
            if let Some(new) = values.iter().find(|v| Some(**v) != old && !v.is_empty()) {
                out.cookies.insert(name.to_string(), new.to_string());
            }
        }
        for name in session.cookies.keys() {
            if self.seeded.iter().any(|(_, n)| n == name) && !now.contains_key(name.as_str()) {
                out.removed.push(name.clone());
            }
        }
        if session.signing_in {
            let v = self
                .eval_json("Object.entries(localStorage)")
                .unwrap_or_default();
            for entry in v.as_array().into_iter().flatten() {
                if let (Some(k), Some(v)) = (entry[0].as_str(), entry[1].as_str()) {
                    out.local_storage.insert(k.into(), v.into());
                }
            }
        } else if !session.local_storage.is_empty() {
            let keys = json!(session.local_storage.keys().collect::<Vec<_>>());
            // Fails on a page without storage, which changed nothing.
            let v = self
                .eval_json(&format!("{keys}.map(k => localStorage.getItem(k))"))
                .unwrap_or_default();
            for (n, (key, old)) in session.local_storage.iter().enumerate() {
                if let Some(new) = v[n].as_str().filter(|new| new != old && !new.is_empty()) {
                    out.local_storage.insert(key.clone(), new.into());
                }
            }
        }
        Some(out)
    }

    fn note(&mut self, text: &str) {
        let text = clip(text, 400);
        if !text.is_empty() && self.console.len() < MAX_CONSOLE && !self.console.contains(&text) {
            self.console.push(text);
        }
    }

    fn attached(&mut self, p: &Value) -> Result<(), String> {
        let session = p["sessionId"].as_str().unwrap_or_default().to_string();
        let info = &p["targetInfo"];
        if info["type"] == "page" {
            // Without waiting: this may run inside another command's wait.
            // Chromium handles a session's commands in order.
            let mut setup = vec![
                ("Page.enable", json!({})),
                ("Runtime.enable", json!({})),
                ("Log.enable", json!({})),
                ("Network.enable", json!({})),
                // Service workers fetch outside the page's session.
                ("Network.setBypassServiceWorker", json!({ "bypass": true })),
            ];
            if self.proxy.is_some() || self.session.is_some() {
                setup.push((
                    "Fetch.enable",
                    json!({ "handleAuthRequests": true, "patterns": [{ "urlPattern": "*" }] }),
                ));
            }
            if let Some(script) = self.session.as_ref().and_then(storage_script) {
                setup.push((
                    "Page.addScriptToEvaluateOnNewDocument",
                    json!({ "source": script }),
                ));
            }
            let mut ids = HashSet::new();
            for (method, params) in setup {
                ids.insert(self.cdp.send(&session, method, params)?);
            }
            self.pages.push(Page {
                session: session.clone(),
                target: info["targetId"].as_str().unwrap_or_default().into(),
                loading: false,
                setup: ids,
                shares_opener: info["canAccessOpener"] == true,
            });
        }
        self.cdp
            .send(&session, "Runtime.runIfWaitingForDebugger", json!({}))?;
        Ok(())
    }

    /// Waits for what an action started: its scripts, then any page load.
    fn settle(&mut self) -> Result<bool, String> {
        let quiet = self.until(SETTLE);
        while self.pump(quiet)? {}
        let until = self.until(STEP_WAIT);
        while self.pages.last().is_some_and(|p| p.loading) {
            if !self.pump(until)? {
                return Ok(false);
            }
        }
        // Scripts that run on load.
        let quiet = self.until(SETTLE / 2);
        while self.pump(quiet)? {}
        Ok(true)
    }

    fn eval(&mut self, expression: &str) -> Result<Value, String> {
        let session = self.session()?;
        let mut r = self.call(
            &session,
            "Runtime.evaluate",
            json!({ "expression": expression, "awaitPromise": true, "returnByValue": true,
                    "userGesture": true, "timeout": 10_000 }),
        )?;
        if let Some(d) = r.get("exceptionDetails") {
            let text = d["exception"]["description"]
                .as_str()
                .or(d["text"].as_str());
            return Err(clip(text.unwrap_or("script error"), 500));
        }
        Ok(r["result"].take())
    }

    pub(crate) fn eval_json(&mut self, expression: &str) -> Result<Value, String> {
        Ok(self.eval(expression)?["value"].take())
    }

    /// Evaluates `body` with `el` as the first element the selector matches.
    fn on_element(&mut self, selector: &str, body: &str) -> Result<Value, String> {
        let sel = Value::from(selector).to_string();
        let v = self.eval_json(&format!(
            "(() => {{ const el = document.querySelector({sel}); \
             if (!el) return {{ missing: true }}; {body} }})()"
        ))?;
        if v["missing"] == true {
            return Err(format!("no element matches {selector}"));
        }
        Ok(v)
    }

    fn perform(&mut self, step: &Step) -> Result<String, String> {
        let tabs = self.pages.len();
        let mut out = match step {
            Step::Open { url } => return self.open(url),
            Step::Click { selector } => self.click(selector)?,
            Step::Fill { selector, text } => self.fill(selector, text)?,
            Step::Press { key } => self.press(key)?,
            Step::Wait { selector, ms } => return self.wait(selector.as_deref(), *ms),
            Step::Read { selector, html } => return self.read(selector.as_deref(), *html),
            Step::Elements => return self.elements(),
            Step::Eval { expression } => {
                let r = self.eval(expression)?;
                match r.get("value") {
                    Some(Value::String(s)) => s.clone(),
                    Some(v) => v.to_string(),
                    None => r["description"].as_str().unwrap_or("undefined").to_string(),
                }
            }
        };
        if !self.settle()? {
            out.push_str(" (the page was still loading)");
        }
        if self.pages.len() > tabs {
            out.push_str(" (a new tab opened; later steps act on it)");
        }
        Ok(out.trim().to_string())
    }

    pub(crate) fn open(&mut self, url: &str) -> Result<String, String> {
        let session = self.session()?;
        let r = self.call(&session, "Page.navigate", json!({ "url": url }))?;
        if let Some(e) = r["errorText"].as_str().filter(|e| !e.is_empty()) {
            return Err(format!("the page did not load: {e}"));
        }
        // No loader means only the fragment changed.
        if r["loaderId"].is_string()
            && let Some(p) = self.pages.iter_mut().find(|p| p.session == session)
        {
            p.loading = true;
        }
        let loaded = self.settle()?;
        let place = self.eval_json("[location.href, document.title]")?;
        Ok(format!(
            "{:?} at {}{}",
            place[1].as_str().unwrap_or_default(),
            place[0].as_str().unwrap_or_default(),
            if loaded {
                ""
            } else {
                " (still loading after the wait)"
            }
        ))
    }

    fn click(&mut self, selector: &str) -> Result<String, String> {
        let at = self.on_element(
            selector,
            "el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' }); \
             const r = el.getBoundingClientRect(); \
             const x = r.x + r.width / 2, y = r.y + r.height / 2; \
             const top = document.elementFromPoint(x, y); \
             return { x, y, visible: r.width > 0 && r.height > 0, \
                      covered: !!top && top !== el && !el.contains(top) && !top.contains(el) };",
        )?;
        if at["visible"] != true {
            return Err(format!(
                "{selector} is not visible, so it cannot be clicked"
            ));
        }
        if at["covered"] == true {
            return Err(format!("{selector} is covered by another element"));
        }
        let session = self.session()?;
        for (kind, buttons) in [("mouseMoved", 0), ("mousePressed", 1), ("mouseReleased", 0)] {
            let button = if kind == "mouseMoved" { "none" } else { "left" };
            let r = self.call(
                &session,
                "Input.dispatchMouseEvent",
                json!({ "type": kind, "x": at["x"], "y": at["y"], "button": button,
                        "buttons": buttons, "clickCount": 1 }),
            );
            // The click's own effect may be to close or replace the page.
            if kind != "mouseReleased" {
                r?;
            }
        }
        Ok(String::new())
    }

    fn fill(&mut self, selector: &str, text: &str) -> Result<String, String> {
        let value = Value::from(text).to_string();
        let done = self.on_element(
            selector,
            &format!(
                "const v = {value}; const say = () => {{ \
                   el.dispatchEvent(new Event('input', {{ bubbles: true }})); \
                   el.dispatchEvent(new Event('change', {{ bubbles: true }})); }}; \
                 if (el.type === 'checkbox' || el.type === 'radio') {{ \
                   if (el.checked !== (v === 'true')) el.click(); return {{ done: true }}; }} \
                 if (el.tagName === 'SELECT') {{ el.value = v; say(); \
                   return el.value === v ? {{ done: true }} : {{ error: 'no such option' }}; }} \
                 if (el.disabled || el.readOnly) return {{ error: 'the field is read-only' }}; \
                 if (!('value' in el) && !el.isContentEditable) \
                   return {{ error: 'not a field' }}; \
                 el.focus(); \
                 if (el.isContentEditable) {{ document.getSelection().selectAllChildren(el); }} \
                 else {{ try {{ el.select(); }} catch (e) {{}} }} \
                 return {{ typed: ['text','search','url','tel','password','email','textarea', undefined] \
                             .includes(el.type) }};"
            ),
        )?;
        if let Some(e) = done["error"].as_str() {
            return Err(format!("{selector}: {e}"));
        }
        if done["done"] == true {
            return Ok(String::new());
        }
        let session = self.session()?;
        if done["typed"] == true && !text.is_empty() {
            // As typed, so that frameworks see their usual events.
            self.call(&session, "Input.insertText", json!({ "text": text }))?;
        } else {
            // Dates, numbers and the empty string cannot be typed as text.
            self.on_element(
                selector,
                &format!(
                    "const p = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value'); \
                     if (p && p.set) p.set.call(el, {value}); else el.textContent = {value}; \
                     el.dispatchEvent(new Event('input', {{ bubbles: true }})); \
                     el.dispatchEvent(new Event('change', {{ bubbles: true }})); return {{}};"
                ),
            )?;
        }
        Ok(String::new())
    }

    fn press(&mut self, key: &str) -> Result<String, String> {
        self.send_key(key_event(key).ok_or_else(|| format!("unknown key {key:?}"))?)
    }

    pub(crate) fn send_key(&mut self, base: Value) -> Result<String, String> {
        let session = self.session()?;
        for kind in ["keyDown", "keyUp"] {
            let mut ev = base.clone();
            ev["type"] = json!(kind);
            let r = self.call(&session, "Input.dispatchKeyEvent", ev);
            if kind == "keyDown" {
                r?;
            }
        }
        Ok(String::new())
    }

    fn wait(&mut self, selector: Option<&str>, ms: Option<u64>) -> Result<String, String> {
        let until = self.until(Duration::from_millis(ms.unwrap_or(MAX_WAIT_MS)));
        let Some(selector) = selector else {
            while self.pump(until)? {}
            return Ok(String::new());
        };
        let sel = Value::from(selector).to_string();
        loop {
            // A page that is being replaced answers with an error: ask again.
            match self.eval_json(&format!("!!document.querySelector({sel})")) {
                Ok(Value::Bool(true)) => return Ok(String::new()),
                Err(e) if e.contains("not a valid selector") => return Err(e),
                _ => {}
            }
            if Instant::now() >= until {
                return Err(format!("no element matched {selector} in time"));
            }
            let pause = until.min(Instant::now() + Duration::from_millis(100));
            while self.pump(pause)? {}
        }
    }

    fn read(&mut self, selector: Option<&str>, html: bool) -> Result<String, String> {
        let what = if html {
            "el.outerHTML"
        } else {
            "'value' in el && el.tagName !== 'BUTTON' && el.tagName !== 'LI' ? String(el.value) \
             : (el.innerText ?? el.textContent)"
        };
        let v = self.on_element(
            selector.unwrap_or(if html { "html" } else { "body" }),
            &format!("return {{ text: {what} }};"),
        )?;
        Ok(v["text"].as_str().unwrap_or_default().trim().to_string())
    }

    fn elements(&mut self) -> Result<String, String> {
        let v = self.eval_json(ELEMENTS_JS)?;
        let s = v.as_str().unwrap_or_default();
        Ok(if s.is_empty() {
            "no links, buttons or fields".into()
        } else {
            format!("\n{s}")
        })
    }
}

fn is_csrf(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("csrf") || n.contains("xsrf")
}

/// Fills localStorage once per tab, so that a token the app renews or drops
/// during the run is not put back.
fn storage_script(s: &Session) -> Option<String> {
    (!s.local_storage.is_empty()).then(|| {
        format!(
            "try {{ if (!sessionStorage.getItem('david-session')) {{ \
               sessionStorage.setItem('david-session', '1'); \
               for (const [k, v] of Object.entries({})) \
                 if (localStorage.getItem(k) === null) localStorage.setItem(k, v); }} }} catch (e) {{}}",
            json!(s.local_storage)
        )
    })
}

/// One line per interactive element, starting with a selector that finds it.
const ELEMENTS_JS: &str = r#"(() => {
  const one = s => { try { return document.querySelectorAll(s).length === 1; } catch (e) { return false; } };
  const css = el => {
    if (el.id && one('#' + CSS.escape(el.id))) return '#' + CSS.escape(el.id);
    const tag = el.tagName.toLowerCase();
    if (el.getAttribute('name')) {
      const s = `${tag}[name=${JSON.stringify(el.getAttribute('name'))}]`;
      if (one(s)) return s;
    }
    const path = [];
    for (let e = el; e && e !== document.documentElement; e = e.parentElement) {
      if (e.id && one('#' + CSS.escape(e.id))) { path.unshift('#' + CSS.escape(e.id)); break; }
      const same = e.parentElement ? [...e.parentElement.children].filter(c => c.tagName === e.tagName) : [e];
      path.unshift(e.tagName.toLowerCase() + (same.length > 1 ? `:nth-of-type(${same.indexOf(e) + 1})` : ''));
    }
    return path.join(' > ');
  };
  const all = document.querySelectorAll('form, a[href], button, input, select, textarea, [onclick], [role=button], [contenteditable=true], iframe');
  const lines = [...all].slice(0, 80).map(el => {
    const bits = [css(el)];
    if (el.tagName === 'FORM') bits.push(`${el.method} ${el.action}`);
    if (el.tagName === 'A') bits.push(el.getAttribute('href'));
    if (el.tagName === 'IFRAME') bits.push(el.src);
    if (el.type && el.tagName !== 'FORM') bits.push('type=' + el.type);
    if (el.type === 'hidden') bits.push('value=' + JSON.stringify(String(el.value).slice(0, 60)));
    const text = (el.tagName === 'FORM' ? '' : (el.innerText || el.placeholder || el.getAttribute('aria-label') || '')).trim().replace(/\s+/g, ' ').slice(0, 60);
    if (text) bits.push(JSON.stringify(text));
    return '- ' + bits.join('  ').slice(0, 250);
  });
  if (all.length > 80) lines.push(`... and ${all.length - 80} more`);
  return lines.join('\n');
})()"#;

/// A key a person may press.
pub(crate) fn live_key(key: &str) -> Option<Value> {
    let vk = match key {
        "Backspace" => 8,
        "PageUp" => 33,
        "PageDown" => 34,
        "End" => 35,
        "Home" => 36,
        "ArrowLeft" => 37,
        "ArrowUp" => 38,
        "ArrowRight" => 39,
        "ArrowDown" => 40,
        "Delete" => 46,
        _ => return key_event(key),
    };
    Some(json!({ "key": key, "code": key, "windowsVirtualKeyCode": vk }))
}

pub(crate) fn key_event(key: &str) -> Option<Value> {
    let named = |code: &str, vk: u32, text: &str| {
        let mut v = json!({ "key": code, "code": code, "windowsVirtualKeyCode": vk });
        if !text.is_empty() {
            v["text"] = json!(text);
        }
        v
    };
    Some(match key {
        "Enter" => named("Enter", 13, "\r"),
        "Tab" => named("Tab", 9, ""),
        "Escape" => named("Escape", 27, ""),
        k if k.chars().count() == 1 && !k.chars().any(char::is_control) => {
            json!({ "key": k, "text": k })
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_credentials_are_split_from_the_server() {
        let p = proxy_from("http://job:a%2Bb+c@probe-egress:3128")
            .unwrap()
            .unwrap();
        assert_eq!(p.server, "http://probe-egress:3128");
        assert_eq!((p.user.as_str(), p.password.as_str()), ("job", "a+b+c"));
        assert!(proxy_from("").unwrap().is_none());
        assert!(proxy_from("not a url").is_err());
    }
}
