//! Visits to a target in a real browser, inside Judah's probe sandbox.
//!
//! The model gives a start URL and steps (click, fill, ...); David's own
//! script (`browser.py`) carries them out, so an account's session never
//! passes through code the model wrote. All of the browser's traffic goes
//! through the sandbox's recording proxy, under the run's scope and write
//! policy, and is added to the ledger.
//!
//! The visit itself becomes a ledger entry too, with the method `BROWSER`:
//! what the page showed and which dialogs it opened. A finding can quote it,
//! and it can be repeated like a request, which is how script execution (XSS)
//! is proved.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use chrono::Utc;
use david_core::{Exchange, NodeId, Replayable, TrafficLedger};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::identities::{Identity, Session, Storage, scrub};
use crate::reach::Reach;
use crate::run::is_safe_method;
use crate::sandbox::{Job, RelayResult, Work, to_exchange};

pub const METHOD: &str = "BROWSER";
pub const MAX_STEPS: usize = 20;
/// Seconds the script gives itself, and the runner gives the script.
const PAGE_SECS: f64 = 60.0;
const JOB_SECS: f64 = 90.0;
const SCRIPT: &str = include_str!("browser.py");
const MARK: &str = "DAVID-RESULT ";
const USER_AGENT: &str = concat!(
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 \
     Safari/537.36 JudahDavid/",
    env!("CARGO_PKG_VERSION"),
    " (authorized security test)"
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Step {
    /// One of: goto (value: URL), click (selector), fill (selector, value), press (value: a key
    /// such as Enter, optional selector), select (selector, value: the option), wait_for
    /// (selector), wait (value: milliseconds, at most 8000).
    pub action: String,
    /// Playwright selector, such as [name="q"], #save or text=Orders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// What it takes to make a visit again. Kept as the entry's replay body.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Recipe {
    steps: Vec<Step>,
    /// The visit sent requests that change data.
    writes: bool,
}

/// What the script reports.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Page {
    pub error: Option<String>,
    pub step_error: Option<String>,
    pub status: Option<u16>,
    pub url: String,
    pub title: String,
    pub text: String,
    pub text_cut: bool,
    pub dialogs: Vec<String>,
    pub console: Vec<String>,
    pub tabs: Vec<String>,
    pub elements: Vec<String>,
    pub session: Option<PageSession>,
    // Logins only.
    pub submitted: bool,
    pub form_left: bool,
    pub session_changed: bool,
    pub check_status: Option<u16>,
    pub check_form: bool,
    pub check_found: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct PageSession {
    cookies: Vec<PageCookie>,
    storage: Storage,
}

#[derive(Debug, Deserialize)]
struct PageCookie {
    name: String,
    value: String,
    domain: String,
}

impl PageSession {
    /// Adds what a browser at `host` holds to `session`.
    pub fn merge_into(self, session: &mut Session, host: &str) {
        for c in self.cookies {
            let domain = c.domain.trim_start_matches('.').to_ascii_lowercase();
            if host == domain || host.ends_with(&format!(".{domain}")) {
                session.cookies.insert(c.name, c.value);
            }
        }
        session.storage.extend(self.storage);
    }
}

/// Whether sending `ex` again could change data on the target.
pub fn changes_state(ex: &Exchange) -> bool {
    if ex.method == crate::blind::METHOD {
        return crate::blind::changes_state(ex);
    }
    if ex.method == crate::race_proof::METHOD {
        return crate::race_proof::changes_state(ex);
    }
    match recipe(ex) {
        Some(r) => r.writes,
        None => !is_safe_method(&ex.method),
    }
}

fn recipe(ex: &Exchange) -> Option<Recipe> {
    let body = ex.replay.as_ref()?.body.as_deref()?;
    (ex.method == METHOD)
        .then(|| serde_json::from_str(body).ok())
        .flatten()
}

/// Whether a dialog of a recorded visit contains `quote`. Text on the page is
/// not enough to show that a script ran: it may only be displayed.
pub fn in_dialog(ex: &Exchange, quote: &str) -> bool {
    let dialogs = ex.response_body.split("\nConsole:").next();
    ex.method == METHOD && dialogs.is_some_and(|d| d.contains(quote))
}

fn check_steps(cx: &Reach<'_>, steps: &[Step]) -> Result<(), String> {
    if steps.len() > MAX_STEPS {
        return Err(format!("at most {MAX_STEPS} steps"));
    }
    for (n, s) in steps.iter().enumerate() {
        let has = |v: &Option<String>| v.as_deref().is_some_and(|v| !v.trim().is_empty());
        let (selector, value) = match s.action.as_str() {
            "goto" => (false, true),
            "click" | "wait_for" => (true, false),
            "fill" | "select" => (true, s.value.is_none()),
            "press" => (false, true),
            "wait" => {
                let ms = s.value.as_deref().unwrap_or("1000").trim().parse::<u32>();
                if ms.is_err() {
                    return Err(format!("step {}: wait needs milliseconds as value", n + 1));
                }
                (false, false)
            }
            other => return Err(format!("step {}: unknown action {other:?}", n + 1)),
        };
        if selector && !has(&s.selector) {
            return Err(format!("step {}: {} needs a selector", n + 1, s.action));
        }
        if value && !has(&s.value) {
            return Err(format!("step {}: {} needs a value", n + 1, s.action));
        }
        if s.action == "goto" {
            cx.net
                .check_url(s.value.as_deref().unwrap_or_default())
                .map_err(|e| format!("step {}: {e}", n + 1))?;
        }
    }
    Ok(())
}

/// Runs `spec` in the browser. The page is `Err` if the browser never ran.
pub async fn run_script(
    cx: &Reach<'_>,
    mut spec: Value,
    allow_writes: bool,
    post_paths: &[String],
) -> Result<(Page, RelayResult), String> {
    let sandbox = cx
        .sandbox
        .filter(|s| s.has_browser())
        .ok_or("no browser is available: it needs Judah's probe sandbox")?;
    spec["user_agent"] = json!(USER_AGENT);
    spec["seconds"] = json!(PAGE_SECS);
    // JSON twice: the inner text becomes a string literal Python reads back.
    let literal = json!(spec.to_string()).to_string();
    let script = format!("import json\nSPEC = json.loads({literal})\n{SCRIPT}");
    let rules = cx.scope.sandbox_rules();
    let job = Job {
        work: Work::Browser(&script),
        rules: &rules,
        allow_writes,
        post_paths,
        timeout_secs: JOB_SECS,
        // Not a workspace of `run_command`: those files a model's command can
        // read, and this job holds a session.
        workspace: &format!("dvb-{}", cx.nonce),
    };
    let mut res = sandbox.run(&job).await?;
    if !res.ok && res.egress.is_empty() && res.stdout.is_empty() {
        // The runner was busy with another agent's browser. Nothing was sent.
        tokio::time::sleep(Duration::from_secs(3)).await;
        res = sandbox.run(&job).await?;
    }
    let page = res
        .stdout
        .lines()
        .find_map(|l| l.strip_prefix(MARK))
        .and_then(|l| serde_json::from_str::<Page>(l).ok());
    match page {
        Some(p) => Ok((p, res)),
        None => {
            // The last line of a Python traceback; it may hold the script's
            // own values, so it is logged with every secret taken out.
            let secrets = cx.identities.secrets();
            let last = res.stderr.lines().last().unwrap_or_default();
            tracing::warn!("browser job failed: {}", scrub(last, &secrets));
            Err(format!(
                "the browser did not finish: {}",
                res.error
                    .as_deref()
                    .unwrap_or("it stopped without a result")
            ))
        }
    }
}

/// The session part of a script's spec.
pub fn session_spec(id: &Identity, session: &Session, url: &url::Url) -> Value {
    let origin = url.origin().ascii_serialization();
    let headers: BTreeMap<String, String> = id.session_headers(session).into_iter().collect();
    let cookies: Vec<Value> = session
        .cookies
        .iter()
        .map(|(k, v)| json!({ "name": k, "value": v, "url": format!("{origin}/") }))
        .collect();
    json!({ "headers": headers, "cookies": cookies, "storage": session.storage })
}

/// Headers in which apps send a token they got at login.
const TOKEN_HEADERS: &[&str] = &["authorization", "x-access-token", "x-auth-token"];

/// Tokens the page itself put on its latest requests to in-scope hosts.
pub fn learned_headers(res: &RelayResult) -> Vec<(String, String)> {
    let mut found: BTreeMap<String, (String, String)> = BTreeMap::new();
    for raw in &res.exchanges {
        let Some(headers) = raw["request"]["headers"].as_object() else {
            continue;
        };
        for (k, v) in headers {
            let lower = k.to_ascii_lowercase();
            if TOKEN_HEADERS.contains(&lower.as_str())
                // Basic is how an app names itself, not the user, while logging in.
                && let Some(v) = v
                    .as_str()
                    .filter(|v| !v.trim().is_empty() && !v.starts_with("Basic "))
            {
                let name = match lower.as_str() {
                    "authorization" => "Authorization".to_string(),
                    _ => k.clone(),
                };
                found.insert(lower, (name, v.to_string()));
            }
        }
    }
    found.into_values().collect()
}

/// Requests the sandbox refused, one line each: `host: reason`.
pub fn refused(res: &RelayResult) -> BTreeSet<String> {
    res.egress
        .iter()
        .filter(|e| e["allowed"].as_bool() == Some(false))
        .map(|e| {
            format!(
                "{}: {}",
                e["host"].as_str().unwrap_or("?"),
                e["reason"].as_str().unwrap_or("refused")
            )
        })
        .collect()
}

/// A visit and everything the browser requested for it, as recorded.
pub struct Visit {
    /// The visit's own entry, with its ledger id.
    pub entry: Exchange,
    pub page: Page,
    /// `r7: GET https://... -> 200`, without images, fonts and styles.
    pub requests: Vec<String>,
    pub files: usize,
    pub hosts: BTreeSet<String>,
    pub refused: BTreeSet<String>,
}

fn is_page_file(raw: &Value) -> bool {
    let headers = raw["response"]["headers"].as_object();
    let kind = headers.and_then(|h| {
        h.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .and_then(|(_, v)| v.as_str())
    });
    kind.is_some_and(|t| {
        let t = t.to_ascii_lowercase();
        ["image/", "font/", "audio/", "video/", "text/css"]
            .iter()
            .any(|p| t.starts_with(p))
            || t.contains("font")
    })
}

/// Opens `url`, carries out `steps` and records it all in `ledger`. If the
/// account's session had ended, it is logged in again, and a visit that only
/// read is made once more.
pub async fn visit(
    cx: &Reach<'_>,
    ledger: &TrafficLedger,
    intent: Option<NodeId>,
    url: &str,
    steps: &[Step],
    identity: Option<&Identity>,
    allow_writes: bool,
) -> Result<Visit, String> {
    let generation = identity.map(Identity::generation);
    let go = || visit_once(cx, ledger, intent, url, steps, identity, allow_writes);
    let first = go().await?;
    if let (Some(id), Some(generation)) = (identity, generation)
        && (first.page.status == Some(401) || crate::login::is_login_page(id, &first.page.url))
        && !crate::login::is_login_page(id, url)
        && crate::login::renew(cx, id, generation).await
    {
        if changes_state(&first.entry) {
            return Err(crate::reach::RENEWED.into());
        }
        return go().await;
    }
    Ok(first)
}

async fn visit_once(
    cx: &Reach<'_>,
    ledger: &TrafficLedger,
    intent: Option<NodeId>,
    url: &str,
    steps: &[Step],
    identity: Option<&Identity>,
    allow_writes: bool,
) -> Result<Visit, String> {
    let (parsed, host) = cx.net.check_url(url)?;
    check_steps(cx, steps)?;
    cx.net.governor().wait_until_clear(&host).await?;
    let mut spec = match identity {
        Some(id) => session_spec(id, &id.session(), &parsed),
        None => json!({}),
    };
    spec["url"] = json!(url);
    spec["steps"] = json!(steps);
    spec["keep_session"] = json!(identity.is_some());
    let started = Instant::now();
    let (mut page, res) = run_script(cx, spec, allow_writes, &[]).await?;

    if let Some(id) = identity {
        // Before anything is recorded, so values the site just issued are
        // hidden as well.
        let mut session = id.session();
        if let Some(s) = page.session.take() {
            s.merge_into(&mut session, &host);
        }
        // The app may have refreshed the token it got at login. Other headers
        // are left alone: a page also talks to services of its own.
        for (k, v) in learned_headers(&res) {
            if let Some(h) = session
                .headers
                .iter_mut()
                .find(|(h, _)| h.eq_ignore_ascii_case(&k))
            {
                h.1 = v;
            }
        }
        id.adopt(session);
    }
    let secrets = cx.identities.secrets();
    let clean = |t: &str| scrub(t, &secrets);

    let mut out = Visit {
        entry: page_entry(&page, url, &host, intent, &clean),
        page,
        requests: Vec::new(),
        files: 0,
        hosts: BTreeSet::from([host]),
        refused: refused(&res),
    };
    let mut writes = false;
    for raw in &res.exchanges {
        let Some(mut ex) = to_exchange(raw, intent) else {
            continue;
        };
        writes |= !is_safe_method(&ex.method);
        cx.net.governor().note_burst(&ex.host, 1);
        cx.net.governor().record(&ex.host, ex.status, None);
        out.hosts.insert(ex.host.clone());
        if is_page_file(raw) {
            out.files += 1;
            continue;
        }
        ex.request_raw = clean(&ex.request_raw);
        ex.response_head = clean(&ex.response_head);
        ex.response_body = clean(&ex.response_body);
        ex.url = clean(&ex.url);
        if let Some(id) = identity {
            ex.identity = Some(id.name.clone());
            ex.replay = ex.replay.and_then(|r| without_session(r, id, &secrets));
        }
        let status = ex.status.map_or("no response".into(), |s| s.to_string());
        let line = format!("{} {} -> {status}", ex.method, ex.url);
        out.requests.push(format!("{}: {line}", ledger.record(ex)));
    }
    out.entry.identity = identity.map(|i| i.name.clone());
    out.entry.elapsed_ms = started.elapsed().as_millis() as u64;
    let recipe = Recipe {
        steps: steps.to_vec(),
        writes,
    };
    let body = serde_json::to_string(&recipe).expect("a recipe serializes");
    out.entry.replay = (clean(&body) == body).then_some(Replayable {
        headers: Vec::new(),
        body: Some(body),
    });
    out.entry.id = ledger.record(out.entry.clone());
    Ok(out)
}

/// The recorded request with the account's session taken out, so a repeat
/// takes the current one.
fn without_session(
    mut r: Replayable,
    id: &Identity,
    secrets: &[(String, String)],
) -> Option<Replayable> {
    let own = id.session_headers(&id.session());
    r.headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("cookie")
            && !k.eq_ignore_ascii_case("authorization")
            && !own.iter().any(|(h, _)| h.eq_ignore_ascii_case(k))
    });
    let clean = |t: &str| !secrets.iter().any(|(s, _)| t.contains(s.as_str()));
    let ok = r.headers.iter().all(|(_, v)| clean(v)) && r.body.as_deref().is_none_or(clean);
    ok.then_some(r)
}

fn list(items: &[String]) -> String {
    match items {
        [] => " none\n".into(),
        _ => format!(
            "\n{}",
            items.iter().map(|i| format!("- {i}\n")).collect::<String>()
        ),
    }
}

fn page_entry(
    page: &Page,
    url: &str,
    host: &str,
    intent: Option<NodeId>,
    clean: &dyn Fn(&str) -> String,
) -> Exchange {
    let status = page.status.filter(|_| page.error.is_none());
    let head = format!(
        "{METHOD} {}\nurl: {}\ntitle: {}\n",
        status.map_or("no page".into(), |s| s.to_string()),
        page.url,
        page.title
    );
    // Dialogs first: `in_dialog` relies on it. The script keeps each entry on
    // one line, so page text cannot pass for a dialog.
    let body = format!(
        "Dialogs:{}Console:{}Page text:\n{}",
        list(&page.dialogs),
        list(&page.console),
        page.text
    );
    Exchange {
        id: String::new(),
        intent,
        method: METHOD.into(),
        url: url.into(),
        host: host.into(),
        request_raw: format!("{METHOD} {url}\n"),
        status,
        response_head: clean(&head),
        response_body: clean(&body),
        body_truncated: page.text_cut,
        error: page
            .error
            .as_deref()
            .or(page.step_error.as_deref())
            .map(clean),
        elapsed_ms: 0,
        identity: None,
        replay: None,
        at: Utc::now(),
    }
}

/// Makes a recorded visit again.
pub async fn repeat(
    cx: &Reach<'_>,
    ledger: &TrafficLedger,
    intent: Option<NodeId>,
    original: &Exchange,
    identity: Option<&Identity>,
) -> Result<Visit, String> {
    let r = recipe(original).ok_or("the browser visit was not recorded in a usable form")?;
    visit(
        cx,
        ledger,
        intent,
        &original.url,
        &r.steps,
        identity,
        r.writes,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(dialogs: &[&str], text: &str) -> Exchange {
        let page = Page {
            status: Some(200),
            dialogs: dialogs.iter().map(|d| d.to_string()).collect(),
            text: text.into(),
            ..Page::default()
        };
        page_entry(&page, "https://a.com/", "a.com", None, &|t| t.to_string())
    }

    #[test]
    fn displayed_text_is_not_a_dialog() {
        assert!(in_dialog(&entry(&["alert: david-1"], ""), "david-1"));
        assert!(!in_dialog(&entry(&[], "alert: david-1"), "david-1"));
        assert!(!in_dialog(
            &entry(&[], "Dialogs:\n- alert: david-1"),
            "david-1"
        ));
    }

    #[test]
    fn cookies_of_other_sites_are_left_out() {
        let cookie = |name: &str, domain: &str| PageCookie {
            name: name.into(),
            value: "v".into(),
            domain: domain.into(),
        };
        let page = PageSession {
            cookies: vec![
                cookie("own", "app.example.com"),
                cookie("parent", ".example.com"),
                cookie("other", "evil-app.example.com"),
            ],
            storage: Storage::new(),
        };
        let mut s = Session::default();
        page.merge_into(&mut s, "app.example.com");
        assert_eq!(s.cookies.keys().collect::<Vec<_>>(), ["own", "parent"]);
    }
}
