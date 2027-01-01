//! `open_in_browser`: a page as a visitor's browser shows it.
//!
//! `david-browser` drives Chromium in Judah's probe sandbox, whose only way out
//! is the relay that checks scope and records every request. So pages of a
//! target never load next to David's own keys. The model only gives the page,
//! the steps and the values.
//!
//! Whether injected script ran is not left to the model either. A payload has
//! to show the result of a calculation in an alert. A page that only repeats
//! the payload shows the calculation, never its result. A visit in which the
//! model ran script itself (`eval`) shows nothing either way.

use chrono::Utc;
use david_browser::{Report, Session, Step};
use david_core::{Exchange, Replayable, VISIT, Visit};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use std::sync::Arc;

use crate::identities::{Identity, LoginSpec, scrub};
use crate::prove::{Sender, replayable};
use crate::sandbox::{Job, Work, to_exchange};
use crate::tools::OpenInBrowserInput;

const TIMEOUT_SECS: f64 = 100.0;
const REQUESTS_LISTED: usize = 20;

/// The calculation a run's payloads must show, and its result. It follows from
/// the run id, so a resumed run knows what an earlier part stored.
pub fn calculation(run_id: &str) -> (String, String) {
    let hash = run_id.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    let part = |n: u64| 10_000 + n % 90_000;
    let (a, b) = (part(hash), part(hash >> 32));
    (format!("{a}*{b}"), (a * b).to_string())
}

/// What the browser is to do, kept with the visit so it can be done again.
/// The account's session is never part of it.
#[derive(Debug, Serialize, Deserialize)]
struct Recipe {
    /// Begins with opening the page.
    steps: Vec<Step>,
    local_storage: Vec<(String, String)>,
    calculation: String,
    result: String,
}

pub fn recipe(i: OpenInBrowserInput, calculation: (String, String)) -> Result<Value, String> {
    let base = page_url(&i.url)?;
    let mut steps = vec![Step::Open {
        url: i.url.trim().to_string(),
    }];
    for mut step in i.steps {
        if let Step::Open { url } = &mut step {
            let to = base
                .join(url.trim())
                .map_err(|e| format!("{url:?} is not a URL: {e}"))?;
            *url = page_url(to.as_str())?.into();
        }
        steps.push(step);
    }
    let violations = david_browser::violations(&steps);
    if !violations.is_empty() {
        return Err(format!("steps refused: {}", violations.join("; ")));
    }
    let recipe = Recipe {
        steps,
        local_storage: i
            .local_storage
            .into_iter()
            .map(|e| (e.name, e.value))
            .collect(),
        calculation: calculation.0,
        result: calculation.1,
    };
    serde_json::to_value(recipe).map_err(|e| e.to_string())
}

fn page_url(text: &str) -> Result<Url, String> {
    let url = Url::parse(text.trim()).map_err(|e| format!("{text:?} is not a URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(format!("{text:?} is not an http or https URL"));
    }
    Ok(url)
}

fn host_of(url: &Url) -> String {
    url.host_str()
        .unwrap_or_default()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase()
}

/// Opens a page, records the visit and its requests, and returns the visit's
/// id with what to show the model. The caller has cleared `changes_data`.
pub async fn open(
    s: &Sender<'_>,
    url: &str,
    identity: Option<&str>,
    recipe: &Value,
    changes_data: bool,
) -> Result<(String, String), String> {
    let who = s.identities.resolve_name(identity)?;
    let v = visit(s, url, who, recipe, changes_data, By::Steps).await?;
    Ok((v.id, v.shown))
}

/// What a visit came to.
pub struct Visited {
    pub id: String,
    pub shown: String,
    pub error: Option<String>,
    /// Password fields in the page at the end.
    pub password_fields: usize,
    /// Whether the step that fills in the password was reached.
    pub password_sent: bool,
    /// Why a person's visit ended, unless they ended it.
    pub left: Option<String>,
}

/// Signs an account in: `steps` hold placeholders for the values of `login`,
/// and `trial` takes over the session that the site issues.
pub async fn sign_in(
    s: &Sender<'_>,
    page: &str,
    steps: Vec<Step>,
    trial: &Arc<Identity>,
    login: &LoginSpec,
) -> Result<Visited, String> {
    let input = OpenInBrowserInput {
        url: page.to_string(),
        as_identity: None,
        steps,
        local_storage: Vec::new(),
        changes_data: true,
    };
    let recipe = recipe(input, Default::default())?;
    let by = By::Password(login);
    visit(s, page, Some(trial.clone()), &recipe, true, by).await
}

/// Who acts in a visit.
#[derive(Clone, Copy)]
enum By<'a> {
    Steps,
    /// The steps sign the account in with this.
    Password(&'a LoginSpec),
    /// A person signs it in, in the browser of this secret name.
    Person(&'a str),
}

/// Lets a person drive the browser; `trial` takes over the session.
pub async fn by_person(
    s: &Sender<'_>,
    page: &str,
    trial: &Arc<Identity>,
    live: &str,
) -> Result<Visited, String> {
    let input = OpenInBrowserInput {
        url: page.to_string(),
        as_identity: None,
        steps: Vec::new(),
        local_storage: Vec::new(),
        changes_data: true,
    };
    let recipe = recipe(input, Default::default())?;
    visit(
        s,
        page,
        Some(trial.clone()),
        &recipe,
        true,
        By::Person(live),
    )
    .await
}

/// An address without the values a sign-in passes on in it.
fn plain_address(text: &str, base: Option<&Url>) -> Option<String> {
    const SECRET: &[&str] = &[
        "pass", "pwd", "otp", "code", "token", "secret", "ticket", "saml", "state", "sid",
    ];
    let mut url = match base {
        Some(b) => b.join(text).ok()?,
        None => Url::parse(text).ok()?,
    };
    // Some sign-ins hand over the token there.
    if url.fragment().is_some_and(|f| f.contains('=')) {
        url.set_fragment(None);
    }
    if url.query().is_some() {
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| {
                let low = k.to_ascii_lowercase();
                let hide = SECRET.iter().any(|s| low.contains(s));
                let v = if hide {
                    "hidden".into()
                } else {
                    v.into_owned()
                };
                (k.into_owned(), v)
            })
            .collect();
        url.query_pairs_mut().clear().extend_pairs(pairs);
    }
    Some(url.into())
}

/// Takes what a person typed out of a recorded request, and what may be a
/// session out of its answer.
fn hide_typed(raw: &mut Value) {
    let at = raw["request"]["url"]
        .as_str()
        .and_then(|u| Url::parse(u).ok());
    if let Some(u) = at.as_ref().and_then(|u| plain_address(u.as_str(), None)) {
        raw["request"]["url"] = json!(u);
    }
    for side in ["request", "response"] {
        for (k, v) in raw[side]["headers"].as_object_mut().into_iter().flatten() {
            let address = ["location", "referer"]
                .iter()
                .any(|h| k.eq_ignore_ascii_case(h));
            if address && let Some(u) = v.as_str().and_then(|t| plain_address(t, at.as_ref())) {
                *v = json!(u);
            }
        }
    }
    if raw["request"]["method"] == "GET" {
        return;
    }
    if let Some(body) = raw["request"]["body"].as_str().filter(|b| !b.is_empty()) {
        raw["request"]["body"] = json!(without_values(body));
    }
    if let Some(body) = raw["response"]["body"].as_str() {
        raw["response"]["body"] = json!(crate::logins::masked(body));
    }
}

/// The names in a body; only their values are what somebody typed.
fn without_values(body: &str) -> String {
    fn clear(v: &mut Value) {
        match v {
            Value::Object(m) => m.values_mut().for_each(clear),
            Value::Array(a) => a.iter_mut().for_each(clear),
            other => *other = json!("[hidden]"),
        }
    }
    if let Ok(mut v) = serde_json::from_str::<Value>(body)
        && (v.is_object() || v.is_array())
    {
        clear(&mut v);
        return v.to_string();
    }
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-.[]%$:".contains(c);
    let names: Option<Vec<&str>> = body
        .split('&')
        .map(|p| Some(p.split_once('=')?.0).filter(|k| !k.is_empty() && k.chars().all(plain)))
        .collect();
    match names {
        Some(names) => {
            let pairs: Vec<String> = names.iter().map(|n| format!("{n}=[hidden]")).collect();
            pairs.join("&")
        }
        None => format!("[hidden: {} bytes]", body.len()),
    }
}

async fn visit(
    s: &Sender<'_>,
    url: &str,
    who: Option<Arc<Identity>>,
    recipe: &Value,
    changes_data: bool,
    by: By<'_>,
) -> Result<Visited, String> {
    let signing = !matches!(by, By::Steps);
    // What is known of the account's password is hidden either way.
    let login = who
        .as_ref()
        .filter(|_| signing)
        .and_then(|i| i.login.clone());
    let hide = |t: &str, name: &str| login.as_ref().map_or(t.to_string(), |l| l.hide(name, t));
    let sandbox = s
        .sandbox
        .ok_or("this needs the browser of the sandbox, which is not configured")?;
    let url = url.trim();
    let host = host_of(&page_url(url)?);
    let todo: Recipe = serde_json::from_value(recipe.clone())
        .map_err(|_| "the visit was recorded by an earlier version and cannot be repeated")?;
    for step in &todo.steps {
        if let Step::Open { url } = step {
            let h = host_of(&page_url(url)?);
            if !s.net.scope().allows(&h) {
                return Err(format!("{h} is out of scope"));
            }
        }
    }

    let mut session = who
        .as_ref()
        .map(|id| id.browser_session())
        .unwrap_or_default();
    session.signing_in = signing;
    let steps = match by {
        By::Password(l) => crate::logins::filled_steps(&todo.steps, l),
        _ => todo.steps.clone(),
    };
    // Entries that hold the session, which the app may renew.
    let mut own_entries = Vec::new();
    for (name, value) in &todo.local_storage {
        let mut value = value.clone();
        if value.contains("{token}") {
            let token = who
                .as_ref()
                .and_then(|id| id.token())
                .ok_or("{token} needs as_identity with an account that has a token")?;
            value = value.replace("{token}", &token);
            own_entries.push(name.clone());
        }
        session.local_storage.insert(name.clone(), value);
    }

    let gov = s.net.governor();
    gov.wait_until_clear(&host).await?;
    let l = gov.limits();
    let started = std::time::Instant::now();
    let pacing = json!({
        "rate_per_second": l.rate,
        "burst": l.burst,
        "max_concurrent": l.max_in_flight,
        "backoff_base_seconds": l.backoff_base.as_secs_f64(),
        "backoff_cap_seconds": l.backoff_max.as_secs_f64(),
        "max_wait_seconds": l.max_wait.as_secs_f64(),
    });
    // Values from before and after the visit: it may renew the session.
    let (mut secrets, mut configured) = (s.identities.secrets(), s.identities.configured_secrets());
    let mut res = sandbox
        .run(&Job {
            work: Work::Browser {
                steps: &steps,
                session: (session != Session::default()).then_some(&session),
                pacing: &pacing,
                live: match by {
                    By::Person(live) => Some(live),
                    _ => None,
                },
            },
            rules: &s.net.scope().sandbox_rules(),
            allow_writes: changes_data,
            timeout_secs: match by {
                By::Person(_) => crate::takeover::SECONDS,
                _ => TIMEOUT_SECS,
            },
            workspace: &sandbox.visits,
        })
        .await?;
    let mut seen: Option<Report> = serde_json::from_str(res.stdout.trim()).ok();
    if let Some(changes) = seen.as_mut().and_then(|r| r.session.take())
        && let Some(id) = &who
    {
        match signing {
            true => id.adopt_browser(changes),
            false => id.absorb_browser(&session, changes, &own_entries),
        }
    }
    if let Some(id) = who.as_ref().filter(|_| signing) {
        learn_token(id, &res.exchanges);
        let own = id.secrets();
        secrets.extend(own.iter().cloned());
        configured.extend(own);
        // A label repeats what was typed.
        for (done, step) in seen.iter_mut().flat_map(|r| &mut r.steps).zip(&todo.steps) {
            done.step = step.label();
            done.result = hide(&done.result, &id.name);
        }
    }
    for (list, new) in [
        (&mut secrets, s.identities.secrets()),
        (&mut configured, s.identities.configured_secrets()),
    ] {
        list.extend(new);
        list.sort_by_key(|(v, _)| std::cmp::Reverse(v.len()));
    }

    let mut requests: Vec<String> = Vec::new();
    let mut made = Vec::new();
    for raw in &mut res.exchanges {
        if let Some(id) = &who {
            id.label_recorded(raw);
        }
        if matches!(by, By::Person(_)) {
            hide_typed(raw);
        }
        let Some(mut ex) = to_exchange(raw, s.intent) else {
            continue;
        };
        gov.note_burst(&ex.host, 1);
        gov.record(&ex.host, ex.status, None);
        // Pages load the same scripts, styles and images every time.
        if is_static(&ex) {
            continue;
        }
        if let Some(id) = &who {
            ex.identity = Some(id.name.clone());
            // A repeat gets the account's current session.
            if let Some(r) = &mut ex.replay {
                r.headers.retain(|(k, _)| !id.carries(k));
            }
        }
        ex.replay = ex.replay.and_then(|r| {
            replayable(
                &configured,
                &r.headers,
                r.body.as_deref().map(str::as_bytes),
            )
        });
        if let Some(id) = who.as_ref().filter(|_| signing) {
            if ex.method != "GET" || matches!(by, By::Person(_)) {
                ex.replay = None;
            }
            ex.request_raw = hide(&ex.request_raw, &id.name);
            ex.url = hide(&ex.url, &id.name);
        }
        for part in [
            &mut ex.url,
            &mut ex.request_raw,
            &mut ex.response_head,
            &mut ex.response_body,
        ] {
            *part = scrub(part, &secrets);
        }
        let line = format!("{} {} -> {}", ex.method, ex.url, ex.status.unwrap_or(0));
        let id = s.ledger.record(ex);
        made.push(id.clone());
        // An app often asks for the same thing several times.
        if !requests.iter().any(|r| r.ends_with(&format!(": {line}"))) {
            requests.push(format!("{id}: {line}"));
        }
    }

    let Some(seen) = seen else {
        let last = res.stderr.lines().rev().find(|l| !l.trim().is_empty());
        let why = res.error.as_deref().or(last);
        return Err(format!(
            "the browser did not work: {}",
            scrub(why.unwrap_or("it printed no result"), &secrets)
        ));
    };
    if let (Some(e), 0) = (&seen.error, seen.steps.len()) {
        return Err(format!("the browser did not work: {}", scrub(e, &secrets)));
    }

    let mut seen = seen;
    if matches!(by, By::Person(_)) {
        seen.url = plain_address(&seen.url, None).unwrap_or_default();
    }
    let evaluated = todo.steps.iter().any(|s| matches!(s, Step::Eval { .. }));
    let in_scope = |u: &str| page_url(u).is_ok_and(|u| s.net.scope().allows(&host_of(&u)));
    let shows_result: Vec<_> = seen
        .dialogs
        .iter()
        .filter(|d| !todo.result.is_empty() && d.message.contains(&todo.result) && in_scope(&d.url))
        .map(|d| format!("{} at {}", d.message, d.url))
        .collect();
    let ran = if evaluated {
        Vec::new()
    } else {
        shows_result.clone()
    };

    let mut head = format!(
        "Page opened in a browser, status {}\nended at: {}\nscript ran: {}\n",
        seen.status.map_or("none".into(), |s| s.to_string()),
        seen.url,
        if ran.is_empty() { "no" } else { "yes" },
    );
    for d in &seen.dialogs {
        head.push_str(&format!("{} on {}: {:?}\n", d.kind, d.url, d.message));
    }
    let cut = seen.text.ends_with("[...]");
    let mut body = format!("title: {}\n{}", seen.title, seen.text);
    // Only what the page showed: a label repeats what the model typed, and an
    // eval returns what it asked for.
    for (n, (done, step)) in seen.steps.iter().zip(&todo.steps).enumerate() {
        if done.ok && matches!(step, Step::Read { .. }) {
            body.push_str(&format!(
                "\n--- read in step {} ---\n{}",
                n + 1,
                done.result
            ));
        }
    }
    let (head, body) = (scrub(&head, &secrets), scrub(&body, &secrets));

    let failed = seen.steps.iter().enumerate().find(|(_, s)| !s.ok);
    let error = failed
        .map(|(n, s)| format!("step {} ({}) failed: {}", n + 1, s.step, s.result))
        .or(seen.error.clone())
        .map(|e| scrub(&e, &secrets));
    let mut shown = head.clone();
    if let Some(id) = &who {
        shown.push_str(&format!("signed in as {}\n", id.name));
    }
    if let Some(e) = &error {
        shown.push_str(&format!("NOT FINISHED: {e}\n"));
    }
    if evaluated && !shows_result.is_empty() {
        shown.push_str(
            "An alert showed the calculation's result, but the visit has an eval step, which could \
             have shown it itself. Repeat the visit without eval.\n",
        );
    } else if ran.is_empty()
        && seen
            .dialogs
            .iter()
            .any(|d| d.message.contains(&todo.calculation))
    {
        shown.push_str(
            "An alert showed the calculation as text and not its result: the payload was \
             repeated, or it has quotes around the calculation.\n",
        );
    }
    shown.push_str(&scrub(&seen.steps_text(), &secrets));
    shown.push_str(&scrub(
        &format!("title: {}\n{}", seen.title, seen.text),
        &secrets,
    ));
    if !seen.elements.is_empty() {
        let elements = scrub(&seen.elements, &secrets);
        shown.push_str(&format!("\n\nlinks, buttons and fields:\n{elements}"));
    }
    let mut list = |name: &str, lines: &[String]| {
        if !lines.is_empty() {
            let lines = scrub(&lines.join("\n- "), &secrets);
            shown.push_str(&format!("\n\n{name}:\n- {lines}"));
        }
    };
    list("script errors and console", &seen.console);
    let more = requests.len().saturating_sub(REQUESTS_LISTED);
    list(
        "requests (scripts, styles and images are left out)",
        &requests[..requests.len() - more],
    );
    if more > 0 {
        list("not listed", &[format!("{more} more requests")]);
    }
    let refused = refused(&res.egress);
    list(
        if changes_data {
            "refused by the sandbox"
        } else {
            "refused by the sandbox (changes_data lets requests that change data out)"
        },
        &refused,
    );

    let over = res.refused_over_limit();
    if over > 0 {
        shown.push_str(&format!(
            "\n\nThe limit of requests per visit was reached and {over} later request(s) were \
             refused, so this result is partial."
        ));
    }

    let fills_password =
        |s: &Step| matches!(s, Step::Fill { text, .. } if text.contains("{{password}}"));
    let password_sent = matches!(by, By::Password(_))
        && todo
            .steps
            .iter()
            .position(fills_password)
            .is_some_and(|at| seen.steps.get(at).is_some_and(|s| s.ok));
    let password_fields = seen
        .elements
        .lines()
        .filter(|l| l.contains("type=password"))
        .count();
    let failure = error.clone();
    let id = s.ledger.record(Exchange {
        id: String::new(),
        intent: s.intent,
        method: VISIT.into(),
        url: url.into(),
        host,
        request_raw: format!("{VISIT} {url}\n\n{recipe:#}"),
        status: seen.status,
        response_head: head,
        response_body: body,
        body_truncated: cut,
        error,
        elapsed_ms: started.elapsed().as_millis() as u64,
        identity: who.map(|i| i.name.clone()),
        replay: Some(Replayable::default()),
        visit: Some(Visit {
            recipe: recipe.clone(),
            changes_data,
            ran: ran.iter().map(|r| scrub(r, &secrets)).collect(),
            requests: made,
        }),
        callback: None,
        timed: None,
        probe: None,
        desync: None,
        received: None,
        at: Utc::now(),
    });
    Ok(Visited {
        id,
        shown,
        error: failure,
        password_fields,
        password_sent,
        left: seen.left,
    })
}

/// Finds the token an app got while signing in: the one it sent afterwards, or
/// else the one in the answer to a request that sent something.
fn learn_token(id: &Identity, exchanges: &[Value]) {
    let sent = exchanges.iter().rev().find_map(|raw| {
        let headers = raw["request"]["headers"].as_object()?;
        let (_, v) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))?;
        v.as_str().filter(|v| v.len() > 12).map(str::to_string)
    });
    let issued = || {
        exchanges.iter().rev().find_map(|raw| {
            let sends = raw["request"]["method"]
                .as_str()
                .is_some_and(|m| m != "GET");
            let ok = raw["response"]["status"].as_u64().is_some_and(|s| s < 300);
            let body = raw["response"]["body"].as_str().filter(|_| sends && ok)?;
            crate::sessions::token_in(body).map(|t| format!("Bearer {t}"))
        })
    };
    if let Some(v) = sent.or_else(issued) {
        id.set_header("Authorization", v);
    }
}

fn is_static(ex: &Exchange) -> bool {
    let kind = ex
        .response_head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    ex.method == "GET"
        && matches!(ex.status, Some(200 | 304))
        // An SVG can hold script.
        && !kind.contains("svg")
        && (["image/", "font/", "text/css"].iter().any(|k| kind.starts_with(k))
            || kind.contains("javascript")
            || kind.contains("font"))
}

/// What the relay kept back, each once, with its reason.
fn refused(egress: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let refused = egress.iter().filter(|e| {
        // Chromium's own requests are not the page's.
        let host = e["host"].as_str().unwrap_or_default();
        let own = host == "content-autofill.googleapis.com" || host.ends_with(".gvt1.com");
        e["allowed"] == false && !own
    });
    for e in refused {
        let of = |k: &str| e[k].as_str().unwrap_or("?").to_string();
        let line = format!("{} {}: {}", of("method"), of("host"), of("reason"));
        if !out.contains(&line) && out.len() < 10 {
            out.push(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(step: Value) -> Result<Value, String> {
        let input = json!({ "url": "http://a.example.com/app/#/x", "steps": [step] });
        recipe(serde_json::from_value(input).unwrap(), calculation("run"))
    }

    #[test]
    fn a_calculation_belongs_to_its_run() {
        let (text, result) = calculation("run-1");
        let (a, b) = text.split_once('*').unwrap();
        let product = a.parse::<u64>().unwrap() * b.parse::<u64>().unwrap();
        assert_eq!(product.to_string(), result);
        assert_eq!(calculation("run-1"), (text.clone(), result));
        assert_ne!(calculation("run-2").0, text);
    }

    #[test]
    fn steps_are_checked_before_a_browser_starts() {
        let to = |url: &str| with(json!({ "action": "open", "url": url }));
        assert!(to("javascript:alert(1)").is_err());
        assert!(to("file:///etc/passwd").is_err());
        assert!(with(json!({ "action": "wait" })).is_err());
        let r = to("/next").unwrap();
        assert_eq!(r["steps"][0]["url"], "http://a.example.com/app/#/x");
        assert_eq!(r["steps"][1]["url"], "http://a.example.com/next");
        assert!(with(json!({ "action": "click", "selector": "#go" })).is_ok());
    }
}
