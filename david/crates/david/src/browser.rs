//! `open_in_browser`: a page as a visitor's browser shows it.
//!
//! The browser is Prowl's: Chromium in Judah's probe sandbox, whose only way
//! out is the relay that checks scope and records every request. So pages of a
//! target never load next to David's own keys. David's script drives it; the
//! model only fills in the page, the steps and the values.
//!
//! Whether injected script ran is not left to the model either. A payload has
//! to show the result of a calculation in an alert. A page that only repeats
//! the payload shows the calculation, never its result.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use david_core::{Exchange, Replayable, VISIT, Visit};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::identities::scrub;
use crate::prove::{Sender, settle_identity};
use crate::sandbox::{Job, Work, to_exchange};
use crate::tools::OpenInBrowserInput;

const SCRIPT: &str = include_str!("browse.py");
const TIMEOUT_SECS: f64 = 100.0;
const STEPS_MAX: usize = 12;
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
pub fn recipe(i: OpenInBrowserInput, calculation: (String, String)) -> Result<Value, String> {
    let base = page_url(&i.url)?;
    if i.steps.len() > STEPS_MAX {
        return Err(format!("at most {STEPS_MAX} steps per visit"));
    }
    let mut steps = Vec::new();
    for (n, s) in i.steps.into_iter().enumerate() {
        let action = s.action.trim().to_ascii_lowercase();
        let fail = |why: &str| Err(format!("step {}: {why}", n + 1));
        let selector = s.selector.filter(|s| !s.trim().is_empty());
        let mut value = s.value;
        match action.as_str() {
            "fill" | "click" | "select" if selector.is_none() => {
                return fail("give the element's selector");
            }
            "fill" | "select" | "press" | "goto" | "wait" if value.is_none() => {
                return fail("give value");
            }
            "goto" => {
                let to = value.as_deref().unwrap_or_default();
                let to = base.join(to).map_err(|e| e.to_string())?;
                page_url(to.as_str())?;
                value = Some(to.into());
            }
            "wait" => match value.as_deref().unwrap_or_default().trim().parse::<u64>() {
                Ok(ms) => value = Some(ms.min(10_000).to_string()),
                Err(_) => return fail("value is a number of milliseconds"),
            },
            "fill" | "click" | "press" | "select" => {}
            _ => return fail("action is fill, click, press, select, goto or wait"),
        }
        steps.push(json!({ "action": action, "selector": selector, "value": value }));
    }
    let storage: Vec<(String, String)> = i
        .local_storage
        .into_iter()
        .map(|e| (e.name, e.value))
        .collect();
    Ok(json!({
        "steps": steps,
        "local_storage": storage,
        "find": i.find.filter(|f| !f.is_empty()),
        "wait_ms": i.wait_ms.unwrap_or(1_500).min(10_000),
        "calculation": calculation.0,
        "result": calculation.1,
    }))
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

/// What `browse.py` prints.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Seen {
    status: Option<u16>,
    url: String,
    title: String,
    text: String,
    cut: bool,
    html: Vec<String>,
    fields: Vec<String>,
    alerts: Vec<Alert>,
    errors: Vec<String>,
    error: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Alert {
    kind: String,
    message: String,
    url: String,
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
    let sandbox = s
        .sandbox
        .ok_or("this needs the browser of the sandbox, which is not configured")?;
    let url = url.trim();
    let page = page_url(url)?;
    let host = host_of(&page);
    let mut hosts = vec![host.clone()];
    for step in recipe["steps"].as_array().into_iter().flatten() {
        if step["action"] == "goto" {
            hosts.push(host_of(&page_url(step["value"].as_str().unwrap_or(""))?));
        }
    }
    if let Some(h) = hosts.iter().find(|h| !s.net.scope().allows(h)) {
        return Err(format!("{h} is out of scope"));
    }

    // The account's session is added here and is not part of the recipe.
    let who = s.identities.resolve_name(identity)?;
    let mut headers = Vec::new();
    if let Some(id) = &who {
        id.apply(&mut headers);
    }
    let token = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.rsplit(' ').next().unwrap_or(v).to_string());
    let mut cookies: Vec<(String, String)> = Vec::new();
    headers.retain(|(k, v)| {
        if !k.eq_ignore_ascii_case("cookie") {
            return true;
        }
        cookies.extend(
            v.split("; ")
                .filter_map(|c| c.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string())),
        );
        false
    });
    let mut job = recipe.clone();
    for entry in job["local_storage"].as_array_mut().into_iter().flatten() {
        let value = entry[1].as_str().unwrap_or_default().to_string();
        if value.contains("{token}") {
            let token = token
                .as_deref()
                .ok_or("{token} needs as_identity with an account that has a token")?;
            entry[1] = json!(value.replace("{token}", token));
        }
    }
    // What the site itself put there when the operator signed in.
    if let (Some(id), Some(own)) = (&who, job["local_storage"].as_array_mut()) {
        for (k, v) in id.storage(&page.origin().ascii_serialization()) {
            if !own.iter().any(|e| e[0] == **k) {
                own.push(json!([k, v]));
            }
        }
    }
    job["url"] = json!(url);
    job["origin"] = json!(page.origin().ascii_serialization());
    job["cookies"] = json!(cookies);
    job["headers"] = json!(headers);
    let script = SCRIPT.replace("@JOB@", &STANDARD.encode(job.to_string()));

    let gov = s.net.governor();
    gov.wait_until_clear(&host).await?;
    let l = gov.limits();
    let started = std::time::Instant::now();
    let res = sandbox
        .run(&Job {
            work: Work::Browser {
                script: &script,
                pacing: json!({
                    "rate_per_second": l.rate,
                    "burst": l.burst,
                    "max_concurrent": l.max_in_flight,
                    "backoff_base_seconds": l.backoff_base.as_secs_f64(),
                    "backoff_cap_seconds": l.backoff_max.as_secs_f64(),
                    "max_wait_seconds": l.max_wait.as_secs_f64(),
                }),
            },
            rules: &s.net.scope().sandbox_rules(),
            allow_writes: changes_data,
            timeout_secs: TIMEOUT_SECS,
            workspace: "",
        })
        .await?;

    let mut requests: Vec<String> = Vec::new();
    let mut made = Vec::new();
    for raw in &res.exchanges {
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
            settle_identity(s.identities, id, &mut ex);
            // A repeat gets the account's current session.
            if let Some(r) = &mut ex.replay {
                r.headers.retain(|(k, _)| {
                    !k.eq_ignore_ascii_case("cookie")
                        && !headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(k))
                });
            }
        }
        let secrets = s.identities.configured_secrets();
        let holds_secret = ex.replay.as_ref().is_some_and(|r| {
            let body = r.body.as_deref().unwrap_or_default();
            secrets.iter().any(|(v, _)| {
                body.contains(v.as_str()) || r.headers.iter().any(|(_, h)| h.contains(v.as_str()))
            })
        });
        if holds_secret {
            ex.replay = None;
        }
        let line = format!("{} {} -> {}", ex.method, ex.url, ex.status.unwrap_or(0));
        let id = s.ledger.record(ex);
        made.push(id.clone());
        // An app often asks for the same thing several times.
        if !requests.iter().any(|r| r.ends_with(&format!(": {line}"))) {
            requests.push(format!("{id}: {line}"));
        }
    }

    let secrets = s.identities.secrets();
    let seen: Seen = match res.stdout.lines().last().map(serde_json::from_str) {
        Some(Ok(seen)) => seen,
        _ => {
            let why = res.error.unwrap_or_else(|| {
                let last = res.stderr.lines().rev().find(|l| !l.trim().is_empty());
                last.unwrap_or("it printed no result").to_string()
            });
            return Err(format!(
                "the browser did not work: {}",
                scrub(&why, &secrets)
            ));
        }
    };

    let result = recipe["result"].as_str().unwrap_or_default();
    let in_scope = |u: &str| page_url(u).is_ok_and(|u| s.net.scope().allows(&host_of(&u)));
    let ran: Vec<String> = seen
        .alerts
        .iter()
        .filter(|a| !result.is_empty() && a.message.contains(result) && in_scope(&a.url))
        .map(|a| format!("{} at {}", a.message, a.url))
        .collect();

    let mut head = format!(
        "Page opened in a browser, status {}\nended at: {}\nscript ran: {}\n",
        seen.status.map_or("none".into(), |s| s.to_string()),
        seen.url,
        if ran.is_empty() { "no" } else { "yes" },
    );
    for a in &seen.alerts {
        head.push_str(&format!("{} on {}: {:?}\n", a.kind, a.url, a.message));
    }
    let mut body = format!("title: {}\n{}", seen.title, seen.text);
    if seen.cut {
        body.push_str("\n[text cut short]");
    }
    for h in &seen.html {
        body.push_str(&format!("\n--- html ---\n{h}"));
    }
    let (head, body) = (scrub(&head, &secrets), scrub(&body, &secrets));

    let mut shown = head.clone();
    if let Some(e) = &seen.error {
        shown.push_str(&format!("NOT FINISHED: {}\n", scrub(e, &secrets)));
    }
    let calculation = recipe["calculation"].as_str().unwrap_or_default();
    if ran.is_empty() && seen.alerts.iter().any(|a| a.message.contains(calculation)) {
        shown.push_str(
            "An alert showed the calculation as text and not its result: the payload was \
             repeated, or it has quotes around the calculation.\n",
        );
    }
    shown.push_str(&body);
    let mut list = |name: &str, lines: &[String]| {
        if !lines.is_empty() {
            let lines = scrub(&lines.join("\n- "), &secrets);
            shown.push_str(&format!("\n\n{name}:\n- {lines}"));
        }
    };
    list("fields, buttons and links (as selectors)", &seen.fields);
    list("script errors", &seen.errors);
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
        body_truncated: seen.cut,
        error: seen.error.map(|e| scrub(&e, &secrets)),
        elapsed_ms: started.elapsed().as_millis() as u64,
        identity: who.map(|i| i.name.clone()),
        replay: Some(Replayable::default()),
        visit: Some(Visit {
            recipe: recipe.clone(),
            changes_data,
            ran: ran.iter().map(|r| scrub(r, &secrets)).collect(),
            requests: made,
        }),
        probe: None,
        callback: None,
        received: None,
        at: Utc::now(),
    });
    Ok((id, shown))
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
        // The second is Chromium's own, not the page's.
        e["allowed"] == false && e["host"] != "content-autofill.googleapis.com"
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
    use crate::tools::BrowserStepInput;

    fn with(action: &str, selector: Option<&str>, value: Option<&str>) -> Result<Value, String> {
        recipe(
            OpenInBrowserInput {
                url: "http://a.example.com/app/#/x".into(),
                steps: vec![BrowserStepInput {
                    action: action.into(),
                    selector: selector.map(str::to_string),
                    value: value.map(str::to_string),
                }],
                ..Default::default()
            },
            calculation("run"),
        )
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
        assert!(with("fill", None, Some("x")).is_err());
        assert!(with("fill", Some("#q"), None).is_err());
        assert!(with("eval", None, Some("1")).is_err());
        assert!(with("wait", None, Some("soon")).is_err());
        assert!(with("goto", None, Some("javascript:alert(1)")).is_err());
        let r = with("goto", None, Some("/next")).unwrap();
        assert_eq!(r["steps"][0]["value"], "http://a.example.com/next");
        assert!(with("click", Some("text=Go"), None).is_ok());
    }

    #[test]
    fn the_job_cannot_leave_its_place_in_the_script() {
        assert_eq!(SCRIPT.matches("@JOB@").count(), 1);
    }
}
