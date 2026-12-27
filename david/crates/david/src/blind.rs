//! Worker tools for vulnerabilities that the response does not show: callback
//! hosts, and delays that the request asks for.

use std::sync::Arc;
use std::time::{Duration, Instant};

use david_core::NodeId;
use david_core::blind::{
    CALLBACK, Callback, Fill, SCHEDULE, SECONDS, Template, judge_delay, marked,
};
use david_core::proof::Outcome;

use crate::oast::Oast;
use crate::prove::replayable;
use crate::run::{Run, is_safe_method};
use crate::tools::{CheckCallbacksInput, HttpRequestInput, NewCallbackHostInput, TestDelayInput};

const MAX_WAIT: u64 = 60;
/// Hosts described in one answer, and contacts of each.
const HOSTS_SHOWN: usize = 15;
const HITS_SHOWN: usize = 5;

pub const NO_SERVER: &str = "no callback server is configured for this run, so {{CALLBACK}} cannot \
                             be used; test_delay can still show a blind injection";

fn oast(run: &Run) -> Result<&Oast, String> {
    run.oast.as_ref().ok_or_else(|| NO_SERVER.to_string())
}

/// The template of a request that carries `{{CALLBACK}}`, with a new host in it.
pub async fn with_callback(
    run: &Run,
    intent: NodeId,
    i: &HttpRequestInput,
) -> Result<Option<Template>, String> {
    let headers: Vec<(String, String)> = i
        .headers
        .iter()
        .map(|h| (h.name.clone(), h.value.clone()))
        .collect();
    if !marked(CALLBACK, &i.url, &headers, i.body.as_deref()) {
        return Ok(None);
    }
    let host = oast(run)?
        .issue(&run.callbacks, Some(intent), "a request that was not sent")
        .await?;
    Ok(Some(Template {
        url: i.url.clone(),
        headers,
        body: i.body.clone(),
        fill: Fill::Callback(host),
    }))
}

pub async fn new_callback_host(
    run: &Arc<Run>,
    intent: NodeId,
    i: NewCallbackHostInput,
) -> Result<String, String> {
    let purpose: String = i.purpose.trim().chars().take(200).collect();
    let host = oast(run)?
        .issue(&run.callbacks, Some(intent), &purpose)
        .await?;
    Ok(format!(
        "callback host: {host}\nUse it once. A contact with it shows up in check_callbacks as \
         {purpose:?}."
    ))
}

pub async fn check_callbacks(
    run: &Arc<Run>,
    intent: NodeId,
    i: CheckCallbacksInput,
) -> Result<String, String> {
    let oast = oast(run)?;
    let only = i.request_id.as_deref().map(str::trim).unwrap_or_default();
    let mine = |c: &Callback| match only {
        "" => c.intent == Some(intent),
        id => c.used_in == id || c.host == id,
    };
    if !only.is_empty() && !run.callbacks.all().iter().any(mine) {
        return Err(format!(
            "{only} carried no callback host; cite a request sent with {CALLBACK}"
        ));
    }
    let wait = Duration::from_secs(i.wait_seconds.unwrap_or(10).min(MAX_WAIT));
    let started = Instant::now();
    loop {
        oast.poll(&run.callbacks).await?;
        let news = |c: &Callback| mine(c) && !c.hits.is_empty() && !c.told && !c.expected;
        if run.callbacks.all().iter().any(news) || started.elapsed() >= wait {
            break;
        }
        tokio::time::sleep(oast.pace().poll).await;
    }
    let all = run.callbacks.all();
    let (hit, quiet): (Vec<&Callback>, Vec<&Callback>) = all
        .iter()
        .filter(|c| mine(c) && !c.expected)
        .partition(|c| !c.hits.is_empty());
    let mut out = String::new();
    let mut texts = String::new();
    for c in hit.iter().rev().take(HOSTS_SHOWN) {
        out.push_str(&format!(
            "CONTACTED: the host of {} ({}): {} contact(s)\n",
            c.used_in,
            c.host,
            c.hits.len()
        ));
        // A real request says more than the lookups before it.
        let mut hits: Vec<_> = c.hits.iter().collect();
        hits.sort_by_key(|h| h.is_lookup());
        for h in hits.iter().take(HITS_SHOWN) {
            out.push_str(&format!("- {}\n", h.summary()));
        }
        if let Some(h) = hits.first() {
            let part = &h.detail[..h.detail.floor_char_boundary(800)];
            texts.push_str(&format!("--- {} ({}) ---\n{part}\n", c.used_in, h.protocol));
        }
        run.callbacks.mark_told(&c.host);
    }
    if hit.is_empty() {
        out.push_str("No callback");
    } else {
        out.push_str("No contact with the hosts");
    }
    let names: Vec<&str> = quiet
        .iter()
        .rev()
        .take(30)
        .map(|c| c.used_in.as_str())
        .collect();
    match names.is_empty() {
        true => out.push_str(" of any other request.\n"),
        false => out.push_str(&format!(" of {}.\n", names.join(", "))),
    }
    if hit.is_empty() {
        out.push_str(
            "Some targets call back only after minutes, or cannot reach the internet: no callback \
             does not disprove the vulnerability.\n",
        );
    }
    if hit.iter().any(|c| c.hits.iter().all(|h| h.is_lookup())) {
        out.push_str(
            "Where only dns was seen, something resolved the name. That shows a payload that ran \
             a lookup, but not that the target sends requests.\n",
        );
    }
    if !texts.is_empty() {
        out.push_str(&run.boundary.wrap("callbacks", &texts));
    }
    Ok(out)
}

pub async fn test_delay(
    run: &Arc<Run>,
    intent: NodeId,
    i: TestDelayInput,
) -> Result<String, String> {
    let headers: Vec<(String, String)> = i.headers.into_iter().map(|h| (h.name, h.value)).collect();
    if !marked(SECONDS, &i.url, &headers, i.body.as_deref()) {
        return Err(format!(
            "put {SECONDS} where the payload has its number of seconds, such as SLEEP({SECONDS})"
        ));
    }
    let template = Template {
        url: i.url,
        headers,
        body: i.body,
        fill: Fill::Delay(0),
    };
    if template.delay_is_a_plain_value() {
        return Err(format!(
            "{SECONDS} is the whole value of a parameter here. A target that then waits does what \
             it was asked; put it inside an injected payload"
        ));
    }
    let (url, sent_headers, body) = template.filled();
    let (_, host) = run.net.check_url(&url)?;
    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    if replayable(&run.identities.secrets(), &sent_headers, body.as_deref()).is_none() {
        return Err("the request contains a test account's session; use as_identity".into());
    }
    if !is_safe_method(&i.method) {
        crate::worker::acquire_mutation_lease(run, intent, &host).await?;
        run.approver
            .approve(format!(
                "worker n{intent}: up to {} x {} {url} with a delay",
                SCHEDULE.len(),
                i.method.to_ascii_uppercase(),
            ))
            .await?;
    }
    let checker = run.checker(Some(intent));
    let name = identity.map(|id| id.name.as_str());
    let samples = checker.time(&i.method, name, &template).await;
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&host, Some(intent));

    let (outcome, why) = judge_delay(&samples, None);
    let ids = |zero: bool| -> Vec<&str> {
        samples
            .iter()
            .filter(|s| (s.seconds == 0) == zero)
            .filter_map(|s| Some(s.repeat.as_ref().ok()?.id.as_str()))
            .collect()
    };
    let mut out = String::new();
    for s in &samples {
        out.push_str(&match &s.repeat {
            Ok(r) => format!(
                "{}: {} s asked, {} after {:.2} s\n",
                r.id,
                s.seconds,
                r.status.map_or("no response".into(), |c| c.to_string()),
                r.elapsed_ms as f64 / 1000.0
            ),
            Err(e) => format!("{} s asked: not sent: {e}\n", s.seconds),
        });
    }
    out.push_str(&match outcome {
        Outcome::Shown => format!(
            "FOLLOWS: {why}.\nTo record it, cite request_ids [{:?}], leave quotes empty and give \
             control_request_id {:?}; the test is then run again.",
            ids(false).last().copied().unwrap_or_default(),
            ids(true)[0],
        ),
        Outcome::Absent => format!("NO DELAY: {why}. This payload did not run."),
        Outcome::Unclear => format!("UNCLEAR: {why}."),
    });
    Ok(out)
}
