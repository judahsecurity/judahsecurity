//! Reads the scripts a page loads, so the endpoints in them are known without
//! a model turn and without the size limit of a recorded response.
//!
//! It runs when a worker's request returns a page or a script. Files are
//! fetched like any other request (scope, pacing, traffic ledger), each once
//! per run, and only from in-scope hosts.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use david_core::{Exchange, NodeId};
use url::Url;

use crate::endpoints::{
    Requested, in_api_description, in_page, in_script, line, scripts_in_page, scripts_in_script,
};
use crate::identities::Identity;
use crate::net::{HttpCall, take_body};
use crate::prove::{replayable, settle_identity};
use crate::run::Run;

/// Bytes of one script that are read. Large bundles are a few megabytes.
const SCRIPT_MAX: usize = 8 * 1024 * 1024;
/// Script files read after one response. The next page goes on from there.
const FILES_MAX: usize = 40;
/// Script files asked for after one response. Names worked out from a bundler's
/// code can be wrong, and each costs the target a request.
const TRIES_MAX: usize = 60;
const TIME_MAX: Duration = Duration::from_secs(60);

#[derive(PartialEq)]
enum Kind {
    Page,
    Script,
    Json,
    Other,
}

fn kind(ex: &Exchange) -> Kind {
    if !matches!(ex.status, Some(200..=299)) {
        return Kind::Other;
    }
    let content_type = ex
        .response_head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();
    if content_type.contains("html") {
        Kind::Page
    } else if content_type.contains("javascript") || content_type.contains("ecmascript") {
        Kind::Script
    } else if content_type.contains("json") {
        Kind::Json
    } else {
        Kind::Other
    }
}

/// Learns the endpoints a worker's response names. Returns a note for the
/// worker if scripts were read.
pub async fn learn(
    run: &Arc<Run>,
    intent: NodeId,
    ex: &Exchange,
    identity: Option<&Identity>,
) -> Option<String> {
    let page = Url::parse(&ex.url).ok()?;
    let mut queue: VecDeque<Url> = VecDeque::new();
    match kind(ex) {
        Kind::Page => {
            let html = ex.response_body.clone();
            let (found, scripts) =
                tokio::task::spawn_blocking(move || (in_page(&html), scripts_in_page(&html)))
                    .await
                    .ok()?;
            add(run, &page, found);
            queue.extend(scripts.iter().filter_map(|s| page.join(s).ok()));
        }
        // Read again in full: the recorded copy may be cut short.
        Kind::Script => queue.push_back(page.clone()),
        Kind::Json => {
            if ex.response_body.contains("\"paths\"")
                && let Ok(doc) = serde_json::from_str(&ex.response_body)
            {
                add(run, &page, in_api_description(&doc));
            }
        }
        Kind::Other => {}
    }

    let started = tokio::time::Instant::now();
    let (mut read, mut tried) = (0, 0);
    while let Some(mut url) = queue.pop_front() {
        let enough = read >= FILES_MAX || tried >= TRIES_MAX;
        if enough || started.elapsed() > TIME_MAX || run.control.stopping() {
            break;
        }
        url.set_fragment(None);
        if run.net.check_url(url.as_str()).is_err()
            || !run
                .endpoints
                .lock()
                .expect("endpoints poisoned")
                .claim(url.as_str())
        {
            continue;
        }
        // The script the worker asked for, if recorded whole, needs no request.
        let source = if url == page && ex.status == Some(200) && !ex.body_truncated {
            Some(ex.response_body.clone())
        } else {
            tried += 1;
            // A session is only sent to the site it was used on.
            let same_site = url.origin() == page.origin();
            fetch(run, intent, &url, identity.filter(|_| same_site)).await
        };
        let Some(source) = source else { continue };
        read += 1;
        // A few megabytes of text take a while; the other workers go on.
        let at = url.clone();
        let (found, scripts, lazy) = tokio::task::spawn_blocking(move || {
            let code = david_core::js::analyze(&source, &at);
            let mut found = in_script(&source);
            found.extend(crate::jsmap::calls(&code));
            // Files a bundler loads only when they are needed.
            let named = code
                .namers
                .iter()
                .flat_map(|n| code.loads.iter().filter_map(|id| n.file(id)));
            let mut lazy: Vec<Url> = named.collect();
            lazy.extend(code.scripts);
            lazy.truncate(FILES_MAX);
            (found, scripts_in_script(&source), lazy)
        })
        .await
        .ok()?;
        add(run, &url, found);
        for s in scripts {
            // `./x` is next to this script, `assets/x` below the page.
            let base = if s.starts_with('.') { &url } else { &page };
            queue.extend(base.join(&s).ok());
        }
        queue.extend(lazy);
    }
    if read == 0 {
        return None;
    }
    let (total, unused) = counts(run);
    Some(format!(
        "[David: read {read} script file(s) of this site in full. {total} endpoints are known now, \
         {unused} of them never requested; list_endpoints shows them with methods and parameters, \
         so there is no need to search the scripts for them.]"
    ))
}

fn add(run: &Run, base: &Url, found: Vec<crate::endpoints::Found>) {
    run.endpoints
        .lock()
        .expect("endpoints poisoned")
        .add(base, found, |h| run.scope.allows(h));
}

/// Fetches one script. The ledger keeps as much of it as of any response.
async fn fetch(
    run: &Run,
    intent: NodeId,
    url: &Url,
    identity: Option<&Identity>,
) -> Option<String> {
    let mut headers = Vec::new();
    let replay = replayable(&run.identities.configured_secrets(), &headers, None);
    if let Some(id) = identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: "GET".into(),
        url: url.to_string(),
        headers,
        body: None,
        redact: run.identities.secrets(),
    };
    let sent = run.net.send_up_to(&call, Some(intent), SCRIPT_MAX).await;
    let answered = matches!(&sent, Ok(ex) if ex.error.is_none()
        && ex.status.is_some_and(|s| s != 429 && s < 500));
    if !answered {
        run.endpoints
            .lock()
            .expect("endpoints poisoned")
            .release(url.as_str());
    }
    let mut ex = sent.ok()?;
    ex.replay = replay;
    if let Some(id) = identity {
        settle_identity(&run.identities, id, &mut ex);
    }
    // A missing file is often answered with the site's start page.
    let is_script = kind(&ex) == Kind::Script;
    // Taken either way, so that the ledger keeps no more than it should.
    let body = take_body(&mut ex);
    let source = is_script.then_some(body);
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    run.ledger.record(ex);
    source
}

/// Every answered request except those of sweeps and those a page made by
/// itself in the browser: neither tests an endpoint.
pub fn requested(run: &Run) -> Vec<Requested> {
    let mut skip = run
        .endpoints
        .lock()
        .expect("endpoints poisoned")
        .sweep_requests();
    for v in run
        .ledger
        .map(|e| e.visit.as_ref().map(|v| v.requests.clone()))
    {
        skip.extend(v.into_iter().flatten());
    }
    run.ledger
        .map(|e| {
            e.status
                .filter(|_| e.visit.is_none() && e.received.is_none() && !skip.contains(&e.id))
                .and_then(|_| Requested::new(&e.method, &e.url))
        })
        .into_iter()
        .flatten()
        .collect()
}

fn counts(run: &Run) -> (usize, usize) {
    let sent = requested(run);
    let map = run.endpoints.lock().expect("endpoints poisoned");
    let all = map.with_use(&sent);
    (all.len(), all.iter().filter(|(_, used)| !used).count())
}

/// How many known endpoints nobody requested, not even in a sweep.
pub fn untouched(run: &Run) -> usize {
    let sent = requested(run);
    let map = run.endpoints.lock().expect("endpoints poisoned");
    let all = map.with_use(&sent);
    let open =
        |(e, used): &&(&crate::endpoints::Endpoint, bool)| !used && map.sweep_of(e).is_none();
    all.iter().filter(open).count()
}

/// Endpoints listed for the planner each round.
const PLANNER_LINES: usize = 80;
/// Endpoints one `list_endpoints` call returns.
const LIST_LINES: usize = 200;

fn shown(run: &Run, lines: &[String]) -> String {
    // The names were written by the target.
    run.boundary.wrap("known endpoints", &lines.join("\n"))
}

/// ` [sweep: alice 200 r12, anonymous 401 r11]`, or nothing.
fn sweep_note(map: &crate::endpoints::EndpointMap, e: &crate::endpoints::Endpoint) -> String {
    let Some(by) = map.sweep_of(e) else {
        return String::new();
    };
    let got: Vec<String> = by
        .iter()
        .map(|(who, s)| format!("{who} {} {}", s.status, s.request))
        .collect();
    format!(" [sweep: {}]", got.join(", "))
}

/// What the planner sees: how much is known, and what was never requested.
pub fn for_planner(run: &Run) -> Option<String> {
    let sent = requested(run);
    let map = run.endpoints.lock().expect("endpoints poisoned");
    let all = map.with_use(&sent);
    if all.is_empty() {
        return None;
    }
    let several = all.iter().any(|(e, _)| e.origin != all[0].0.origin);
    let unused: Vec<String> = all
        .iter()
        .filter(|(_, used)| !used)
        .map(|(e, _)| format!("{}{}", line(e, several), sweep_note(&map, e)))
        .collect();
    let swept = all
        .iter()
        .filter(|(e, used)| !used && map.sweep_of(e).is_some())
        .count();
    let mut s = format!(
        "ENDPOINTS known{}: {}, of which {} were never requested",
        if run.inventory.is_some() {
            " from the site's own pages and scripts and from Judah's inventory"
        } else {
            " from the site's own pages and scripts"
        },
        all.len(),
        unused.len()
    );
    if swept > 0 {
        s.push_str(&format!(
            " by a test; {swept} of those got one GET in a sweep, with the answer shown"
        ));
    }
    if unused.is_empty() {
        s.push('.');
        return Some(s);
    }
    let first = &unused[..unused.len().min(PLANNER_LINES)];
    s.push_str(&format!(
        " (parameters in brackets):\n{}",
        shown(run, first)
    ));
    if unused.len() > first.len() {
        s.push_str(&format!(
            "\n{} more; list_endpoints shows them.",
            unused.len() - first.len()
        ));
    }
    Some(s)
}

/// The `list_endpoints` tool.
pub fn list(run: &Run, filter: Option<&str>, never_requested: bool) -> String {
    let sent = requested(run);
    let map = run.endpoints.lock().expect("endpoints poisoned");
    let want = filter.unwrap_or_default().trim().to_ascii_lowercase();
    let all = map.with_use(&sent);
    let known = all.len();
    let lines: Vec<String> = all
        .into_iter()
        .filter(|(_, used)| !(never_requested && *used))
        .map(|(e, used)| {
            let mark = if used { "requested" } else { "never requested" };
            let sweep = sweep_note(&map, e);
            format!("{} [{mark}]{sweep} from {}", line(e, true), e.source)
        })
        .filter(|l| l.to_ascii_lowercase().contains(&want))
        .collect();
    if lines.is_empty() {
        return format!(
            "no endpoint matches ({known} known). They are read from pages and scripts as workers \
             request them; request the start page if none are known yet"
        );
    }
    let first = &lines[..lines.len().min(LIST_LINES)];
    let mut s = format!(
        "{} endpoint(s), read from the site's code or, where noted, Judah's inventory or earlier runs, so one may not exist or need other \
         parameters. ? means the method is not known.\n{}",
        lines.len(),
        shown(run, first)
    );
    if lines.len() > first.len() {
        s.push_str(&format!(
            "\n{} more; give filter to narrow the list.",
            lines.len() - first.len()
        ));
    }
    s
}
