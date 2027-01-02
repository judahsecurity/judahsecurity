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

use crate::endpoints::{Requested, in_page, in_script, line, scripts_in_page, scripts_in_script};
use crate::identities::Identity;
use crate::net::{BODY_STORE_MAX, HttpCall};
use crate::prove::{replayable, settle_identity};
use crate::run::Run;

/// Bytes of one script that are read. Large bundles are a few megabytes.
const SCRIPT_MAX: usize = 8 * 1024 * 1024;
/// Script files read after one response. The next page goes on from there.
const FILES_MAX: usize = 40;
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
    let mut maps = Maps::default();
    match kind(ex) {
        _ if matches!(ex.status, Some(200..=299)) && page.path().ends_with(".map") => {
            maps.read(run, intent, &page, &page, page.as_str(), identity, Some(ex))
                .await;
        }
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
        Kind::Json | Kind::Other if matches!(ex.status, Some(200..=299)) => {
            let cut = ex.body_truncated;
            let whole = if ex.body_truncated && may_describe(ex) {
                fetch(run, intent, &page, identity, Want::Document)
                    .await
                    .map(|(t, ..)| t)
            } else {
                None
            };
            let text = whole.unwrap_or_else(|| ex.response_body.clone());
            let doc = tokio::task::spawn_blocking(move || crate::apidoc::parse(&text));
            if let Ok(Some(doc)) = doc.await {
                if cut {
                    run.leads
                        .lock()
                        .expect("leads poisoned")
                        .describe(&doc, page.path(), &ex.id);
                }
                add(run, &page, crate::apidoc::endpoints(&doc));
            }
        }
        Kind::Json | Kind::Other => {}
    }

    let started = tokio::time::Instant::now();
    let mut read = 0;
    while let Some(mut url) = queue.pop_front() {
        if read >= FILES_MAX || started.elapsed() > TIME_MAX || run.control.stopping() {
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
        let got = if url == page && ex.status == Some(200) && !ex.body_truncated {
            Some((ex.response_body.clone(), ex.response_head.clone()))
        } else {
            // A session is only sent to the site it was used on.
            let same_site = url.origin() == page.origin();
            fetch(
                run,
                intent,
                &url,
                identity.filter(|_| same_site),
                Want::Script,
            )
            .await
            .map(|(s, head, _)| (s, head))
        };
        let Some((source, head)) = got else { continue };
        read += 1;
        if let Some(named) = crate::sources::named_in(&source, &head) {
            maps.read(run, intent, &page, &url, &named, identity, None)
                .await;
        }
        // A few megabytes of text take a while; the other workers go on.
        let (found, scripts) =
            tokio::task::spawn_blocking(move || (in_script(&source), scripts_in_script(&source)))
                .await
                .ok()?;
        add(run, &url, found);
        for s in scripts {
            // `./x` is next to this script, `assets/x` below the page.
            let base = if s.starts_with('.') { &url } else { &page };
            queue.extend(base.join(&s).ok());
        }
    }
    if read == 0 {
        return maps.note();
    }
    let (total, unused) = counts(run);
    let of_maps = maps.note().map(|n| format!("\n{n}")).unwrap_or_default();
    Some(format!(
        "[David: read {read} script file(s) of this site in full. {total} endpoints are known now, \
         {unused} of them never requested; list_endpoints shows them with methods and parameters, \
         so there is no need to search the scripts for them.]{of_maps}"
    ))
}

/// What one round read from source maps.
#[derive(Default)]
struct Maps {
    files: usize,
    keys: Vec<String>,
}

impl Maps {
    /// Reads the map that the script at `script` names, once per run.
    /// `have` is the map itself, if a worker asked for it.
    #[allow(clippy::too_many_arguments)]
    async fn read(
        &mut self,
        run: &Arc<Run>,
        intent: NodeId,
        page: &Url,
        script: &Url,
        named: &str,
        identity: Option<&Identity>,
        have: Option<&Exchange>,
    ) {
        let (text, url, request) = if let Some(text) = crate::sources::inline(named) {
            (text, format!("{script} (inline)"), None)
        } else {
            let Ok(mut url) = script.join(named) else {
                return;
            };
            url.set_fragment(None);
            if run.net.check_url(url.as_str()).is_err()
                || !run
                    .endpoints
                    .lock()
                    .expect("endpoints poisoned")
                    .claim(url.as_str())
            {
                return;
            }
            match have.filter(|e| !e.body_truncated) {
                Some(e) => (
                    e.response_body.clone(),
                    url.to_string(),
                    Some(e.id.clone()).filter(|i| !i.is_empty()),
                ),
                None => {
                    let who = identity.filter(|_| url.origin() == page.origin());
                    let Some((text, _, id)) = fetch(run, intent, &url, who, Want::Map).await else {
                        return;
                    };
                    (text, url.to_string(), Some(id))
                }
            }
        };
        let read = tokio::task::spawn_blocking(move || {
            let u = crate::sources::unpack(&text, &url, request)?;
            let found: Vec<_> = u.files.iter().flat_map(|f| in_script(&f.text)).collect();
            Some((u, found))
        });
        let Ok(Some((u, found))) = read.await else {
            return;
        };
        if u.files.is_empty() {
            return;
        }
        // The source is relative to nothing; its calls go where the page's do.
        add(run, page, found);
        if let Err(e) = crate::sources::keep(run, &u) {
            tracing::warn!("the source files of {} were not kept: {e:#}", u.map);
            return;
        }
        self.keys
            .extend(run.leads.lock().expect("leads poisoned").take_sources(&u));
        self.files += u.files.len();
    }

    fn note(&self) -> Option<String> {
        if self.files == 0 {
            return None;
        }
        let keys = if self.keys.is_empty() {
            String::new()
        } else {
            format!(
                " What look like keys are in {}.",
                self.keys
                    .iter()
                    .take(10)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        Some(format!(
            "[David: this site's source maps are public and hold {} original source file(s). \
             read_source lists, searches and reads them.{keys}]",
            self.files
        ))
    }
}

/// Learns from a page opened in the browser: the requests its scripts made,
/// with the real method and parameters, and what its HTML names.
pub async fn learn_visit(
    run: &Arc<Run>,
    intent: NodeId,
    made: &[String],
    identity: Option<&str>,
) -> Option<String> {
    let identity = run.identities.resolve_name(identity).ok()?;
    let mut note = None;
    for id in made {
        let Some(ex) = run.ledger.get(id) else {
            continue;
        };
        saw(run, &ex);
        if matches!(kind(&ex), Kind::Page | Kind::Json) {
            note = learn(run, intent, &ex, identity.as_deref()).await.or(note);
        }
    }
    note
}

/// Adds a request that was made to the map, unless it only loaded a page.
fn saw(run: &Run, ex: &Exchange) {
    let Ok(url) = Url::parse(&ex.url) else { return };
    if ex.status.is_none_or(|s| s == 404) || kind(ex) == Kind::Page {
        return;
    }
    let params = crate::leads::parameters(ex)
        .into_iter()
        .filter_map(|(n, _)| n.split('.').next().map(str::to_string))
        .collect();
    let found = crate::endpoints::Found {
        method: Some(ex.method.to_ascii_uppercase()),
        url: crate::leads::template(url.path()),
        params,
    };
    run.endpoints
        .lock()
        .expect("endpoints poisoned")
        .add_seen(&url, found, |h| run.scope.allows(h));
}

/// Learns from an imported request without sending anything: the scripts it
/// names are read once a worker opens the page.
pub fn learn_import(run: &Run, ex: &Exchange) {
    let Ok(url) = Url::parse(&ex.url) else { return };
    match kind(ex) {
        Kind::Page => add(run, &url, in_page(&ex.response_body)),
        // A script is surface for what it names, not as an endpoint.
        Kind::Script => return add(run, &url, in_script(&ex.response_body)),
        Kind::Json | Kind::Other => {
            if let Some(doc) = crate::apidoc::parse(&ex.response_body) {
                add(run, &url, crate::apidoc::endpoints(&doc));
            }
        }
    }
    saw(run, ex);
}

fn add(run: &Run, base: &Url, found: Vec<crate::endpoints::Found>) {
    run.endpoints
        .lock()
        .expect("endpoints poisoned")
        .add(base, found, |h| run.scope.allows(h));
}

#[derive(Clone, Copy, PartialEq)]
enum Want {
    Script,
    Map,
    Document,
}

/// Whether the start of an answer reads like an API description.
fn may_describe(ex: &Exchange) -> bool {
    let start: String = ex.response_body.chars().take(2_000).collect();
    start.contains("openapi") || start.contains("swagger")
}

/// Fetches one script or source map, and returns its text, response headers
/// and request id. The ledger keeps as much of it as of any response.
async fn fetch(
    run: &Run,
    intent: NodeId,
    url: &Url,
    identity: Option<&Identity>,
    want: Want,
) -> Option<(String, String, String)> {
    let mut headers = Vec::new();
    let replay = replayable(&run.identities, &headers, None);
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
    let max = match want {
        Want::Script | Want::Document => SCRIPT_MAX,
        Want::Map => crate::sources::MAP_MAX,
    };
    let sent = run.net.send_up_to(&call, Some(intent), max).await;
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
    let right = match want {
        Want::Script => kind(&ex) == Kind::Script,
        Want::Map | Want::Document => matches!(ex.status, Some(200..=299)),
    };
    let source = right.then(|| ex.response_body.clone());
    let head = ex.response_head.clone();
    if ex.response_body.len() > BODY_STORE_MAX {
        let mut end = BODY_STORE_MAX;
        while !ex.response_body.is_char_boundary(end) {
            end -= 1;
        }
        ex.response_body.truncate(end);
        ex.body_truncated = true;
    }
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    let id = run.ledger.record(ex);
    source.map(|s| (s, head, id))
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
                .filter(|_| {
                    e.visit.is_none()
                        && e.received.is_none()
                        && e.test.is_none()
                        && e.imported.is_none()
                        && !skip.contains(&e.id)
                })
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

/// Endpoints no request of any kind went to, leaving out those the run has no
/// leave to call.
pub fn untouched(run: &Run) -> Vec<String> {
    let sent = requested(run);
    let may_write = run.approver.policy() != crate::run::WritePolicy::Deny;
    let map = run.endpoints.lock().expect("endpoints poisoned");
    map.with_use(&sent)
        .iter()
        .filter(|(e, used)| !used && map.sweep_of(e).is_none())
        .filter(|(e, _)| may_write || e.method.as_deref().is_none_or(crate::run::is_safe_method))
        .map(|(e, _)| line(e, true))
        .collect()
}

/// Endpoints listed for the planner each round.
const PLANNER_LINES: usize = 80;
/// Endpoints one `list_endpoints` call returns.
const LIST_LINES: usize = 200;

fn shown(run: &Run, lines: &[String]) -> String {
    // The names were written by the target.
    run.boundary
        .wrap("endpoints in the site's code", &lines.join("\n"))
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
        "ENDPOINTS named in the site's own pages and scripts: {}, of which {} were never requested",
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
        "{} endpoint(s), read from the site's code, so one may not exist or need other \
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
