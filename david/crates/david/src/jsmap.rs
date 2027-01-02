//! `map_javascript`: downloads an app's scripts, lazy ones included, and lists
//! what they talk to. Reading the code is `david_core::js`; this part fetches
//! it, through the same scope check, pacing and ledger as any other request.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use david_core::NodeId;
use david_core::js::{self, Found, Kind, Uses};
use tokio::task::JoinSet;
use url::Url;

use crate::net::HttpCall;
use crate::prove::{replayable, settle_identity};
use crate::run::Run;
use crate::tools::MapJavascriptInput;

/// Bundles are often larger than what the ledger keeps of a response.
const FILE_MAX: usize = 16 * 1024 * 1024;
const FILES_DEFAULT: usize = 40;
const FILES_MAX: usize = 100;
const AT_ONCE: usize = 4;
const TIME_MAX: Duration = Duration::from_secs(150);
/// How long a file's analysis is reused instead of fetching it again.
const REUSE: Duration = Duration::from_secs(600);
/// A script whose first this many named files are all missing names them wrong.
const GIVE_UP: usize = 8;
const QUEUE_MAX: usize = 5_000;
const RESULT_MAX: usize = 14_000;

/// One fetched file.
pub struct File {
    url: Url,
    request_id: String,
    /// Why there is no code in it, if so.
    problem: Option<String>,
    is_page: bool,
    next: Vec<Url>,
    /// What each piece of code holds: a page can have several.
    found: Vec<Found>,
    /// Request id of the source map, and the app's own files in it.
    sources: Option<(String, Vec<String>)>,
    truncated: bool,
    at: Instant,
}

/// Analysed files by account and URL.
pub type Files = std::sync::Mutex<std::collections::HashMap<(String, String), Arc<File>>>;

/// Sends a GET as `identity`; the full body comes with the recorded exchange.
async fn get(
    run: &Run,
    intent: NodeId,
    url: &Url,
    identity: Option<&str>,
) -> Result<(String, david_core::Exchange, String), String> {
    let id = run.identities.resolve_name(identity)?;
    let mut headers = Vec::new();
    let replay = replayable(&run.identities.configured_secrets(), &headers, None);
    if let Some(id) = &id {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: "GET".into(),
        url: url.to_string(),
        headers,
        body: None,
        redact: run.identities.secrets(),
    };
    let mut ex = run.net.send_up_to(&call, Some(intent), FILE_MAX).await?;
    ex.replay = replay;
    if let Some(id) = &id {
        settle_identity(&run.identities, id, &mut ex);
    }
    let body = crate::net::take_body(&mut ex);
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    let request_id = run.ledger.record(ex.clone());
    Ok((request_id, ex, body))
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Whether a session sent to `from` may go to `to`: the same origin, or the
/// same host's https.
fn keeps_session(from: &Url, to: &Url) -> bool {
    let upgrade = from.port().is_none() && to.port().is_none() && to.scheme() == "https";
    from.origin() == to.origin() || upgrade && from.host() == to.host()
}

async fn fetch(
    run: Arc<Run>,
    intent: NodeId,
    start: Url,
    identity: Option<String>,
    page_wanted: bool,
) -> Result<Arc<File>, String> {
    let key = (identity.clone().unwrap_or_default(), start.to_string());
    if let Some(f) = run.js_files.lock().expect("files poisoned").get(&key)
        && f.at.elapsed() < REUSE
    {
        return Ok(f.clone());
    }
    let who = identity.as_deref();
    let mut url = start.clone();
    let mut hops = 0;
    let (request_id, ex, body) = loop {
        let (id, ex, body) = get(&run, intent, &url, who).await?;
        let to = ex
            .status
            .filter(|s| (300..400).contains(s))
            .and_then(|_| header(&ex.response_head, "location"))
            .and_then(|l| url.join(l).ok());
        match to {
            // The session is for the hosts it was asked for, not for wherever
            // they redirect.
            Some(to) if hops < 3 && (who.is_none() || keeps_session(&url, &to)) => {
                url = to;
                hops += 1;
            }
            _ => break (id, ex, body),
        }
    };
    let kind = header(&ex.response_head, "content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_page = kind.contains("html") || body.trim_start().starts_with("<!");
    let problem = match (ex.status, &ex.error) {
        (_, Some(e)) => Some(e.clone()),
        // An error page can still be the app itself.
        (Some(s), _) if !(200..300).contains(&s) && !(page_wanted && is_page) => {
            Some(s.to_string())
        }
        // Single-page apps answer any unknown path with their page.
        _ if is_page && !page_wanted => Some("a page, not code".into()),
        _ => None,
    };
    let mut map_at = header(&ex.response_head, "sourcemap").and_then(|m| url.join(m).ok());
    let mut file = File {
        url: url.clone(),
        request_id,
        problem,
        is_page,
        next: Vec::new(),
        found: Vec::new(),
        sources: None,
        truncated: ex.body_truncated && body.len() >= FILE_MAX,
        at: Instant::now(),
    };
    if file.problem.is_none() {
        let analyzed = tokio::task::spawn_blocking(move || {
            if !is_page {
                return (Vec::new(), vec![js::analyze(&body, &url)]);
            }
            let (urls, inline) = js::page_scripts(&body, &url);
            let found = inline.iter().map(|c| js::analyze(c, &url)).collect();
            (urls, found)
        })
        .await
        .map_err(|e| format!("reading {start} failed: {e}"))?;
        (file.next, file.found) = analyzed;
        for f in &mut file.found {
            file.next.append(&mut f.scripts);
            map_at = map_at.or(f.source_map.take());
        }
    }
    if let Some(m) = map_at.filter(|_| file.problem.is_none() && !is_page) {
        let same = keeps_session(&file.url, &m);
        // A missing or refused map is no failure: the script was read.
        if let Ok((id, ex, text)) = get(&run, intent, &m, who.filter(|_| same)).await
            && ex.status == Some(200)
        {
            let base = file.url.clone();
            let read = tokio::task::spawn_blocking(move || {
                let sources = js::source_files(&text);
                let found: Vec<Found> = sources
                    .iter()
                    .map(|(_, code)| js::analyze(code, &base))
                    .collect();
                (sources.into_iter().map(|s| s.0).collect::<Vec<_>>(), found)
            });
            if let Ok((names, found)) = read.await
                && !names.is_empty()
            {
                file.sources = Some((id, names));
                // Imports there name source files, not files on the server.
                file.found.extend(found);
            }
        }
    }
    let file = Arc::new(file);
    run.js_files
        .lock()
        .expect("files poisoned")
        .insert(key, file.clone());
    Ok(file)
}

/// Which files to fetch first when there are more than the limit.
fn rank(url: &Url) -> u8 {
    let name = url.path().to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| name.contains(w));
    if has(&[
        "vendor",
        "polyfill",
        "locale",
        "i18n",
        "lang",
        "moment",
        "lodash",
        "framework",
    ]) {
        3
    } else if has(&[
        "manifest", "runtime", "webpack", "main", "app", "index", "admin", "api", "auth",
        "account", "user", "setting", "billing", "internal",
    ]) {
        1
    } else {
        2
    }
}

#[derive(Default)]
struct Map {
    files: Vec<Arc<File>>,
    /// Found but not fetched, because of the limits.
    left: usize,
    /// Scripts on hosts outside the scope.
    outside: BTreeMap<String, usize>,
    failed: Vec<String>,
    gave_up: Vec<String>,
    late: bool,
}

pub async fn map_javascript(
    run: &Arc<Run>,
    intent: NodeId,
    i: MapJavascriptInput,
) -> Result<String, String> {
    if i.urls.is_empty() || i.urls.len() > 10 {
        return Err("give 1 to 10 urls".into());
    }
    let identity = run
        .identities
        .resolve_name(i.as_identity.as_deref())?
        .map(|id| id.name.clone());
    let mut starts = Vec::new();
    for u in &i.urls {
        starts.push(run.net.check_url(u.trim())?.0);
    }
    let signed_in: HashSet<String> = starts
        .iter()
        .map(|u| u.origin().ascii_serialization())
        .collect();
    let limit = i.max_files.unwrap_or(FILES_DEFAULT).clamp(1, FILES_MAX);
    let map = collect(run, intent, starts, &signed_in, identity, limit).await;
    share(run, &map);
    if map.files.iter().all(|f| f.problem.is_some()) {
        return Err(format!(
            "no script or page could be read: {}",
            map.failed.join("; ")
        ));
    }
    Ok(render(
        run,
        &map,
        i.find.as_deref().map(str::trim).filter(|f| !f.is_empty()),
    ))
}

async fn collect(
    run: &Arc<Run>,
    intent: NodeId,
    starts: Vec<Url>,
    signed_in: &HashSet<String>,
    identity: Option<String>,
    limit: usize,
) -> Map {
    let began = Instant::now();
    let mut map = Map::default();
    let mut seen: HashSet<Url> = starts.iter().cloned().collect();
    // (rank, order found, URL, the file that named it)
    let mut queue: BTreeSet<(u8, usize, Url, Option<Url>)> = BTreeSet::new();
    for u in starts {
        queue.insert((0, queue.len(), u, None));
    }
    let mut order = queue.len();
    let mut tried: BTreeMap<Url, (usize, usize)> = BTreeMap::new();
    let mut started = 0;
    let mut jobs = JoinSet::new();
    loop {
        map.late = began.elapsed() > TIME_MAX;
        while jobs.len() < AT_ONCE && started < limit && !map.late {
            let Some((_, _, url, from)) = queue.pop_first() else {
                break;
            };
            if let Some(f) = &from
                && matches!(tried.get(f), Some((0, bad)) if *bad >= GIVE_UP)
            {
                map.gave_up.push(url.to_string());
                continue;
            }
            started += 1;
            let who = identity
                .clone()
                .filter(|_| signed_in.contains(&url.origin().ascii_serialization()));
            let run = run.clone();
            jobs.spawn(async move {
                let got = fetch(run, intent, url.clone(), who, from.is_none()).await;
                (url, from, got)
            });
        }
        let Some(done) = jobs.join_next().await else {
            break;
        };
        let Ok((url, from, got)) = done else {
            continue;
        };
        let problem = match &got {
            Err(e) => Some(e.clone()),
            Ok(f) => f.problem.clone(),
        };
        if let Some(from) = from {
            let t = tried.entry(from).or_default();
            match problem {
                None => t.0 += 1,
                Some(_) => t.1 += 1,
            }
        }
        if let Some(p) = &problem {
            map.failed.push(format!("{url} ({p})"));
        }
        let Ok(file) = got else {
            continue;
        };
        // Ids and the functions that turn them into names can be in different
        // files, read in any order.
        let named = |by: &File, ids: &File| -> Vec<(Url, Url)> {
            let ids: Vec<&String> = ids.found.iter().flat_map(|f| &f.loads).collect();
            let names = by.found.iter().flat_map(|f| &f.namers);
            names
                .flat_map(|n| ids.iter().filter_map(|id| n.file(id)))
                .map(|u| (u, by.url.clone()))
                .collect()
        };
        let mut nexts: Vec<(Url, Url)> = file
            .next
            .iter()
            .map(|u| (u.clone(), file.url.clone()))
            .collect();
        for other in map.files.iter().chain([&file]) {
            nexts.extend(named(other, &file));
            nexts.extend(named(&file, other));
        }
        for (next, from) in nexts {
            if !seen.insert(next.clone()) {
                continue;
            }
            if run.net.check_url(next.as_str()).is_err() {
                let host = next.host_str().unwrap_or_default().to_string();
                *map.outside.entry(host).or_default() += 1;
                continue;
            }
            if queue.len() >= QUEUE_MAX {
                break;
            }
            order += 1;
            queue.insert((rank(&next), order, next, Some(from)));
        }
        map.files.push(file);
    }
    map.left = queue.len();
    map
}

/// Requests the code makes, for the run's endpoint map.
pub fn calls(found: &Found) -> Vec<crate::endpoints::Found> {
    let mut out = Vec::new();
    for ((kind, path), uses) in &found.endpoints {
        // Without a slash it is below a base URL that is not known here.
        if *kind != Kind::Call || !(path.starts_with('/') || path.starts_with("http")) {
            continue;
        }
        let methods = uses.methods.iter().cloned().map(Some);
        let unknown = uses.methods.is_empty().then_some(None);
        out.extend(
            methods
                .chain(unknown)
                .map(|method| crate::endpoints::Found {
                    method,
                    url: crate::endpoints::with_holes(path),
                    params: uses.params.clone(),
                }),
        );
    }
    out
}

/// Adds what was read to the endpoint map that the planner, `list_endpoints`
/// and `sweep_endpoints` work from.
fn share(run: &Run, map: &Map) {
    let mut known = run.endpoints.lock().expect("endpoints poisoned");
    for f in map.files.iter().filter(|f| f.problem.is_none()) {
        known.claim(f.url.as_str());
        for found in &f.found {
            known.add(&f.url, calls(found), |h| run.scope.allows(h));
        }
    }
}

/// An endpoint in all files: how it is used, and the request that shows it.
type Endpoints<'a> = BTreeMap<(Kind, &'a str), (Uses, &'a str)>;

fn list(set: &BTreeSet<String>, max: usize) -> String {
    let mut s = set.iter().take(max).cloned().collect::<Vec<_>>().join(", ");
    if set.len() > max {
        s.push_str(&format!(", and {} more", set.len() - max));
    }
    s
}

fn render(run: &Run, map: &Map, find: Option<&str>) -> String {
    let mut all: Endpoints = BTreeMap::new();
    let mut graphql: BTreeMap<&str, &str> = BTreeMap::new();
    let mut bases: BTreeMap<&str, &str> = BTreeMap::new();
    let mut outside: BTreeSet<String> = BTreeSet::new();
    let mut inside: BTreeSet<String> = BTreeSet::new();
    for f in &map.files {
        let id = f.request_id.as_str();
        for found in &f.found {
            for ((kind, path), uses) in &found.endpoints {
                let full = path.strip_prefix("//").map(|p| format!("https://{p}"));
                if let Ok(u) = Url::parse(full.as_deref().unwrap_or(path))
                    && let Some(host) = u.host_str().map(str::to_string)
                {
                    if !run.scope.allows(&host) {
                        // Libraries name these in messages and namespaces.
                        let docs = [
                            "w3.org",
                            "github.com",
                            "react.dev",
                            "reactjs.org",
                            "nextjs.org",
                        ];
                        let doc = docs
                            .iter()
                            .any(|d| host == *d || host.ends_with(&format!(".{d}")));
                        if host.contains('.') && !doc {
                            outside.insert(host);
                        }
                        continue;
                    }
                    inside.insert(host);
                }
                let e = all.entry((*kind, path)).or_insert((Uses::default(), id));
                e.0.methods.extend(uses.methods.iter().cloned());
                e.0.params.extend(uses.params.iter().cloned());
            }
            for g in &found.graphql {
                graphql.entry(g).or_insert(id);
            }
            for b in &found.bases {
                bases.entry(b).or_insert(id);
            }
        }
    }
    {
        let mut g = run.graph.lock().expect("graph poisoned");
        for host in &inside {
            g.discover_asset(host);
        }
    }
    let called: HashSet<&str> = all
        .keys()
        .filter(|(k, _)| *k == Kind::Call)
        .map(|(_, p)| *p)
        .collect();

    let mut sections: Vec<(&str, usize, Vec<String>)> = Vec::new();
    let of = |want: Kind| -> Vec<String> {
        all.iter()
            .filter(|((k, p), _)| *k == want && (want != Kind::Mention || !called.contains(p)))
            .map(|((_, path), (uses, id))| {
                let methods = list(&uses.methods, 7).replace(", ", "|");
                let params = if uses.params.is_empty() {
                    String::new()
                } else {
                    format!("  params: {}", list(&uses.params, 15))
                };
                let gap = if methods.is_empty() { "" } else { " " };
                format!("{methods}{gap}{path}{params}  [{id}]")
            })
            .collect()
    };
    let pairs = |m: &BTreeMap<&str, &str>| -> Vec<String> {
        m.iter().map(|(k, id)| format!("{k}  [{id}]")).collect()
    };
    sections.push(("Base URLs", 20, pairs(&bases)));
    sections.push(("Requests the code makes", 100, of(Kind::Call)));
    sections.push(("WebSocket and event streams", 20, of(Kind::WebSocket)));
    sections.push(("GraphQL operations", 60, pairs(&graphql)));
    sections.push(("Other paths in the code", 70, of(Kind::Mention)));
    sections.push(("Pages of the app (client-side routes)", 60, of(Kind::Route)));
    let maps = map.files.iter().filter_map(|f| {
        let (id, names) = f.sources.as_ref()?;
        let some = names.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
        let n = names.len();
        Some(format!(
            "{}: source map with {n} source files, such as {some}  [{id}]",
            f.url
        ))
    });
    sections.push(("Original source code exposed", 20, maps.collect()));
    let files = map.files.iter().filter(|f| f.problem.is_none()).map(|f| {
        let what = if f.is_page { " (page)" } else { "" };
        let cut = if f.truncated || f.found.iter().any(|x| x.partial) {
            " (read in part)"
        } else {
            ""
        };
        format!("{}{what}{cut}  [{}]", f.url, f.request_id)
    });
    sections.push(("Files read", 30, files.collect()));
    sections.push(("Files not readable", 8, map.failed.clone()));
    let hosts = map
        .outside
        .iter()
        .map(|(h, n)| format!("{h} ({n} scripts)"));
    sections.push((
        "Script hosts out of scope, not fetched",
        10,
        hosts.collect(),
    ));
    let hosts = outside.into_iter().collect();
    sections.push(("Other out-of-scope hosts in the code", 15, hosts));

    let read = map.files.iter().filter(|f| f.problem.is_none()).count();
    let count = |k: Kind| all.keys().filter(|(x, _)| *x == k).count();
    let mut head = format!(
        "read {read} files: {} requests, {} other paths, {} client-side routes, {} GraphQL operations. \
         [r1] names the request whose response shows it. {{x}} stands for a value filled in at \
         run time. Nothing listed was requested, so it may not exist or may need a base URL.",
        count(Kind::Call),
        all.keys()
            .filter(|(k, p)| *k == Kind::Mention && !called.contains(p))
            .count(),
        count(Kind::Route),
        graphql.len()
    );
    if map.left > 0 {
        let why = if map.late { "time" } else { "file" };
        head.push_str(&format!(
            "\n{} more scripts were found but not fetched ({why} limit). Files already read are \
             kept for 10 minutes, so another call with a higher max_files continues.",
            map.left
        ));
    }
    if !map.gave_up.is_empty() {
        head.push_str(&format!(
            "\n{} scripts were not tried because the first {GIVE_UP} from the same file were all \
             missing; their folder may be wrong. Example: {}",
            map.gave_up.len(),
            map.gave_up[0]
        ));
    }

    let mut out = String::new();
    let needle = find.map(str::to_ascii_lowercase);
    for (title, max, mut lines) in sections {
        let mut max = max;
        if let Some(n) = &needle {
            lines.retain(|l| l.to_ascii_lowercase().contains(n));
            max = 150;
        }
        if lines.is_empty() {
            continue;
        }
        out.push_str(&format!("{title} ({}):\n", lines.len()));
        let mut shown = 0;
        for l in lines.iter().take(max) {
            if out.len() + l.len() > RESULT_MAX {
                break;
            }
            out.push_str(&format!("  {l}\n"));
            shown += 1;
        }
        if shown < lines.len() {
            let more = lines.len() - shown;
            out.push_str(&format!(
                "  ... {more} more; repeat the call with find to see them\n"
            ));
        }
    }
    if out.is_empty() {
        out = match find {
            Some(f) => format!("nothing matches {f:?}\n"),
            None => "no endpoints in the code that was read\n".into(),
        };
    }
    format!(
        "{head}\n{}",
        run.boundary.wrap("map_javascript", out.trim_end())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_stays_with_its_origin() {
        let ok = |a: &str, b: &str| keeps_session(&a.parse().unwrap(), &b.parse().unwrap());
        assert!(ok("https://a.com/x", "https://a.com/y"));
        assert!(ok("http://a.com/", "https://a.com/"));
        assert!(!ok("https://a.com/", "http://a.com/"));
        assert!(!ok("https://a.com/", "https://a.com:8443/"));
        assert!(!ok("https://a.com/", "https://b.a.com/"));
    }
}
