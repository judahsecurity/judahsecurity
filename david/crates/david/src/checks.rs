//! Checks that code runs on its own: known-issue scans, content discovery,
//! GraphQL and mass assignment. Each request is recorded, and what they report
//! is where to look, never a finding.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use david_core::NodeId;
use serde_json::Value;

use crate::renew::{Plain, send_as};
use crate::run::{Run, is_safe_method};
use crate::tools::*;
use crate::worker::{acquire_mutation_lease, slice_bytes};

/// The built-in content-discovery list.
const COMMON_PATHS: &str = include_str!("../wordlists/common-paths.txt");
/// Paths discover_paths requests in all, including the operator's extras.
const DISCOVER_MAX: usize = 200;

/// One recorded request made by a coded check, with what it returned.
pub struct Probe {
    pub id: String,
    pub status: Option<u16>,
    pub body: String,
}

/// Sends one request and records it, as David's own traffic. Mirrors
/// http_request without the model-facing formatting. Does not gate writes;
/// a caller that sends a write gates it first.
async fn probe(
    run: &Arc<Run>,
    intent: NodeId,
    method: &str,
    url: &str,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    identity: Option<&str>,
) -> Result<Probe, String> {
    let identity = run.identities.resolve_name(identity)?;
    let plain = Plain {
        method: method.into(),
        url: url.into(),
        headers,
        body,
        callback: None,
    };
    let (ex, _) = send_as(run, intent, &plain, identity.as_ref()).await?;
    Ok(Probe {
        id: ex.id,
        status: ex.status,
        body: ex.response_body,
    })
}

/// nuclei tags: lowercase letters, digits, hyphen and underscore, joined by
/// commas. Anything else is refused so the tag list cannot carry shell syntax.
///
/// The default is the small set for exposed settings files, which finishes at
/// any pace. `exposure` and `misconfig` hold hundreds of templates each.
fn clean_tags(tags: &[String]) -> Result<String, String> {
    if tags.is_empty() {
        return Ok("config".into());
    }
    let mut out = Vec::new();
    for t in tags {
        let t = t.trim().to_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        if !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("tag {t:?} has characters that are not allowed"));
        }
        // The word people write, and the tag the templates carry.
        if t == "misconfiguration" {
            out.push("misconfig".into());
        }
        out.push(t);
    }
    if out.is_empty() {
        return Err("no usable tags".into());
    }
    Ok(out.join(","))
}

pub async fn scan_known_issues(
    run: &Arc<Run>,
    intent: NodeId,
    i: ScanKnownIssuesInput,
) -> Result<String, String> {
    let sandbox = run
        .sandbox
        .as_ref()
        .ok_or("the sandbox is not configured for this run")?;
    let url = url::Url::parse(&i.url).map_err(|_| format!("not a URL: {}", i.url))?;
    let host = url
        .host_str()
        .ok_or("the URL has no host")?
        .to_ascii_lowercase();
    run.scope.check(&host).map_err(|e| e.to_string())?;
    if url.as_str().contains('\'') {
        return Err("the URL may not contain a single quote".into());
    }
    let tags = clean_tags(&i.tags)?;
    let timeout = i.timeout_sec.unwrap_or(300.0).clamp(30.0, 300.0);
    // Offline templates only, and the dangerous template groups excluded. The
    // relay holds the scan to scope, read-only requests and the run's pace;
    // nuclei keeps to the same pace, or its requests would time out in the
    // relay's queue. `-nmhe`: otherwise nuclei drops a slow host silently.
    let limits = *run.net.governor().limits();
    let (rate, parallel) = ((limits.rate as u32).max(1), limits.max_in_flight.max(1));
    let command = format!(
        "nuclei -duc -ud /opt/nuclei-templates -t http/ -ni -u '{}' -tags {tags} \
         -severity low,medium,high,critical -etags dos,intrusive,fuzz,bruteforce,brute-force \
         -pt http -jsonl -or -ot -nc -nh -nmhe -retries 0 -timeout 15 -c {parallel} -bs 1 \
         -rl {rate} \
         -proxy \"$HTTPS_PROXY\"",
        url.as_str()
    );
    run.net.governor().wait_until_clear(&host).await?;
    let workspace = format!("dv-{}-{intent}", run.sandbox_nonce);
    let rules = run.scope.sandbox_rules();
    let job = crate::sandbox::Job {
        work: crate::sandbox::Work::Scanner {
            command: &command,
            pacing: limits.for_relay(),
        },
        rules: &rules,
        allow_writes: false,
        timeout_secs: timeout,
        workspace: &workspace,
    };
    let res = sandbox.run(&job).await?;

    let gov = run.net.governor();
    let mut recorded = Vec::new();
    for raw in &res.exchanges {
        let Some(ex) = crate::sandbox::to_exchange(raw, Some(intent)) else {
            continue;
        };
        gov.note_burst(&ex.host, 1);
        gov.record(&ex.host, ex.status, None);
        run.graph
            .lock()
            .expect("graph poisoned")
            .touch_asset(&ex.host, Some(intent));
        let line = format!(
            "{} {} -> {}",
            ex.method,
            ex.url,
            ex.status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".into())
        );
        let id = run.ledger.record(ex);
        recorded.push((id, line));
    }

    // Each JSONL line nuclei printed is one template match.
    let mut matches = Vec::new();
    for line in res
        .stdout
        .lines()
        .filter(|l| l.trim_start().starts_with('{'))
    {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let id = v["template-id"].as_str().unwrap_or("?");
        let name = v["info"]["name"].as_str().unwrap_or(id);
        let sev = v["info"]["severity"].as_str().unwrap_or("unknown");
        let at = v["matched-at"]
            .as_str()
            .or(v["host"].as_str())
            .unwrap_or("");
        matches.push(format!("- [{sev}] {name} ({id}) at {at}"));
    }

    let cut = cut_short(&res);
    let mut out = format!(
        "nuclei with tags {tags}: {}. {} template match(es); {} request(s) recorded.\n",
        match &cut {
            Some(why) => format!("NOT COMPLETE, {why}"),
            None => "ran to the end".into(),
        },
        matches.len(),
        recorded.len(),
    );
    if cut.is_some() {
        out.push_str(
            "Part of the templates never ran, so what was not reported is not ruled out. Scan \
             again with fewer or narrower tags, and do not record a dead end from this.\n",
        );
    } else if matches.is_empty() {
        out.push_str(
            "No template matched. That is not proof of safety; it only means these known-issue \
             templates found nothing.\n",
        );
    }
    if !matches.is_empty() {
        out.push_str(
            "Each match is a lead, not a finding. Reproduce it with http_request, read the \
             response, judge the real impact on this target, then record_finding citing your own \
             reproduction and a control:\n",
        );
        out.push_str(&run.boundary.wrap("nuclei matches", &matches.join("\n")));
        out.push('\n');
    }
    if let Some(e) = res.error.as_deref().filter(|e| !e.is_empty()) {
        out.push_str(&format!("sandbox error: {e}\n"));
    }
    let said: Vec<&str> = res
        .stderr
        .lines()
        .filter(|l| (l.contains("[ERR]") || l.contains("[FTL]")) && !l.contains("nuclei-ignore"))
        .collect();
    if !said.is_empty() {
        let said = said.join("\n");
        out.push_str(
            &run.boundary
                .wrap("nuclei errors", slice_bytes(&said, 0, 600)),
        );
        out.push('\n');
    }
    Ok(out)
}

/// Why a scan ended before all its templates ran, if it did.
fn cut_short(res: &crate::sandbox::RelayResult) -> Option<String> {
    // Requests the relay held back: each one is a template that saw nothing.
    let held = |what: &str| {
        res.egress
            .iter()
            .any(|e| e["reason"].as_str().is_some_and(|r| r.contains(what)))
    };
    let cap = crate::sandbox::MAX_SCANNER_REQUESTS;
    if res.requests_sent.is_some_and(|n| n >= u64::from(cap))
        || held("budget exhausted")
        || held("ceiling reached")
    {
        return Some(format!("it reached the limit of {cap} requests"));
    }
    if held("pacing wait exceeded") {
        return Some("the host is slow or told us to back off, so requests were dropped".into());
    }
    if res.timed_out {
        return Some("the time ran out".into());
    }
    match res.exit_code {
        Some(0) => None,
        Some(c) => Some(format!("nuclei failed with exit code {c}")),
        None => Some("nuclei did not finish".into()),
    }
}

pub async fn discover_paths(
    run: &Arc<Run>,
    intent: NodeId,
    i: DiscoverPathsInput,
) -> Result<String, String> {
    let mut base =
        url::Url::parse(&i.base_url).map_err(|_| format!("not a URL: {}", i.base_url))?;
    let host = base
        .host_str()
        .ok_or("the base URL has no host")?
        .to_ascii_lowercase();
    run.scope.check(&host).map_err(|e| e.to_string())?;
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    let name = i.as_identity.as_deref();

    // Calibrate: a path that should not exist shows how the site answers a
    // miss, so a catch-all that returns 200 to everything is not read as hits.
    let probe_miss = format!("david-{:x}-notreal", rand::random::<u64>());
    let miss = probe(
        run,
        intent,
        "GET",
        base.join(&probe_miss).map_err(|e| e.to_string())?.as_str(),
        Vec::new(),
        None,
        name,
    )
    .await?;
    let baseline_status = miss.status;
    let baseline_body = miss.body.clone();

    let mut candidates: Vec<String> = COMMON_PATHS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect();
    for extra in &i.extra {
        let e = extra.trim().trim_start_matches('/');
        if !e.is_empty() && e.len() < 128 {
            candidates.push(e.to_string());
        }
    }
    candidates.truncate(DISCOVER_MAX);

    // Statuses that mean the path is there, even if guarded.
    let found_status = |s: u16| {
        matches!(
            s,
            200 | 201 | 202 | 204 | 206 | 301 | 302 | 307 | 308 | 401 | 403 | 405 | 500
        )
    };
    let mut hits: Vec<crate::endpoints::Found> = Vec::new();
    let mut lines = Vec::new();
    let mut requested = 1usize;
    for path in &candidates {
        let Ok(url) = base.join(path) else {
            continue;
        };
        if url.host_str().map(|h| h.to_ascii_lowercase()).as_deref() != Some(host.as_str()) {
            continue;
        }
        let p = match probe(run, intent, "GET", url.as_str(), Vec::new(), None, name).await {
            Ok(p) => p,
            Err(_) => continue,
        };
        requested += 1;
        let Some(status) = p.status else { continue };
        // A hit differs from the calibration miss: a different status, or the
        // same 200 with clearly different content (not the same catch-all page).
        let differs = Some(status) != baseline_status
            || (status == 200
                && baseline_status == Some(200)
                && crate::identities::similarity(&p.body, &baseline_body) < 0.9);
        if found_status(status) && differs {
            let shown: String = p.body.split_whitespace().collect::<Vec<_>>().join(" ");
            let found = url.path();
            lines.push(format!(
                "{found}: {status} ({}) {}",
                p.id,
                shown.chars().take(80).collect::<String>()
            ));
            hits.push(crate::endpoints::Found {
                method: Some("GET".into()),
                url: found.to_string(),
                params: Default::default(),
            });
        }
    }

    let added = !hits.is_empty();
    if added {
        run.endpoints
            .lock()
            .expect("endpoints poisoned")
            .add(&base, hits, |h| run.scope.allows(h));
    }
    let mut out = format!(
        "Tried {requested} path(s) under {base} (the miss calibration answered {}). {} look real:\n",
        baseline_status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "no response".into()),
        lines.len()
    );
    if lines.is_empty() {
        out.push_str("none beyond what the calibration already returns.\n");
    } else {
        out.push_str(&run.boundary.wrap("discovered paths", &lines.join("\n")));
        out.push_str(
            "\nThese are now in the endpoint map. Test each as its nature suggests; an exposed \
             source file, backup or secret is itself a finding once reproduced with a control.\n",
        );
    }
    Ok(out)
}

pub fn check_jwt(run: &Run, i: CheckJwtInput) -> Result<String, String> {
    let token = match (i.token, i.request_id) {
        (Some(t), _) if !t.trim().is_empty() => t,
        (_, Some(r)) => {
            let ex = run
                .ledger
                .get(r.trim())
                .ok_or_else(|| format!("no request {r}"))?;
            crate::sessions::token_in(&ex.response_body)
                .or_else(|| crate::sessions::token_in(&ex.response_head))
                .ok_or("no JWT found in that response")?
        }
        _ => return Err("give a token or a request_id".into()),
    };
    let r = crate::jwt::read(&token).ok_or("that is not a JWT (needs header.payload.signature)")?;
    let mut out = format!(
        "algorithm: {}\nheader: {}\nclaims: {}\n\nWorth testing (nothing here is proof — confirm \
         with http_request and a control):\n",
        r.alg,
        serde_json::to_string(&r.header).unwrap_or_default(),
        serde_json::to_string(&r.claims).unwrap_or_default(),
    );
    for lead in &r.leads {
        out.push_str(&format!("- {lead}\n"));
    }
    if let Some(secret) = &r.weak_secret {
        out.push_str(&format!(
            "\nThe HS256 secret appears to be {secret:?}: a token can be forged locally and \
             tested with http_request.\n"
        ));
    }
    if r.leads.is_empty() {
        out.push_str("- nothing obvious; the token looks conventionally signed.\n");
    }
    Ok(out)
}

/// The JSON a probe was answered with.
fn reply_of(p: &Probe) -> Option<Value> {
    serde_json::from_str(&p.body).ok()
}

/// Whether a GraphQL answer shows that `{__typename}` was run. An error that
/// repeats the query does not.
fn ran_typename(v: &Value) -> bool {
    v["data"]["__typename"].is_string()
}

pub async fn check_graphql(
    run: &Arc<Run>,
    intent: NodeId,
    i: CheckGraphqlInput,
) -> Result<String, String> {
    let url = url::Url::parse(&i.url).map_err(|_| format!("not a URL: {}", i.url))?;
    let host = url
        .host_str()
        .ok_or("the URL has no host")?
        .to_ascii_lowercase();
    run.scope.check(&host).map_err(|e| e.to_string())?;
    let name = i.as_identity.as_deref();
    let json_headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    let answered = |p: &Probe| reply_of(p).is_some_and(|v| ran_typename(&v));

    let mut lines = Vec::new();

    // Introspection.
    let intro = probe(
        run,
        intent,
        "POST",
        url.as_str(),
        json_headers.clone(),
        Some(br#"{"query":"query{__schema{queryType{name} types{name}}}"}"#.to_vec()),
        name,
    )
    .await?;
    let introspection = reply_of(&intro).is_some_and(|v| {
        v["data"]["__schema"]["types"]
            .as_array()
            .is_some_and(|t| !t.is_empty())
    });
    lines.push(format!(
        "introspection: {} ({})",
        if introspection {
            "ON — the whole schema is readable"
        } else {
            "off or refused"
        },
        intro.id
    ));

    // GET queries.
    let mut get_url = url.clone();
    get_url.set_query(Some("query={__typename}"));
    let get = probe(run, intent, "GET", get_url.as_str(), Vec::new(), None, name).await?;
    lines.push(format!(
        "GET queries: {} ({})",
        if answered(&get) {
            "accepted — widens CSRF and cache questions"
        } else {
            "not accepted"
        },
        get.id
    ));

    // Batching and aliases in one request.
    let batch = probe(
        run,
        intent,
        "POST",
        url.as_str(),
        json_headers.clone(),
        Some(br#"[{"query":"{__typename}"},{"query":"{__typename}"}]"#.to_vec()),
        name,
    )
    .await?;
    let batched = reply_of(&batch).is_some_and(|v| {
        v.as_array()
            .is_some_and(|a| a.len() == 2 && a.iter().all(ran_typename))
    });
    lines.push(format!(
        "query batching: {} ({})",
        if batched {
            "accepted — multiplies any rate-limited or brute-force action"
        } else {
            "not accepted"
        },
        batch.id
    ));

    let mut out = String::from("GraphQL probe (each request recorded and citable):\n");
    for l in &lines {
        out.push_str(&format!("- {l}\n"));
    }
    out.push_str(
        "\nNow test the operations themselves: an id argument is an access-control test across \
         identities; a mutation no page calls is worth reaching as an ordinary account; arguments \
         reach resolvers, so test them for injection. Record findings from those, not from this \
         probe.\n",
    );
    Ok(out)
}

pub async fn check_fields(
    run: &Arc<Run>,
    intent: NodeId,
    i: CheckFieldsInput,
) -> Result<String, String> {
    if is_safe_method(&i.method) {
        return Err("mass assignment needs a writing method, such as POST or PATCH".into());
    }
    let url = url::Url::parse(&i.url).map_err(|_| format!("not a URL: {}", i.url))?;
    let host = url
        .host_str()
        .ok_or("the URL has no host")?
        .to_ascii_lowercase();
    run.scope.check(&host).map_err(|e| e.to_string())?;
    let base: Value =
        serde_json::from_str(&i.body).map_err(|e| format!("body is not JSON: {e}"))?;
    if !base.is_object() {
        return Err("body must be a JSON object".into());
    }
    let fields: Vec<String> = i
        .fields
        .iter()
        .map(|f| f.trim().to_string())
        .filter(|f| !f.is_empty())
        .collect();
    if fields.is_empty() {
        return Err("name at least one field to try".into());
    }

    // Writes are gated once for the whole check.
    acquire_mutation_lease(run, intent, &host).await?;
    run.approver
        .approve(format!(
            "worker n{intent}: check_fields sends {} write(s) to {}",
            fields.len() + 3,
            i.url
        ))
        .await?;

    let mut headers: Vec<(String, String)> =
        i.headers.into_iter().map(|h| (h.name, h.value)).collect();
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        headers.push(("Content-Type".into(), "application/json".into()));
    }
    let name = i.as_identity.as_deref();
    let with = |field: Option<&str>| {
        let mut b = base.clone();
        if let (Some(f), Some(o)) = (field, b.as_object_mut()) {
            o.insert(f.to_string(), Value::Bool(true));
        }
        b.to_string().into_bytes()
    };
    let send = |body: Vec<u8>| {
        probe(
            run,
            intent,
            &i.method,
            url.as_str(),
            headers.clone(),
            Some(body),
            name,
        )
    };

    // A control before and one after the fields: what differs between them
    // changes by itself and says nothing about a field.
    let random = || format!("david_{:x}", rand::random::<u32>());
    let (before, after) = (random(), random());
    let plain = send(with(None)).await?;
    let first = send(with(Some(&before))).await?;
    let mut tried = Vec::new();
    for field in &fields {
        tried.push((field, send(with(Some(field))).await?));
    }
    let last = send(with(Some(&after))).await?;
    let noise = Noise::between((&first, &before), (&last, &after));

    let status = |p: &Probe| p.status.map(|s| s.to_string()).unwrap_or("none".into());
    let mut lines = vec![format!(
        "unchanged ({}) -> {}; random-name controls ({}, {}) -> {}, {}",
        plain.id,
        status(&plain),
        first.id,
        last.id,
        status(&first),
        status(&last),
    )];
    for (field, p) in &tried {
        let verdict = match &noise {
            None => "cannot tell: the two controls were answered differently".to_string(),
            Some(n) => match n.reaction((&first, &before), (p, field)) {
                Some(what) => format!("the server reacts to it, unlike to the controls: {what}"),
                None => "same as the controls, no sign it is read".into(),
            },
        };
        lines.push(format!("{field}: {verdict} ({}) -> {}", p.id, status(p)));
    }
    let mut out = String::from(
        "Mass-assignment probe: each extra field compared against random-named controls.\n",
    );
    for l in &lines {
        out.push_str(&format!("- {l}\n"));
    }
    out.push_str(
        "\nA field the server reads is only mass assignment if it changes something it should \
         not (a role, an owner, a price). Confirm the effect — read the object back as the owner — \
         and record it citing the write and the control.\n",
    );
    Ok(out)
}

/// Every value in a JSON answer by its path, with the tried field's name
/// replaced, so an answer that only repeats it looks the same for each name.
fn leaves(body: &str, field: &str) -> Option<BTreeMap<String, String>> {
    fn walk(v: &Value, path: String, out: &mut BTreeMap<String, String>) {
        match v {
            Value::Object(m) => m
                .iter()
                .for_each(|(k, v)| walk(v, format!("{path}.{k}"), out)),
            Value::Array(a) => a
                .iter()
                .enumerate()
                .for_each(|(i, v)| walk(v, format!("{path}.{i}"), out)),
            v => {
                out.insert(path, v.to_string());
            }
        }
    }
    let v: Value = serde_json::from_str(&body.replace(field, "FIELD")).ok()?;
    let mut out = BTreeMap::new();
    walk(&v, String::new(), &mut out);
    Some(out)
}

fn differing(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> BTreeSet<String> {
    a.keys()
        .chain(b.keys())
        .filter(|k| a.get(*k) != b.get(*k))
        .cloned()
        .collect()
}

/// What changes between two answers to requests that mean the same, such as a
/// new id or a time.
struct Noise(BTreeSet<String>);

impl Noise {
    /// `None` when the two controls are not comparable at all.
    fn between(a: (&Probe, &str), b: (&Probe, &str)) -> Option<Self> {
        if a.0.status != b.0.status {
            return None;
        }
        match (leaves(&a.0.body, a.1), leaves(&b.0.body, b.1)) {
            (Some(x), Some(y)) => Some(Self(differing(&x, &y))),
            (None, None) => (text_alike(a, b)).then(|| Self(BTreeSet::new())),
            _ => None,
        }
    }

    /// How the answer to a tried field differs from the control's.
    fn reaction(&self, control: (&Probe, &str), tried: (&Probe, &str)) -> Option<String> {
        if control.0.status != tried.0.status {
            return Some("another status".into());
        }
        let trees = (
            leaves(&control.0.body, control.1),
            leaves(&tried.0.body, tried.1),
        );
        if let (Some(a), Some(b)) = trees {
            let changed = differing(&a, &b).into_iter().find(|k| !self.0.contains(k));
            // Names in the answer are the target's: kept to plain characters.
            return changed.map(|k| {
                let k = k.replace("FIELD", tried.1);
                let plain = |c: &char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
                let k: String = k.chars().filter(plain).take(60).collect();
                format!("{} differs", k.trim_start_matches('.'))
            });
        }
        (!text_alike(control, tried)).then(|| "another body".into())
    }
}

fn text_alike(a: (&Probe, &str), b: (&Probe, &str)) -> bool {
    let plain = |(p, f): (&Probe, &str)| p.body.replace(f, "FIELD");
    crate::identities::similarity(&plain(a), &plain(b)) >= 0.95
}
