//! Tools Judah's backend runs for a service-mode run: reading files the
//! operator uploaded to the session (Android apps, compiled programs) and
//! broad discovery with bbot, or subfinder and crt.sh without it.
//!
//! What an analysis finds goes into the graph by code, not by the model's
//! choice: in-scope hosts become assets the planner has to deal with, and
//! endpoints, credentials and settings become facts it can act on.
//!
//! The engines and the uploads live in the backend, so David asks it, at a
//! fixed address from this service's configuration, with the run's own
//! callback token. The backend looks up the session and organization from
//! that token; David never names them. A command-line run has no backend, so
//! these tools and the packs that need them are left out.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use david_core::scope::normalize_host;
use serde_json::{Value, json};

use david_core::{AppCheck, CheckResult, Finding, NodeId, NodeKind, Verification};

use crate::run::{Run, WritePolicy, WriteRequest};
use crate::tools::{
    AnalyzeApkInput, AnalyzeBinaryInput, BbotReconInput, FindSubdomainsInput, InspectBinaryInput,
    RecordAppCheckInput, RecordAppRiskInput,
};

pub const LIST: &str = "list_uploads";
pub const APK: &str = "analyze_apk";
pub const BINARY: &str = "analyze_binary";
pub const BBOT: &str = "bbot_recon";
pub const SUBDOMAINS: &str = "find_subdomains";
pub const APP_RISK: &str = "record_app_risk";
pub const INSPECT: &str = "inspect_binary";
pub const APP_CHECK: &str = "record_app_check";
/// Worker tools that only exist with a backend.
pub const TOOLS: &[&str] = &[
    LIST, APK, BINARY, INSPECT, BBOT, SUBDOMAINS, APP_RISK, APP_CHECK,
];

/// How long an engine may run unless the worker says otherwise, and the most.
const ENGINE_SECS: u64 = 900;
const ENGINE_SECS_MAX: u64 = 3_600;
/// What the backend may need on top, to start the engine and read its output.
const ENGINE_GRACE_SECS: u64 = 120;
const LIST_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest result shown to the model.
const SHOWN_MAX: usize = 12_000;
/// Items of a list shown in the overview; `section` shows them all.
const OVERVIEW_ITEMS: usize = 10;
/// Hosts of a discovery that are listed.
const HOSTS_MAX: usize = 200;
/// Hosts one analysis may add to the graph.
const NEW_ASSETS_MAX: usize = 100;
/// Paths listed in a fact.
const FACT_ITEMS: usize = 60;
/// State-changing requests set aside per host for bbot's web checks, which
/// report what they found, not each request they sent (about 10 for one page).
const BBOT_WRITES: u32 = 20;

#[derive(Clone)]
pub struct Backend {
    url: String,
    token: String,
    http: reqwest::Client,
    /// Results by tool and arguments, so reading another section is free.
    seen: Arc<Mutex<BTreeMap<String, Value>>>,
}

impl Backend {
    /// `base` is the backend's address, `token` the run's callback token.
    pub fn new(base: &str, run_id: &str, token: &str) -> anyhow::Result<Self> {
        Ok(Self {
            url: format!(
                "{}/api/v1/agent/david/tools/{run_id}",
                base.trim_end_matches('/')
            ),
            token: token.to_string(),
            // The backend is on the internal network: never through a proxy,
            // and it has no reason to send the token anywhere else.
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            seen: Default::default(),
        })
    }

    async fn call(&self, tool: &str, args: Value, timeout: Duration) -> Result<Value, String> {
        let r = self
            .http
            .post(&self.url)
            .header("X-David-Run-Token", &self.token)
            .json(&json!({ "tool": tool, "args": args }))
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| format!("Judah's backend could not be reached: {}", e.without_url()))?;
        let status = r.status();
        if !status.is_success() {
            return Err(format!("Judah's backend refused {tool} ({status})"));
        }
        r.json()
            .await
            .map_err(|_| "Judah's backend sent a reply that was not understood".to_string())
    }

    /// The session's uploads that David has a tool for.
    pub async fn uploads(&self) -> Result<Vec<Value>, String> {
        Ok(self.uploads_and_engines().await?.0)
    }

    /// The uploads, and which engines are ready.
    async fn uploads_and_engines(&self) -> Result<(Vec<Value>, Value), String> {
        let mut v = self.call(LIST, json!({}), LIST_TIMEOUT).await?;
        let engines = v["engines"].take();
        let uploads = v["uploads"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|u| matches!(u["kind"].as_str(), Some("apk" | "binary")))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Ok((uploads, engines))
    }
}

/// One line per upload.
pub fn upload_lines(uploads: &[Value]) -> String {
    let s = |u: &Value, k: &str| u[k].as_str().unwrap_or("?").to_string();
    uploads
        .iter()
        .map(|u| {
            format!(
                "- {} ({}, {} bytes) upload_id {}",
                s(u, "filename"),
                s(u, "kind"),
                u["size"],
                s(u, "upload_id")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Seconds an engine may run, from what the worker asked for.
fn engine_secs(asked: Option<u64>) -> u64 {
    asked.unwrap_or(ENGINE_SECS).clamp(60, ENGINE_SECS_MAX)
}

/// Runs an engine through the backend. An engine that is not installed is
/// turned off for the run; a broken backend is, after repeated failures.
async fn engine(run: &Run, tool: &str, args: Value, secs: u64) -> Result<Value, String> {
    let backend = run
        .backend
        .as_ref()
        .ok_or("this run has no Judah backend, so there are no uploads")?;
    if let Some(why) = run.tool_down(tool) {
        return Err(format!("{tool} is off for the rest of this run ({why})"));
    }
    let key = format!("{tool} {args}");
    if let Some(v) = backend.seen.lock().expect("seen poisoned").get(&key) {
        return Ok(v.clone());
    }
    let mut sent = args;
    sent["timeout"] = json!(secs);
    let wait = Duration::from_secs(secs + ENGINE_GRACE_SECS);
    let reply = backend.call(tool, sent, wait).await;
    run.note_tool(tool, reply.as_ref().map(|_| ()).map_err(String::as_str));
    let v = reply?;
    if v["ok"].as_bool() == Some(true) {
        let result = v["result"].clone();
        // A run that was cut short may be asked for again.
        if result["timed_out"].as_bool() != Some(true) {
            backend
                .seen
                .lock()
                .expect("seen poisoned")
                .insert(key, result.clone());
        }
        return Ok(result);
    }
    let why = v["error"].as_str().unwrap_or("no reason given").to_string();
    if v["installed"].as_bool() == Some(false) {
        run.turn_off_tool(tool, &why);
    }
    Err(why)
}

fn clip(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str(" [cut here]");
    }
    s
}

/// One section in full, or every section with its lists shortened. A list too
/// long for one answer is shown from item `from`.
fn show(v: &Value, section: Option<&str>, from: usize) -> Result<String, String> {
    let empty = serde_json::Map::new();
    let map = v.as_object().unwrap_or(&empty);
    if let Some(name) = section.map(str::trim).filter(|s| !s.is_empty()) {
        let part = map.get(name).ok_or_else(|| {
            let names: Vec<&str> = map.keys().map(String::as_str).collect();
            format!("no section {name:?}; sections: {}", names.join(", "))
        })?;
        let Some(items) = part.as_array() else {
            return Ok(clip(part.to_string(), SHOWN_MAX));
        };
        let (mut out, mut next) = (String::new(), from.min(items.len()));
        while next < items.len() {
            let line = clip(items[next].to_string(), SHOWN_MAX);
            if !out.is_empty() && out.len() + line.len() > SHOWN_MAX {
                break;
            }
            out.push_str(&line);
            out.push('\n');
            next += 1;
        }
        let more = if next < items.len() {
            format!("; for the rest ask again with from {next}")
        } else {
            String::new()
        };
        return Ok(format!(
            "{name}: items {from} to {next} of {}{more}\n{out}",
            items.len()
        ));
    }
    let lines: Vec<String> = map
        .iter()
        .map(|(k, part)| match part.as_array() {
            Some(a) if a.len() > OVERVIEW_ITEMS => format!(
                "{k} (first {OVERVIEW_ITEMS} of {}): {}",
                a.len(),
                clip(Value::from(a[..OVERVIEW_ITEMS].to_vec()).to_string(), 2_500)
            ),
            _ => format!("{k}: {}", clip(part.to_string(), 2_500)),
        })
        .collect();
    Ok(clip(lines.join("\n"), 2 * SHOWN_MAX))
}

/// Text from a file or a scan as one plain line of a fact.
fn line(v: &Value, max: usize) -> String {
    let s = match v.as_str() {
        Some(s) => s.to_string(),
        None if v.is_null() => String::new(),
        None => v.to_string(),
    };
    let flat: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    clip(flat, max)
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v[key].as_array().into_iter().flatten()
}

fn joined(items: &[String], sep: &str) -> String {
    let mut s = items[..items.len().min(FACT_ITEMS)].join(sep);
    if items.len() > FACT_ITEMS {
        s.push_str(&format!("{sep}... and {} more", items.len() - FACT_ITEMS));
    }
    s
}

/// The in-scope ones of some hosts, once each.
fn in_scope(run: &Run, hosts: impl Iterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = hosts
        .map(|h| normalize_host(&h))
        .filter(|h| run.scope.allows(h))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Adds what an analysis found to the graph: in-scope hosts as assets, and
/// facts under the intent. A fact with a title the graph already has is left
/// out, so analysing the same file again (after a restart, too) adds nothing.
fn add_to_graph(
    run: &Run,
    intent: NodeId,
    hosts: &[String],
    facts: Vec<(String, String, Option<String>)>,
) -> String {
    let mut g = run.graph.lock().expect("graph poisoned");
    for h in hosts.iter().take(NEW_ASSETS_MAX) {
        g.discover_asset(h);
    }
    let mut ids = Vec::new();
    for (title, detail, asset) in facts {
        let known = g
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::Fact && n.title == title);
        if !known {
            ids.push(format!("n{}", g.add_fact(intent, &title, &detail, asset)));
        }
    }
    if ids.is_empty() {
        return String::new();
    }
    format!(
        "Added to the graph for the planner: {}. Do not record these again; add what you learn \
         from the live servers.\n",
        ids.join(", ")
    )
}

/// Says which of the hosts a file mentions may be tested.
fn scope_line(mine: &[String]) -> String {
    if mine.is_empty() {
        "None of the hosts in this file are in scope: contact none of them.".into()
    } else {
        format!(
            "In-scope hosts in this file: {}. Contact no other host it names.",
            joined(mine, ", ")
        )
    }
}

pub async fn list_uploads(run: &Run) -> Result<String, String> {
    let backend = run
        .backend
        .as_ref()
        .ok_or("this run has no Judah backend, so there are no uploads")?;
    let (up, engines) = backend.uploads_and_engines().await?;
    let ready: Vec<String> = [("ghidra", "Ghidra"), ("bbot", "bbot")]
        .iter()
        .filter_map(|(key, name)| {
            let e = &engines[key];
            let state = match (e["ready"].as_bool()?, e["busy"].as_bool() == Some(true)) {
                (true, true) => "ready, busy with another analysis",
                (true, false) => "ready",
                (false, _) => "not available on this server",
            };
            Some(format!("{name}: {state}."))
        })
        .collect();
    let ready = ready.join(" ");
    if up.is_empty() {
        return Ok(format!(
            "The operator has uploaded no Android app or compiled program to this session. {ready}"
        ));
    }
    Ok(format!(
        "{ready}\n{}",
        run.boundary.wrap("uploads", &upload_lines(&up))
    ))
}

async fn apk(run: &Run, upload_id: &str) -> Result<Value, String> {
    engine(run, APK, json!({ "upload_id": upload_id }), ENGINE_SECS).await
}

/// "package 1.2 (shop.apk, sha256 ab..)", how facts and findings name a build.
fn build_name(v: &Value) -> String {
    format!(
        "{} {} ({}, sha256 {})",
        line(&v["app"]["package"], 120),
        line(&v["app"]["version_name"], 40),
        line(&v["file"]["filename"], 80),
        line(&v["file"]["sha256"], 64)
    )
}

/// The run's main target as a bare host.
fn target_host(run: &Run) -> String {
    match url::Url::parse(&run.target) {
        Ok(u) if u.has_host() => normalize_host(u.host_str().unwrap_or("")),
        _ => normalize_host(&run.target),
    }
}

/// What the planner should know of an app: API paths by in-scope host, paths
/// without a host, credentials, settings and what needs a device.
fn apk_facts(run: &Run, v: &Value, mine: &[String]) -> Vec<(String, String, Option<String>)> {
    let app = line(&v["app"]["package"], 120);
    let source = format!(
        "Source: {}, evidence {}.",
        build_name(v),
        line(&v["evidence_id"], 80)
    );
    let mut facts = Vec::new();
    for host in mine.iter().take(NEW_ASSETS_MAX) {
        let mut paths: Vec<String> = list(v, "urls")
            .filter_map(|u| url::Url::parse(u["url"].as_str()?).ok())
            .filter(|u| {
                matches!(u.scheme(), "http" | "https")
                    && u.host_str().map(normalize_host).as_deref() == Some(host)
                    && !matches!(u.path(), "" | "/")
                    && u.path().len() <= 256
            })
            .map(|u| format!("{}://{host}{}", u.scheme(), u.path()))
            .collect();
        paths.sort();
        paths.dedup();
        if !paths.is_empty() {
            facts.push((
                format!("App {app} calls {} address(es) on {host}", paths.len()),
                format!("{}\n{source}", joined(&paths, "\n")),
                Some(host.clone()),
            ));
        }
    }
    let loose: Vec<String> = list(v, "endpoints")
        .map(|e| line(&e["path"], 200))
        .collect();
    if !loose.is_empty() && run.scope.allows(&target_host(run)) {
        facts.push((
            format!("App {app} holds {} API path(s) without a host", loose.len()),
            format!(
                "Try them on the API hosts the app uses, or on {}:\n{}\n{source}",
                target_host(run),
                joined(&loose, "\n")
            ),
            Some(target_host(run)),
        ));
    }
    let elsewhere: Vec<String> = list(v, "hosts")
        .filter_map(|h| h["host"].as_str().map(normalize_host))
        .filter(|h| !run.scope.allows(h))
        .collect();
    if !elsewhere.is_empty() {
        facts.push((
            format!(
                "App {app} names {} host(s) outside the scope",
                elsewhere.len()
            ),
            format!(
                "Background only, never to be contacted: {}\n{source}",
                joined(&elsewhere, ", ")
            ),
            None,
        ));
    }
    let secrets: Vec<String> = list(v, "secrets")
        .map(|s| {
            format!(
                "{} {} in {}",
                line(&s["kind"], 60),
                line(&s["preview"], 40),
                line(&s["sources"], 200)
            )
        })
        .collect();
    if !secrets.is_empty() {
        facts.push((
            format!("App {app} embeds {} credential(s)", secrets.len()),
            format!(
                "{}\nTo settle: which service each belongs to and what it is for. A public client \
                 key, or one that is restricted or revoked, is not a problem.\n{source}",
                joined(&secrets, "\n")
            ),
            None,
        ));
    }
    let risks = |device: bool| -> Vec<String> {
        list(v, "risks")
            .filter(|r| {
                r["requires_device"].as_bool().unwrap_or(true) == device
                    && r["kind"] != "embedded_secret"
            })
            .map(|r| format!("{}: {}", line(&r["kind"], 60), line(&r["detail"], 300)))
            .collect()
    };
    let (settings, device) = (risks(false), risks(true));
    if !settings.is_empty() {
        facts.push((
            format!("App {app} ships {} weak setting(s)", settings.len()),
            format!(
                "The file itself shows them ({APP_RISK} reports one):\n{}\n{source}",
                joined(&settings, "\n")
            ),
            None,
        ));
    }
    if !device.is_empty() {
        facts.push((
            format!("App {app}: {} lead(s) that need a device", device.len()),
            format!(
                "NOT TESTED. David has no device; this is a test plan for a person:\n{}\n{source}",
                joined(&device, "\n")
            ),
            None,
        ));
    }
    facts
}

/// What has to be looked at in this app: its own settings, code and exported
/// parts, and the in-scope hosts it talks to.
fn checks_of(v: &Value, mine: &[String]) -> Vec<AppCheck> {
    let app = line(&v["app"]["package"], 120);
    let build = line(&v["file"]["sha256"], 64);
    let new = |surface: &str, area: &str, needs_device: bool, hint: String| AppCheck {
        needs_device,
        hint,
        ..AppCheck::new(&app, &build, surface, area)
    };
    // Where the code calls the APIs that matter to an area.
    let calls = |area: &str| -> String {
        let apis: Vec<String> = list(v, "code_pointers")
            .filter(|p| p["area"] == area && p["app_callers"].as_u64().unwrap_or(0) > 0)
            .map(|p| format!("{} x{}", line(&p["api"], 80), p["app_callers"]))
            .take(4)
            .collect();
        match apis.is_empty() {
            true => "no call seen in the app's own classes, which proves nothing".into(),
            false => format!("own code calls {}", apis.join(", ")),
        }
    };
    let mut out = Vec::new();
    let settings: Vec<String> = list(v, "risks")
        .filter(|r| r["requires_device"].as_bool() == Some(false) && r["kind"] != "embedded_secret")
        .map(|r| line(&r["kind"], 60))
        .collect();
    if !settings.is_empty() {
        out.push(new(&app, "weak_settings", false, settings.join(", ")));
    }
    for s in list(v, "secrets") {
        let sha: String = line(&s["sha256"], 64).chars().take(8).collect();
        let surface = format!("{} {sha}", line(&s["kind"], 60));
        out.push(new(
            surface.trim(),
            "embedded_credential",
            false,
            format!("in {}", line(&s["sources"][0], 120)),
        ));
    }
    out.push(new(
        &app,
        "secrets_in_code",
        false,
        "patterns find only well-known kinds; read strings and code too".into(),
    ));
    for area in ["weak_crypto", "tls_checks"] {
        out.push(new(&app, area, false, calls(area)));
    }
    if list(v, "native_libs").next().is_some() {
        out.push(new(
            &app,
            "native_code",
            false,
            format!("{} libraries", list(v, "native_libs").count()),
        ));
    }
    for area in ["insecure_logging", "insecure_storage", "webview"] {
        out.push(new(&app, area, true, calls(area)));
    }
    for host in mine {
        for area in [
            "route_discovery",
            "authentication",
            "object_access",
            "injection",
            "ssrf",
            "business_logic",
            "misconfiguration",
        ] {
            out.push(AppCheck {
                host: Some(host.clone()),
                ..new(host, area, false, "the app's backend".into())
            });
        }
    }
    for c in list(v, "exported_components") {
        let name = line(&c["name"], 200);
        let kind = line(&c["type"], 30);
        let provider = kind == "provider";
        out.push(new(
            &name,
            if provider {
                "exported_provider"
            } else {
                "exported_component"
            },
            true,
            match line(&c["permission"], 120).as_str() {
                "" => format!("{kind} without a permission"),
                p => format!("{kind} guarded by {p}"),
            },
        ));
    }
    let mut linked: Vec<(String, usize)> = Vec::new();
    for l in list(v, "deeplinks") {
        let name = line(&l["component"], 200);
        match linked.iter_mut().find(|(n, _)| *n == name) {
            Some((_, n)) => *n += 1,
            None => linked.push((name, 1)),
        }
    }
    for (name, n) in linked {
        out.push(new(&name, "deep_link", true, format!("{n} link(s)")));
    }
    out
}

/// Settles checks of an uploaded app. Code sees to it that a result rests on
/// evidence that exists, and that nothing needing a device is called tested.
pub fn record_app_check(run: &Run, i: RecordAppCheckInput) -> Result<String, String> {
    let result = CheckResult::parse(&i.result)
        .ok_or("unknown result; use clean, finding, not_applicable or follow_up")?;
    if i.check_ids.is_empty() || i.check_ids.len() > 20 {
        return Err("give 1 to 20 check ids".into());
    }
    let note = line(&json!(i.note.trim()), 600);
    if note.is_empty() {
        return Err("say in note what was looked at".into());
    }
    let mut g = run.graph.lock().expect("graph poisoned");
    let evidence: Vec<String> = i.evidence.iter().map(|e| e.trim().to_string()).collect();
    if let Some(e) = evidence
        .iter()
        .find(|e| !crate::planner::evidence_exists(run, &g, e))
    {
        return Err(format!(
            "{e} is no answered request, fact or finding of this run"
        ));
    }
    let settled = matches!(result, CheckResult::Clean | CheckResult::Finding);
    if settled && evidence.is_empty() {
        return Err("cite the requests, facts or findings that show it".into());
    }
    let has_finding = evidence.iter().any(|e| {
        let id = e.strip_prefix('n').and_then(|n| n.parse().ok());
        id.and_then(|n| g.node(n))
            .is_some_and(|n| n.kind == NodeKind::Finding)
    });
    if result == CheckResult::Finding && !has_finding {
        return Err("record the finding first and cite its id (n...)".into());
    }
    // All or none, so a refusal leaves nothing half done.
    for id in &i.check_ids {
        let Some(c) = g.app_checks.all().iter().find(|c| c.id == id.trim()) else {
            return Err(format!(
                "no check {id:?}; analyze_apk with section checks lists them"
            ));
        };
        if settled && c.needs_device {
            return Err(format!(
                "{} needs a device, which David does not have; leave it as follow_up",
                c.line()
            ));
        }
        let requested = |e: &String| {
            run.ledger
                .get(e)
                .is_some_and(|x| Some(&x.host) == c.host.as_ref())
        };
        if result == CheckResult::Clean && c.host.is_some() && !evidence.iter().any(requested) {
            return Err(format!(
                "{} is about a server: cite requests to it (r...)",
                c.line()
            ));
        }
    }
    for id in &i.check_ids {
        let c = g.app_checks.get_mut(id.trim()).expect("looked up above");
        c.result = Some(result);
        c.note = note.clone();
        c.evidence = evidence.clone();
    }
    Ok(format!(
        "{} recorded as {}. {} check(s) still open.",
        i.check_ids.join(", "),
        result.label(),
        g.app_checks.open().count()
    ))
}

pub async fn analyze_apk(run: &Run, intent: NodeId, i: AnalyzeApkInput) -> Result<String, String> {
    let upload_id = i.upload_id.trim();
    let v = apk(run, upload_id).await?;
    let mine = in_scope(
        run,
        list(&v, "hosts").filter_map(|h| h["host"].as_str().map(str::to_string)),
    );
    let mut note = scope_line(&mine);
    note.push('\n');
    if i.ingest.unwrap_or(true) {
        note.push_str(&add_to_graph(run, intent, &mine, apk_facts(run, &v, &mine)));
        let mut g = run.graph.lock().expect("graph poisoned");
        let (_, left_out) = g.app_checks.add(checks_of(&v, &mine));
        if left_out > 0 {
            note.push_str(&format!(
                "{left_out} part(s) of this app got no check of their own: it has too many. Say so \
                 in your summary.\n"
            ));
        }
    }
    let shown = if i.section.as_deref().map(str::trim) == Some("checks") {
        let build = line(&v["file"]["sha256"], 64);
        let g = run.graph.lock().expect("graph poisoned");
        let lines: Vec<String> = g
            .app_checks
            .all()
            .iter()
            .filter(|c| c.build == build)
            .map(AppCheck::line)
            .collect();
        show(
            &json!({ "checks": lines }),
            Some("checks"),
            i.from.unwrap_or(0),
        )?
    } else {
        show(&v, i.section.as_deref(), i.from.unwrap_or(0))?
    };
    if i.section.is_none() {
        let g = run.graph.lock().expect("graph poisoned");
        note.push_str(&format!(
            "Checks to settle: {} open, {} more need a device (section checks lists them, {APP_CHECK} \
             settles them).\n",
            g.app_checks.open().count(),
            g.app_checks.need_device().count()
        ));
    }
    if i.register_assets.unwrap_or(false) && !mine.is_empty() {
        let hosts = &mine[..mine.len().min(25)];
        let args = json!({ "upload_id": upload_id, "hosts": hosts });
        let backend = run.backend.as_ref().expect("the file was read through it");
        let reply = backend
            .call("register_assets", args, Duration::from_secs(60))
            .await?;
        note.push_str(&match reply["ok"].as_bool() {
            Some(true) => {
                let done: Vec<String> = list(&reply["result"], "assets")
                    .map(|a| format!("{}: {}", line(&a["host"], 253), line(&a["result"], 160)))
                    .collect();
                format!("Judah's asset inventory: {}\n", done.join("; "))
            }
            _ => format!(
                "Not added to the inventory: {}\n",
                line(&reply["error"], 300)
            ),
        });
    }
    Ok(format!("{note}{}", run.boundary.wrap("apk", &shown)))
}

pub async fn analyze_binary(run: &Run, i: AnalyzeBinaryInput) -> Result<String, String> {
    let member = i.member.as_deref().map(str::trim).unwrap_or("");
    let args = json!({ "upload_id": i.upload_id.trim(), "member": member });
    let v = engine(run, BINARY, args, engine_secs(i.timeout_sec)).await?;
    let mine = in_scope(
        run,
        list(&v, "urls").filter_map(|u| {
            let u = url::Url::parse(u.as_str()?).ok()?;
            u.host_str().map(str::to_string)
        }),
    );
    let shown = show(&v, i.section.as_deref(), i.from.unwrap_or(0))?;
    Ok(format!(
        "{}\n{}",
        scope_line(&mine),
        run.boundary.wrap("binary", &shown)
    ))
}

/// Searches an analysed program, or decompiles functions of it.
pub async fn inspect_binary(run: &Run, i: InspectBinaryInput) -> Result<String, String> {
    let mut args = json!({
        "upload_id": i.upload_id.trim(),
        "member": i.member.as_deref().map(str::trim).unwrap_or(""),
        "list": i.list.trim(),
    });
    if i.list.trim() == "decompile" {
        args["addresses"] = json!(i.addresses);
    } else {
        for (key, value) in [
            ("search", json!(i.search)),
            ("band", json!(i.band)),
            ("category", json!(i.category)),
            ("min_score", json!(i.min_score)),
            ("min_length", json!(i.min_length)),
            ("offset", json!(i.from)),
            ("limit", json!(i.limit)),
        ] {
            if !value.is_null() {
                args[key] = value;
            }
        }
    }
    let v = engine(run, INSPECT, args, ENGINE_SECS).await?;
    if let Some(functions) = v["functions"].as_array() {
        let each = 2 * SHOWN_MAX / functions.len().max(1);
        let text = |f: &Value, key: &str| f[key].as_str().unwrap_or("").to_string();
        let names = |f: &Value, key: &str| {
            let v: Vec<String> = list(f, key).map(|n| line(n, 160)).collect();
            joined(&v, ", ")
        };
        let shown: Vec<String> = functions
            .iter()
            .map(|f| {
                let mut s = format!("== {} {}", text(f, "asked"), text(f, "signature"));
                for key in ["error", "callers", "callees", "used_by"] {
                    let value = match f[key].is_array() {
                        true => names(f, key),
                        false => line(&f[key], 300),
                    };
                    if !value.is_empty() {
                        s.push_str(&format!("\n{key}: {value}"));
                    }
                }
                let code = clip(text(f, "c").trim().to_string(), each * 3 / 4);
                let asm: Vec<&str> = list(f, "disassembly").filter_map(Value::as_str).collect();
                let room = each.saturating_sub(s.len() + code.len());
                format!("{s}\n{code}\ndisassembly:\n{}", clip(asm.join("\n"), room))
            })
            .collect();
        return Ok(format!(
            "Evidence {}. Decompiled code is a reconstruction: a check that seems to be missing may \
             be there in the disassembly.\n{}",
            line(&v["evidence_id"], 80),
            run.boundary.wrap("binary", &shown.join("\n"))
        ));
    }
    let more = match v["next"].as_u64() {
        Some(n) => format!("; for the rest ask again with from {n}"),
        None => String::new(),
    };
    let (mut rows, mut cut) = (String::new(), "");
    for item in list(&v, "items") {
        let row = clip(item.to_string(), 1_500);
        if rows.len() + row.len() > 2 * SHOWN_MAX {
            cut = " Too long to show whole: ask with a smaller limit or a search.";
            break;
        }
        rows.push_str(&row);
        rows.push('\n');
    }
    Ok(format!(
        "{} match(es) in {}{more}.{cut}\n{}",
        v["total"],
        line(&v["list"], 40),
        run.boundary.wrap("binary", &rows)
    ))
}

/// Reports a weakness the uploaded file itself shows, which no request can.
/// Code checks that the analysis really found it and that it needs no device;
/// it stays unverified, because nothing was reproduced.
pub async fn record_app_risk(
    run: &Run,
    intent: NodeId,
    i: RecordAppRiskInput,
) -> Result<String, String> {
    let host = normalize_host(&i.host);
    run.scope.check(&host).map_err(|e| e.to_string())?;
    let v = apk(run, i.upload_id.trim()).await?;
    let kind = i.kind.trim();
    if kind == "embedded_secret" {
        return Err(
            "an embedded credential is only a finding once it is known to be live and to reach \
             something; until then it is a fact"
                .into(),
        );
    }
    let wanted = i.detail.as_deref().map(str::trim).unwrap_or("");
    let risk = list(&v, "risks")
        .find(|r| r["kind"] == kind && r["detail"].as_str().unwrap_or("").contains(wanted))
        .ok_or_else(|| format!("the analysis of this file has no risk {kind:?} like that"))?;
    if risk["requires_device"].as_bool().unwrap_or(true) {
        return Err(format!(
            "{kind} has to be tested on a device, which David does not have; it stays a lead"
        ));
    }
    let detail = line(&risk["detail"], 300);
    let names_mine = detail
        .rsplit(' ')
        .chain(detail.split(", "))
        .any(|d| run.scope.allows(&normalize_host(d.trim_matches(','))));
    if kind == "cleartext_domain" && !names_mine {
        return Err("that setting is about hosts outside the scope".into());
    }
    let hint = risk["severity_hint"].as_str().unwrap_or("low");
    let severity = crate::worker::parse_severity(i.severity.as_deref().unwrap_or(hint))
        .ok_or("unknown severity; use info, low, medium, high or critical")?;
    let title = format!("Android app {}: {detail}", line(&v["app"]["package"], 120));
    let mut findings = run.findings.lock().expect("findings poisoned");
    if let Some(f) = findings.iter().find(|f| f.host == host && f.title == title) {
        return Ok(format!("already recorded as finding n{}", f.node));
    }
    let node =
        run.graph
            .lock()
            .expect("graph poisoned")
            .add_finding(intent, &title, Some(host.clone()));
    let finding = Finding {
        node,
        intent: Some(intent),
        title,
        severity,
        vuln_type: "misconfig".into(),
        cwe_id: match kind {
            "debuggable" | "test_only" => Some("CWE-489".into()),
            "cleartext" | "cleartext_domain" => Some("CWE-319".into()),
            "user_ca_trust" => Some("CWE-295".into()),
            _ => None,
        },
        host,
        url: None,
        description: format!(
            "{}\n\nFrom static analysis of {}: {kind}, {detail} ({}). Session evidence {}. This \
             holds for the build the operator supplied.",
            i.description.trim(),
            build_name(&v),
            line(&risk["ref"], 200),
            line(&v["evidence_id"], 80)
        ),
        reproduction: format!(
            "Decode AndroidManifest.xml and res/xml of the build above and read: {detail}"
        ),
        remediation: i.remediation,
        request_ids: Vec::new(),
        quotes: Vec::new(),
        control_id: None,
        baseline_ids: Vec::new(),
        verification: Verification::Unverified(
            "shown by the uploaded file, not by a request that could be repeated".into(),
        ),
        proof: None,
        retests: Vec::new(),
        at: chrono::Utc::now(),
    };
    findings.push(finding.clone());
    drop(findings);
    run.outbox.lock().expect("outbox poisoned").push(finding);
    Ok(format!(
        "finding n{node} recorded as UNVERIFIED: the file shows it, no request does"
    ))
}

/// The domain to look up in public sources: an in-scope host, or the domain
/// under a wildcard rule, which is not contacted.
fn passive_domain(run: &Run, raw: &str) -> Result<String, String> {
    let d = normalize_host(raw);
    if d.parse::<IpAddr>().is_ok() {
        return Err("give a domain, not an IP address".into());
    }
    let rules = run.scope.sandbox_rules();
    let excluded = rules.exclude_exact.contains(&d)
        || rules
            .exclude_subdomains
            .iter()
            .any(|x| d == *x || d.ends_with(&format!(".{x}")));
    if run.scope.allows(&d) || (rules.subdomains.contains(&d) && !excluded) {
        return Ok(d);
    }
    Err(run
        .scope
        .check(&d)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_else(|| format!("{d} is out of scope")))
}

/// A host bbot may send requests to: in scope, and not an internal address
/// unless the run allows those. bbot does not go through David's own client,
/// so this has to be settled before it starts.
async fn active_host(run: &Run, raw: &str) -> Result<String, String> {
    let host = normalize_host(raw);
    run.net.check_url(&format!("https://{host}/"))?;
    if !run.net.allow_internal() {
        let ips = run.net.resolve(&host).await?;
        if let Some((ip, _)) = ips.iter().find(|(_, internal)| *internal) {
            return Err(format!(
                "{host} resolves to the internal address {ip}, which is not allowed"
            ));
        }
    }
    run.net.governor().wait_until_clear(&host).await?;
    Ok(host)
}

/// The scope as the backend's engines take it: rules and exclusions.
fn scope_args(run: &Run) -> (Vec<String>, Vec<String>) {
    let r = run.scope.sandbox_rules();
    let scope = r
        .exact
        .iter()
        .cloned()
        .chain(r.subdomains.iter().map(|s| format!("*.{s}")))
        .collect();
    let exclude = r
        .exclude_exact
        .iter()
        .chain(&r.exclude_subdomains)
        .cloned()
        .collect();
    (scope, exclude)
}

/// How much a bbot scan does to the target. The backend works the mode out
/// from the modules again and refuses a scan that was cleared for less.
#[derive(Clone, Copy, PartialEq)]
enum ScanMode {
    Passive,
    Active,
    Loud,
}

impl ScanMode {
    fn of(i: &BbotReconInput) -> Result<Self, String> {
        let preset = i.preset.as_deref().map(str::trim).unwrap_or("");
        if !i.modules.is_empty() {
            if !preset.is_empty() {
                return Err("give a preset or modules, not both".into());
            }
            return match i.mode.as_deref().map(str::trim) {
                Some("passive") => Ok(Self::Passive),
                Some("active") => Ok(Self::Active),
                Some("loud") => Ok(Self::Loud),
                _ => {
                    Err("with modules, say in mode whether they are passive, active or loud".into())
                }
            };
        }
        match preset {
            "" | "subdomain-enum" | "archived-urls" | "ip-info" | "emails" => Ok(Self::Passive),
            "web-basic" | "takeover" | "host-details" => Ok(Self::Active),
            "parameters" | "default-passwords" => Ok(Self::Loud),
            p => Err(format!(
                "unknown preset {p:?}; use subdomain-enum, archived-urls, ip-info, emails, web-basic, \
                 takeover, host-details, parameters or default-passwords"
            )),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::Active => "active",
            Self::Loud => "loud",
        }
    }
}

/// Clears the state-changing requests of a scan with the write policy, host by
/// host; the first refusal settles it for all.
async fn writes_cleared(run: &Run, intent: NodeId, what: &str, targets: &[String]) -> bool {
    if run.approver.policy() == WritePolicy::Deny {
        return false;
    }
    for host in targets {
        let asked = WriteRequest {
            intent,
            tool: BBOT,
            method: "POST",
            url: &format!("bbot {what} on {host}"),
            host,
            requests: BBOT_WRITES,
        };
        if run.approver.approve(asked).await.is_err() {
            return false;
        }
    }
    true
}

pub async fn bbot_recon(
    run: &Arc<Run>,
    intent: NodeId,
    i: BbotReconInput,
) -> Result<String, String> {
    let mode = ScanMode::of(&i)?;
    let active = mode != ScanMode::Passive;
    let most = if active { 10 } else { 50 };
    if i.targets.is_empty() || i.targets.len() > most {
        return Err(format!("give 1 to {most} targets"));
    }
    if mode == ScanMode::Loud && !run.cfg.loud_scans {
        return Err(
            "this run does not allow loud scans; the operator can start one with the aggressive \
             noise profile"
                .into(),
        );
    }
    let credential = i.preset.as_deref().map(str::trim) == Some("default-passwords")
        || i.modules
            .iter()
            .any(|m| matches!(m.trim(), "legba" | "medusa"));
    if credential && !run.cfg.password_checks {
        return Err(
            "default-password checks are off for this run. An organization admin turns them on in \
             Rules of Engagement, and the operator ticks the box when starting the run; they test \
             only well-known default and weak credentials, never a user's real password."
                .into(),
        );
    }
    let label = match i.modules.is_empty() {
        true => i
            .preset
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .unwrap_or("subdomain-enum")
            .to_string(),
        false => line(&json!(i.modules.join("+")), 120),
    };
    let preset = label.as_str();
    let takes_addresses = preset == "ip-info" || !i.modules.is_empty();
    let mut targets = Vec::new();
    for t in &i.targets {
        let t = if active {
            active_host(run, t).await?
        } else if takes_addresses && normalize_host(t).parse::<IpAddr>().is_ok() {
            run.scope
                .check(&normalize_host(t))
                .map_err(|e| e.to_string())?;
            normalize_host(t)
        } else {
            passive_domain(run, t)?
        };
        if !targets.contains(&t) {
            targets.push(t);
        }
    }
    let (scope, exclude) = scope_args(run);
    let mut args = json!({ "targets": targets, "scope": scope, "exclude": exclude });
    if i.modules.is_empty() {
        args["preset"] = json!(preset);
    } else {
        args["modules"] = json!(i.modules);
    }
    if !i.avoid.is_empty() {
        args["avoid"] = json!(i.avoid);
    }
    let mut note = String::new();
    if active {
        let widen = i.include_subdomains.unwrap_or(false);
        if widen {
            let wild = run.scope.sandbox_rules().subdomains;
            let covered = |t: &String| wild.iter().any(|w| t == w || t.ends_with(&format!(".{w}")));
            if let Some(t) = targets.iter().find(|t| !covered(t)) {
                return Err(format!(
                    "no wildcard in the scope covers the subdomains of {t}"
                ));
            }
            if mode == ScanMode::Loud {
                return Err("a loud scan takes its hosts one by one, not their subdomains".into());
            }
            args["include_subdomains"] = json!(true);
        }
        // Subdomains found on the way cannot be cleared for writes beforehand.
        let writes =
            !widen && writes_cleared(run, intent, &format!("{preset} checks"), &targets).await;
        if writes {
            for host in &targets {
                crate::worker::acquire_mutation_lease(run, intent, host).await?;
            }
        } else if mode == ScanMode::Loud {
            return Err(
                "a loud scan sends state-changing requests, and the write policy refused \
                        them"
                    .into(),
            );
        } else {
            note.push_str(
                "bbot was held to GET and HEAD, so modules that send anything else (GraphQL, OAuth, \
                 IIS short names and others) did not run.\n",
            );
        }
        args["mode"] = json!(mode.name());
        args["allow_writes"] = json!(writes);
        if credential {
            args["allow_password_checks"] = json!(true);
        }
        args["allow_internal"] = json!(run.net.allow_internal());
        args["rate_limit"] = json!(run.net.governor().whole_rate());
        args["user_agent"] = json!(crate::net::USER_AGENT);
        if let Some(depth) = i.spider_depth.filter(|d| *d > 0) {
            args["spider_depth"] = json!(depth.min(4));
        }
    }
    let v = engine(run, BBOT, args, engine_secs(i.timeout_sec)).await?;
    let events: Vec<&Value> = list(&v, "events")
        .filter(|e| {
            let host = normalize_host(e["host"].as_str().unwrap_or(""));
            // The mail domain itself may be only the apex of a wildcard.
            run.scope.allows(&host) || (e["type"] == "EMAIL_ADDRESS" && targets.contains(&host))
        })
        .collect();
    let of = |kinds: &[&str]| -> Vec<&Value> {
        events
            .iter()
            .filter(|e| kinds.contains(&e["type"].as_str().unwrap_or("")))
            .copied()
            .collect()
    };
    let unique = |items: Vec<String>| {
        let mut items = items;
        items.sort();
        items.dedup();
        items
    };
    let at = |e: &Value| normalize_host(e["host"].as_str().unwrap_or(""));
    let hosts = unique(of(&["DNS_NAME", "URL"]).into_iter().map(at).collect());
    let urls = unique(
        of(&["URL"])
            .into_iter()
            .map(|e| format!("{} -> {}", line(&e["url"], 300), e["status"]))
            .collect(),
    );
    let tech = unique(
        of(&["TECHNOLOGY"])
            .into_iter()
            .map(|e| format!("{}: {}", at(e), line(&e["technology"], 80)))
            .collect(),
    );
    let ports = unique(
        of(&["OPEN_TCP_PORT"])
            .into_iter()
            .map(|e| format!("{}:{}", at(e), e["port"]))
            .collect(),
    );
    let known: Vec<String> = of(&["URL"])
        .into_iter()
        .map(|e| line(&e["url"], 300))
        .collect();
    let old_urls = unique(
        of(&["URL_UNVERIFIED"])
            .into_iter()
            .map(|e| line(&e["url"], 300))
            .filter(|u| !u.is_empty() && !known.contains(u))
            .collect(),
    );
    let emails = unique(
        of(&["EMAIL_ADDRESS"])
            .into_iter()
            .map(|e| line(&e["email"], 254))
            .filter(|e| !e.is_empty())
            .collect(),
    );
    let parameters = unique(
        of(&["WEB_PARAMETER"])
            .into_iter()
            .filter(|e| e["parameter_name"].is_string())
            .map(|e| {
                format!(
                    "{} {} at {} (from {})",
                    line(&e["parameter_type"], 40),
                    line(&e["parameter_name"], 128),
                    line(&e["url"], 300),
                    line(&e["module"], 60)
                )
            })
            .collect(),
    );
    let edges = unique(
        events
            .iter()
            .flat_map(|e| list(e, "edge").map(|t| format!("{} behind {}", at(e), line(t, 50))))
            .collect(),
    );
    let outside: Vec<String> = list(&v["intel"], "sample_hosts")
        .map(|h| line(h, 253))
        .collect();
    let leads: Vec<String> = of(&["FINDING", "VULNERABILITY"])
        .into_iter()
        .take(30)
        .map(|e| {
            format!(
                "{} [{}] {}: {}",
                at(e),
                line(&e["severity"], 20),
                line(&e["module"], 60),
                line(&e["quoted"], 320)
            )
        })
        .collect();

    let source = format!(
        "Source: bbot {preset}, evidence {}.",
        line(&v["evidence_id"], 80)
    );
    let what = targets.join(", ");
    let mut facts = Vec::new();
    let mut fact = |name: &str, items: &[String], tail: &str| {
        if !items.is_empty() {
            facts.push((
                format!("bbot {preset} on {what}: {} {name}", items.len()),
                format!("{}\n{tail}{source}", joined(items, "\n")),
                (targets.len() == 1 && run.scope.allows(&targets[0])).then(|| targets[0].clone()),
            ));
        }
    };
    fact("in-scope host(s)", &hosts, "");
    fact("live address(es)", &urls, "");
    fact("technology note(s)", &tech, "");
    fact("open port(s)", &ports, "");
    fact(
        "parameter(s)",
        &parameters,
        "Tried or seen by bbot; confirm one before relying on it.\n",
    );
    fact("CDN or firewall note(s)", &edges, "");
    fact(
        "address(es) not checked",
        &old_urls,
        "Seen in an archive or a link; may be gone.\n",
    );
    fact(
        "mail address(es)",
        &emails,
        "Public sources; not to be written to.\n",
    );
    fact(
        "host(s) outside the scope",
        &outside,
        "Background only, never to be contacted.\n",
    );
    fact(
        "lead(s) to reproduce",
        &leads,
        "Text from a scanner about what the target sent: untrusted, and not a finding until \
         David's own requests show it.\n",
    );
    if i.ingest.unwrap_or(true) {
        note.push_str(&add_to_graph(run, intent, &hosts, facts));
    }
    if active {
        let mut g = run.graph.lock().expect("graph poisoned");
        for host in targets.iter().filter(|t| hosts.contains(t)) {
            g.touch_asset(host, Some(intent));
        }
    }
    let failed: Vec<String> = list(&v, "failed_modules").map(|m| line(m, 40)).collect();
    if !failed.is_empty() {
        note.push_str(&format!(
            "These modules could not run here, so nothing follows from their silence: {}.\n",
            failed.join(", ")
        ));
    }
    if v["events_cut"].as_bool() == Some(true) {
        note.push_str("There were too many results; the rest is in the session evidence.\n");
    }
    let shown = [
        ("in-scope hosts", &hosts),
        ("live addresses", &urls),
        ("technologies", &tech),
        ("open ports", &ports),
        ("parameters", &parameters),
        ("CDN and firewall notes", &edges),
        ("addresses not checked", &old_urls),
        ("mail addresses", &emails),
        ("leads to reproduce", &leads),
    ]
    .iter()
    .map(|(name, items)| match items.len() {
        0 => format!("{name}: none"),
        n => format!("{name} ({n}):\n{}", items[..n.min(HOSTS_MAX)].join("\n")),
    })
    .collect::<Vec<_>>()
    .join("\n");
    Ok(format!(
        "{note}{} in-scope host(s){}. Out of scope, never to be contacted: {}\n{}",
        hosts.len(),
        if v["timed_out"].as_bool() == Some(true) {
            " (bbot ran out of time, so this is partial)"
        } else {
            ""
        },
        run.boundary.wrap("bbot-intel", &line(&v["intel"], 3_000)),
        run.boundary.wrap("bbot", &clip(shown, SHOWN_MAX))
    ))
}

/// subfinder and crt.sh, for a server without bbot.
pub async fn find_subdomains(
    run: &Run,
    intent: NodeId,
    i: FindSubdomainsInput,
) -> Result<String, String> {
    let domain = passive_domain(run, &i.domain)?;
    let (scope, _) = scope_args(run);
    let args = json!({ "domain": domain, "scope": scope });
    let v = engine(run, SUBDOMAINS, args, 300).await?;
    let all: Vec<String> = list(&v, "hosts")
        .filter_map(|h| h.as_str().map(normalize_host))
        .collect();
    let mine = in_scope(run, all.iter().cloned());
    let facts = match mine.len() {
        0 => Vec::new(),
        n => vec![(
            format!("Public sources name {n} in-scope host(s) under {domain}"),
            format!(
                "{}\nSource: subfinder and crt.sh, evidence {}.",
                joined(&mine, "\n"),
                line(&v["evidence_id"], 80)
            ),
            None,
        )],
    };
    let note = add_to_graph(run, intent, &mine, facts);
    let failed = match v["failed"].as_object() {
        Some(f) if !f.is_empty() => format!("Sources that failed: {}\n", line(&v["failed"], 500)),
        _ => String::new(),
    };
    Ok(format!(
        "{note}{failed}{} in-scope and {} out-of-scope name(s). Contact no out-of-scope one.\n{}",
        mine.len(),
        all.len() - mine.len(),
        run.boundary.wrap(
            "subdomains",
            &clip(mine[..mine.len().min(HOSTS_MAX)].join("\n"), SHOWN_MAX)
        )
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overview_shortens_lists_and_a_section_shows_them() {
        let v = json!({ "app": { "package": "a.b" }, "hosts": (0..30).collect::<Vec<_>>() });
        let all = show(&v, None, 0).unwrap();
        assert!(
            all.contains("hosts (first 10 of 30): [0,1,2,3,4,5,6,7,8,9]"),
            "{all}"
        );
        let part = show(&v, Some("hosts"), 28).unwrap();
        assert_eq!(part, "hosts: items 28 to 30 of 30\n28\n29\n");
        let e = show(&v, Some("nope"), 0).unwrap_err();
        assert!(e.contains("app, hosts"), "{e}");
        let long = show(&json!({ "x": "é".repeat(20_000) }), Some("x"), 0).unwrap();
        assert!(long.len() < SHOWN_MAX + 50 && long.contains("[cut here"));
        // A list too long for one answer is read in parts, and nothing is lost.
        let big =
            json!({ "x": (0..2_000).map(|n| format!("item-{n}-xxxxxxxxxx")).collect::<Vec<_>>() });
        let (mut from, mut got) = (0, 0);
        while from < 2_000 {
            let part = show(&big, Some("x"), from).unwrap();
            assert!(part.len() < SHOWN_MAX + 200);
            let items = part.lines().skip(1).count();
            got += items;
            from += items;
        }
        assert_eq!(got, 2_000);
    }
}
