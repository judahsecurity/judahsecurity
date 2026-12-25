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

use david_core::{Finding, NodeId, NodeKind, Verification};

use crate::run::{Run, WritePolicy, WriteRequest};
use crate::tools::{
    AnalyzeApkInput, AnalyzeBinaryInput, BbotReconInput, FindSubdomainsInput, RecordAppRiskInput,
};

pub const LIST: &str = "list_uploads";
pub const APK: &str = "analyze_apk";
pub const BINARY: &str = "analyze_binary";
pub const BBOT: &str = "bbot_recon";
pub const SUBDOMAINS: &str = "find_subdomains";
pub const APP_RISK: &str = "record_app_risk";
/// Worker tools that only exist with a backend.
pub const TOOLS: &[&str] = &[LIST, APK, BINARY, BBOT, SUBDOMAINS, APP_RISK];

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
        let v = self.call(LIST, json!({}), LIST_TIMEOUT).await?;
        Ok(v["uploads"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|u| matches!(u["kind"].as_str(), Some("apk" | "binary")))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default())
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
    let up = backend.uploads().await?;
    if up.is_empty() {
        return Ok(
            "The operator has uploaded no Android app or compiled program to this session.".into(),
        );
    }
    Ok(run.boundary.wrap("uploads", &upload_lines(&up)))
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

pub async fn analyze_apk(run: &Run, intent: NodeId, i: AnalyzeApkInput) -> Result<String, String> {
    let upload_id = i.upload_id.trim();
    let v = apk(run, upload_id).await?;
    let mine = in_scope(
        run,
        list(&v, "hosts").filter_map(|h| h["host"].as_str().map(str::to_string)),
    );
    let shown = show(&v, i.section.as_deref(), i.from.unwrap_or(0))?;
    let mut note = scope_line(&mine);
    note.push('\n');
    if i.ingest.unwrap_or(true) {
        note.push_str(&add_to_graph(run, intent, &mine, apk_facts(run, &v, &mine)));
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

pub async fn bbot_recon(
    run: &Arc<Run>,
    intent: NodeId,
    i: BbotReconInput,
) -> Result<String, String> {
    let active = match i.preset.as_deref().map(str::trim).unwrap_or("") {
        "" | "subdomain-enum" => false,
        "web-basic" => true,
        p => {
            return Err(format!(
                "unknown preset {p:?}; use subdomain-enum or web-basic"
            ));
        }
    };
    if i.targets.is_empty() || i.targets.len() > 10 {
        return Err("give 1 to 10 targets".into());
    }
    let mut targets = Vec::new();
    for t in &i.targets {
        let t = if active {
            active_host(run, t).await?
        } else {
            passive_domain(run, t)?
        };
        if !targets.contains(&t) {
            targets.push(t);
        }
    }
    let (scope, exclude) = scope_args(run);
    let preset = if active {
        "web-basic"
    } else {
        "subdomain-enum"
    };
    let mut args =
        json!({ "targets": targets, "preset": preset, "scope": scope, "exclude": exclude });
    let mut note = String::new();
    if active {
        let mut writes = run.approver.policy() != WritePolicy::Deny;
        for host in &targets {
            // Every host has to be cleared; the first refusal settles it.
            writes = writes
                && run
                    .approver
                    .approve(WriteRequest {
                        intent,
                        tool: BBOT,
                        method: "POST",
                        url: &format!("bbot web checks on {host}"),
                        host,
                        requests: BBOT_WRITES,
                    })
                    .await
                    .is_ok();
        }
        if writes {
            for host in &targets {
                crate::worker::acquire_mutation_lease(run, intent, host).await?;
            }
        } else {
            note.push_str(
                "bbot was held to GET and HEAD, so its GraphQL, OAuth and IIS short-name checks \
                 did not run.\n",
            );
        }
        args["allow_writes"] = json!(writes);
        args["rate_limit"] = json!(run.net.governor().whole_rate());
    }
    let v = engine(run, BBOT, args, engine_secs(i.timeout_sec)).await?;
    let events: Vec<&Value> = list(&v, "events")
        .filter(|e| {
            run.scope
                .allows(&normalize_host(e["host"].as_str().unwrap_or("")))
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
    let shown = [
        ("in-scope hosts", &hosts),
        ("live addresses", &urls),
        ("technologies", &tech),
        ("open ports", &ports),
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
