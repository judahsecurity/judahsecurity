//! Tools Judah's backend runs for a service-mode run: reading files the
//! operator uploaded to the session (Android apps, compiled programs) and
//! passive subdomain discovery with bbot.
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

use crate::run::Run;
use crate::tools::{AnalyzeApkInput, AnalyzeBinaryInput, BbotReconInput};

pub const LIST: &str = "list_uploads";
pub const APK: &str = "analyze_apk";
pub const BINARY: &str = "analyze_binary";
pub const BBOT: &str = "bbot_recon";
/// Worker tools that only exist with a backend.
pub const TOOLS: &[&str] = &[LIST, APK, BINARY, BBOT];

/// Longer than the backend lets an engine run (15 minutes).
const ENGINE_TIMEOUT: Duration = Duration::from_secs(1_000);
const LIST_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest result shown to the model.
const SHOWN_MAX: usize = 12_000;
/// Items of a list shown in the overview; `section` shows them all.
const OVERVIEW_ITEMS: usize = 10;
/// Hosts bbot found that are listed, per group.
const HOSTS_MAX: usize = 200;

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

/// Runs an engine through the backend. An engine that is not installed is
/// turned off for the run; a broken backend is, after repeated failures.
async fn engine(run: &Run, tool: &str, args: Value) -> Result<Value, String> {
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
    let reply = backend.call(tool, args, ENGINE_TIMEOUT).await;
    run.note_tool(tool, reply.as_ref().map(|_| ()).map_err(String::as_str));
    let v = reply?;
    if v["ok"].as_bool() == Some(true) {
        let result = v["result"].clone();
        backend
            .seen
            .lock()
            .expect("seen poisoned")
            .insert(key, result.clone());
        return Ok(result);
    }
    let why = v["error"].as_str().unwrap_or("no reason given").to_string();
    if v["installed"].as_bool() == Some(false) {
        run.turn_off_tool(tool, &why);
    }
    Err(why)
}

fn clip(mut s: String) -> String {
    if s.len() > SHOWN_MAX {
        let mut end = SHOWN_MAX;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("\n[cut here; ask for one section]");
    }
    s
}

/// One section in full, or every section with its lists shortened.
fn show(v: &Value, section: Option<&str>) -> Result<String, String> {
    let empty = serde_json::Map::new();
    let map = v.as_object().unwrap_or(&empty);
    if let Some(name) = section.map(str::trim).filter(|s| !s.is_empty()) {
        let part = map.get(name).ok_or_else(|| {
            let names: Vec<&str> = map.keys().map(String::as_str).collect();
            format!("no section {name:?}; sections: {}", names.join(", "))
        })?;
        return Ok(clip(part.to_string()));
    }
    let lines: Vec<String> = map
        .iter()
        .map(|(k, part)| match part.as_array() {
            Some(a) if a.len() > OVERVIEW_ITEMS => format!(
                "{k} (first {OVERVIEW_ITEMS} of {}): {}",
                a.len(),
                Value::from(a[..OVERVIEW_ITEMS].to_vec())
            ),
            _ => format!("{k}: {part}"),
        })
        .collect();
    Ok(clip(lines.join("\n")))
}

/// Says which of the hosts a file mentions may be tested.
fn scope_line(run: &Run, hosts: impl Iterator<Item = String>) -> String {
    let mut mine: Vec<String> = hosts
        .map(|h| normalize_host(&h))
        .filter(|h| run.scope.allows(h))
        .collect();
    mine.sort();
    mine.dedup();
    if mine.is_empty() {
        "None of the hosts in this file are in scope: contact none of them.".into()
    } else {
        format!(
            "In-scope hosts in this file: {}. Contact no other host it names.",
            mine.join(", ")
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

pub async fn analyze_apk(run: &Run, i: AnalyzeApkInput) -> Result<String, String> {
    let v = engine(run, APK, json!({ "upload_id": i.upload_id.trim() })).await?;
    let hosts = v["hosts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|h| h["host"].as_str().map(str::to_string));
    let note = scope_line(run, hosts);
    let shown = show(&v, i.section.as_deref())?;
    Ok(format!("{note}\n{}", run.boundary.wrap("apk", &shown)))
}

pub async fn analyze_binary(run: &Run, i: AnalyzeBinaryInput) -> Result<String, String> {
    let member = i.member.as_deref().map(str::trim).unwrap_or("");
    let args = json!({ "upload_id": i.upload_id.trim(), "member": member });
    let v = engine(run, BINARY, args).await?;
    let hosts = v["urls"].as_array().into_iter().flatten().filter_map(|u| {
        let u = url::Url::parse(u.as_str()?).ok()?;
        u.host_str().map(str::to_string)
    });
    let note = scope_line(run, hosts);
    let shown = show(&v, i.section.as_deref())?;
    Ok(format!("{note}\n{}", run.boundary.wrap("binary", &shown)))
}

/// The domain to enumerate: an in-scope host, or the domain under a wildcard
/// rule. The apex is only looked up in public sources, never contacted.
fn bbot_domain(run: &Run, raw: &str) -> Result<String, String> {
    let d = normalize_host(raw);
    if d.parse::<IpAddr>().is_ok() {
        return Err("bbot_recon takes a domain, not an IP address".into());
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

pub async fn bbot_recon(run: &Run, i: BbotReconInput) -> Result<String, String> {
    let domain = bbot_domain(run, &i.domain)?;
    let rules = run.scope.sandbox_rules();
    let scope: Vec<String> = rules
        .exact
        .iter()
        .cloned()
        .chain(rules.subdomains.iter().map(|s| format!("*.{s}")))
        .collect();
    let exclude: Vec<&String> = rules
        .exclude_exact
        .iter()
        .chain(&rules.exclude_subdomains)
        .collect();
    let args = json!({ "domain": domain, "scope": scope, "exclude": exclude });
    let v = engine(run, BBOT, args).await?;
    let mut hosts: Vec<String> = v["hosts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|h| h.as_str().map(normalize_host))
        .collect();
    hosts.sort();
    hosts.dedup();
    let (mine, other): (Vec<String>, Vec<String>) =
        hosts.into_iter().partition(|h| run.scope.allows(h));
    let list = |v: &[String]| match v {
        [] => "none".to_string(),
        _ => v[..v.len().min(HOSTS_MAX)].join(", "),
    };
    Ok(format!(
        "{} in-scope and {} out-of-scope name(s) from public sources{}. Do not contact the \
         out-of-scope ones.\n{}",
        mine.len(),
        other.len(),
        if v["timed_out"].as_bool() == Some(true) {
            " (bbot ran out of time, so this is partial)"
        } else {
            ""
        },
        run.boundary.wrap(
            "bbot",
            &clip(format!(
                "in scope: {}\nout of scope: {}",
                list(&mine),
                list(&other)
            ))
        )
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overview_shortens_lists_and_a_section_shows_them() {
        let v = json!({ "app": { "package": "a.b" }, "hosts": (0..30).collect::<Vec<_>>() });
        let all = show(&v, None).unwrap();
        assert!(
            all.contains("hosts (first 10 of 30): [0,1,2,3,4,5,6,7,8,9]"),
            "{all}"
        );
        assert!(show(&v, Some("hosts")).unwrap().ends_with("29]"));
        let e = show(&v, Some("nope")).unwrap_err();
        assert!(e.contains("app, hosts"), "{e}");
        let long = show(&json!({ "x": "é".repeat(20_000) }), None).unwrap();
        assert!(long.len() < SHOWN_MAX + 50 && long.contains("[cut here"));
    }
}
