//! Reports David's findings to the Judah platform.
//!
//! Uses the same contract as Aegis Vanguard: `POST /api/v1/ingest/findings`
//! and `POST /api/v1/ingest/heartbeat`, authenticated with an agent API key
//! (`X-API-Key: tfasm_...`) that has the `ingest:findings` and
//! `ingest:heartbeat` scopes. Findings use Judah's `UnifiedFinding` shape.
//!
//! Without a base URL the client runs dry: it logs what it would send and
//! appends every finding to a local JSONL file.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use david_core::proof::Role;
use david_core::{Exchange, Finding, Verification};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

pub const AGENT_TYPE: &str = "david";

/// Longest request or response text attached to a finding.
const EVIDENCE_MAX: usize = 16 * 1024;
/// Longest request body sent to Judah, which cuts longer ones short.
const REQUEST_BODY_MAX: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct JudahConfig {
    /// For example `http://backend:8000`. `None` means dry run.
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub agent_id: String,
    /// JSONL file every reported finding is also appended to.
    pub sink: Option<PathBuf>,
}

pub struct JudahClient {
    cfg: JudahConfig,
    http: reqwest::Client,
    started: Instant,
    sent: std::sync::atomic::AtomicU64,
}

impl JudahClient {
    pub fn new(cfg: JudahConfig) -> Result<Self> {
        if cfg.base_url.is_some() && cfg.api_key.as_deref().unwrap_or("").is_empty() {
            bail!("JUDAH_API_KEY is required when JUDAH_API_URL is set");
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .user_agent(concat!("david/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            cfg,
            http,
            started: Instant::now(),
            sent: Default::default(),
        })
    }

    pub fn is_dry_run(&self) -> bool {
        self.cfg.base_url.is_none()
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        let base = self.cfg.base_url.as_deref().context("no base url")?;
        let url = format!("{}{path}", base.trim_end_matches('/'));
        let key = self.cfg.api_key.as_deref().unwrap_or_default();
        let mut last_err = None;
        for attempt in 0..3u32 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_secs(2u64.pow(attempt))).await;
            }
            let resp = self
                .http
                .post(&url)
                .header("X-API-Key", key)
                .json(body)
                .send()
                .await;
            match resp {
                Ok(r) if r.status().is_success() => return Ok(r.json().await?),
                Ok(r) if r.status().is_client_error() => {
                    let status = r.status();
                    let text = r.text().await.unwrap_or_default();
                    bail!("Judah rejected {path}: {status}: {text}");
                }
                Ok(r) => last_err = Some(anyhow::anyhow!("Judah returned {}", r.status())),
                Err(e) => last_err = Some(e.into()),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("request failed")))
    }

    /// Sends a batch of findings. `traffic` resolves the request ids each finding cites.
    pub async fn submit(
        &self,
        findings: &[Finding],
        target: &str,
        traffic: impl Fn(&str) -> Option<Exchange>,
        run_id: &str,
    ) -> Result<Value> {
        if findings.is_empty() {
            return Ok(json!({ "total_submitted": 0 }));
        }
        let unified: Vec<Value> = findings
            .iter()
            .map(|f| to_unified(f, target, &traffic, run_id))
            .collect();

        if let Some(sink) = &self.cfg.sink {
            let mut file = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(sink)
                .await
                .with_context(|| format!("opening {}", sink.display()))?;
            for u in &unified {
                file.write_all(format!("{u}\n").as_bytes()).await?;
            }
            // Without it the last line may still be on its way when David exits.
            file.flush().await?;
        }

        let payload = json!({
            "agent_id": self.cfg.agent_id,
            "agent_type": AGENT_TYPE,
            "agent_version": env!("CARGO_PKG_VERSION"),
            "scan_context": "david",
            "findings": unified,
            "metadata": { "run_id": run_id },
        });

        if self.is_dry_run() {
            for f in findings {
                tracing::info!(
                    severity = f.severity.as_str(),
                    confidence = f.confidence().as_str(),
                    "[dry run] would report: {}",
                    f.title
                );
            }
            return Ok(json!({ "dry_run": true, "total_submitted": findings.len() }));
        }

        let result = self.post("/api/v1/ingest/findings", &payload).await?;
        self.sent
            .fetch_add(findings.len() as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(result)
    }

    pub async fn heartbeat(&self, status: &str) -> Result<()> {
        if self.is_dry_run() {
            return Ok(());
        }
        let body = json!({
            "agent_id": self.cfg.agent_id,
            "agent_type": AGENT_TYPE,
            "status": status,
            "uptime_seconds": self.started.elapsed().as_secs_f64(),
            "findings_sent_total": self.sent.load(std::sync::atomic::Ordering::Relaxed),
            "last_scan_at": Utc::now(),
            "capabilities": ["planner", "http", "dns", "evidence-verification"],
        });
        self.post("/api/v1/ingest/heartbeat", &body)
            .await
            .map(|_| ())
    }
}

fn clip(s: &str) -> String {
    if s.len() <= EVIDENCE_MAX {
        return s.to_string();
    }
    let mut end = EVIDENCE_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n[... truncated]", &s[..end])
}

/// Headers whose value is a credential. They are not sent to Judah.
const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
];

/// Judah replays only requests sent without an account, so a request with a
/// credential the model put on it must not look like one.
const MANUAL_CREDENTIALS: &str = "manual-credentials";

/// The part of a long body around `quote`, so the quote is never cut off.
fn window<'a>(body: &'a str, quote: &str) -> &'a str {
    if body.len() <= EVIDENCE_MAX {
        return body;
    }
    let at = body.find(quote).unwrap_or(0);
    let mut start = at.saturating_sub(EVIDENCE_MAX / 2);
    while !body.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (start + EVIDENCE_MAX.max(quote.len() + EVIDENCE_MAX / 2)).min(body.len());
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    &body[start..end]
}

/// One request of a confirmed proof, in the form Judah needs to send it again.
fn evidence(f: &Finding, role: Role, ex: &Exchange) -> Option<Value> {
    // The copies of a race cannot be sent again one by one, but are shown.
    let none = david_core::Replayable::default();
    let replay = match &ex.replay {
        Some(r) => r,
        None if f.trial.is_some() => &none,
        None => return None,
    };
    let secret = |k: &str| {
        CREDENTIAL_HEADERS
            .iter()
            .any(|h| k.trim().eq_ignore_ascii_case(h))
    };
    let own_credentials = replay.headers.iter().any(|(k, _)| secret(k));
    let identity = match &ex.identity {
        Some(name) => name.as_str(),
        None if own_credentials => MANUAL_CREDENTIALS,
        None => "anonymous",
    };
    let quote = f
        .quotes
        .iter()
        .find(|q| role == Role::Proof && !q.trim().is_empty() && ex.response_body.contains(*q))
        .map(String::as_str)
        .unwrap_or_default();
    let body = window(&ex.response_body, quote);
    let request_headers: serde_json::Map<String, Value> = replay
        .headers
        .iter()
        .filter(|(k, _)| !secret(k))
        .map(|(k, v)| (k.clone(), json!(v)))
        .collect();
    let response_headers: serde_json::Map<String, Value> = ex
        .response_head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| !k.trim().eq_ignore_ascii_case("set-cookie"))
        .map(|(k, v)| (k.trim().to_string(), json!(v.trim())))
        .collect();
    // Judah keeps and sends bodies as text. It does not repeat a request whose
    // body says it was redacted; a retest by David sends the original bytes.
    let request_body = match replay.bytes() {
        _ if ex.received.is_some() => {
            "[redacted: carried an address of David's callback server; retest this finding with David]".into()
        }
        _ if f.trial.is_some() => {
            "[redacted: one of many requests whose answers only count together; retest this \
             finding with David]"
                .into()
        }
        _ if ex.visit.is_some() => {
            "[redacted: a page opened in a browser; retest this finding with David]".into()
        }
        Ok(None) => String::new(),
        Ok(Some(b)) if replay.body_base64.is_none() && b.len() <= REQUEST_BODY_MAX => {
            replay.body.clone().unwrap_or_default()
        }
        Ok(Some(b)) => format!(
            "[redacted: {} bytes that are not kept here; retest this finding with David]",
            b.len()
        ),
        Err(_) => return None,
    };
    Some(json!({
        "id": ex.id,
        "role": match role { Role::Proof => "proof", Role::Control => "baseline" },
        "identity": identity,
        "indicator": quote,
        "captured_at": ex.at.timestamp(),
        "truncated": ex.body_truncated || body.len() < ex.response_body.len(),
        "request": {
            "method": if ex.visit.is_some() { "GET" } else { ex.sent_method() },
            "url": ex.url,
            "headers": request_headers,
            "body": request_body,
        },
        "response": {
            "status": ex.status,
            "url": ex.url,
            "headers": response_headers,
            "body": body,
            "length": ex.response_body.len(),
        },
    }))
}

/// Maps a finding to Judah's `UnifiedFinding`.
pub fn to_unified(
    f: &Finding,
    target: &str,
    traffic: &impl Fn(&str) -> Option<Exchange>,
    run_id: &str,
) -> Value {
    let exchanges: Vec<Exchange> = f.request_ids.iter().filter_map(|id| traffic(id)).collect();
    let primary = exchanges.first();
    let verified = f.verification == Verification::Verified;

    let poc = json!({
        "vuln_type": f.vuln_type,
        "endpoint": f.url.clone().or_else(|| primary.map(|e| e.url.clone())).unwrap_or_default(),
        "request_raw": primary.map(|e| clip(&e.request_raw)).unwrap_or_default(),
        "response_snippet": primary
            .map(|e| clip(&format!("{}\n\n{}", e.response_head, e.response_body)))
            .unwrap_or_default(),
        "tool": "david",
        "confirmed": verified,
        "request_ids": f.request_ids,
    });

    let mut tags = vec!["david".to_string(), f.vuln_type.to_lowercase()];
    if verified {
        tags.push("confirmed".into());
        tags.push("evidence-verified".into());
    } else {
        tags.push("unverified".into());
    }

    let verification = match &f.verification {
        Verification::Verified => json!({ "status": "verified" }),
        Verification::Unverified(reason) => json!({ "status": "unverified", "reason": reason }),
    };

    let mut description = f.description.clone();
    if !f.reproduction.is_empty() {
        description.push_str("\n\nReproduction:\n");
        description.push_str(&f.reproduction);
    }
    if let Some(r) = &f.remediation {
        description.push_str("\n\nRemediation:\n");
        description.push_str(r);
    }

    let title = if verified {
        format!("[CONFIRMED] {}", f.title)
    } else {
        f.title.clone()
    };

    let evidence: Vec<Value> = match &f.proof {
        // One of each kind is enough to look at; neither proves it alone.
        _ if verified && let Some(t) = &f.trial => [Role::Proof, Role::Control]
            .into_iter()
            .filter_map(|role| {
                let c = t.receipt.checks.iter().find(|c| c.role == role)?;
                evidence(f, role, &traffic(&c.request)?)
            })
            .collect(),
        Some(r) if verified => r
            .checks
            .iter()
            .filter_map(|c| evidence(f, c.role, &traffic(&c.request)?))
            .collect(),
        _ => Vec::new(),
    };

    let mut v = json!({
        "id": format!("david-{run_id}-{}", f.node),
        "type": "vulnerability",
        "source": "david",
        "target": target,
        "host": f.host,
        "title": title,
        "description": description,
        "severity": f.severity.as_str(),
        "confidence": f.confidence().as_str(),
        "is_risky": true,
        "risk_reason": f.vuln_type,
        "tags": tags,
        "timestamp": f.at,
        "raw_data": {
            "poc": poc,
            "evidence_complete": verified,
            "verification": verification,
            "quotes": f.quotes,
            "summary": f.description,
            "reproduction": f.reproduction,
            "remediation": f.remediation,
            "proof": f.proof,
            "retest": f.retests.last(),
            "evidence": evidence,
            "exchanges": exchanges.iter().map(|e| json!({
                "id": e.id,
                "method": e.method,
                "url": e.url,
                "status": e.status,
                "identity": e.identity,
                "at": e.at,
            })).collect::<Vec<_>>(),
            "run_id": run_id,
            "intent_node": f.intent,
        },
    });
    if let Some(url) = &f.url {
        v["url"] = json!(url);
    }
    if let Some(cwe) = &f.cwe_id {
        v["cwe_id"] = json!(cwe);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use david_core::{Severity, TrafficLedger};

    #[test]
    fn maps_verified_finding_with_evidence() {
        let ledger = TrafficLedger::new();
        let id = ledger.record(Exchange {
            id: String::new(),
            intent: Some(1),
            method: "GET".into(),
            url: "https://app.example.com/item?id=1'".into(),
            host: "app.example.com".into(),
            request_raw: "GET /item?id=1' HTTP/1.1\nhost: app.example.com".into(),
            status: Some(500),
            response_head: "HTTP/1.1 500".into(),
            response_body: "You have an error in your SQL syntax".into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 3,
            identity: None,
            replay: Some(david_core::Replayable::default()),
            visit: None,
            callback: None,
            received: None,
            at: Utc::now(),
        });
        let f = Finding {
            node: 4,
            intent: Some(1),
            title: "SQL injection in id".into(),
            severity: Severity::High,
            vuln_type: "sqli".into(),
            cwe_id: Some("CWE-89".into()),
            host: "app.example.com".into(),
            url: Some("https://app.example.com/item?id=1".into()),
            description: "The id parameter reaches SQL unescaped.".into(),
            reproduction: "Send id=1'".into(),
            remediation: None,
            request_ids: vec![id.clone()],
            quotes: vec!["error in your SQL syntax".into()],
            control_id: Some("r2".into()),
            trial: None,
            verification: Verification::Verified,
            proof: None,
            retests: Vec::new(),
            at: Utc::now(),
        };
        let v = to_unified(&f, "app.example.com", &|i| ledger.get(i), "run1");
        assert_eq!(v["type"], "vulnerability");
        assert_eq!(v["source"], "david");
        assert_eq!(v["severity"], "high");
        assert_eq!(v["confidence"], "confirmed");
        assert_eq!(v["cwe_id"], "CWE-89");
        assert!(v["title"].as_str().unwrap().starts_with("[CONFIRMED]"));
        assert_eq!(v["raw_data"]["evidence_complete"], true);
        assert!(
            v["raw_data"]["poc"]["response_snippet"]
                .as_str()
                .unwrap()
                .contains("SQL syntax")
        );
        assert_eq!(v["raw_data"]["exchanges"][0]["id"], id);
        assert_eq!(v["raw_data"]["evidence"], json!([]), "no proof, no replay");

        // A controlled test: Judah shows a request of it, but must not take
        // one answer for the proof.
        let trial = json!({
            "id": "m1",
            "spec": {
                "request": { "method": "GET", "url": "https://app.example.com/item" },
                "identity": null, "test": "delay"
            },
            "receipt": {
                "verdict": "reproduced", "reason": "late as asked", "at": Utc::now(),
                "checks": [{
                    "role": "proof", "request": id, "repeat": id, "identity": null,
                    "status": 500, "outcome": "shown", "note": ""
                }]
            }
        });
        let trial: david_core::Trial = serde_json::from_value(trial).unwrap();
        let f = Finding {
            proof: Some(trial.receipt.clone()),
            trial: Some(trial),
            quotes: Vec::new(),
            ..f
        };
        let v = to_unified(&f, "app.example.com", &|i| ledger.get(i), "run1");
        let e = &v["raw_data"]["evidence"][0];
        assert_eq!(e["role"], "proof");
        let body = e["request"]["body"].as_str().unwrap();
        assert!(body.starts_with("[redacted"), "{body}");
    }

    #[test]
    fn evidence_keeps_the_quote_and_drops_credentials() {
        let long = format!(
            "{}error in your SQL syntax{}",
            "é".repeat(40_000),
            "x".repeat(40_000)
        );
        let exchange = |url: &str, status, body: &str, headers: &[(&str, &str)]| Exchange {
            id: String::new(),
            intent: None,
            method: "GET".into(),
            url: url.into(),
            host: "app.example.com".into(),
            request_raw: String::new(),
            status: Some(status),
            response_head: "HTTP/1.1 500\nserver: nginx\nset-cookie: sid=abc".into(),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: None,
            replay: Some(david_core::Replayable {
                headers: headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                ..Default::default()
            }),
            visit: None,
            callback: None,
            received: None,
            at: Utc::now(),
        };
        let ledger = TrafficLedger::new();
        ledger.record(exchange(
            "https://app.example.com/item?id='",
            500,
            &long,
            &[("Authorization", "Bearer forged-token"), ("X-Test", "1")],
        ));
        ledger.record(exchange(
            "https://app.example.com/item?id=1",
            200,
            "a lamp",
            &[],
        ));
        let quotes = vec!["error in your SQL syntax".to_string()];
        let ids = vec!["r1".to_string()];
        let plan = david_core::Plan::new(&ledger, &ids, &quotes, Some("r2"), false).unwrap();
        let again = [ledger.get("r1").unwrap(), ledger.get("r2").unwrap()].map(Ok);
        let f = Finding {
            node: 4,
            intent: None,
            title: "SQL injection in id".into(),
            severity: Severity::High,
            vuln_type: "sqli".into(),
            cwe_id: None,
            host: "app.example.com".into(),
            url: None,
            description: String::new(),
            reproduction: String::new(),
            remediation: None,
            request_ids: ids,
            quotes: quotes.clone(),
            control_id: Some("r2".into()),
            trial: None,
            verification: Verification::Verified,
            proof: Some(plan.judge(&again)),
            retests: Vec::new(),
            at: Utc::now(),
        };
        let v = to_unified(&f, "app.example.com", &|i| ledger.get(i), "run1");
        let e = &v["raw_data"]["evidence"];
        assert_eq!(e.as_array().unwrap().len(), 2);
        assert_eq!(e[0]["role"], "proof");
        assert_eq!(e[0]["indicator"], quotes[0]);
        let body = e[0]["response"]["body"].as_str().unwrap();
        assert!(body.contains(&quotes[0]) && body.len() <= EVIDENCE_MAX);
        assert_eq!(e[0]["truncated"], true);
        assert_eq!(e[0]["identity"], MANUAL_CREDENTIALS);
        assert_eq!(e[0]["request"]["headers"], json!({ "X-Test": "1" }));
        assert_eq!(e[0]["response"]["headers"], json!({ "server": "nginx" }));
        assert_eq!(e[1]["role"], "baseline");
        assert_eq!(e[1]["indicator"], "");
        assert_eq!(e[1]["identity"], "anonymous");
        assert_eq!(v["raw_data"]["proof"]["verdict"], "reproduced");
    }
}
