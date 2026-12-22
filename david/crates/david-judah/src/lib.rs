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
use david_core::{Exchange, Finding, Verification};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

pub const AGENT_TYPE: &str = "david";

/// Longest request or response text attached to a finding.
const EVIDENCE_MAX: usize = 16 * 1024;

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
    // The request to replay in a retest: the first cited response that holds
    // every quote. Its secrets were already replaced by labels when recorded.
    let proof = exchanges
        .iter()
        .find(|e| {
            let text = format!("{}\n{}", e.response_head, e.response_body);
            !f.quotes.is_empty() && f.quotes.iter().all(|q| text.contains(q.as_str()))
        })
        .or(primary);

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
        if f.replay.as_ref().is_some_and(|r| r.outcome == "reproduced") {
            tags.push("replayed".into());
        }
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
            "receipts": f.receipts,
            "replay": f.replay,
            "differential": f.differential,
            "david_proof": proof.map(|e| json!({
                "method": e.method,
                "url": e.url,
                "request_raw": clip(&e.request_raw),
                "quotes": f.quotes,
                "identity": e.identity,
                "vuln_type": f.vuln_type,
            })),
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
            verification: Verification::Verified,
            at: Utc::now(),
            differential: None,
            receipts: vec![david_core::Receipt {
                request_id: id.clone(),
                sha256: "ab".repeat(32),
            }],
            replay: Some(david_core::Replay {
                outcome: "reproduced".into(),
                reason: "every quote is back".into(),
                request_ids: vec!["r9".into()],
                at: Utc::now(),
            }),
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
        assert_eq!(v["raw_data"]["receipts"][0]["sha256"], "ab".repeat(32));
        assert_eq!(v["raw_data"]["replay"]["outcome"], "reproduced");
        assert!(
            v["tags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == "replayed")
        );
        assert_eq!(
            v["raw_data"]["david_proof"]["quotes"][0],
            "error in your SQL syntax"
        );
        assert!(
            v["raw_data"]["david_proof"]["request_raw"]
                .as_str()
                .unwrap()
                .starts_with("GET ")
        );
    }
}
