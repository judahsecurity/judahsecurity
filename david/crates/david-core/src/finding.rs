//! A vulnerability as David reports it.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::graph::NodeId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// Mirrors Judah's `ConfidenceLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Confirmed,
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Confirmed => "confirmed",
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "reason", rename_all = "lowercase")]
pub enum Verification {
    /// Every quote appears verbatim in a cited response.
    Verified,
    /// The finding's evidence did not check out; the reason says why.
    Unverified(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub node: NodeId,
    pub intent: Option<NodeId>,
    pub title: String,
    pub severity: Severity,
    /// Vulnerability class, such as `sqli`, `xss`, `idor`, `misconfig`.
    pub vuln_type: String,
    pub cwe_id: Option<String>,
    pub host: String,
    pub url: Option<String>,
    pub description: String,
    /// Steps a person can follow to reproduce it.
    pub reproduction: String,
    pub remediation: Option<String>,
    pub request_ids: Vec<String>,
    pub quotes: Vec<String>,
    pub verification: Verification,
    pub at: DateTime<Utc>,
    /// A differential proof (baseline vs variant requests), when the
    /// evidence is a difference rather than a quote.
    #[serde(default)]
    pub differential: Option<Differential>,
    /// SHA-256 of each cited exchange when the finding was recorded.
    #[serde(default)]
    pub receipts: Vec<Receipt>,
    /// The independent replay of the proof, once run.
    #[serde(default)]
    pub replay: Option<Replay>,
}

/// Evidence that one set of requests is answered differently from another
/// (a true and a false condition, sleep(0) and sleep(5)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Differential {
    pub baseline: Vec<String>,
    pub variant: Vec<String>,
    /// What code found the difference to be.
    #[serde(default)]
    pub summary: String,
}

/// A fingerprint of one cited exchange, so the evidence cannot change later
/// without it showing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub request_id: String,
    /// SHA-256 (hex) of the request, response head and response body.
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replay {
    /// reproduced, not_reproduced or skipped.
    pub outcome: String,
    pub reason: String,
    /// The requests the replay sent.
    #[serde(default)]
    pub request_ids: Vec<String>,
    pub at: DateTime<Utc>,
}

impl Finding {
    /// Confidence that Judah should show: only verified evidence is "confirmed".
    pub fn confidence(&self) -> Confidence {
        match self.verification {
            Verification::Verified => Confidence::Confirmed,
            Verification::Unverified(_) if self.request_ids.is_empty() => Confidence::Low,
            Verification::Unverified(_) => Confidence::Medium,
        }
    }
}
