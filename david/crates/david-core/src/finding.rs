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
