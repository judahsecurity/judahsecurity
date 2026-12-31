//! What Judah already knows about the hosts of a run.
//!
//! A run is black box unless it is given an inventory: David then knows its
//! target and scope and finds out the rest, as an outside attacker would. A
//! run with an inventory is a pentest with knowledge of the target. Its
//! assets and endpoints are on the map from the start, its products and
//! earlier findings are shown to the planner and the workers, and findings
//! that are still open have to be tested before the run may conclude.
//!
//! An inventory never widens a run: hosts and URLs outside the scope are
//! dropped. Nor is it evidence: what it says was seen earlier, by another
//! tool, so a finding still has to be shown with this run's own requests.

use std::collections::BTreeSet;

use david_core::follow::{FollowUp, taken};
use david_core::{ExplorationGraph, Scope, Severity};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::endpoints::{EndpointMap, Found, with_holes};
use crate::run::Run;

const HOSTS: usize = 100;
/// Technologies, ports, login pages and findings kept for one host.
const PER_HOST: usize = 40;
/// Open findings that become follow-ups, most severe first.
const TO_TEST: usize = 20;
/// Lines of the planner's block.
const LINES: usize = 80;
const TEXT: usize = 200;
/// How the endpoint list names where these endpoints come from.
pub const SOURCE: &str = "Judah's inventory";
const PREFIX: &str = "known:j";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub hosts: Vec<KnownHost>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownHost {
    pub host: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub technologies: Vec<Technology>,
    #[serde(default)]
    pub ports: Vec<Port>,
    /// Moved to the run's endpoint map when it starts.
    #[serde(default)]
    pub endpoints: Vec<KnownEndpoint>,
    #[serde(default)]
    pub login_pages: Vec<String>,
    #[serde(default)]
    pub findings: Vec<KnownFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Technology {
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Port {
    pub port: u16,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownEndpoint {
    #[serde(default)]
    pub method: Option<String>,
    pub url: String,
    #[serde(default)]
    pub params: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownFinding {
    /// Judah's id of the finding.
    pub id: u64,
    pub title: String,
    pub severity: Severity,
    #[serde(default)]
    pub cve: Option<String>,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    /// As Judah tracks it: open, in_progress, resolved, false_positive, ...
    pub status: String,
    /// Somebody already proved it.
    #[serde(default)]
    pub confirmed: bool,
}

/// One line without control characters, cut to a length.
fn tidy(s: &mut String) {
    let words: Vec<&str> = s
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|w| !w.is_empty())
        .collect();
    *s = words.join(" ").chars().take(TEXT).collect();
}

fn tidy_some(s: &mut Option<String>) {
    if let Some(t) = s {
        tidy(t);
    }
    if s.as_deref() == Some("") {
        *s = None;
    }
}

fn in_scope(scope: &Scope, url: &str) -> bool {
    Url::parse(url).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https") && u.host_str().is_some_and(|h| scope.allows(h))
    })
}

impl KnownFinding {
    fn is_open(&self) -> bool {
        matches!(self.status.as_str(), "open" | "in_progress")
    }

    fn line(&self) -> String {
        let mut s = format!("[{}] {}", self.severity.as_str(), self.title);
        for id in [&self.cve, &self.cwe].into_iter().flatten() {
            s.push_str(&format!(" ({id})"));
        }
        if let Some(url) = &self.url {
            s.push_str(&format!(" at {url}"));
        }
        s.push_str(&format!("; {}", self.status.replace('_', " ")));
        s.push_str(if self.confirmed {
            ", proved earlier"
        } else {
            ", not proved"
        });
        s
    }
}

impl KnownHost {
    fn about(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(t) = &self.title {
            out.push(format!("title: {t}"));
        }
        let with = |name: &str, version: &Option<String>| match version {
            Some(v) => format!("{name} {v}"),
            None => name.to_string(),
        };
        if !self.technologies.is_empty() {
            let all = self.technologies.iter().map(|t| with(&t.name, &t.version));
            out.push(format!("runs {}", all.collect::<Vec<_>>().join(", ")));
        }
        if !self.ports.is_empty() {
            let all = self.ports.iter().map(|p| {
                let what = p.product.as_deref().or(p.service.as_deref());
                let what = what.map(|w| format!(" {}", with(w, &p.version)));
                format!("{}/{}{}", p.port, p.protocol, what.unwrap_or_default())
            });
            out.push(format!("open ports {}", all.collect::<Vec<_>>().join(", ")));
        }
        if !self.login_pages.is_empty() {
            out.push(format!("login at {}", self.login_pages.join(", ")));
        }
        out
    }
}

impl Inventory {
    /// Drops what is out of scope and more than a run can use.
    pub fn checked(mut self, scope: &Scope) -> Self {
        for h in &mut self.hosts {
            h.host = david_core::scope::normalize_host(&h.host);
        }
        self.hosts.retain(|h| scope.allows(&h.host));
        let mut seen = BTreeSet::new();
        self.hosts.retain(|h| seen.insert(h.host.clone()));
        self.hosts.truncate(HOSTS);
        for h in &mut self.hosts {
            tidy_some(&mut h.title);
            h.technologies.truncate(PER_HOST);
            for t in &mut h.technologies {
                tidy(&mut t.name);
                tidy_some(&mut t.version);
            }
            h.ports.truncate(PER_HOST);
            for p in &mut h.ports {
                tidy(&mut p.protocol);
                tidy_some(&mut p.service);
                tidy_some(&mut p.product);
                tidy_some(&mut p.version);
            }
            h.endpoints.retain(|e| in_scope(scope, &e.url));
            h.login_pages.retain(|u| in_scope(scope, u));
            h.login_pages.truncate(PER_HOST);
            h.login_pages.iter_mut().for_each(tidy);
            h.findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
            h.findings.truncate(PER_HOST);
            for f in &mut h.findings {
                tidy(&mut f.title);
                tidy(&mut f.status);
                tidy_some(&mut f.cve);
                tidy_some(&mut f.cwe);
                f.url = f.url.take().filter(|u| in_scope(scope, u));
                tidy_some(&mut f.url);
            }
        }
        self
    }

    /// Puts the assets and endpoints on the run's own maps.
    pub fn seed(&mut self, graph: &mut ExplorationGraph, map: &mut EndpointMap, scope: &Scope) {
        for h in &mut self.hosts {
            graph.discover_asset(&h.host);
            for e in std::mem::take(&mut h.endpoints) {
                let Ok(base) = Url::parse(&e.url) else {
                    continue;
                };
                let method = e.method.map(|m| m.trim().to_ascii_uppercase());
                let found = Found {
                    method: method.filter(|m| {
                        (3..=10).contains(&m.len()) && m.bytes().all(|b| b.is_ascii_uppercase())
                    }),
                    url: with_holes(&e.url),
                    params: e.params.into_iter().collect(),
                };
                map.add_from(&base, vec![found], |h| scope.allows(h), SOURCE);
            }
        }
    }

    /// Products with a version: host, name, version.
    pub fn versions(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.hosts.iter().flat_map(|h| {
            let tech = h
                .technologies
                .iter()
                .map(|t| (Some(&t.name), t.version.as_ref()));
            let ports = h
                .ports
                .iter()
                .map(|p| (p.product.as_ref(), p.version.as_ref()));
            tech.chain(ports)
                .filter_map(|(n, v)| Some((h.host.as_str(), n?.as_str(), v?.as_str())))
        })
    }

    fn findings(&self) -> impl Iterator<Item = (&KnownHost, &KnownFinding)> {
        self.hosts
            .iter()
            .flat_map(|h| h.findings.iter().map(move |f| (h, f)))
    }

    /// Findings Judah still has open that no intent has taken on, as work.
    /// Low and informational ones are shown but do not hold up a conclusion.
    pub fn follow_ups(&self, g: &ExplorationGraph) -> Vec<FollowUp> {
        let mut open: Vec<_> = self
            .findings()
            .filter(|(_, f)| f.is_open() && f.severity >= Severity::Medium)
            .collect();
        open.sort_by_key(|(_, f)| (std::cmp::Reverse(f.severity), !f.confirmed, f.id));
        open.truncate(TO_TEST);
        open.into_iter()
            .map(|(h, f)| (format!("{PREFIX}{}", f.id), h, f))
            .filter(|(id, ..)| !taken(g, id))
            .map(|(id, h, f)| FollowUp {
                id,
                text: format!(
                    "Judah already knows \"{}\" on {}. Find out whether it is real and still there; \
                     if it is, prove it with this run's own requests and see what it leads to",
                    f.title, h.host
                ),
            })
            .collect()
    }
}

/// The planner's block. `None` in a black-box run.
pub fn for_planner(run: &Run) -> Option<String> {
    let mut lines = Vec::new();
    for h in &run.inventory.as_ref()?.hosts {
        let about = h.about();
        if !about.is_empty() {
            lines.push(format!("{}: {}", h.host, about.join("; ")));
        } else if !h.findings.is_empty() {
            lines.push(format!("{}:", h.host));
        }
        lines.extend(h.findings.iter().map(|f| format!("  - {}", f.line())));
    }
    if lines.is_empty() {
        return None;
    }
    let more = lines.len().saturating_sub(LINES);
    lines.truncate(LINES);
    if more > 0 {
        lines.push(format!(
            "({more} more lines; a worker sees all of its own host's)"
        ));
    }
    Some(format!(
        "KNOWN TO JUDAH before this run, from earlier scans and tests. It may be out of date and \
         proves nothing by itself:\n{}",
        run.boundary.wrap(SOURCE, &lines.join("\n"))
    ))
}

/// What a worker is told about the host of its intent.
pub fn for_worker(run: &Run, host: &str) -> Option<String> {
    let hosts = &run.inventory.as_ref()?.hosts;
    let h = hosts.iter().find(|h| h.host == host)?;
    let mut lines = h.about();
    lines.extend(h.findings.iter().map(|f| format!("- {}", f.line())));
    (!lines.is_empty()).then(|| {
        format!(
            "Known to Judah about {host} before this run. It may be out of date, and is no evidence: \
             a finding needs your own requests.\n{}",
            run.boundary.wrap(SOURCE, &lines.join("\n"))
        )
    })
}

/// The earlier finding an intent takes on, for its worker.
pub fn brief(run: &Run, follow_up: &str) -> Option<String> {
    let id: u64 = follow_up.strip_prefix(PREFIX)?.parse().ok()?;
    let (h, f) = run
        .inventory
        .as_ref()?
        .findings()
        .find(|(_, f)| f.id == id)?;
    Some(format!(
        "This intent checks a finding Judah already has. Test exactly this first. If it holds, \
         record it as a finding with your own requests; if it does not, record the dead end:\n{}",
        run.boundary
            .wrap(SOURCE, &format!("Host: {}\n{}", h.host, f.line()))
    ))
}

#[cfg(test)]
#[path = "inventory_tests.rs"]
mod tests;
