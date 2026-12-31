//! Leads: what is worth following up, numbered so that a planner can take one
//! up by name and code can tell which were never followed.
//!
//! They come from two places. *Chains* are worked out by code: a confirmed
//! finding gives an attacker something, and either that alone or together with
//! a second result on the same host opens a next step. *Ideas* are what a
//! worker saw on its way and could not follow within its own intent.
//!
//! A lead claims nothing. The step has to be tested like any other.

use std::fmt::Write;

use serde::{Deserialize, Serialize};

use crate::dedup::{normalize_class, title_similarity};
use crate::finding::{Finding, Verification};
use crate::graph::{ExplorationGraph, IntentStatus, NodeId, NodeKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LeadKind {
    Chain,
    Idea,
}

/// Shown as `l1`, `l2`, ...
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lead {
    pub kind: LeadKind,
    /// Names the lead, so that it is offered once.
    pub key: String,
    pub text: String,
    /// The findings, facts or intent it comes from.
    pub from: Vec<NodeId>,
    pub host: Option<String>,
    /// The intent that follows it.
    #[serde(default)]
    pub taken_by: Option<NodeId>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Leads {
    pub items: Vec<Lead>,
}

/// Ideas shown at once, newest first. Chains are always shown.
const IDEAS_SHOWN: usize = 12;
/// Ideas kept from one worker.
pub const IDEAS_MAX: usize = 6;

/// What a fact can put into an attacker's hands, as a worker declares it.
pub const GIVES: &[&str] = &[
    "credential",
    "signing-key",
    "source-code",
    "internal-address",
];

/// A next step after one result: its classes, the step, and whether the step
/// cannot be done without changing data.
struct After(&'static [&'static str], &'static str, bool);

const AFTER: &[After] = &[
    After(
        &["sqli", "nosqli"],
        "find out what the injection reaches beyond its own table: how accounts and sessions are \
         stored, and whether one record of them opens a login or an admin function. One row is \
         enough; do not dump tables",
        false,
    ),
    After(
        &["lfi", "xxe"],
        "read the application's own settings through it and look for a key, password or internal \
         address that opens something else",
        false,
    ),
    After(
        &["ssrf"],
        "show with one harmless request what the server reaches that an outsider cannot",
        false,
    ),
    After(
        &["ssti", "deserialization"],
        "find out with a harmless calculation or command whether this runs code on the server",
        false,
    ),
    After(
        &["rce"],
        "show which user the command runs as and what that user can read, such as settings with \
         keys to other in-scope systems. Change nothing",
        false,
    ),
    After(
        &["xss"],
        "show what the script can do for whoever opens the page: read the session, or call an \
         account or admin function as them. Use your own accounts only",
        false,
    ),
    After(
        &["idor", "access-control"],
        "try the same gap on related objects and functions: other object types, the admin area, \
         and changing instead of reading",
        false,
    ),
    After(
        &["auth-bypass"],
        "find the most powerful function that the bypass opens, and read one page of it as proof",
        false,
    ),
    After(
        &["jwt"],
        "forge a token for a second account of your own, then for a higher role, and see what \
         accepts it",
        false,
    ),
    After(
        &["file-upload"],
        "find where the uploaded file is served from, and whether the server runs it or a browser \
         renders it. Use a file with a harmless marker",
        true,
    ),
    After(
        &["open-redirect"],
        "look for a login or OAuth flow that hands a code or token to the redirect address",
        false,
    ),
    After(
        &["csrf"],
        "find the strongest action that a forged request can trigger, and show it on your own \
         account",
        true,
    ),
    After(
        &["cors"],
        "find a private answer that a foreign origin can read with the user's session",
        false,
    ),
    After(
        &["credential"],
        "try it once on each in-scope login, admin logins first, and see what the account may do. \
         No guessing of variations",
        false,
    ),
    After(
        &["signing-key"],
        "find out what the key signs, and whether a value signed with it is accepted",
        false,
    ),
    After(
        &["source-code"],
        "read it for keys, endpoints that no page names, and input that reaches a query, a \
         command or a file path",
        false,
    ),
];

/// Two results on one host that lead somewhere together.
struct Together(
    &'static [&'static str],
    &'static [&'static str],
    &'static str,
    bool,
);

const TOGETHER: &[Together] = &[
    Together(
        &["lfi"],
        &["file-upload"],
        "upload a harmless marker file, locate it with the file read, and find out whether the \
         include runs it",
        true,
    ),
    Together(
        &["lfi", "xxe", "source-code", "info-disclosure"],
        &["jwt", "deserialization"],
        "look in what can be read for the key or class names that the second one needs, and use \
         them there",
        false,
    ),
    Together(
        &["xss"],
        &["csrf"],
        "let the injected script send the unprotected request, and show the change on your own \
         account",
        true,
    ),
    Together(
        &["open-redirect"],
        &["ssrf"],
        "send the server's request through the redirect to get past its address check",
        false,
    ),
    Together(
        &["internal-address"],
        &["ssrf"],
        "point the server's request at the internal address that was found",
        false,
    ),
    Together(
        &["idor"],
        &["xss"],
        "find out whether one account can put the script into an object that another account opens",
        true,
    ),
    Together(
        &["info-disclosure"],
        &["idor", "auth-bypass"],
        "use the identifiers that are disclosed to reach the objects or accounts of others",
        false,
    ),
];

/// Something an attacker holds: a confirmed finding, or a fact that gives.
struct Held {
    class: String,
    host: String,
    node: NodeId,
}

impl Leads {
    /// Adds a lead unless it is known. Ideas that say the same as an earlier
    /// lead are left out too.
    pub fn offer(&mut self, lead: Lead) {
        let known = self.items.iter().any(|l| {
            l.key == lead.key
                || (lead.kind == LeadKind::Idea
                    && l.host == lead.host
                    && title_similarity(&l.text, &lead.text) >= crate::dedup::SIMILAR_TITLE)
        });
        if !known {
            self.items.push(lead);
        }
    }

    fn at(id: &str) -> Option<usize> {
        let n: usize = id.trim().trim_start_matches(['l', 'L']).parse().ok()?;
        n.checked_sub(1)
    }

    pub fn get(&self, id: &str) -> Option<&Lead> {
        self.items.get(Self::at(id)?)
    }

    pub fn take(&mut self, id: &str, intent: NodeId) {
        if let Some(l) = Self::at(id).and_then(|i| self.items.get_mut(i)) {
            l.taken_by = Some(intent);
        }
    }

    /// Leads nobody follows, with their numbers. One whose intent never got to
    /// do its work is open again.
    pub fn open(&self, status: impl Fn(NodeId) -> Option<IntentStatus>) -> Vec<(usize, &Lead)> {
        self.items
            .iter()
            .enumerate()
            .filter(|(_, l)| {
                l.taken_by.is_none_or(|n| {
                    matches!(
                        status(n),
                        Some(IntentStatus::Failed | IntentStatus::Skipped)
                    )
                })
            })
            .map(|(i, l)| (i + 1, l))
            .collect()
    }
}

impl ExplorationGraph {
    /// Leads nobody follows.
    pub fn open_leads(&self) -> Vec<(usize, &Lead)> {
        self.leads.open(|n| self.node(n).and_then(|n| n.status))
    }

    /// Works out the chains that the confirmed findings and the facts open.
    /// Steps that need to change data are left out unless `writes`.
    pub fn offer_chains(&mut self, findings: &[Finding], writes: bool) {
        let mut held: Vec<Held> = findings
            .iter()
            .filter(|f| f.verification == Verification::Verified)
            .filter_map(|f| {
                Some(Held {
                    class: normalize_class(&f.vuln_type)?,
                    host: f.host.clone(),
                    node: f.node,
                })
            })
            .collect();
        held.extend(self.nodes.iter().filter_map(|n| {
            (n.kind == NodeKind::Fact).then_some(())?;
            Some(Held {
                class: n.gives.clone()?,
                host: n.asset.clone().unwrap_or_default(),
                node: n.id,
            })
        }));
        let host = |h: &Held| (!h.host.is_empty()).then(|| h.host.clone());
        for (i, Together(a, b, text, changes)) in TOGETHER.iter().enumerate() {
            if *changes && !writes {
                continue;
            }
            for x in held.iter().filter(|h| a.contains(&h.class.as_str())) {
                let Some(y) = held
                    .iter()
                    .find(|h| b.contains(&h.class.as_str()) && h.host == x.host)
                else {
                    continue;
                };
                self.leads.offer(Lead {
                    kind: LeadKind::Chain,
                    key: format!("pair {i} {}", x.host),
                    text: format!("{} with {}: {text}", x.class, y.class),
                    from: vec![x.node, y.node],
                    host: host(x),
                    taken_by: None,
                });
            }
        }
        for h in &held {
            for After(classes, text, changes) in AFTER {
                if classes.contains(&h.class.as_str()) && (writes || !changes) {
                    self.leads.offer(Lead {
                        kind: LeadKind::Chain,
                        key: format!("after {} {}", h.class, h.host),
                        text: format!("{}: {text}", h.class),
                        from: vec![h.node],
                        host: host(h),
                        taken_by: None,
                    });
                }
            }
        }
    }

    /// The open leads for the planner, empty if there are none.
    pub fn describe_leads(&self) -> String {
        let open = self.open_leads();
        let line = |(n, l): &(usize, &Lead)| {
            let from: Vec<String> = l.from.iter().map(|n| format!("n{n}")).collect();
            let host = l
                .host
                .as_ref()
                .map(|h| format!(" @{h}"))
                .unwrap_or_default();
            format!("- [l{n}] (from {}){host} {}\n", from.join(", "), l.text)
        };
        let (chains, ideas): (Vec<_>, Vec<_>) =
            open.iter().partition(|(_, l)| l.kind == LeadKind::Chain);
        let mut s = String::new();
        if !chains.is_empty() {
            s.push_str("\nNEXT STEPS that confirmed results open, nobody follows them yet:\n");
            chains.into_iter().for_each(|l| s.push_str(&line(l)));
        }
        if !ideas.is_empty() {
            s.push_str("\nIDEAS that workers left behind, newest first:\n");
            ideas
                .iter()
                .rev()
                .take(IDEAS_SHOWN)
                .for_each(|l| s.push_str(&line(l)));
            if ideas.len() > IDEAS_SHOWN {
                let _ = writeln!(s, "- ... and {} older ones", ideas.len() - IDEAS_SHOWN);
            }
        }
        s
    }
}

/// What a worker hands over when it ends, besides its summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handoff {
    /// What its testing speaks against, without the certainty of a dead end.
    pub ruled_out: Vec<Noted>,
    /// How the target behaved where that may matter later.
    pub noticed: Vec<Noted>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Noted {
    pub text: String,
    /// Requests that show it; empty if none was named that exists.
    pub requests: Vec<String>,
}

impl Handoff {
    pub fn is_empty(&self) -> bool {
        self.ruled_out.is_empty() && self.noticed.is_empty()
    }

    /// One line per item, each cut to `max` characters.
    pub fn lines(&self, max: usize) -> Vec<String> {
        let line = |what: &str, n: &Noted| {
            let text: String = n.text.chars().take(max).collect();
            let shown = match n.requests.as_slice() {
                [] => "no request cited".to_string(),
                ids => ids.join(", "),
            };
            format!("{what}: {text} ({shown})")
        };
        let out = self.ruled_out.iter().map(|n| line("ruled out", n));
        out.chain(self.noticed.iter().map(|n| line("noticed", n)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Severity;

    fn finding(g: &mut ExplorationGraph, class: &str, host: &str, ok: bool) -> Finding {
        let i = g.add_intent(0, class, "", None).unwrap();
        let node = g.add_finding(i, class, Some(host.into()));
        Finding {
            node,
            intent: Some(i),
            title: class.into(),
            severity: Severity::High,
            vuln_type: class.into(),
            cwe_id: None,
            host: host.into(),
            url: None,
            description: String::new(),
            reproduction: String::new(),
            remediation: None,
            request_ids: vec![],
            quotes: vec![],
            control_id: None,
            verification: if ok {
                Verification::Verified
            } else {
                Verification::Unverified("x".into())
            },
            proof: None,
            retests: vec![],
            at: chrono::Utc::now(),
        }
    }

    fn keys(g: &ExplorationGraph) -> Vec<&str> {
        g.leads.items.iter().map(|l| l.key.as_str()).collect()
    }

    #[test]
    fn a_confirmed_finding_opens_its_next_step_once() {
        let mut g = ExplorationGraph::new("x");
        let f = vec![
            finding(&mut g, "SQL Injection", "a.test", true),
            finding(&mut g, "ssrf", "a.test", false),
        ];
        g.offer_chains(&f, true);
        g.offer_chains(&f, true);
        assert_eq!(keys(&g), ["after sqli a.test"], "unconfirmed opens nothing");
    }

    #[test]
    fn two_results_combine_only_on_one_host() {
        let mut g = ExplorationGraph::new("x");
        let f = vec![
            finding(&mut g, "lfi", "a.test", true),
            finding(&mut g, "jwt", "b.test", true),
        ];
        g.offer_chains(&f, true);
        assert!(!keys(&g).iter().any(|k| k.starts_with("pair")));
        let mut f = f;
        f.push(finding(&mut g, "jwt", "a.test", true));
        g.offer_chains(&f, true);
        assert!(keys(&g).contains(&"pair 1 a.test"), "{:?}", keys(&g));
    }

    #[test]
    fn steps_that_change_data_need_leave() {
        let mut g = ExplorationGraph::new("x");
        let f = vec![finding(&mut g, "file upload", "a.test", true)];
        g.offer_chains(&f, false);
        assert!(g.leads.items.is_empty());
        g.offer_chains(&f, true);
        assert_eq!(g.leads.items.len(), 1);
    }

    #[test]
    fn a_fact_that_gives_opens_a_step() {
        let mut g = ExplorationGraph::new("x");
        let i = g.add_intent(0, "t", "", None).unwrap();
        let n = g.add_fact(i, "Key in config", "", Some("a.test".into()));
        g.offer_chains(&[], false);
        assert!(g.leads.items.is_empty());
        g.nodes[n].gives = Some("signing-key".into());
        g.offer_chains(&[], false);
        assert_eq!(keys(&g), ["after signing-key a.test"]);
        for class in GIVES {
            let known = AFTER.iter().any(|a| a.0.contains(class));
            assert!(known || TOGETHER.iter().any(|t| t.0.contains(class)));
        }
    }

    #[test]
    fn a_lead_is_open_until_an_intent_did_the_work() {
        let mut g = ExplorationGraph::new("x");
        let f = vec![finding(&mut g, "ssrf", "a.test", true)];
        g.offer_chains(&f, false);
        assert!(g.describe_leads().contains("[l1] (from n2) @a.test ssrf"));
        let i = g.add_intent(f[0].node, "follow", "", None).unwrap();
        g.leads.take("l1", i);
        assert!(g.open_leads().is_empty());
        assert_eq!(g.describe_leads(), "");
        g.set_status(i, IntentStatus::Failed);
        assert_eq!(g.open_leads().len(), 1);
        assert!(g.leads.get("l2").is_none() && g.leads.get("l0").is_none());
    }

    #[test]
    fn an_idea_that_repeats_another_is_left_out() {
        let mut l = Leads::default();
        let idea = |key: &str, text: &str| Lead {
            kind: LeadKind::Idea,
            key: key.into(),
            text: text.into(),
            from: vec![1],
            host: None,
            taken_by: None,
        };
        l.offer(idea("a", "Test the coupon endpoint for a race"));
        l.offer(idea("b", "test the coupon endpoint for a race"));
        l.offer(idea("c", "Read orders of another customer"));
        assert_eq!(l.items.len(), 2);
    }
}
