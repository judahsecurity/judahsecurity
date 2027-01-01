//! Leads: what is worth following up, numbered so that a planner can take one
//! up by name and code can tell which were never followed.
//!
//! They come from three places. *Chains* are worked out by code: a confirmed
//! finding gives an attacker something, and either that alone or together with
//! a second result on the same host opens a next step. *Ideas* are what a
//! worker saw on its way and could not follow within its own intent. *Signals*
//! are what code noticed in the recorded traffic and the site's endpoints.
//!
//! A lead claims nothing. The step has to be tested like any other.

use std::fmt::Write;

use serde::{Deserialize, Serialize};

use crate::dedup::{Target, normalize_class, title_similarity};
use crate::finding::{Finding, Verification};
use crate::graph::{ExplorationGraph, IntentStatus, NodeId, NodeKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LeadKind {
    Chain,
    Idea,
    Signal,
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
    /// What a signal is about. Work on the same thing settles it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Target>,
    /// The routes a lead about sibling routes names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Leads {
    pub items: Vec<Lead>,
    /// Recorded exchanges already looked through for signals.
    #[serde(default)]
    pub read: usize,
}

/// Ideas shown at once, newest first. Chains are always shown.
const IDEAS_SHOWN: usize = 12;
/// Signals shown at once, and kept in all.
const SIGNALS_SHOWN: usize = 12;
const SIGNALS_MAX: usize = 200;
/// Routes one lead about sibling routes names.
const SIBLINGS: usize = 8;
/// Classes that are a mistake in one route's code, and so are often repeated
/// in the next one. A weakness of the whole server is not among them.
const PER_ROUTE: &[&str] = &[
    "sqli",
    "nosqli",
    "xss",
    "idor",
    "access-control",
    "auth-bypass",
    "ssrf",
    "lfi",
    "rce",
    "ssti",
    "xxe",
    "open-redirect",
    "csrf",
    "file-upload",
    "deserialization",
    "race",
];

/// An endpoint as far as looking for sibling routes needs it.
#[derive(Debug, Clone)]
pub struct Route {
    pub host: String,
    pub method: Option<String>,
    /// With ids as `{...}`.
    pub path: String,
    pub params: Vec<String>,
    /// Answered without a session, so there is no access to control.
    pub public: bool,
}

fn segments(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with('{') {
                "{}".into()
            } else {
                s.to_ascii_lowercase()
            }
        })
        .collect()
}

/// How much `other` looks like `path`: written by the same hand, taking the
/// same input. 0 is not at all.
fn kinship(path: &str, param: Option<&str>, other: &Route) -> u32 {
    let (a, b) = (segments(path), segments(&other.path));
    let common = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let same_param = param.is_some_and(|p| other.params.iter().any(|o| o.eq_ignore_ascii_case(p)));
    let has_id = |s: &[String]| s.iter().any(|x| x == "{}");
    let mut n = 0;
    // `/api/orders/{}` and `/api/orders/{}/invoice`, or `/api/orders` next to it.
    if common >= 2 && common + 1 >= a.len().min(b.len()) {
        n += 2;
    }
    if same_param {
        n += 3;
    }
    // `/api/orders/{}` and `/api/users/{}`.
    if has_id(&a) && has_id(&b) && a.len() == b.len() {
        n += 2;
    }
    n
}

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

    /// Adds what code noticed, unless it is known or there is no more room.
    pub fn signal(&mut self, key: String, text: String, from: NodeId, target: Target) {
        let have = self.items.iter().filter(|l| l.kind == LeadKind::Signal);
        if have.count() < SIGNALS_MAX {
            self.offer(Lead {
                kind: LeadKind::Signal,
                key,
                text,
                from: vec![from],
                host: target.host.clone(),
                taken_by: None,
                target: Some(target),
                routes: Vec::new(),
            });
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
        let mut open = self.leads.open(|n| self.node(n).and_then(|n| n.status));
        open.retain(|(_, l)| !l.target.as_ref().is_some_and(|t| self.worked_on(t)));
        open
    }

    /// Whether an intent or a dead end is about this already, whichever
    /// account it is tested as.
    pub fn worked_on(&self, t: &Target) -> bool {
        let same = |o: &Target| {
            o.class == t.class
                && o.host == t.host
                && o.endpoint == t.endpoint
                && (o.parameter == t.parameter || o.parameter.is_none() || t.parameter.is_none())
        };
        let gone = [Some(IntentStatus::Failed), Some(IntentStatus::Skipped)];
        let intent = |n: &crate::graph::Node| {
            n.kind == NodeKind::Intent
                && !gone.contains(&n.status)
                && n.target.as_ref().is_some_and(same)
        };
        self.nodes.iter().any(intent) || self.dead_ends.live().any(|d| same(&d.target))
    }

    /// A confirmed flaw in one route is often in the routes next to it: names
    /// those nobody tested for it. `place` gives the path and the parameter of
    /// a finding. Routes that come to light later make a new lead.
    pub fn offer_siblings(
        &mut self,
        findings: &[Finding],
        routes: &[Route],
        place: impl Fn(&Finding) -> Option<(String, Option<String>)>,
    ) {
        for f in findings {
            let Some(class) = normalize_class(&f.vuln_type) else {
                continue;
            };
            if f.verification != Verification::Verified || !PER_ROUTE.contains(&class.as_str()) {
                continue;
            }
            let Some((path, param)) = place(f) else {
                continue;
            };
            let host = crate::scope::normalize_host(&f.host);
            let about = |p: &str| Target::new(Some(&class), Some(&host), Some(p), None, "");
            let found_on: Vec<Option<String>> = findings
                .iter()
                .filter(|o| normalize_class(&o.vuln_type).as_deref() == Some(&class))
                .filter(|o| crate::scope::normalize_host(&o.host) == host)
                .filter_map(|o| Some(about(&place(o)?.0).endpoint))
                .collect();
            let name = |r: &Route| format!("{} {}", r.method.as_deref().unwrap_or("?"), r.path);
            let prefix = format!("siblings {class} {host} ");
            let named: Vec<&String> = self
                .leads
                .items
                .iter()
                .filter(|l| l.key.starts_with(&prefix))
                .flat_map(|l| &l.routes)
                .collect();
            let mut near: Vec<(u32, &Route)> = routes
                .iter()
                .filter(|r| crate::scope::normalize_host(&r.host) == host)
                .filter(|r| !named.contains(&&name(r)))
                .filter(|r| !(r.public && crate::dedup::is_access_control(&class)))
                .map(|r| (kinship(&path, param.as_deref(), r), r))
                .filter(|(n, _)| *n >= 2)
                .filter(|(_, r)| {
                    let t = about(&r.path);
                    !found_on.contains(&t.endpoint) && !self.worked_on(&t)
                })
                .collect();
            if near.is_empty() {
                continue;
            }
            near.sort_by_key(|(n, _)| std::cmp::Reverse(*n));
            let routes: Vec<String> = near.iter().take(SIBLINGS).map(|(_, r)| name(r)).collect();
            let with = param
                .map(|p| format!(" (parameter {p})"))
                .unwrap_or_default();
            self.leads.offer(Lead {
                kind: LeadKind::Chain,
                // The first route makes the key new when more come to light.
                key: format!("{prefix}{}", routes[0]),
                text: format!(
                    "{class} is confirmed on {path}{with}. The same mistake is often in the \
                     routes next to it. Test these for it, together in one intent: {}",
                    routes.join(", ")
                ),
                from: vec![f.node],
                host: Some(host),
                taken_by: None,
                target: None,
                routes,
            });
        }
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
                    target: None,
                    routes: Vec::new(),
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
                        target: None,
                        routes: Vec::new(),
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
        let of = |kind: LeadKind| open.iter().filter(move |(_, l)| l.kind == kind);
        let chains: Vec<_> = of(LeadKind::Chain).collect();
        let ideas: Vec<_> = of(LeadKind::Idea).collect();
        let signals: Vec<_> = of(LeadKind::Signal).collect();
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
        if !signals.is_empty() {
            s.push_str(
                "\nSIGNALS that code noticed in the traffic, newest first. Each is a hint and may \
                 well be nothing; one goes away once an intent has the same vuln_class, host and \
                 endpoint:\n",
            );
            signals
                .iter()
                .rev()
                .take(SIGNALS_SHOWN)
                .for_each(|l| s.push_str(&line(l)));
            if signals.len() > SIGNALS_SHOWN {
                let _ = writeln!(s, "- ... and {} older ones", signals.len() - SIGNALS_SHOWN);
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
            trial: None,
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
            target: None,
            routes: Vec::new(),
        };
        l.offer(idea("a", "Test the coupon endpoint for a race"));
        l.offer(idea("b", "test the coupon endpoint for a race"));
        l.offer(idea("c", "Read orders of another customer"));
        assert_eq!(l.items.len(), 2);
    }

    fn route(method: &str, path: &str, params: &[&str]) -> Route {
        Route {
            host: "a.test".into(),
            method: Some(method.into()),
            path: path.into(),
            params: params.iter().map(|p| p.to_string()).collect(),
            public: false,
        }
    }

    fn at(f: &Finding) -> Option<(String, Option<String>)> {
        Some((f.url.clone()?, None))
    }

    #[test]
    fn a_confirmed_flaw_names_the_routes_next_to_it() {
        let mut g = ExplorationGraph::new("goal");
        let mut f = finding(&mut g, "idor", "a.test", true);
        f.url = Some("/api/orders/{id}".into());
        let mut routes = vec![
            route("GET", "/api/orders/{id}", &[]),
            route("GET", "/api/orders/{id}/invoice", &[]),
            route("GET", "/api/users/{id}", &[]),
            route("GET", "/about", &[]),
            Route {
                public: true,
                ..route("GET", "/api/items/{id}", &[])
            },
        ];
        let done = g.add_intent(0, "users", "", None).unwrap();
        let t = Target::new(
            Some("idor"),
            Some("a.test"),
            Some("/api/users/{id}"),
            None,
            "",
        );
        g.set_target(done, t);
        g.offer_siblings(&[f.clone()], &routes, at);
        let l = &g.leads.items[0];
        assert_eq!(
            l.routes,
            ["GET /api/orders/{id}/invoice"],
            "not itself, not one that is tested, not an unrelated or a public page"
        );

        // The same again adds nothing; a route that comes to light does.
        g.offer_siblings(&[f.clone()], &routes, at);
        assert_eq!(g.leads.items.len(), 1);
        routes.push(route("DELETE", "/api/orders/{id}", &[]));
        routes.push(route("GET", "/api/carts/{id}", &[]));
        g.offer_siblings(&[f.clone()], &routes, at);
        assert_eq!(g.leads.items[1].routes, ["GET /api/carts/{id}"]);

        // Only a confirmed flaw in one route's code does.
        for (class, ok) in [("idor", false), ("cors", true)] {
            let mut g = ExplorationGraph::new("goal");
            let mut f = finding(&mut g, class, "a.test", ok);
            f.url = Some("/api/orders/{id}".into());
            g.offer_siblings(&[f], &routes, at);
            assert!(g.leads.items.is_empty(), "{class} {ok}");
        }
    }

    #[test]
    fn a_shared_parameter_makes_routes_kin() {
        let r = route("GET", "/export", &["sort"]);
        assert!(kinship("/shop/list", Some("sort"), &r) >= 2);
        assert_eq!(kinship("/shop/list", Some("q"), &r), 0);
    }

    #[test]
    fn a_signal_goes_away_once_its_endpoint_is_worked_on() {
        let mut g = ExplorationGraph::new("goal");
        let t = |p| Target::new(Some("xss"), Some("a.test"), Some("/search"), p, "");
        g.leads
            .signal("k".into(), "repeats q".into(), 0, t(Some("q")));
        g.leads
            .signal("k".into(), "repeats q".into(), 0, t(Some("q")));
        assert!(g.describe_leads().contains("SIGNALS"));
        assert_eq!(g.open_leads().len(), 1);

        let other = g.add_intent(0, "another parameter", "", None).unwrap();
        g.set_target(other, t(Some("page")));
        assert_eq!(g.open_leads().len(), 1);
        let same = g.add_intent(0, "the search page", "", None).unwrap();
        g.set_target(same, t(None));
        assert!(g.open_leads().is_empty());
        g.set_status(same, IntentStatus::Failed);
        assert_eq!(g.open_leads().len(), 1, "the work was not done");
    }
}
