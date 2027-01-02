//! Which endpoint was examined for which weakness.
//!
//! What applies to an endpoint follows from how it looks: one that names an
//! object can leak another account's, one that takes a file name can be made to
//! read another file. Such a cell closes only on requests that went there. What
//! code cannot tell from an endpoint's look is not listed, so a full table does
//! not mean that there is nothing to find.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

use david_core::{Examined, Exchange, NodeId, Outcome, Verification};
use regex::Regex;

use crate::endpoints::{Endpoint, Requested, line};
use crate::modes::Mode;
use crate::run::Run;
use crate::tools::RecordCoverageInput;

static ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)ur[il]$|redirect|return|^next$|callback|webhook|^dest|^target$|domain|^host$")
        .expect("valid pattern")
});
static FILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)file|path|^dir|folder|template|^page$|document|attachment")
        .expect("valid pattern")
});
static ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:u?u?id|.*(?:_id|Id|ID|uuid))$").expect("valid pattern"));

/// Classes that are about who may ask. For these a refusal is an answer.
fn about_access(class: &str) -> bool {
    david_core::dedup::is_access_control(class)
        || matches!(class, "auth-bypass" | "jwt" | "csrf" | "cors")
}

/// Classes that need an input made for them, next to a normal one.
fn needs_payload(class: &str) -> bool {
    matches!(
        class,
        "sqli" | "nosqli" | "xss" | "ssrf" | "lfi" | "rce" | "ssti" | "xxe" | "open-redirect"
    )
}

fn expected(e: &Endpoint, accounts: bool) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    let hole = e.path.contains('{');
    if hole || !e.params.is_empty() {
        out.extend(["sqli", "xss"]);
    }
    if accounts {
        out.insert("access-control");
        if hole || e.params.iter().any(|p| ID.is_match(p)) {
            out.insert("idor");
        }
    }
    if e.params.iter().any(|p| ADDRESS.is_match(p)) {
        out.extend(["ssrf", "open-redirect"]);
    }
    if e.params.iter().any(|p| FILE.is_match(p)) {
        out.insert("lfi");
    }
    out
}

fn refused(e: &Exchange) -> bool {
    let to_login = || {
        e.response_head.lines().any(|l| {
            l.split_once(':').is_some_and(|(k, v)| {
                let v = v.to_ascii_lowercase();
                k.eq_ignore_ascii_case("location")
                    && ["login", "signin", "sign-in", "/auth"]
                        .iter()
                        .any(|w| v.contains(w))
            })
        })
    };
    match e.status {
        Some(401 | 403 | 407 | 429 | 502 | 503 | 504) | None => true,
        Some(300..=399) => to_login(),
        _ => false,
    }
}

/// The requests behind a claim that something is not vulnerable, or why they
/// do not carry it.
pub fn audit(
    run: &Run,
    class: Option<&str>,
    parameter: Option<&str>,
    ids: &[String],
) -> Result<Vec<Exchange>, String> {
    if ids.is_empty() {
        return Err("cite the requests that tested this; untested is not disproved".into());
    }
    let mut all = Vec::new();
    for id in ids {
        let e = run
            .ledger
            .get(id.trim())
            .ok_or_else(|| format!("request {id} does not exist"))?;
        if e.imported.is_some() {
            return Err(e.not_ours());
        }
        if e.status.is_none() && e.received.is_none() && e.test.is_none() {
            return Err(format!("request {id} got no answer"));
        }
        all.push(e);
    }
    // A procedure carried out by code has its own controls.
    let procedure = all.iter().any(|e| e.test.is_some() || e.visit.is_some());
    if procedure {
        return Ok(all);
    }
    let access = class.is_some_and(about_access);
    if !access && all.iter().all(refused) {
        return Err(
            "every request cited was refused (401, 403, 429, a gateway error or a redirect to \
             the login), so the input never reached the code it was meant for. That shows \
             nothing about the weakness: test it with a session, or past the filter, or record it \
             as open"
                .into(),
        );
    }
    if class.is_some_and(needs_payload) {
        let different: HashSet<(&str, &str)> = all
            .iter()
            .map(|e| (e.url.as_str(), e.request_raw.as_str()))
            .collect();
        if different.len() < 2 {
            return Err(
                "one request cannot rule this class out: cite a normal one and at least one with \
                 an input made for it"
                    .into(),
            );
        }
    }
    if let Some(p) = parameter.map(str::trim).filter(|p| !p.is_empty()) {
        // A part of the path has no name in the request.
        let in_path = all.iter().any(|e| {
            david_core::dedup::normalize_endpoint(&e.url).is_some_and(|u| u.contains("{id}"))
        });
        if !in_path
            && !all
                .iter()
                .any(|e| e.url.contains(p) || e.request_raw.contains(p))
        {
            return Err(format!("no request cited carries the parameter {p}"));
        }
    }
    Ok(all)
}

/// The `record_coverage` tool.
pub fn record(run: &Run, intent: NodeId, i: RecordCoverageInput) -> Result<String, String> {
    let class = david_core::dedup::normalize_class(&i.vuln_class)
        .ok_or("name one vulnerability class, such as sqli")?;
    let outcome = match i.result.trim().to_ascii_lowercase().as_str() {
        "clean" => Outcome::Clean,
        "not_applicable" => Outcome::NotApplicable,
        "open" => Outcome::Open,
        other => {
            return Err(format!(
                "result is clean, not_applicable or open, not {other:?}; what you found goes into \
                 record_finding"
            ));
        }
    };
    let note = i.note.trim();
    if note.len() < 10 {
        return Err("say in note what was tried, or why it does not apply".into());
    }
    // Only what is called clean has to have been tested in depth.
    let depth = if outcome == Outcome::Clean {
        class.as_str()
    } else {
        "access-control"
    };
    let cited = audit(run, Some(depth), None, &i.request_ids)?;
    let touched = touched(run, &cited);
    let mut g = run.graph.lock().expect("graph poisoned");
    g.examined.push(Examined {
        class: class.clone(),
        outcome,
        evidence: i.request_ids.iter().map(|r| r.trim().to_string()).collect(),
        note: note.chars().take(500).collect(),
        intent,
    });
    Ok(format!(
        "recorded: {class} {} for {}",
        outcome.as_str(),
        if touched.is_empty() {
            "the requests cited, which match no listed endpoint".to_string()
        } else {
            format!("{} endpoint(s)", touched.len())
        }
    ))
}

/// Identifies an endpoint in the map.
type Key = (String, Option<String>, String);

fn key(e: &Endpoint) -> Key {
    (e.origin.clone(), e.method.clone(), e.path.clone())
}

fn touched(run: &Run, cited: &[Exchange]) -> Vec<Key> {
    let sent: Vec<Requested> = cited
        .iter()
        .filter_map(|e| Requested::new(e.sent_method(), &e.url))
        .collect();
    let map = run.endpoints.lock().expect("endpoints poisoned");
    map.with_use(&sent)
        .into_iter()
        .filter(|(_, used)| *used)
        .map(|(e, _)| key(e))
        .collect()
}

struct Cell {
    endpoint: String,
    class: &'static str,
    /// `None` while nothing was recorded about it.
    outcome: Option<Outcome>,
}

fn cells(run: &Run) -> Vec<Cell> {
    // Class, outcome and the requests it rests on.
    let mut known: Vec<(String, Outcome, Vec<String>)> = Vec::new();
    {
        let g = run.graph.lock().expect("graph poisoned");
        known.extend(
            g.examined
                .iter()
                .map(|x| (x.class.clone(), x.outcome, x.evidence.clone())),
        );
        known.extend(
            g.dead_ends.live().filter_map(|d| {
                Some((d.target.class.clone()?, Outcome::Clean, d.evidence.clone()))
            }),
        );
    }
    known.extend(
        run.findings
            .lock()
            .expect("findings poisoned")
            .iter()
            .filter(|f| f.verification == Verification::Verified)
            .filter_map(|f| {
                let class = david_core::dedup::normalize_class(&f.vuln_type)?;
                Some((class, Outcome::Found, f.request_ids.clone()))
            }),
    );
    let mut state: BTreeMap<(Key, String), Outcome> = BTreeMap::new();
    for (class, outcome, ids) in known {
        let cited: Vec<Exchange> = ids.iter().filter_map(|i| run.ledger.get(i)).collect();
        for k in touched(run, &cited) {
            // The latest record counts, but nothing takes a finding away.
            let s = state.entry((k, class.clone())).or_insert(outcome);
            if *s != Outcome::Found {
                *s = outcome;
            }
        }
    }
    let accounts = run.accounts();
    let may_write = run.approver.policy() != crate::run::WritePolicy::Deny;
    let map = run.endpoints.lock().expect("endpoints poisoned");
    let mut out = Vec::new();
    for (e, _) in map.with_use(&[]) {
        if !may_write
            && e.method
                .as_deref()
                .is_some_and(|m| !crate::run::is_safe_method(m))
        {
            continue;
        }
        for class in expected(e, accounts) {
            out.push(Cell {
                endpoint: line(e, true),
                class,
                outcome: state.get(&(key(e), class.to_string())).copied(),
            });
        }
    }
    out
}

fn is_open(c: &Cell) -> bool {
    matches!(c.outcome, None | Some(Outcome::Open))
}

fn open_lines(all: &[Cell]) -> Vec<String> {
    let mut by: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for c in all.iter().filter(|c| is_open(c)) {
        by.entry(&c.endpoint).or_default().push(c.class);
    }
    by.into_iter()
        .map(|(e, c)| format!("{e}: {}", c.join(", ")))
        .collect()
}

/// The table for the planner's round.
pub fn for_planner(run: &Run) -> Option<String> {
    let (most, why) = match run.cfg.mode {
        Mode::Lab => return None,
        Mode::Coverage => (40, "This run is there to close them"),
        Mode::Standard => (8, "Use it to choose, not as a list to work off"),
    };
    let all = cells(run);
    if all.is_empty() {
        return None;
    }
    let open = open_lines(&all);
    let left = all.iter().filter(|c| is_open(c)).count();
    let mut s = format!(
        "EXAMINED BY WEAKNESS: {} of {} pairs of endpoint and weakness are settled, by findings, \
         dead ends and record_coverage. {why}.",
        all.len() - left,
        all.len()
    );
    if !open.is_empty() {
        let first = &open[..open.len().min(most)];
        s.push_str(&format!(
            " Open:\n{}",
            run.boundary.wrap("endpoints", &first.join("\n"))
        ));
        if open.len() > first.len() {
            s.push_str(&format!(
                "\nand {} more endpoint(s)",
                open.len() - first.len()
            ));
        }
    }
    Some(s)
}

/// What a coverage run has to settle before it ends.
pub fn gap(run: &Run) -> Option<String> {
    if run.cfg.mode != Mode::Coverage {
        return None;
    }
    let all = cells(run);
    let open = open_lines(&all);
    (!open.is_empty()).then(|| {
        let first = &open[..open.len().min(25)];
        format!(
            "{} pair(s) of endpoint and weakness are not settled, on {} endpoint(s):\n{}",
            all.iter().filter(|c| is_open(c)).count(),
            open.len(),
            run.boundary.wrap("endpoints", &first.join("\n"))
        )
    })
}

/// The table for the report. Empty if there is none.
pub fn report(run: &Run) -> String {
    if run.cfg.mode == Mode::Lab {
        return String::new();
    }
    let all = cells(run);
    if all.is_empty() {
        return String::new();
    }
    let mut by: BTreeMap<&str, [usize; 4]> = BTreeMap::new();
    for c in &all {
        let n = match c.outcome {
            Some(Outcome::Found) => 0,
            Some(Outcome::Clean) => 1,
            Some(Outcome::NotApplicable) => 2,
            None | Some(Outcome::Open) => 3,
        };
        by.entry(c.class).or_default()[n] += 1;
    }
    let mut s = String::from(
        "## Coverage\n\nEndpoints by weakness. What applies was read from how an endpoint looks; \
         \"nothing found\" covers the tests that were made and is no proof of absence.\n\n\
         | Weakness | Found | Nothing found | Does not apply | Not examined |\n|---|---|---|---|---|\n",
    );
    for (class, [found, clean, na, open]) in by {
        s.push_str(&format!(
            "| {class} | {found} | {clean} | {na} | {open} |\n"
        ));
    }
    let open = open_lines(&all);
    if !open.is_empty() {
        s.push_str(&format!("\nNot examined, {} endpoint(s):\n\n", open.len()));
        for l in open.iter().take(100) {
            s.push_str(&format!("- `{}`\n", l.replace('`', "'")));
        }
        if open.len() > 100 {
            s.push_str(&format!("- and {} more\n", open.len() - 100));
        }
    }
    s.push('\n');
    s
}
