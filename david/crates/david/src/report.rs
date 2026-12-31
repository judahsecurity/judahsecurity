//! The coverage report: one outcome for every case the run came across.
//!
//! It is worked out from what the run recorded, never from the planner's
//! summary, so it is complete for a run that was stopped or cut short too.

use david_core::coverage::{Cause, Outcome, Row};
use david_core::dedup::normalize_endpoint;
use david_core::{ExplorationGraph, NodeId};

use crate::endpoints::HOLE;
use crate::run::{Run, WritePolicy, is_safe_method};

/// Rows of one outcome shown on the page. `report.md` has them all.
const PAGE_ROWS: usize = 60;

/// Every case with its outcome, none left open. Where writes are off or
/// limited to a list, it also has the endpoints that take only requests the run
/// was not allowed to send.
pub fn coverage(run: &Run, g: &ExplorationGraph) -> Vec<Row> {
    let mut rows = g.coverage_rows(true);
    let mut unsent = g.coverage.refused_writes.clone();
    let policy = run.approver.policy();
    if matches!(policy, WritePolicy::Deny | WritePolicy::Listed) {
        let map = run.endpoints.lock().expect("endpoints poisoned");
        for (e, _) in map.with_use(&[]) {
            let host = url::Url::parse(&e.origin)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string));
            if let (Some(method), Some(host)) = (&e.method, host)
                && !is_safe_method(method)
                && run
                    .approver
                    .rules_out(method, &host, &e.path.replace(HOLE, "1"))
            {
                unsent.insert((method.clone(), host, e.path.clone()));
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for (method, host, path) in unsent {
        let endpoint = normalize_endpoint(&path);
        let covered = rows.iter().any(|r| {
            r.cause == Some(Cause::WritePolicy)
                && r.host.as_deref() == Some(host.as_str())
                && r.endpoint == endpoint
        });
        if covered || !seen.insert((method.clone(), host.clone(), endpoint.clone())) {
            continue;
        }
        rows.push(Row {
            case: None,
            title: format!("Anything reached by {method} {path}"),
            class: None,
            host: Some(host),
            endpoint,
            parameter: None,
            identity: None,
            outcome: Outcome::Blocked,
            cause: Some(Cause::WritePolicy),
            reason: match policy {
                WritePolicy::Listed => {
                    format!("{method} {path} was not on this run's list of permitted writes")
                }
                _ => format!("{method} requests were not allowed in this run"),
            },
            basis: vec![],
        });
    }
    rows
}

pub fn count(rows: &[Row], outcome: Outcome) -> usize {
    rows.iter().filter(|r| r.outcome == outcome).count()
}

/// Text from the model or the target, safe inside a line or a table cell.
fn cell(s: &str) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut t: String = s.chars().take(300).collect();
    if t.len() < s.len() {
        t.push('…');
    }
    t.replace('|', "\\|").replace('<', "&lt;")
}

fn place(r: &Row) -> String {
    let mut s = format!(
        "{}{}",
        r.host.as_deref().unwrap_or_default(),
        r.endpoint.as_deref().unwrap_or_default()
    );
    if let Some(p) = &r.parameter {
        s.push_str(&format!(" ({p})"));
    }
    if let Some(i) = &r.identity {
        s.push_str(&format!(" as {i}"));
    }
    s
}

fn headline(rows: &[Row]) -> String {
    format!(
        "{} demonstrated, {} ruled out, {} blocked",
        count(rows, Outcome::Demonstrated),
        count(rows, Outcome::RuledOut),
        count(rows, Outcome::Blocked)
    )
}

const BLOCKED_NOTE: &str =
    "Blocked means not tested to a result. It does not mean the weakness is absent.";

/// The section of the answer shown on the page. Demonstrated cases are the
/// findings listed above it.
pub fn for_page(rows: &[Row]) -> String {
    let mut s = format!("**Coverage** ({})\n", headline(rows));
    if rows.is_empty() {
        s.push_str("\nNo case was recorded.");
        return s;
    }
    for (outcome, title) in [
        (Outcome::Blocked, format!("Blocked. {BLOCKED_NOTE}")),
        (
            Outcome::RuledOut,
            "Ruled out, for exactly what is named:".into(),
        ),
    ] {
        let these: Vec<&Row> = rows.iter().filter(|r| r.outcome == outcome).collect();
        if these.is_empty() {
            continue;
        }
        s.push_str(&format!("\n{title}\n"));
        for r in these.iter().take(PAGE_ROWS) {
            s.push_str(&format!(
                "\n- {}, {}: {}",
                cell(&r.title),
                cell(&place(r)),
                cell(&r.reason)
            ));
        }
        if these.len() > PAGE_ROWS {
            s.push_str(&format!(
                "\n- {} more in report.md",
                these.len() - PAGE_ROWS
            ));
        }
        s.push('\n');
    }
    s.trim_end().to_string()
}

/// The section of `report.md`: every case.
pub fn as_table(rows: &[Row]) -> String {
    let mut s = format!("## Coverage\n\n{}. {BLOCKED_NOTE}\n\n", headline(rows));
    if rows.is_empty() {
        s.push_str("No case was recorded.\n\n");
        return s;
    }
    s.push_str("| Case | Outcome | What | Where | Reason | Basis |\n|---|---|---|---|---|---|\n");
    for r in rows {
        s.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            r.case.map(|c| format!("c{c}")).unwrap_or_default(),
            r.outcome.as_str(),
            cell(&r.title),
            cell(&place(r)),
            cell(&r.reason),
            r.basis.join(", ")
        ));
    }
    s.push('\n');
    s
}

/// Counts for the backend.
pub fn summary(rows: &[Row]) -> serde_json::Value {
    serde_json::json!({
        "demonstrated": count(rows, Outcome::Demonstrated),
        "ruled_out": count(rows, Outcome::RuledOut),
        "blocked": count(rows, Outcome::Blocked),
    })
}

/// Why an intent may not finish yet: its own case has no result, and it was not
/// asked for one before.
pub fn ask_for_result(run: &Run, intent: NodeId) -> Option<String> {
    let mut g = run.graph.lock().expect("graph poisoned");
    let (id, title) = g
        .open_cases()
        .into_iter()
        .find(|c| c.intents.last() == Some(&intent) && !c.asked)
        .map(|c| (c.id, c.title.clone()))?;
    g.coverage.cases[id - 1].asked = true;
    Some(format!(
        "not finished yet: case c{id} ({title}) has no result. Record one now with case_id {id}: \
         record_finding if you showed it, record_dead_end if your requests disprove it, or \
         record_case with the same class, host, endpoint and parameter and a blocked_reason if \
         something was missing. Then finish. If none is true, call finish_intent again and it is \
         reported as not finished, with your summary."
    ))
}
