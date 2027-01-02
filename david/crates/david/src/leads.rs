//! Leads from recorded traffic for the planner. Reading them is
//! `david_core::signals`; this part leaves out what was worked on.

use david_core::Target;
use david_core::signals::{Lead, Reader};

use crate::run::Run;

const PLANNER_LINES: usize = 15;

fn line(l: &Lead) -> String {
    let param = match &l.param {
        Some(p) => format!(", parameter {p}"),
        None => String::new(),
    };
    format!(
        "- {}: {} {}{}{param}: {} [{}]",
        l.class,
        l.method,
        l.host,
        l.endpoint,
        l.why,
        l.requests.join(", ")
    )
}

/// The best leads that no intent or dead end is about yet.
pub fn for_planner(run: &Run) -> Option<String> {
    let mut reader = Reader::default();
    run.ledger.each(|e| reader.add(e));
    let all = reader.finish(run.identities.names().len());
    let open: Vec<Lead> = {
        let g = run.graph.lock().expect("graph poisoned");
        let new = |l: &Lead| {
            let (host, at, param) = (&l.host, &l.endpoint, l.param.as_deref());
            let t = Target::new(Some(l.class), Some(host), Some(at), param, "");
            !g.worked_on(&t)
        };
        all.into_iter().filter(new).collect()
    };
    if open.is_empty() {
        return None;
    }
    let lines: Vec<String> = open.iter().take(PLANNER_LINES).map(line).collect();
    let more = match open.len() - lines.len() {
        0 => String::new(),
        n => format!("\n{n} weaker ones are not shown."),
    };
    Some(format!(
        "LEADS read from recorded traffic by code, best first. Each says where a test may pay off, \
         not that something is wrong. One goes away when an intent names the same vuln_class, \
         host, endpoint and parameter:\n{}{more}",
        run.boundary.wrap("recorded traffic", &lines.join("\n"))
    ))
}
