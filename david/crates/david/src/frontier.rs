//! What is still open: areas and endpoints nobody tested, who is answering in
//! the application's place, and whether a run may end.

use std::sync::atomic::Ordering;

use david_core::{Exchange, coverage, probe, signals};

use crate::run::Run;

/// Below this many known endpoints a site is too small, or too little known,
/// to hold a conclusion back.
const APPLICATION_MIN: usize = 5;
/// Never requested endpoints that hold a conclusion back.
const UNTOUCHED_MIN: usize = 5;
/// How often a conclusion is held back in one run.
const HOLD_MAX: u32 = 2;

/// What the planner is shown besides the graph and the endpoints.
pub fn for_planner(run: &Run) -> String {
    let mut out = String::new();
    {
        let g = run.graph.lock().expect("graph poisoned");
        let covered = coverage::covered(&g);
        let lines: Vec<String> = covered
            .keys()
            .take(20)
            .filter_map(|host| {
                let open = coverage::open(&covered, host);
                let names: Vec<_> = open.iter().map(|d| d.as_str()).collect();
                (!names.is_empty()).then(|| format!("- {host}: {}", names.join("; ")))
            })
            .collect();
        if !lines.is_empty() {
            out.push_str(&format!(
                "\n\nAREAS no intent, finding or dead end names yet, on hosts under test:\n{}",
                lines.join("\n")
            ));
        }
    }
    let picture = crate::signs::look(run);
    if !picture.firewalls.is_empty() {
        let lines: Vec<String> = picture
            .firewalls
            .iter()
            .map(|f| {
                format!(
                    "- {}: {} {} {} request(s), such as {}",
                    f.host,
                    f.vendor,
                    f.did(),
                    f.count,
                    f.example
                )
            })
            .collect();
        out.push_str(&format!(
            "\n\nFIREWALLS that answered in place of an application. What they stopped was not \
             tested, so it is still open:\n{}",
            lines.join("\n")
        ));
    }
    if !picture.decoys.is_empty() {
        let hosts = picture.decoys.hosts.iter().map(|d| {
            let how = if d.likely {
                "likely a decoy"
            } else {
                "one weak sign of a decoy"
            };
            format!("- {} is {how}: {}", d.origin, d.signs.join("; "))
        });
        let paths = picture
            .decoys
            .paths
            .iter()
            .take(20)
            .map(|p| format!("- {}{} may be a decoy: {}", p.origin, p.path, p.why));
        let lines: Vec<String> = hosts.chain(paths).collect();
        out.push_str(&format!(
            "\n\nDECOYS: hosts and paths that look built to be attacked. Spend little on them, use \
             no secret found there, build no chain on them, and name them in your summary. The \
             rest of a host with a decoy path is as real as before:\n{}",
            run.boundary.wrap("signs of decoys", &lines.join("\n"))
        ));
    }
    out
}

/// Why the run should not end yet, or nothing if it may. The planner is held
/// back a limited number of times and can always give its reasons instead.
pub fn hold_back(run: &Run, reasons: Option<&str>) -> Option<String> {
    let held = &run.control.held_back;
    let before = held.load(Ordering::SeqCst);
    let explained = reasons.is_some_and(|r| r.trim().len() >= 20);
    if before >= HOLD_MAX || (before > 0 && explained) {
        return None;
    }
    let (known, untouched) = crate::mapper::untouched(run);
    if known < APPLICATION_MIN {
        return None;
    }
    let mut open = Vec::new();
    if untouched.len() >= UNTOUCHED_MIN {
        let shown = &untouched[..untouched.len().min(15)];
        open.push(format!(
            "{} known endpoints were never requested, such as:\n{}",
            untouched.len(),
            run.boundary
                .wrap("endpoints in the site's code", &shown.join("\n"))
        ));
    }
    {
        let g = run.graph.lock().expect("graph poisoned");
        let covered = coverage::covered(&g);
        for (host, a) in &g.assets {
            let areas = coverage::open(&covered, host);
            // Most of the areas: one or two may simply not apply.
            if a.requests > 0 && areas.len() * 2 > coverage::Domain::ALL.len() {
                let names: Vec<_> = areas.iter().map(|d| d.as_str()).collect();
                open.push(format!("nobody tested {host} for: {}", names.join("; ")));
            }
        }
    }
    if open.is_empty() {
        return None;
    }
    held.fetch_add(1, Ordering::SeqCst);
    Some(format!(
        "not concluded yet. Still open:\n{}\nDispatch intents for what matters here. If it does \
         not, call prove_goal again and say why in left_open.",
        open.join("\n")
    ))
}

/// Different requests with one answer after which a worker is told.
const SAME_ANSWERS: usize = 4;

/// Tells a worker that its requests to one endpoint all get the same answer.
pub fn same_answer(run: &Run, ex: &Exchange) -> Option<String> {
    let place = |e: &Exchange| {
        let path = e.url.split(['?', '#']).next().unwrap_or_default();
        (
            e.intent,
            e.method.clone(),
            david_core::dedup::normalize_endpoint(path),
        )
    };
    let wanted = place(ex);
    let mut n = 0;
    let mut requests = std::collections::BTreeSet::new();
    run.ledger.recent(|e| {
        if e.host != ex.host || e.visit.is_some() || e.probe.is_some() || place(e) != wanted {
            return true;
        }
        let sent = probe::sent_words(&[e.request_raw.clone(), ex.request_raw.clone()]);
        let same = e.identity == ex.identity && probe::difference(e, ex, &sent) == 0;
        if same {
            n += 1;
            requests.insert(e.request_raw.clone());
        }
        same && n < 8
    });
    (requests.len() >= SAME_ANSWERS).then(|| {
        format!(
            "[David: your last {} different requests to this endpoint got the same answer. More \
             values of this kind will not change it: check that the parameter is read at all, \
             try another place or class, or write down what this rules out and move on.]",
            requests.len()
        )
    })
}

/// Tells a worker that a firewall and not the application answered.
pub fn firewall(run: &Run, ex: &Exchange) -> Option<String> {
    signals::intercepted(&run.ledger, ex).map(|why| {
        format!(
            "[David: {why}. This is not the application's answer to the value: it shows neither a \
             weakness nor that there is none. Slow down, or test something else here; the block is \
             worth a fact.]"
        )
    })
}
