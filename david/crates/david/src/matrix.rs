//! `access_matrix`: who can read what. Takes the GET requests that worked for
//! some account, sends each as the accounts that never tried it, and shows
//! every route against every account.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use david_core::{Exchange, NodeId};

use crate::identities::{ANONYMOUS, similarity};
use crate::leads::template;
use crate::probe::{Base, code, fire};
use crate::run::Run;
use crate::tools::AccessMatrixInput;
use crate::worker::SAME_CONTENT;

const ROUTES_MAX: usize = 40;
const PEOPLE_MAX: usize = 4;
const SENDS_MAX: usize = 80;

fn is_file(ex: &Exchange) -> bool {
    let head = ex.response_head.to_ascii_lowercase();
    head.lines()
        .filter(|l| l.starts_with("content-type:"))
        .any(|l| {
            ["javascript", "css", "image/", "font", "video/"]
                .iter()
                .any(|t| l.contains(t))
        })
}

pub async fn run_matrix(
    run: &Arc<Run>,
    intent: NodeId,
    i: AccessMatrixInput,
) -> Result<String, String> {
    let people: Vec<String> = if i.identities.is_empty() {
        run.identities
            .names()
            .into_iter()
            .take(PEOPLE_MAX - 1)
            .chain([ANONYMOUS.to_string()])
            .collect()
    } else {
        i.identities
            .iter()
            .map(|n| n.trim().to_ascii_lowercase())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    if !(2..=PEOPLE_MAX).contains(&people.len()) {
        return Err(format!("give 2 to {PEOPLE_MAX} different identities"));
    }
    let mut who = BTreeMap::new();
    for p in &people {
        who.insert(p.clone(), run.identities.resolve_name(Some(p))?);
    }
    let filter = i.filter.unwrap_or_default();

    // URL -> the answer each account got, the newest last. One URL stands for
    // all that differ only in ids.
    let mut routes: BTreeMap<String, BTreeMap<String, Exchange>> = BTreeMap::new();
    let mut chosen: BTreeMap<String, String> = BTreeMap::new();
    for ex in run.ledger.all() {
        let Some(party) = ex.party().map(str::to_string) else {
            continue;
        };
        if ex.method != "GET"
            || ex.replay.is_none()
            || ex.visit.is_some()
            || ex.received.is_some()
            || ex.callback.is_some()
            || ex.test.is_some()
            || ex.status.is_none()
            || !ex.url.contains(&filter)
            || is_file(&ex)
        {
            continue;
        }
        let Ok(u) = url::Url::parse(&ex.url) else {
            continue;
        };
        if !crate::sweep::may_sweep(u.path()) {
            continue;
        }
        let worked = matches!(ex.status, Some(200..=299)) && party != ANONYMOUS;
        let route = format!("{}{}", u.origin().ascii_serialization(), template(u.path()));
        if ex.imported.is_some() {
            continue;
        }
        // The first that worked for an account stands for the route.
        if worked {
            chosen.entry(route).or_insert(ex.url.clone());
        }
        routes.entry(ex.url.clone()).or_default().insert(party, ex);
    }
    if chosen.is_empty() {
        return Ok("no recorded GET worked for an account yet".into());
    }

    let (mut rows, mut flags) = (Vec::new(), Vec::new());
    let (mut sent, mut left) = (0, 0);
    for (n, url) in chosen.values().enumerate() {
        let got = routes.get_mut(url).expect("chosen from it");
        let missing: Vec<&String> = people.iter().filter(|p| !got.contains_key(*p)).collect();
        if n >= ROUTES_MAX || sent + missing.len() > SENDS_MAX {
            left += 1;
            continue;
        }
        let Some((owner, first)) = got
            .iter()
            .find(|(p, e)| *p != ANONYMOUS && matches!(e.status, Some(200..=299)))
            .map(|(p, e)| (p.clone(), e.clone()))
        else {
            continue;
        };
        for p in missing {
            let mut b = Base::of(&run.net, &run.identities, &first)?;
            b.identity = who[p].clone();
            let ex = fire(run, intent, &b).await?;
            got.insert(p.clone(), ex);
            sent += 1;
        }
        let markers = run
            .identities
            .get(&owner)
            .map(|o| o.markers.clone())
            .unwrap_or_default();
        let alike = |p: &str| {
            got.get(p).is_some_and(|e| {
                matches!(e.status, Some(200..=299))
                    && similarity(&e.response_body, &first.response_body) >= SAME_CONTENT
            })
        };
        let public = alike(ANONYMOUS);
        let cells: Vec<String> = people
            .iter()
            .filter_map(|p| got.get(p).map(|e| (p, e)))
            .map(|(p, e)| {
                let same = *p != owner && alike(p);
                let marker = markers
                    .iter()
                    .find(|m| *p != owner && e.contains(m) && first.contains(m));
                if let Some(m) = marker {
                    flags.push(format!(
                        "EXPOSED: {p} gets {owner}'s marker {m:?} from {url}: cite {} and {}",
                        first.id, e.id
                    ));
                } else if same && !public {
                    flags.push(format!(
                        "SAME: {p} gets what {owner} gets from {url} ({}, {}): is it {owner}'s alone?",
                        first.id, e.id
                    ));
                }
                format!(
                    "{p} {}{} {}",
                    code(e.status),
                    if same { " same" } else { "" },
                    e.id
                )
            })
            .collect();
        rows.push(format!(
            "{url}{}: {}",
            if public { " (public)" } else { "" },
            cells.join(" | ")
        ));
    }
    let mut s = format!(
        "{} route(s), {sent} request(s) sent, the rest known from recorded traffic.\n",
        rows.len()
    );
    flags.extend(rows);
    s.push_str(&run.boundary.wrap("access matrix", &flags.join("\n")));
    if left > 0 {
        s.push_str(&format!(
            "\n{left} more route(s) not shown; call again with a filter."
        ));
    }
    Ok(s)
}
