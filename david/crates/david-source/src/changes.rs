//! What a change does to routes, checks and dangerous calls.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::model::*;
use crate::routes::{GuardKind, Route, names_a_check};
use crate::tree::Index;

#[derive(Debug, Default, Serialize)]
pub struct Changes {
    pub files: Vec<String>,
    /// Functions that are new, gone, or read differently.
    pub functions: Vec<String>,
    pub routes_new: Vec<String>,
    pub routes_gone: Vec<String>,
    /// Checks in front of a route that was there before.
    pub guards_lost: Vec<String>,
    pub guards_new: Vec<String>,
    /// Checks made in a function that still exists.
    pub checks_lost: Vec<String>,
    /// Routes whose code changed, themselves or in what they call.
    pub routes_touched: Vec<String>,
    pub risky_new: Vec<String>,
}

type Key = (String, String);

/// Functions by file and name; the second of the same name gets a number.
fn functions(x: &Index) -> BTreeMap<Key, Fid> {
    let mut out = BTreeMap::new();
    for f in x.fids() {
        if x.func(f).anon || x.file(f).test {
            continue;
        }
        let (path, mut name) = (x.file(f).path.clone(), x.name(f));
        let mut n = 2;
        while out.contains_key(&(path.clone(), name.clone())) {
            name = format!("{}#{n}", x.name(f));
            n += 1;
        }
        out.insert((path, name), f);
    }
    out
}

/// The code of a file outside functions, for comparing.
fn hash(x: &Index, f: Fid) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let (file, func) = (x.file(f), x.func(f));
    if !func.module {
        return func.hash;
    }
    let mut h = DefaultHasher::new();
    let mut inside = vec![false; func.end as usize + 2];
    for g in file.funcs.iter().filter(|g| !g.module && !g.anon) {
        for l in g.line..=g.end {
            if let Some(i) = inside.get_mut(l as usize) {
                *i = true;
            }
        }
    }
    for (n, l) in file.text.lines().enumerate() {
        if !inside.get(n + 1).copied().unwrap_or(false) {
            l.split_whitespace().for_each(|w| w.hash(&mut h));
        }
    }
    h.finish()
}

/// Names of checks a function makes, with the line.
fn checks(x: &Index, f: Fid) -> BTreeMap<String, u32> {
    let (file, func) = (x.file(f), x.func(f));
    let mut out = BTreeMap::new();
    for s in &file.calls {
        if x.named(Fid(f.0, s.func)) == f && names_a_check(&s.name) {
            out.entry(s.name.clone()).or_insert(s.line);
        }
    }
    for n in func.notes.iter().filter(|n| names_a_check(&n.name)) {
        out.entry(n.name.clone()).or_insert(n.line);
    }
    out
}

fn label(r: &Route) -> String {
    format!("{} {}", r.method, r.path)
}

fn guards(r: &Route) -> BTreeMap<(GuardKind, String), String> {
    r.guards
        .iter()
        .filter(|g| !matches!(g.kind, GuardKind::Other | GuardKind::Limit))
        .map(|g| ((g.kind, g.name.clone()), g.at.clone()))
        .collect()
}

pub fn changes(old: &Index, new: &Index) -> Changes {
    let mut c = Changes::default();
    let texts = |x: &Index| -> BTreeMap<String, String> {
        x.files
            .iter()
            .map(|f| (f.path.clone(), f.text.clone()))
            .collect()
    };
    let (a, b) = (texts(old), texts(new));
    for p in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        match (a.get(p), b.get(p)) {
            (None, _) => c.files.push(format!("new {p}")),
            (_, None) => c.files.push(format!("gone {p}")),
            (Some(x), Some(y)) if !x.lines().eq(y.lines()) => c.files.push(format!("changed {p}")),
            _ => {}
        }
    }
    let (fa, fb) = (functions(old), functions(new));
    let mut touched: Vec<Fid> = Vec::new();
    for (k, f) in &fb {
        match fa.get(k) {
            None => {
                touched.push(*f);
                if !new.func(*f).module {
                    c.functions.push(format!("new {} at {}", k.1, new.at(*f)));
                }
            }
            Some(g) if hash(old, *g) != hash(new, *f) => {
                touched.push(*f);
                c.functions
                    .push(format!("changed {} at {}", k.1, new.at(*f)));
                let now = checks(new, *f);
                for (n, l) in checks(old, *g) {
                    if !now.contains_key(&n) {
                        let code = short(old.file(*g).line(l), 120);
                        c.checks_lost.push(format!(
                            "{n} in {} at {}, which was: {code}",
                            k.1,
                            new.at(*f)
                        ));
                    }
                }
            }
            Some(_) => {}
        }
    }
    for (k, f) in &fa {
        if !fb.contains_key(k) && !old.func(*f).module {
            c.functions
                .push(format!("gone {} at {} (before)", k.1, old.at(*f)));
        }
    }
    let routes = |x: &Index| -> BTreeMap<String, Route> {
        x.routes.iter().map(|r| (label(r), r.clone())).collect()
    };
    let (ra, rb) = (routes(old), routes(new));
    for (k, r) in &rb {
        let Some(was) = ra.get(k) else {
            let g: Vec<String> = guards(r).into_keys().map(|(_, n)| n).collect();
            let g = if g.is_empty() {
                "no check seen".to_string()
            } else {
                g.join(", ")
            };
            c.routes_new.push(format!("{k} at {}: {g}", r.at));
            continue;
        };
        let (gone, now) = (guards(was), guards(r));
        for ((kind, n), at) in &gone {
            if !now.contains_key(&(*kind, n.clone())) {
                let left: Vec<&str> = now
                    .keys()
                    .filter(|(k, _)| {
                        k == kind || *kind <= GuardKind::Tenant && *k <= GuardKind::Tenant
                    })
                    .map(|(_, n)| n.as_str())
                    .collect();
                let left = if left.is_empty() {
                    String::new()
                } else {
                    format!("; still there: {}", left.join(", "))
                };
                c.guards_lost.push(format!(
                    "{k} at {} lost {n} ({}), which stood at {at}{left}",
                    r.at,
                    kind.what()
                ));
            }
        }
        for (kind, n) in now.keys().filter(|g| !gone.contains_key(*g)) {
            c.guards_new
                .push(format!("{k} at {} got {n} ({})", r.at, kind.what()));
        }
    }
    c.routes_gone = ra
        .iter()
        .filter(|(k, _)| !rb.contains_key(*k))
        .map(|(k, r)| format!("{k} at {} (before)", r.at))
        .collect();
    // Who gets to what changed, three calls up.
    let mut reach: BTreeSet<Fid> = touched
        .iter()
        .filter(|f| !new.func(**f).module)
        .copied()
        .collect();
    let mut edge: Vec<Fid> = reach.iter().copied().collect();
    for _ in 0..3 {
        let mut next = Vec::new();
        for f in &edge {
            for s in new
                .callers
                .get(f)
                .into_iter()
                .flatten()
                .filter(|s| new.targets[s].exact)
            {
                let g = Fid(s.0, new.files[s.0 as usize].calls[s.1 as usize].func);
                let g = new.named(g);
                if !new.func(g).module && reach.insert(g) {
                    next.push(g);
                }
            }
        }
        edge = next;
    }
    let changed: BTreeSet<&str> = c
        .files
        .iter()
        .filter_map(|f| f.split_once(' '))
        .map(|(_, p)| p)
        .collect();
    for (k, r) in &rb {
        let Some(h) = r.handler else { continue };
        // A handler without a name is known by its text.
        let anon = new.func(h).anon
            && changed.contains(new.file(h).path.as_str())
            && !old
                .files
                .iter()
                .filter(|f| f.path == new.file(h).path)
                .flat_map(|f| &f.funcs)
                .any(|g| g.hash == new.func(h).hash);
        if reach.contains(&h) || anon {
            c.routes_touched.push(format!("{k} at {}", r.at));
        }
    }
    let was: BTreeSet<(String, &str, String)> = crate::flows::risky(old)
        .into_iter()
        .map(|r| {
            (
                r.at.rsplit_once(':').map_or("", |(f, _)| f).to_string(),
                r.class,
                r.code,
            )
        })
        .collect();
    for r in crate::flows::risky(new) {
        let key = (
            r.at.rsplit_once(':').map_or("", |(f, _)| f).to_string(),
            r.class,
            r.code.clone(),
        );
        if !was.contains(&key) {
            c.risky_new
                .push(format!("[{}] {} in {}: {}", r.class, r.at, r.func, r.code));
        }
    }
    c
}
