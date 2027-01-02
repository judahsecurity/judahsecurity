//! Which route lacks a check that the routes around it have.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::routes::{GuardKind, Route};
use crate::tree::Index;

#[derive(Debug, Clone, Serialize)]
pub struct Rule {
    /// The routes it is about.
    pub group: String,
    pub kind: GuardKind,
    pub guard: String,
    pub holds: usize,
    pub of: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Outlier {
    pub method: String,
    pub path: String,
    pub at: String,
    pub handler: String,
    pub kind: GuardKind,
    pub rule: Rule,
    pub confidence: &'static str,
    /// What may account for it.
    pub explained: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Matrix {
    pub rules: Vec<Rule>,
    pub outliers: Vec<Outlier>,
    pub notes: Vec<String>,
}

const GROUP_MIN: usize = 4;
const OUTLIERS_MAX: usize = 5;

static PUBLIC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)log_?in|log_?out|sign_?(?:in|up|out)|regist|forgot|reset|health|ping\b|status\b|ready|alive|metrics|webhook|callback|oauth|sso|saml|verif(?:y|ication)|confirm|public|static|assets|favicon|docs\b|openapi|swagger|version|refresh|invite|unsubscribe|token\b|captcha|/$")
        .expect("valid pattern")
});

/// The start of a path that says what it is about: `/api/v1/orders`.
fn head(path: &str) -> String {
    let mut out = String::new();
    for s in path.split('/').filter(|s| !s.is_empty()) {
        if s.starts_with('{') {
            break;
        }
        out.push('/');
        out.push_str(s);
        let only_version =
            s == "api" || (s.starts_with('v') && s[1..].bytes().all(|b| b.is_ascii_digit()));
        if !only_version {
            break;
        }
    }
    out
}

fn has(r: &Route, k: GuardKind) -> bool {
    r.guards.iter().any(|g| {
        g.kind == k
            || (k == GuardKind::Login && matches!(g.kind, GuardKind::Role | GuardKind::Tenant))
    })
}

pub fn matrix(x: &Index, under: &str) -> Matrix {
    let all: Vec<&Route> = x
        .routes
        .iter()
        .filter(|r| r.method != "HEAD" && r.method != "OPTIONS")
        .filter(|r| r.path.starts_with(under) || r.at.starts_with(under))
        .collect();
    let mut groups: BTreeMap<(u8, String), Vec<&Route>> = BTreeMap::new();
    for r in &all {
        let file = r
            .handler
            .map_or(x.files[r.file as usize].path.as_str(), |h| &x.file(h).path);
        groups
            .entry((0, format!("{}/...", head(&r.path))))
            .or_default()
            .push(r);
        groups.entry((1, file.to_string())).or_default().push(r);
        groups.entry((2, "all routes".into())).or_default().push(r);
    }
    let mut m = Matrix::default();
    let mut seen: BTreeSet<(String, String, GuardKind)> = BTreeSet::new();
    let mut blind = 0;
    for ((level, group), routes) in &groups {
        if routes.len() < GROUP_MIN {
            continue;
        }
        for kind in [
            GuardKind::Login,
            GuardKind::Role,
            GuardKind::Tenant,
            GuardKind::Csrf,
            GuardKind::Owner,
        ] {
            // Who asks matters where one object is named, and CSRF where something changes.
            let fit: Vec<&&Route> = routes
                .iter()
                .filter(|r| match kind {
                    GuardKind::Owner => r.path.contains('{') && r.handler.is_some(),
                    GuardKind::Csrf => !matches!(r.method.as_str(), "GET" | "ANY"),
                    _ => true,
                })
                .collect();
            let (with, without): (Vec<&&Route>, Vec<&&Route>) =
                fit.iter().partition(|r| has(r, kind));
            if with.len() < 3 || with.len() * 4 < fit.len() * 3 {
                continue;
            }
            let mut names: BTreeMap<&str, usize> = BTreeMap::new();
            for g in with
                .iter()
                .flat_map(|r| &r.guards)
                .filter(|g| g.kind == kind)
            {
                *names.entry(&g.name).or_default() += 1;
            }
            let guard = names
                .iter()
                .max_by_key(|(_, n)| **n)
                .map_or(String::new(), |(g, _)| g.to_string());
            let rule = Rule {
                group: group.clone(),
                kind,
                guard,
                holds: with.len(),
                of: fit.len(),
            };
            m.rules.push(rule.clone());
            let open: Vec<&&&Route> = without
                .iter()
                .filter(|r| !seen.contains(&(r.method.clone(), r.path.clone(), kind)))
                .collect();
            if open
                .iter()
                .filter(|r| !r.open && !PUBLIC.is_match(&r.path))
                .count()
                > OUTLIERS_MAX
            {
                m.notes.push(format!(
                    "{} of {} routes in {group} lack the {} that the others have: too many to name as exceptions",
                    without.len(), fit.len(), kind.what()
                ));
                continue;
            }
            for r in open {
                seen.insert((r.method.clone(), r.path.clone(), kind));
                let explained = if r.open {
                    Some("the code marks it as open to everyone".to_string())
                } else if kind != GuardKind::Owner && PUBLIC.is_match(&r.path) {
                    Some("routes of this name are often public".to_string())
                } else if kind != GuardKind::Login
                    && kind != GuardKind::Owner
                    && has(r, GuardKind::Role)
                {
                    Some("it has a role check".to_string())
                } else {
                    None
                };
                let all_but_few = with.len() * 10 >= fit.len() * 9 || with.len() >= 6;
                let confidence = if r.loose || r.handler.is_none() || *level == 2 {
                    "low"
                } else if all_but_few && kind != GuardKind::Owner {
                    "high"
                } else {
                    "medium"
                };
                m.outliers.push(Outlier {
                    method: r.method.clone(),
                    path: r.path.clone(),
                    at: r.at.clone(),
                    handler: r.handler_name.clone(),
                    kind,
                    rule: rule.clone(),
                    confidence,
                    explained,
                });
            }
        }
    }
    for r in &all {
        blind += usize::from(r.handler.is_none());
    }
    if blind > 0 {
        m.notes.push(format!(
            "{blind} route(s) lead to a handler that was not found, so its own checks are unknown"
        ));
    }
    let loose = all.iter().filter(|r| r.loose).count();
    if loose > 0 {
        m.notes.push(format!("{loose} route(s) hang on a router whose mount was not found: path and checks may be incomplete"));
    }
    let rank = |c: &str| match c {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    };
    m.outliers.sort_by_key(|o| {
        (
            o.explained.is_some(),
            rank(o.confidence),
            o.kind,
            o.path.clone(),
        )
    });
    m
}
