//! What the recorded traffic says about who answered: firewalls and decoys
//! (`david_core::signals`, `david_core::decoys`), kept up to date for the
//! planner, the /agent page and the findings. It sends nothing.

use std::collections::BTreeMap;

use david_core::decoys::{Decoys, Watch};
use david_core::signals::{self, Interception};
use serde_json::{Value, json};

use crate::run::Run;

const UNNAMED: &str = "A filter that gives no name";
/// Entries of one kind shown on the page and in the answer.
const SHOWN_MAX: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Firewall {
    pub host: String,
    pub vendor: &'static str,
    pub how: Interception,
    pub count: usize,
    /// The first request it stopped.
    pub example: String,
}

impl Firewall {
    pub fn did(&self) -> &'static str {
        match self.how {
            Interception::Blocked => "blocked",
            Interception::Challenged => "challenged",
            Interception::RateLimited => "limited",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Picture {
    pub firewalls: Vec<Firewall>,
    pub decoys: Decoys,
}

/// Reads the traffic as it grows.
#[derive(Default)]
pub struct Signs {
    read: usize,
    firewalls: BTreeMap<(String, &'static str, Interception), (usize, String)>,
    watch: Watch,
    /// What the page was last told.
    told: Value,
}

impl Signs {
    fn look(&mut self, run: &Run) -> Picture {
        let mut stopped = Vec::new();
        let mut turned_away = Vec::new();
        // The ledger is locked here, so what needs a second look waits.
        run.ledger.since(self.read, |ex| {
            self.read += 1;
            if let Some(w) = signals::waf(ex) {
                stopped.push((ex.host.clone(), w.vendor, w.how, ex.id.clone()));
            } else if signals::payload_turned_away(ex) {
                turned_away.push(ex.clone());
            }
        });
        for ex in turned_away {
            if signals::refused_payload(&run.ledger, &ex).is_some() {
                stopped.push((ex.host, UNNAMED, Interception::Blocked, ex.id));
            }
        }
        for (host, vendor, how, id) in stopped {
            self.firewalls
                .entry((host, vendor, how))
                .or_insert((0, id))
                .0 += 1;
        }
        Picture {
            firewalls: self
                .firewalls
                .iter()
                .map(|((host, vendor, how), (count, example))| Firewall {
                    host: host.clone(),
                    vendor,
                    how: *how,
                    count: *count,
                    example: example.clone(),
                })
                .collect(),
            decoys: self.watch.look(&run.ledger),
        }
    }
}

pub fn look(run: &Run) -> Picture {
    run.signs.lock().expect("signs poisoned").look(run)
}

/// Brings the page and the doubts on findings up to date. A finding whose
/// doubt changed is reported again.
pub fn update(run: &Run) {
    let picture = look(run);
    let mut changed = Vec::new();
    for f in run.findings.lock().expect("findings poisoned").iter_mut() {
        let doubt = picture.decoys.doubt(&run.ledger, &f.request_ids);
        // Another reason for the same doubt is no news.
        if doubt.is_some() != f.doubt.is_some() {
            f.doubt = doubt;
            changed.push(f.clone());
        }
    }
    if !changed.is_empty() {
        let mut out = run.outbox.lock().expect("outbox poisoned");
        out.retain(|f| !changed.iter().any(|c| c.node == f.node));
        out.extend(changed);
    }
    let v = event(&picture);
    let mut signs = run.signs.lock().expect("signs poisoned");
    let nothing_yet = signs.told.is_null() && picture == Picture::default();
    if signs.told != v && !nothing_yet {
        signs.told = v.clone();
        run.control.events.emit(v);
    }
}

fn event(p: &Picture) -> Value {
    let clip = |t: &str| t.chars().take(400).collect::<String>();
    json!({
        "type": "target_signals",
        "firewalls": p.firewalls.iter().take(SHOWN_MAX).map(|f| json!({
            "host": f.host, "vendor": f.vendor, "did": f.did(),
            "count": f.count, "example": f.example,
        })).collect::<Vec<_>>(),
        "decoys": p.decoys.hosts.iter().take(SHOWN_MAX).map(|d| json!({
            "where": clip(&d.origin), "likely": d.likely, "why": clip(&d.signs.join("; ")),
        })).chain(p.decoys.paths.iter().take(SHOWN_MAX).map(|d| json!({
            "where": clip(&format!("{}{}", d.origin, d.path)), "likely": false,
            "why": clip(&d.why),
        }))).collect::<Vec<_>>(),
    })
}

/// The same for the run's written answer; empty if there is nothing to say.
pub fn summary(run: &Run) -> String {
    let v = event(&look(run));
    let list = |key: &str| v[key].as_array().cloned().unwrap_or_default();
    // Text from the target must not become markup.
    let code = |t: &Value| format!("`{}`", t.as_str().unwrap_or_default().replace('`', "'"));
    let mut s = String::new();
    for f in list("firewalls") {
        s.push_str(&format!(
            "\n- {}: {} {} {} request(s), such as {}. What it stopped was not tested.",
            code(&f["host"]),
            f["vendor"].as_str().unwrap_or_default(),
            f["did"].as_str().unwrap_or_default(),
            f["count"],
            f["example"].as_str().unwrap_or_default(),
        ));
    }
    for d in list("decoys") {
        let how = match d["likely"].as_bool() {
            Some(true) => "likely a decoy",
            _ => "may be a decoy",
        };
        s.push_str(&format!(
            "\n- {} {how}: {}",
            code(&d["where"]),
            code(&d["why"])
        ));
    }
    match s.is_empty() {
        true => s,
        false => format!("\n\n**Firewalls and decoys**\n{s}"),
    }
}
