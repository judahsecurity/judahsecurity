//! Notices answers that do not depend on what is asked.
//!
//! A worker that sends payload after payload to an endpoint that always
//! answers alike learns nothing from any of them. And a host that gives one
//! page for every path makes everything look like it exists. Both are told to
//! the model; the first one also ends the repetition after a while.
//!
//! What was sent is taken out of an answer before it is compared, and so are
//! times and long tokens. A slow answer is a different one, since a payload
//! may be what made it slow.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map::DefaultHasher};
use std::hash::{Hash, Hasher};
use std::sync::{LazyLock, Mutex};

use david_core::dedup::normalize_endpoint;
use david_core::{Exchange, NodeId};
use regex::Regex;
use url::Url;

static CHANGING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?|\d\d:\d\d:\d\d|\b\d{10,}(\.\d+)?\b|[A-Za-z0-9_+=-]{20,}",
    )
    .expect("valid")
});

/// Different requests with one answer after which the worker is told.
const TELL: [usize; 2] = [6, 12];
/// And after which no more are sent by that worker.
const STOP: usize = 20;
/// Different paths with one answer that make a catch-all.
const PATHS: usize = 6;
/// Shorter answers are no page: many lists are empty in the same way.
const PAGE_MIN: usize = 40;
/// Answers kept per host; more different ones are no catch-all.
const ANSWERS_MAX: usize = 400;
const SLOW_MS: u64 = 1500;
const LOOK: usize = 256 * 1024;

fn hash(v: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

/// What a worker keeps trying: one endpoint, with these parameters.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Aim {
    intent: NodeId,
    identity: Option<String>,
    method: String,
    host: String,
    path: String,
    params: BTreeSet<String>,
}

#[derive(Default)]
struct Streak {
    answer: u64,
    asked: HashSet<u64>,
}

#[derive(Default)]
struct Seen {
    streaks: HashMap<Aim, Streak>,
    /// Per host, the paths that got each answer.
    hosts: BTreeMap<String, HashMap<u64, BTreeSet<String>>>,
}

#[derive(Default)]
pub struct Sameness(Mutex<Seen>);

/// The answer, apart from what was sent and what always changes.
fn answer(ex: &Exchange) -> u64 {
    let mut sent: Vec<String> = Vec::new();
    if let Ok(url) = Url::parse(&ex.url) {
        for (_, v) in crate::signals::inputs(ex, &url) {
            sent.push(url::form_urlencoded::byte_serialize(v.as_bytes()).collect());
            sent.push(
                v.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;"),
            );
            let json = serde_json::Value::from(v.as_str()).to_string();
            sent.push(json[1..json.len() - 1].to_string());
            sent.push(v);
        }
        sent.push(url.to_string());
        if let Some(q) = url.query() {
            sent.push(format!("{}?{q}", url.path()));
            sent.push(q.to_string());
        }
        sent.push(url.path().to_string());
        sent.extend(
            url.path_segments()
                .into_iter()
                .flatten()
                .map(str::to_string),
        );
    }
    // A short value would be cut out of words it has nothing to do with.
    sent.retain(|s| s.len() >= 4);
    sent.sort_by_key(|s| std::cmp::Reverse(s.len()));
    sent.dedup();
    let to = ex
        .response_head
        .lines()
        .skip(1)
        .find(|l| l.to_ascii_lowercase().starts_with("location:"))
        .unwrap_or_default();
    let mut text = format!(
        "{to}\n{}",
        crate::worker::slice_bytes(&ex.response_body, 0, LOOK)
    );
    for s in &sent {
        text = text.replace(s.as_str(), "");
    }
    let text = CHANGING.replace_all(&text, "#");
    hash((ex.status, ex.elapsed_ms >= SLOW_MS, text))
}

/// What a request aims at. `None` if its path says nothing.
pub fn aim(
    intent: NodeId,
    identity: Option<&str>,
    method: &str,
    url: &str,
    params: impl Iterator<Item = String>,
) -> Option<Aim> {
    Some(Aim {
        intent,
        identity: identity.map(str::to_string),
        method: method.trim().to_ascii_uppercase(),
        host: Url::parse(url).ok()?.host_str()?.to_ascii_lowercase(),
        path: normalize_endpoint(url)?,
        params: params.collect(),
    })
}

impl Sameness {
    /// Why one more request at this aim is not worth sending.
    pub fn enough(&self, aim: &Aim) -> Option<String> {
        let seen = self.0.lock().expect("sameness poisoned");
        let n = seen.streaks.get(aim)?.asked.len();
        (n >= STOP).then(|| {
            format!(
                "not sent: the last {n} different requests to {} {} with these parameters all got \
                 the same answer, so another one would too. Use another parameter, method or \
                 account, prove a blind effect with check_blind or a callback, or finish the \
                 intent and say that this input showed no effect",
                aim.method, aim.path
            )
        })
    }

    /// Looks at a request that a worker sent and its answer.
    pub fn note(&self, aim: Aim, ex: &Exchange) -> Option<String> {
        // A blind payload is meant to change nothing in the answer.
        if ex.callback.is_some() || ex.status.is_none() {
            return None;
        }
        let is = answer(ex);
        let (method, path) = (aim.method.clone(), aim.path.clone());
        let mut seen = self.0.lock().expect("sameness poisoned");
        let s = seen.streaks.entry(aim).or_default();
        if s.answer != is {
            *s = Streak {
                answer: is,
                asked: HashSet::new(),
            };
        }
        let new = s.asked.insert(hash(&ex.request_raw));
        let n = s.asked.len();
        if !new || !TELL.contains(&n) {
            return None;
        }
        let why = match ex.status {
            Some(401 | 403) => "They are refused before the input matters.",
            Some(404 | 405) => "The route may not exist, or not for this method.",
            Some(400 | 415 | 422) => "The input is turned down by a check before it is used.",
            _ => "The input may not be used, or its effect is not shown here.",
        };
        Some(format!(
            "[David: {n} different requests in a row to {method} {path} got the same answer. {why} \
             Change what you try, not only the payload. This is no proof that it is safe.]"
        ))
    }

    /// Takes a recorded answer into account for its host.
    pub fn see(&self, ex: &Exchange) {
        if ex.status != Some(200)
            || ex.method != "GET"
            || ex.visit.is_some()
            || ex.received.is_some()
            || ex.response_body.trim().len() < PAGE_MIN
        {
            return;
        }
        let Some(path) = normalize_endpoint(&ex.url) else {
            return;
        };
        let is = answer(ex);
        let mut seen = self.0.lock().expect("sameness poisoned");
        let answers = seen.hosts.entry(ex.host.clone()).or_default();
        if answers.len() < ANSWERS_MAX || answers.contains_key(&is) {
            answers.entry(is).or_default().insert(path);
        }
    }

    /// Whether this is the page the host gives for anything.
    pub fn catch_all(&self, ex: &Exchange) -> Option<String> {
        if ex.status != Some(200) || ex.method != "GET" {
            return None;
        }
        let seen = self.0.lock().expect("sameness poisoned");
        let n = seen.hosts.get(&ex.host)?.get(&answer(ex))?.len();
        (n >= PATHS).then(|| {
            format!(
                "[David: {} gives this same page for {n} different paths, so a 200 does not mean \
                 that this path exists.]",
                ex.host
            )
        })
    }

    /// The hosts that answer any path alike, for the planner.
    pub fn describe(&self) -> String {
        let seen = self.0.lock().expect("sameness poisoned");
        seen.hosts
            .iter()
            .filter_map(|(host, answers)| {
                let n = answers.values().map(BTreeSet::len).max()?;
                (n >= PATHS).then(|| {
                    format!(
                        "- {host} gives one and the same page for {n} different paths. It may be \
                         the shell of a JavaScript application, a catch-all or a decoy: a 200 \
                         there does not mean that a path exists.\n"
                    )
                })
            })
            .collect()
    }
}
