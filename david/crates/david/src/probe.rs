//! Checks decided by code: `batch_probe`, `verify_sqli`, `verify_timing` and
//! `mine_parameters`.
//!
//! Each takes a recorded request, changes one place in it, and compares the
//! answers. The unchanged request is sent twice first, so what the page changes
//! by itself is known and does not count. Every request passes the same scope
//! check, write policy, pacing and recording as `http_request`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock};

use david_core::{Exchange, NodeId};
use rand::RngExt as _;
use regex::Regex;
use serde_json::Value;
use url::Url;
use url::form_urlencoded::{byte_serialize, parse as parse_form};

use crate::identities::Identity;
use crate::net::HttpCall;
use crate::prove::{replayable, settle_identity};
use crate::run::{Run, is_safe_method};
use crate::tools::{BatchProbeInput, MineParametersInput, VerifySqliInput, VerifyTimingInput};

/// Bytes of a response that are compared.
const COMPARE_MAX: usize = 256 * 1024;
const VALUES_MAX: usize = 20;
/// Words shown of what an answer added or lost.
const WORDS_SHOWN: usize = 12;

// ---------- the request to probe ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Query,
    Form,
    Json,
    Path,
    Header,
}

impl Place {
    fn parse(s: &str) -> Result<Self, String> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "query" => Self::Query,
            "form" => Self::Form,
            "json" => Self::Json,
            "path" => Self::Path,
            "header" => Self::Header,
            other => {
                return Err(format!(
                    "{other:?} is not query, form, json, path or header"
                ));
            }
        })
    }
}

/// A request that can be sent again with changes.
#[derive(Clone)]
pub struct Base {
    pub method: String,
    pub url: Url,
    /// Without the session of `identity`.
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub identity: Option<Arc<Identity>>,
}

/// Headers a probe may not change: they say who is asking, or where.
const FIXED_HEADERS: &[&str] = &[
    "host",
    "cookie",
    "authorization",
    "content-length",
    "transfer-encoding",
];

fn encoded(v: &str) -> String {
    byte_serialize(v.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

impl Base {
    pub fn load(run: &Run, request_id: &str) -> Result<Self, String> {
        let rid = request_id.trim();
        let ex = run
            .ledger
            .get(rid)
            .ok_or_else(|| format!("request {rid} does not exist"))?;
        if ex.visit.is_some() || ex.received.is_some() || ex.callback.is_some() {
            return Err(format!(
                "{rid} is a browser visit or belongs to a callback; give a plain request"
            ));
        }
        let replay = ex.replay.as_ref().ok_or_else(|| {
            format!("{rid} was not recorded in a form that can be sent again; send it with http_request first")
        })?;
        let base = Self {
            method: ex.method.to_ascii_uppercase(),
            url: run.net.check_url(&ex.url)?.0,
            headers: replay.headers.clone(),
            body: replay.bytes()?,
            identity: run.identities.resolve_name(ex.identity.as_deref())?,
        };
        if base.method == "DELETE" {
            return Err("a DELETE request is not repeated by a probe".into());
        }
        Ok(base)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Option<Value> {
        serde_json::from_slice(self.body.as_deref()?).ok()
    }

    fn form(&self) -> Option<Vec<(String, String)>> {
        let body = self.body.as_deref()?;
        let typed = self
            .header("content-type")
            .is_some_and(|t| t.to_ascii_lowercase().contains("x-www-form-urlencoded"));
        typed.then(|| parse_form(body).into_owned().collect())
    }

    fn pairs(&self) -> Vec<(String, String)> {
        self.url.query_pairs().into_owned().collect()
    }

    /// Value of `param` at `place` now.
    fn current(&self, place: Place, param: &str) -> Option<String> {
        let named = |v: Vec<(String, String)>| v.into_iter().find(|(k, _)| k == param).map(|p| p.1);
        match place {
            Place::Query => named(self.pairs()),
            Place::Form => named(self.form()?),
            Place::Json => match self.json()?.pointer(&pointer(param))? {
                Value::String(s) => Some(s.clone()),
                Value::Null => Some(String::new()),
                v @ (Value::Number(_) | Value::Bool(_)) => Some(v.to_string()),
                _ => None,
            },
            Place::Path => self
                .url
                .path_segments()?
                .any(|s| s == param)
                .then(|| param.to_string()),
            Place::Header => self.header(param).map(str::to_string),
        }
    }

    /// Where `param` is, and its value.
    fn find(&self, param: &str, place: Option<&str>) -> Result<(Place, String), String> {
        let places = match place {
            Some(p) => vec![Place::parse(p)?],
            None => vec![Place::Query, Place::Form, Place::Json],
        };
        places
            .into_iter()
            .find_map(|p| self.current(p, param).map(|v| (p, v)))
            .ok_or_else(|| {
                format!(
                    "the request has no parameter {param:?} there. In a JSON body name a nested \
                     one as a.b.0; for a path give in \"path\" and the segment as it stands"
                )
            })
    }

    /// The request with `param` set to `value`, encoded for its place.
    fn with(&self, place: Place, param: &str, value: &str) -> Result<Self, String> {
        let mut b = self.clone();
        let set = |mut v: Vec<(String, String)>| {
            match v.iter_mut().find(|(k, _)| k == param) {
                Some(p) => p.1 = value.to_string(),
                None => v.push((param.to_string(), value.to_string())),
            }
            v
        };
        match place {
            Place::Query => {
                let pairs = set(self.pairs());
                b.url.query_pairs_mut().clear().extend_pairs(pairs);
            }
            Place::Form => {
                let pairs = set(self.form().ok_or("the request has no form body")?);
                let mut s = url::form_urlencoded::Serializer::new(String::new());
                b.body = Some(s.extend_pairs(pairs).finish().into_bytes());
            }
            Place::Json => {
                let mut doc = self.json().ok_or("the request has no JSON body")?;
                match doc.pointer_mut(&pointer(param)) {
                    // A number stays one where it can.
                    Some(old) => {
                        *old = match value.parse::<serde_json::Number>() {
                            Ok(n) if old.is_number() => Value::Number(n),
                            _ => value.into(),
                        }
                    }
                    None => {
                        doc.as_object_mut()
                            .ok_or("the JSON body is not an object")?
                            .insert(param.into(), value.into());
                    }
                }
                b.body = Some(doc.to_string().into_bytes());
            }
            Place::Path => {
                let mut done = false;
                let segs: Vec<String> = self
                    .url
                    .path_segments()
                    .ok_or("the URL has no path")?
                    .map(|s| {
                        if s == param && !done {
                            done = true;
                            encoded(value)
                        } else {
                            s.to_string()
                        }
                    })
                    .collect();
                b.url.set_path(&segs.join("/"));
            }
            Place::Header => {
                if FIXED_HEADERS.contains(&param.trim().to_ascii_lowercase().as_str()) {
                    return Err(format!("the {param} header cannot be probed"));
                }
                b.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(param));
                b.headers.push((param.into(), value.into()));
            }
        }
        Ok(b)
    }
}

fn pointer(param: &str) -> String {
    format!("/{}", param.replace('.', "/"))
}

/// Asks once for everything a probe sends, if it can change data.
pub async fn clear(run: &Arc<Run>, intent: NodeId, b: &Base, what: &str) -> Result<(), String> {
    if is_safe_method(&b.method) {
        return Ok(());
    }
    let (_, host) = run.net.check_url(b.url.as_str())?;
    crate::worker::acquire_mutation_lease(run, intent, &host).await?;
    run.approver
        .approve(format!(
            "worker n{intent}: {what}, repeating {} {}",
            b.method, b.url
        ))
        .await
}

/// Sends the request and records it. An exchange without a status failed.
pub async fn fire(run: &Run, intent: NodeId, b: &Base) -> Result<Exchange, String> {
    if run.control.stopping() {
        return Err("the run is stopping".into());
    }
    let replay = replayable(&run.identities, &b.headers, b.body.as_deref());
    let mut headers = b.headers.clone();
    if let Some(id) = &b.identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: b.method.clone(),
        url: b.url.to_string(),
        headers,
        body: b.body.clone(),
        redact: run.identities.secrets(),
    };
    let mut ex = run.net.send(&call, Some(intent)).await?;
    ex.replay = replay;
    if let Some(id) = &b.identity {
        settle_identity(&run.identities, id, &mut ex);
    }
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    ex.id = run.ledger.record(ex.clone());
    Ok(ex)
}

// ---------- comparing answers ----------

static DB_ERROR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)you have an error in your sql syntax|warning: mysqli?_\w+|unknown column '[^']{0,60}'",
        r"|unterminated quoted string at or near|syntax error at or near|psqlexception",
        r"|unclosed quotation mark after|incorrect syntax near|quoted string not properly terminated",
        r"|\bora-\d{5}\b|sqlite_error|sqlite3?\.(?:operationalerror|exception)",
        r#"|near "[^"]{0,40}": syntax error|unrecognized token: "|sequelizedatabaseerror|sqlstate\[\w+\]"#,
    ))
    .expect("valid pattern")
});

/// The database error a text shows, with a little of what follows.
pub fn db_error(text: &str) -> Option<String> {
    let m = DB_ERROR.find(text)?;
    let line = text[m.start()..].lines().next().unwrap_or_default();
    Some(line.chars().take(80).collect::<String>().trim().to_string())
}

/// Statuses a filter in front of the application answers with.
fn filtered(status: Option<u16>) -> bool {
    matches!(status, Some(403 | 406 | 429))
}

/// What is compared of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub id: String,
    pub status: Option<u16>,
    location: String,
    words: BTreeSet<String>,
    error: Option<String>,
}

/// The ways a page writes a value it repeats.
fn written(v: &str) -> Vec<String> {
    let html = v
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let json = serde_json::to_string(v).unwrap_or_default();
    let mut all = vec![
        v.to_string(),
        html.replace('\'', "&#39;"),
        html.replace('\'', "&#x27;"),
        html.replace('\'', "&#039;"),
        html,
        json.trim_matches('"').to_string(),
        encoded(v),
        byte_serialize(v.as_bytes()).collect(),
    ];
    // The longest first, so a form is not cut by a shorter one.
    all.sort_by_key(|s| std::cmp::Reverse(s.len()));
    all.dedup();
    all
}

/// A word that changes with time and not with the request.
fn passing(w: &str) -> bool {
    let digits = w.bytes().filter(u8::is_ascii_digit).count();
    (digits == w.len() && w.len() >= 9) || (w.len() >= 16 && digits >= 3)
}

impl Answer {
    /// `sent` are values the request carried and what stands for each, so a
    /// page that only repeats its input reads as unchanged.
    pub fn of(ex: &Exchange, sent: &[(&str, &str)]) -> Self {
        let clean = |t: &str| {
            let mut t = t.to_string();
            for (value, stand) in sent.iter().filter(|(v, s)| v.len() > 1 && v != s) {
                for form in written(value) {
                    t = t.replace(&form, stand);
                }
            }
            t
        };
        let mut end = ex.response_body.len().min(COMPARE_MAX);
        while !ex.response_body.is_char_boundary(end) {
            end -= 1;
        }
        let body = &ex.response_body[..end];
        let location = ex
            .response_head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| clean(v.trim()))
            .unwrap_or_default();
        Self {
            id: ex.id.clone(),
            status: ex.status,
            location,
            words: clean(body)
                .split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.')))
                .filter(|w| !w.is_empty() && !passing(w))
                .map(str::to_string)
                .collect(),
            error: db_error(body),
        }
    }
}

/// The unchanged request, answered twice or more.
struct Normal {
    answers: Vec<Answer>,
}

impl Normal {
    async fn ask(run: &Run, intent: NodeId, b: &Base) -> Result<Self, String> {
        let mut answers = Vec::new();
        for _ in 0..2 {
            let ex = fire(run, intent, b).await?;
            if ex.status.is_none() {
                return Err(format!("the unchanged request {} got no answer", ex.id));
            }
            answers.push(Answer::of(&ex, &[]));
        }
        Ok(Self { answers })
    }

    fn id(&self) -> &str {
        &self.answers[0].id
    }

    fn status(&self) -> Option<u16> {
        self.answers[0].status
    }

    /// Why answers cannot be compared, if they cannot.
    fn unstable(&self) -> Option<String> {
        let (a, b) = (&self.answers[0], &self.answers[1]);
        let changed = a.words.symmetric_difference(&b.words).count();
        let all = a.words.union(&b.words).count();
        (a.status != b.status || a.location != b.location || changed * 4 > all.max(8)).then(|| {
            format!(
                "the page changes by itself ({} and {} differ), so answers cannot be compared",
                a.id, b.id
            )
        })
    }

    /// Words no normal answer has, and words all of them have and `a` lacks.
    fn diff(&self, a: &Answer) -> (Vec<String>, Vec<String>) {
        let new = a
            .words
            .iter()
            .filter(|w| self.answers.iter().all(|n| !n.words.contains(*w)));
        let gone = self.answers[0]
            .words
            .iter()
            .filter(|w| self.answers.iter().all(|n| n.words.contains(*w)) && !a.words.contains(*w));
        (new.cloned().collect(), gone.cloned().collect())
    }

    fn same(&self, a: &Answer) -> bool {
        let (new, gone) = self.diff(a);
        new.is_empty()
            && gone.is_empty()
            && self
                .answers
                .iter()
                .any(|n| n.status == a.status && n.location == a.location)
    }
}

fn code(status: Option<u16>) -> String {
    status.map_or("no answer".into(), |s| s.to_string())
}

fn some(words: &[String]) -> String {
    let mut s = words
        .iter()
        .take(WORDS_SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    if words.len() > WORDS_SHOWN {
        s.push_str(&format!(" (+{} more)", words.len() - WORDS_SHOWN));
    }
    s
}

// ---------- batch_probe ----------

pub async fn batch(run: &Arc<Run>, intent: NodeId, i: BatchProbeInput) -> Result<String, String> {
    if i.values.is_empty() || i.values.len() > VALUES_MAX {
        return Err(format!("give 1 to {VALUES_MAX} values"));
    }
    let base = Base::load(run, &i.request_id)?;
    let (place, now) = base.find(&i.param, i.place.as_deref())?;
    let probes: Vec<(String, Base)> = i
        .values
        .iter()
        .map(|v| Ok((v.clone(), base.with(place, &i.param, v)?)))
        .collect::<Result<_, String>>()?;
    clear(run, intent, &base, &format!("batch_probe of {}", i.param)).await?;
    let normal = Normal::ask(run, intent, &base).await?;

    let mut alike = Vec::new();
    // What an answer looked like -> the values that got it.
    let mut rows: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (value, b) in &probes {
        let ex = fire(run, intent, b).await?;
        let a = Answer::of(&ex, &[(value, &now)]);
        let label = format!("{value:?} {}", a.id);
        let repeated = value.len() > 3 && ex.response_body.contains(value.as_str());
        if normal.same(&a) && !repeated {
            alike.push(label);
            continue;
        }
        let (new, gone) = normal.diff(&a);
        let mut row = format!("status {}", code(a.status));
        if let Some(e) = &a.error {
            row.push_str(&format!("; DATABASE ERROR: {e}"));
        }
        if !a.location.is_empty() {
            row.push_str(&format!("; redirects to {}", a.location));
        }
        if repeated {
            row.push_str("; the value comes back as it was sent");
        }
        if !new.is_empty() {
            row.push_str(&format!("; new: {}", some(&new)));
        }
        if !gone.is_empty() {
            row.push_str(&format!("; gone: {}", some(&gone)));
        }
        rows.entry(row).or_default().push(label);
    }

    let mut s = format!(
        "{} {} with {} values for {} (now {now:?}). Normal answer: {} {}.",
        base.method,
        base.url,
        probes.len(),
        i.param,
        normal.id(),
        code(normal.status()),
    );
    if let Some(why) = normal.unstable() {
        s.push_str(&format!(" Careful: {why}."));
    }
    let mut lines: Vec<String> = rows
        .iter()
        .map(|(row, who)| format!("{} -> {row}", who.join(", ")))
        .collect();
    if !alike.is_empty() {
        lines.push(format!("like the normal answer: {}", alike.join(", ")));
    }
    s.push_str(" Differences are leads, not findings.\n");
    s.push_str(&run.boundary.wrap("probe answers", &lines.join("\n")));
    Ok(s)
}

// ---------- verify_sqli ----------

pub async fn sqli(run: &Arc<Run>, intent: NodeId, i: VerifySqliInput) -> Result<String, String> {
    let base = Base::load(run, &i.request_id)?;
    let (place, now) = base.find(&i.param, i.place.as_deref())?;
    clear(run, intent, &base, &format!("verify_sqli of {}", i.param)).await?;
    let normal = Normal::ask(run, intent, &base).await?;
    if let Some(e) = &normal.answers[0].error {
        return Ok(format!(
            "verdict: inconclusive. The normal answer {} already shows a database error: {}",
            normal.id(),
            run.boundary.wrap("answer", e)
        ));
    }
    let ask = async |value: String| -> Result<Answer, String> {
        let ex = fire(run, intent, &base.with(place, &i.param, &value)?).await?;
        Ok(Answer::of(&ex, &[(&value, &now)]))
    };

    let mut blocked = None;
    let mut broke = false;
    let unstable = normal.unstable();
    // What breaks a statement, and what should mean the original value again.
    let mut tries: Vec<(String, Vec<String>)> = vec![(
        format!("{now}'"),
        ["''", "'||'", "'+'", "' '"]
            .iter()
            .map(|t| format!("{now}{t}"))
            .collect(),
    )];
    if !now.is_empty() && now.bytes().all(|b| b.is_ascii_digit()) {
        tries.push((format!("{now}-"), vec![format!("{now}-0")]));
    }
    tries.push((format!("{now}\""), vec![format!("{now}\"\"")]));
    for (bad, repairs) in tries {
        let a = ask(bad.clone()).await?;
        if a.status.is_none() {
            return Ok(format!(
                "verdict: inconclusive. {} got no answer for {bad:?}",
                a.id
            ));
        }
        if filtered(a.status) && a.status != normal.status() {
            blocked = Some(a.id);
            continue;
        }
        if normal.same(&a) {
            continue;
        }
        broke = true;
        for good in repairs {
            let b = ask(good.clone()).await?;
            let shown = a.error.is_some() && b.error.is_none() && b.status.is_some();
            let blind = a.error.is_none() && unstable.is_none() && normal.same(&b);
            if !shown && !blind {
                continue;
            }
            // Once more, so one bad answer decides nothing.
            let (a2, b2) = (ask(bad.clone()).await?, ask(good.clone()).await?);
            if shown && a2.error.is_some() && b2.error.is_none() && b2.status.is_some() {
                let e = a.error.unwrap_or_default();
                return Ok(format!(
                    "verdict: confirmed, twice. {bad:?} in {} gives a database error ({}, {}), \
                     {good:?} does not ({}, {}). To record it, cite {}, quote the error, and give \
                     {} as control. The error:\n{}",
                    i.param,
                    a.id,
                    a2.id,
                    b.id,
                    b2.id,
                    a.id,
                    b.id,
                    run.boundary.wrap("answer", &e)
                ));
            }
            if blind && !normal.same(&a2) && normal.same(&b2) {
                return Ok(format!(
                    "verdict: likely, twice. {bad:?} in {} changes the answer ({}, {}), and \
                     {good:?}, which equals the original value only if it is evaluated, does not \
                     ({}, {}). No database error is shown. Show it with a condition that is true \
                     and one that is false, with verify_timing, or with sqlmap if you have it.",
                    i.param, a.id, a2.id, b.id, b2.id
                ));
            }
        }
    }
    Ok(if let Some(id) = blocked {
        format!("verdict: filtered. {id} looks like the answer of a filter, not the application")
    } else if let Some(why) = unstable {
        format!("verdict: inconclusive. No database error, and {why}")
    } else if broke {
        "verdict: not_detected. A quote changes the answer, but nothing repaired it, as when the \
         input is checked. A blind injection is still possible: try verify_timing"
            .into()
    } else {
        "verdict: not_detected. Quotes change nothing. A blind injection is still possible: try \
         verify_timing"
            .into()
    })
}

// ---------- verify_timing ----------

#[derive(Debug, PartialEq, Eq)]
enum Timing {
    Confirmed,
    NotDelayed,
    Noisy(u64),
    Inconclusive,
}

/// Judges times taken as control, delayed, control, delayed, ..., control.
/// `extra` is the delay in ms each delayed request asked for.
fn judge_times(controls: &[u64], delayed: &[(u64, u64)]) -> Timing {
    // Each is compared with the controls next to it, so a target that gets
    // slower on the way does not look like a delay.
    let near = |k: usize| (controls[k] + controls[k + 1]) / 2;
    let noise = controls
        .windows(2)
        .map(|w| w[0].abs_diff(w[1]))
        .max()
        .unwrap_or(0);
    let least = delayed.iter().map(|d| d.0).min().unwrap_or(0);
    if noise * 2 >= least {
        return Timing::Noisy(noise * 2);
    }
    let late: Vec<bool> = delayed
        .iter()
        .enumerate()
        .map(|(k, (asked, took))| took.saturating_sub(near(k)) * 10 >= asked * 8)
        .collect();
    // A target that hangs on the payload is late by the same time whatever it asks for.
    let grew = |k: usize| delayed[k].1.saturating_sub(near(k)) <= delayed[k].0 * 2 - least / 2;
    if late.iter().all(|l| *l) && (0..delayed.len()).all(grew) {
        Timing::Confirmed
    } else if late.iter().filter(|l| !**l).count() >= 2 {
        Timing::NotDelayed
    } else {
        Timing::Inconclusive
    }
}

pub async fn timing(
    run: &Arc<Run>,
    intent: NodeId,
    i: VerifyTimingInput,
) -> Result<String, String> {
    const MARK: &str = "{delay}";
    if !i.payload.contains(MARK) {
        return Err("payload must contain {delay} where the number of seconds goes".into());
    }
    let d = u64::from(i.delay_seconds.unwrap_or(2).clamp(1, 5));
    let base = Base::load(run, &i.request_id)?;
    let (place, _) = base.find(&i.param, i.place.as_deref())?;
    clear(run, intent, &base, &format!("verify_timing of {}", i.param)).await?;
    let ask = async |secs: u64| -> Result<Exchange, String> {
        let value = i.payload.replace(MARK, &secs.to_string());
        fire(run, intent, &base.with(place, &i.param, &value)?).await
    };
    ask(0).await?; // Warms up the connection and any cache.
    let mut ids = Vec::new();
    let mut controls = Vec::new();
    let mut delayed = Vec::new();
    let mut plan = vec![0];
    plan.extend([d, 0, d, 0, d, 0, 2 * d, 0, 2 * d, 0]);
    for secs in plan {
        let ex = ask(secs).await?;
        if ex.status.is_none() {
            return Ok(format!(
                "verdict: inconclusive. {} got no answer with a delay of {secs} s",
                ex.id
            ));
        }
        if secs > 0 && filtered(ex.status) {
            return Ok(format!(
                "verdict: filtered. {} looks like the answer of a filter",
                ex.id
            ));
        }
        ids.push(format!("{} {secs}s: {} ms", ex.id, ex.elapsed_ms));
        if secs == 0 {
            controls.push(ex.elapsed_ms);
        } else {
            delayed.push((secs * 1000, ex.elapsed_ms));
            // Two answers that were not late settle it.
            let quick = delayed.iter().filter(|(a, t)| t * 2 < *a).count();
            if quick >= 2 {
                return Ok(format!(
                    "verdict: not_delayed. The payload did not run as sent. {}",
                    ids.join(", ")
                ));
            }
        }
    }
    let verdict = match judge_times(&controls, &delayed) {
        Timing::Confirmed => {
            "confirmed. Every delayed answer was late, and twice the delay took twice as long. A \
             finding shown only by time stays unverified: record it with these ids, or extract \
             something harmless, such as the database version, to prove it"
                .to_string()
        }
        Timing::NotDelayed => "not_delayed. The payload did not run as sent".into(),
        Timing::Noisy(ms) => {
            format!("noisy. The target varies by up to {ms} ms; raise delay_seconds or try later")
        }
        Timing::Inconclusive => {
            "inconclusive. Some answers were late, but not in step with the delay".into()
        }
    };
    Ok(format!("verdict: {verdict}. {}", ids.join(", ")))
}

// ---------- mine_parameters ----------

const MINE_NAMES_MAX: usize = 64;
const MINE_GROUP: usize = 16;
const MINE_REQUESTS: usize = 30;

const COMMON_NAMES: &[&str] = &[
    "id",
    "uid",
    "user",
    "user_id",
    "userId",
    "username",
    "email",
    "account",
    "role",
    "admin",
    "is_admin",
    "isAdmin",
    "debug",
    "test",
    "verbose",
    "trace",
    "preview",
    "draft",
    "url",
    "uri",
    "redirect",
    "redirect_url",
    "next",
    "return",
    "return_to",
    "callback",
    "file",
    "filename",
    "path",
    "dir",
    "template",
    "view",
    "page",
    "limit",
    "offset",
    "sort",
    "order",
    "filter",
    "fields",
    "include",
    "expand",
    "format",
    "lang",
    "action",
    "q",
    "search",
    "key",
    "token",
    "status",
    "type",
    "price",
    "discount",
];
const COMMON_HEADERS: &[&str] = &[
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "X-Forwarded-Prefix",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Real-IP",
    "X-Host",
    "X-Debug",
    "X-User-Id",
    "X-Original-Host",
    "Forwarded",
    "Referer",
    "Origin",
    "True-Client-IP",
    "X-Client-IP",
];

fn token() -> String {
    const LETTERS: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
    let mut r = rand::rng();
    (0..9)
        .map(|_| LETTERS[r.random_range(0..LETTERS.len())] as char)
        .collect()
}

struct Miner<'a> {
    run: &'a Arc<Run>,
    intent: NodeId,
    base: Base,
    place: Place,
    normal: Normal,
    sent: usize,
}

impl Miner<'_> {
    /// The answer to the request with these names added, and which of their
    /// values come back in it.
    async fn ask(
        &mut self,
        names: &[(String, String)],
    ) -> Result<(Answer, BTreeSet<String>), String> {
        let mut b = self.base.clone();
        for (n, v) in names {
            b = b.with(self.place, n, v)?;
        }
        self.sent += 1;
        let ex = fire(self.run, self.intent, &b).await?;
        let back = names
            .iter()
            .filter(|(_, v)| ex.contains(v))
            .map(|(n, _)| n.clone())
            .collect();
        // Neither the values nor the names are news.
        let mut sent: Vec<(&str, &str)> = names.iter().map(|(_, v)| (v.as_str(), " ")).collect();
        let marked: Vec<String> = names.iter().map(|(n, _)| n.clone()).collect();
        sent.extend(marked.iter().map(|n| (n.as_str(), n.as_str())));
        let mut a = Answer::of(&ex, &sent);
        a.words.retain(|w| !marked.contains(w));
        Ok((a, back))
    }
}

pub async fn mine(
    run: &Arc<Run>,
    intent: NodeId,
    i: MineParametersInput,
) -> Result<String, String> {
    let base = Base::load(run, &i.request_id)?;
    let place = match i.place.as_deref() {
        Some(p) => Place::parse(p)?,
        None if base.json().is_some_and(|j| j.is_object()) => Place::Json,
        None if base.form().is_some() => Place::Form,
        None => Place::Query,
    };
    if place == Place::Path {
        return Err("in is query, form, json or header".into());
    }
    let given: Vec<String> = if i.names.is_empty() {
        let common = if place == Place::Header {
            COMMON_HEADERS
        } else {
            COMMON_NAMES
        };
        common.iter().map(|s| s.to_string()).collect()
    } else {
        i.names
    };
    if given.len() > MINE_NAMES_MAX {
        return Err(format!("at most {MINE_NAMES_MAX} names"));
    }
    let (there, names): (Vec<String>, Vec<String>) = given
        .into_iter()
        .partition(|n| base.current(place, n).is_some());
    // Refused names are refused before anything is sent.
    for n in &names {
        base.with(place, n, "x")?;
    }
    clear(run, intent, &base, "mine_parameters").await?;
    let normal = Normal::ask(run, intent, &base).await?;
    if let Some(why) = normal.unstable() {
        return Ok(format!("nothing decided: {why}"));
    }
    let mut m = Miner {
        run,
        intent,
        base,
        place,
        normal,
        sent: 2,
    };
    // What any unknown name does is normal too.
    let control = [(format!("x{}", token()), token())];
    let (answer, back) = m.ask(&control).await?;
    let echoes_all = !back.is_empty();
    m.normal.answers.push(answer);

    let valued: Vec<(String, String)> = names.into_iter().map(|n| (n, token())).collect();
    let mut queue: Vec<Vec<(String, String)>> =
        valued.chunks(MINE_GROUP).rev().map(<[_]>::to_vec).collect();
    let mut hits = Vec::new();
    while let Some(group) = queue.pop() {
        if m.sent + 2 > MINE_REQUESTS {
            queue.push(group);
            break;
        }
        let (a, back) = m.ask(&group).await?;
        if a.status.is_none() {
            queue.push(group);
            break;
        }
        let echoed = !echoes_all && !back.is_empty();
        if m.normal.same(&a) && !echoed {
            continue;
        }
        if group.len() > 1 {
            let (l, r) = group.split_at(group.len() / 2);
            queue.push(r.to_vec());
            queue.push(l.to_vec());
            continue;
        }
        // Alone and again with another value, next to another unknown name.
        let name = group[0].0.clone();
        let (b, back2) = m.ask(&[(name.clone(), token())]).await?;
        if m.normal.same(&b) && (echoes_all || back2.is_empty()) {
            continue;
        }
        let (new, gone) = m.normal.diff(&a);
        let mut line = format!("{name}: {} {}, {}", a.id, code(a.status), b.id);
        if echoed {
            line.push_str("; its value comes back in the answer");
        }
        if !new.is_empty() {
            line.push_str(&format!("; new: {}", some(&new)));
        }
        if !gone.is_empty() {
            line.push_str(&format!("; gone: {}", some(&gone)));
        }
        hits.push(line);
    }
    let left: Vec<String> = queue.into_iter().rev().flatten().map(|(n, _)| n).collect();

    let mut s = format!(
        "{} request(s), normal answer {} {}. ",
        m.sent,
        m.normal.id(),
        code(m.normal.status())
    );
    if hits.is_empty() {
        s.push_str("No name made a difference with a random value.");
    } else {
        s.push_str(
            "Names the target reads (leads, not findings; batch_probe cannot add a name, so send \
             them with http_request first):\n",
        );
        s.push_str(&run.boundary.wrap("parameters", &hits.join("\n")));
    }
    if !there.is_empty() {
        s.push_str(&format!("\nAlready in the request: {}", there.join(", ")));
    }
    if !left.is_empty() {
        s.push_str(&format!("\nNot tested: {}", left.join(", ")));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(url: &str, content_type: &str, body: Option<&str>) -> Base {
        Base {
            method: "POST".into(),
            url: Url::parse(url).unwrap(),
            headers: vec![("Content-Type".into(), content_type.into())],
            body: body.map(|b| b.as_bytes().to_vec()),
            identity: None,
        }
    }

    fn body(b: &Base) -> String {
        String::from_utf8(b.body.clone().unwrap()).unwrap()
    }

    #[test]
    fn a_value_is_set_where_it_is() {
        let b = base("http://h/a%20b/7?x=1&id=7&x=2", "text/plain", None);
        assert_eq!(b.find("id", None).unwrap(), (Place::Query, "7".into()));
        let c = b.with(Place::Query, "id", "7' &").unwrap();
        assert_eq!(c.url.as_str(), "http://h/a%20b/7?x=1&id=7%27+%26&x=2");
        let c = b.with(Place::Path, "7", "7'/x").unwrap();
        assert_eq!(c.url.path(), "/a%20b/7%27%2Fx");
        assert!(b.find("nope", None).is_err());
        assert!(b.with(Place::Header, "Authorization", "x").is_err());

        let f = base(
            "http://h/",
            "application/x-www-form-urlencoded",
            Some("a=1&b=2"),
        );
        assert_eq!(f.find("b", None).unwrap().0, Place::Form);
        assert_eq!(body(&f.with(Place::Form, "b", "'").unwrap()), "a=1&b=%27");

        let j = base(
            "http://h/",
            "application/json",
            Some(r#"{"a":{"b":[5]},"s":"t"}"#),
        );
        assert_eq!(j.find("a.b.0", None).unwrap(), (Place::Json, "5".into()));
        let n = |v| body(&j.with(Place::Json, "a.b.0", v).unwrap());
        assert_eq!(n("6"), r#"{"a":{"b":[6]},"s":"t"}"#);
        assert_eq!(n("6'"), r#"{"a":{"b":["6'"]},"s":"t"}"#);
        assert_eq!(
            body(&j.with(Place::Json, "new", "1").unwrap()),
            r#"{"a":{"b":[5]},"s":"t","new":"1"}"#
        );
    }

    #[test]
    fn times_are_judged_next_to_their_controls() {
        let at = |t: [u64; 5]| -> Vec<(u64, u64)> {
            [2000, 2000, 2000, 4000, 4000].into_iter().zip(t).collect()
        };
        let calm = [50, 60, 55, 50, 70, 60];
        assert_eq!(
            judge_times(&calm, &at([2050, 2060, 2055, 4060, 4070])),
            Timing::Confirmed
        );
        // It hangs for as long whatever it is asked for.
        assert_eq!(
            judge_times(&calm, &at([5000, 5000, 5000, 5000, 5000])),
            Timing::Inconclusive
        );
        assert_eq!(
            judge_times(&calm, &at([60, 60, 60, 60, 60])),
            Timing::NotDelayed
        );
        assert!(matches!(
            judge_times(&[50, 2500, 60, 50, 50, 50], &at([2050; 5])),
            Timing::Noisy(_)
        ));
        // A target that slows down over time.
        assert_eq!(
            judge_times(
                &[100, 600, 1100, 1600, 2100, 2600],
                &at([400, 900, 1400, 1900, 2400])
            ),
            Timing::NotDelayed
        );
    }

    #[test]
    fn database_errors() {
        for t in [
            "x You have an error in your SQL syntax; check",
            "SQLITE_ERROR: near \"'\": syntax error",
            "ERROR: unterminated quoted string at or near",
            "ORA-01756: quoted",
        ] {
            assert!(db_error(t).is_some(), "{t}");
        }
        assert!(db_error("There was an error in your form").is_none());
    }
}
