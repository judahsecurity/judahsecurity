//! Injection tests that code decides and no model: which values to send in
//! place of a normal one, and what the answers mean.
//!
//! A request is written with `{{value}}` where the tested value belongs. The
//! template is kept with the exchange, so a repeat can ask with other numbers.
//!
//! SQL injection is shown by a condition: the same page for one that is true,
//! another page for one that is false, several times over with new numbers. The
//! condition is only ever added with AND. OR could match every row of an UPDATE
//! or DELETE. Templates and shells are shown by a product that the request
//! does not contain. This module sends nothing.

use std::collections::BTreeMap;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::evidence::Exchange;
use crate::proof::{Check, Outcome, Receipt, Role, Verdict, code};

pub const VALUE: &str = "{{value}}";
/// As a URL parser encodes it.
const ENCODED: [&str; 2] = ["%7B%7Bvalue%7D%7D", "%7b%7bvalue%7d%7d"];

// ---------- the request ----------

/// A request with `{{value}}` in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Template {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// Another way to write it, one of `variant::names`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through: Option<String>,
}

type Text = (String, Vec<(String, String)>, Option<String>);
/// URL, headers and body to send.
pub type Bytes = (String, Vec<(String, String)>, Option<Vec<u8>>);
pub type Filled = Bytes;

fn bytes((url, headers, body): Text) -> Bytes {
    (url, headers, body.map(String::into_bytes))
}

pub(crate) fn percent(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub(crate) fn put(text: &str, value: &str) -> String {
    ENCODED
        .iter()
        .fold(text.replace(VALUE, value), |t, m| t.replace(m, value))
}

pub(crate) fn has(text: &str) -> bool {
    text.contains(VALUE) || ENCODED.iter().any(|m| text.contains(m))
}

impl Template {
    /// How many times the marker is in the request.
    pub fn marks(&self) -> usize {
        let count = |t: &str| {
            let encoded: usize = ENCODED.iter().map(|m| t.matches(m).count()).sum();
            t.matches(VALUE).count() + encoded
        };
        count(&self.url)
            + self.headers.iter().map(|(_, v)| count(v)).sum::<usize>()
            + self.body.as_deref().map_or(0, count)
    }

    /// The request with `value` in it as it is.
    pub fn fill_raw(&self, value: &str) -> Result<Filled, String> {
        let headers: Vec<(String, String)> = self
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), put(v, value)))
            .collect();
        if headers.iter().any(|(_, v)| v.contains(['\r', '\n'])) {
            return Err("a header value cannot hold a line break".into());
        }
        let body = self.body.as_deref().map(|b| put(b, value));
        Ok(bytes((put(&self.url, value), headers, body)))
    }

    pub(crate) fn header(&self, name: &str) -> &str {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map_or("", |(_, v)| v)
    }

    /// The request with `value` in it, encoded for each place.
    pub fn fill(&self, value: &str) -> Result<Filled, String> {
        match &self.through {
            Some(how) => crate::variant::fill(self, how, value),
            None => self.fill_plain(value).map(bytes),
        }
    }

    pub(crate) fn fill_plain(&self, value: &str) -> Result<Text, String> {
        let mut headers = Vec::new();
        for (k, v) in &self.headers {
            let v = match (has(v), k.eq_ignore_ascii_case("cookie")) {
                (true, true) => put(v, &percent(value)),
                (true, false) if value.contains(['\r', '\n']) => {
                    return Err("a header value cannot hold a line break".into());
                }
                (true, false) => put(v, value),
                (false, _) => v.clone(),
            };
            headers.push((k.clone(), v));
        }
        let body = self.body.as_deref().map(|b| self.fill_body(b, value));
        Ok((put(&self.url, &percent(value)), headers, body))
    }

    fn fill_body(&self, body: &str, value: &str) -> String {
        if !has(body) {
            return body.to_string();
        }
        let kind = self.header("content-type").to_ascii_lowercase();
        let first = body.trim_start().chars().next();
        if kind.contains("json") || (kind.is_empty() && matches!(first, Some('{' | '['))) {
            let text = Value::from(value).to_string();
            // In quotes it is part of a string. Without them it is a value of
            // its own, and a number stays one.
            let quoted = serde_json::from_str::<Value>(body).is_ok();
            let number = value.parse::<i64>().is_ok();
            return put(
                body,
                match (quoted, number) {
                    (true, _) => &text[1..text.len() - 1],
                    (false, true) => value,
                    (false, false) => &text,
                },
            );
        }
        if kind.contains("form-urlencoded") || (kind.is_empty() && first != Some('<')) {
            return put(body, &percent(value));
        }
        put(body, value)
    }
}

/// Kept with a request that asked a condition, so that it can be asked again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    pub template: Template,
    /// The value that finds something.
    pub normal: String,
    /// Which of `CONTEXTS`, by name.
    pub context: String,
    /// The condition that was added; `None` for the normal value alone.
    pub truth: Option<bool>,
}

// ---------- SQL conditions ----------

/// How a value may stand in a statement: a name, and what to add to the value.
/// `{a}={b}` is the condition.
pub const CONTEXTS: &[(&str, &str)] = &[
    ("in single quotes", "' AND '{a}'='{b}"),
    ("a number", " AND {a}={b}"),
    ("in single quotes, rest cut off", "' AND {a}={b}-- -"),
    ("in single quotes in LIKE", "%' AND '{a}'='{b}' AND '%'='"),
    ("in single quotes and a bracket", "') AND ('{a}'='{b}"),
    ("a number in a bracket", ") AND ({a}={b}"),
    ("in single quotes and two brackets", "')) AND (('{a}'='{b}"),
    ("in double quotes", "\" AND \"{a}\"=\"{b}"),
];

/// After the first pair of answers fits: conditions asked in turn, with new
/// numbers each time. `None` is the normal value.
pub const ROUNDS: [Option<bool>; 7] = [
    None,
    None,
    Some(false),
    Some(true),
    Some(false),
    Some(true),
    None,
];

/// The normal value with a condition behind it. `n` makes the numbers.
pub fn condition(normal: &str, context: &str, truth: bool, n: u32) -> Option<String> {
    let (_, add) = CONTEXTS.iter().find(|(name, _)| *name == context)?;
    let a = 1_000 + n % 8_000;
    let b = if truth { a } else { a + 1 + n % 7 };
    Some(format!(
        "{normal}{}",
        add.replace("{a}", &a.to_string())
            .replace("{b}", &b.to_string())
    ))
}

// ---------- comparing answers ----------

/// The words of an answer, without what changes by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    pub status: Option<u16>,
    words: BTreeMap<String, usize>,
}

/// Undoes the encodings that a page shows a value in.
fn plain(text: &str) -> String {
    const FORMS: &[(&str, &str)] = &[
        ("&#39;", "'"),
        ("&#039;", "'"),
        ("&#x27;", "'"),
        ("&apos;", "'"),
        ("\\u0027", "'"),
        ("\\'", "'"),
        ("&quot;", "\""),
        ("&#34;", "\""),
        ("&#x22;", "\""),
        ("\\u0022", "\""),
        ("\\\"", "\""),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&amp;", "&"),
    ];
    FORMS.iter().fold(text.to_lowercase(), |t, (from, to)| {
        match t.contains(from) {
            true => t.replace(from, to),
            false => t,
        }
    })
}

/// Length of the time that `b` starts with, such as 2027-01-01T10:20:30.123Z.
fn time_len(b: &[u8]) -> Option<usize> {
    let form = b"dddd-dd-ddtdd:dd";
    let fits = |(c, f): (&u8, &u8)| match f {
        b'd' => c.is_ascii_digit(),
        b't' => matches!(c, b't' | b' '),
        f => c == f,
    };
    if b.len() < form.len() || !b.iter().zip(form).all(fits) {
        return None;
    }
    let rest = b[form.len()..].iter();
    let more = rest.take_while(|c| c.is_ascii_digit() || matches!(c, b':' | b'.' | b'z' | b'+'));
    Some(form.len() + more.count())
}

/// Times differ in every answer.
fn without_times(text: &str) -> String {
    let b = text.as_bytes();
    let (mut out, mut from, mut i) = (String::with_capacity(text.len()), 0, 0);
    while i < b.len() {
        let starts = b[i].is_ascii_digit() && (i == 0 || !b[i - 1].is_ascii_alphanumeric());
        match starts.then(|| time_len(&b[i..])).flatten() {
            // Only ASCII was read, so these are character boundaries.
            Some(n) => {
                out.push_str(&text[from..i]);
                out.push_str(" # ");
                i += n;
                from = i;
            }
            None => i += 1,
        }
    }
    out.push_str(&text[from..]);
    out
}

impl Shape {
    /// `sent` is the value in the request. Where the answer repeats it, it
    /// counts as `normal`, so a page that only shows its input stays the same.
    pub fn of(ex: &Exchange, sent: &str, normal: &str) -> Self {
        let moved = ex
            .response_head
            .lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("location:"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut text = plain(&format!("{moved}\n{}", ex.response_body));
        let (sent, normal) = (sent.to_lowercase(), normal.to_lowercase());
        if sent != normal && !sent.is_empty() {
            let encoded = percent(&sent).to_lowercase();
            for form in [sent, encoded.replace("%20", "+"), encoded] {
                text = text.replace(&form, &normal);
            }
        }
        let text = without_times(&text);
        let mut words = BTreeMap::new();
        for w in text
            .split(|c: char| !c.is_alphanumeric() && c != '#')
            .filter(|w| !w.is_empty())
        {
            // Tokens, hashes and times differ in every answer.
            let digits = w.bytes().filter(u8::is_ascii_digit).count();
            let own = (w.len() >= 16 && digits > 0) || (w.len() >= 10 && digits == w.len());
            *words
                .entry(if own { "#" } else { w }.to_string())
                .or_insert(0) += 1;
        }
        Self {
            status: ex.status,
            words,
        }
    }

    pub fn len(&self) -> usize {
        self.words.values().sum()
    }

    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Words that only one of the two has.
    pub fn distance(&self, other: &Self) -> usize {
        let count = |m: &Self, w: &str| m.words.get(w).copied().unwrap_or(0);
        let mut d = 0;
        for (w, n) in &self.words {
            d += n.abs_diff(count(other, w));
        }
        for (w, n) in &other.words {
            if !self.words.contains_key(w) {
                d += n;
            }
        }
        d
    }

    /// Words that `other` does not have at all.
    pub fn new_words(&self, other: &Self, max: usize) -> Vec<String> {
        self.words
            .keys()
            .filter(|w| !other.words.contains_key(*w) && w.as_str() != "#")
            .take(max)
            .map(|w| w.chars().take(40).collect())
            .collect()
    }
}

/// The normal answers, and how much they differ among themselves.
#[derive(Debug, Clone)]
pub struct Normal {
    pub shapes: Vec<Shape>,
    pub noise: usize,
}

impl Normal {
    /// Says why the answers cannot serve as a comparison, if so.
    pub fn new(shapes: Vec<Shape>) -> Result<Self, String> {
        let first = shapes.first().ok_or("no normal answer")?;
        if shapes.iter().any(|s| s.status != first.status) {
            return Err("the normal value itself is answered with different status codes".into());
        }
        let mut noise = 0;
        for (i, a) in shapes.iter().enumerate() {
            for b in &shapes[i + 1..] {
                noise = noise.max(a.distance(b));
            }
        }
        if noise * 5 > first.len() && noise > 4 {
            return Err("the page changes too much from one normal request to the next".into());
        }
        Ok(Self { shapes, noise })
    }

    fn nearest(&self, s: &Shape) -> usize {
        self.shapes
            .iter()
            .map(|n| n.distance(s))
            .min()
            .unwrap_or(usize::MAX)
    }

    pub fn same(&self, s: &Shape) -> bool {
        s.status == self.shapes[0].status && self.nearest(s) <= self.noise
    }

    /// Clearly another answer, beyond what changes by itself.
    pub fn other(&self, s: &Shape) -> bool {
        s.status != self.shapes[0].status || self.nearest(s) > self.noise * 2
    }
}

/// An answer that says nothing about the value that was sent.
pub fn unusable(ex: &Exchange) -> Option<String> {
    match (ex.status, &ex.error) {
        (_, Some(e)) => Some(e.clone()),
        (None, None) => Some("no response".into()),
        (Some(s @ (429 | 502 | 503 | 504)), None) => Some(format!("the server answered {s}")),
        _ => None,
    }
}

/// One request of a test with conditions.
#[derive(Debug, Clone)]
pub struct Asked {
    pub truth: Option<bool>,
    pub value: String,
    pub repeat: Result<Exchange, String>,
}

/// Judges a whole test. `Shown` when every true condition gave the normal
/// page and every false one gave the same other page.
pub fn judge(asked: &[Asked], normal: &str) -> (Outcome, String) {
    let unclear = |why: String| (Outcome::Unclear, why);
    let (mut plain, mut yes, mut no) = (Vec::new(), Vec::new(), Vec::new());
    for a in asked {
        let ex = match &a.repeat {
            Ok(ex) => ex,
            Err(e) => return unclear(e.clone()),
        };
        if let Some(why) = unusable(ex) {
            return unclear(why);
        }
        let shape = Shape::of(ex, &a.value, normal);
        match a.truth {
            None => plain.push(shape),
            Some(true) => yes.push(shape),
            Some(false) => no.push(shape),
        }
    }
    if plain.len() < 2 || yes.len() < 2 || no.len() < 2 {
        return unclear("too few requests were sent".into());
    }
    let normal = match Normal::new(plain) {
        Ok(n) => n,
        Err(why) => return unclear(why),
    };
    let alike = |a: &Shape, b: &Shape| a.status == b.status && a.distance(b) <= normal.noise;
    if yes.iter().all(|s| normal.same(s)) && no.iter().all(|s| normal.other(s)) {
        if !no.iter().all(|s| alike(s, &no[0])) {
            return unclear("the answers to false conditions differ among themselves".into());
        }
        let d = normal.nearest(&no[0]);
        return (
            Outcome::Shown,
            format!(
                "{} true conditions gave the normal answer ({}, {} words) and {} false ones \
                 another ({}, {d} words changed)",
                yes.len(),
                code(normal.shapes[0].status),
                normal.shapes[0].len(),
                no.len(),
                code(no[0].status),
            ),
        );
    }
    if yes.iter().zip(&no).all(|(y, n)| alike(y, n)) {
        return (
            Outcome::Absent,
            "true and false conditions gave the same answer".into(),
        );
    }
    unclear("the answers do not follow the conditions".into())
}

/// The check of a finding shown by conditions: the whole test once more.
#[derive(Debug, Clone)]
pub struct ProbePlan {
    /// The request with a false condition.
    pub proof: Exchange,
    /// The one with a true condition.
    pub control: Exchange,
    pub probe: Probe,
}

impl ProbePlan {
    pub fn new(cited: &[Exchange], control: Option<Exchange>) -> Result<Self, String> {
        let truth = |e: &Exchange| e.probe.as_ref().and_then(|p| p.truth);
        let proof = cited
            .iter()
            .find(|e| truth(e) == Some(false))
            .ok_or("cite the request of test_injection that asked a false condition")?
            .clone();
        let probe = *proof.probe.clone().expect("it asked a condition");
        let control = control.ok_or(
            "no control request cited: give control_request_id, the request of the same \
             test_injection that asked a true condition",
        )?;
        let wanted = Probe {
            truth: Some(true),
            ..probe.clone()
        };
        if control.probe.as_deref() != Some(&wanted)
            || control.identity != proof.identity
            || control.method != proof.method
        {
            return Err(format!(
                "control request {} does not ask a true condition in the same place; cite the \
                 one that test_injection names",
                control.id
            ));
        }
        Ok(Self {
            proof,
            control,
            probe,
        })
    }

    pub fn judge(&self, asked: &[Asked]) -> Receipt {
        let (mut outcome, mut why) = judge(asked, &self.probe.normal);
        // An expired session shows the same login page for every condition.
        let now = asked.iter().find(|a| a.truth.is_none());
        if let (Outcome::Absent, Some(Ok(ex))) = (outcome, now.map(|a| a.repeat.as_ref())) {
            let now = Shape::of(ex, &self.probe.normal, &self.probe.normal);
            // The value itself is not known here, only that it was a condition.
            let then = Shape::of(&self.control, "", &self.probe.normal);
            if now.status != then.status || now.distance(&then) * 2 > now.len() + then.len() {
                outcome = Outcome::Unclear;
                why = "the normal value no longer gives the page it gave when this was found, so \
                       an expired session or a block cannot be ruled out"
                    .into();
            }
        }
        let checks = asked
            .iter()
            .map(|a| {
                let (role, original) = match a.truth {
                    Some(false) => (Role::Proof, &self.proof),
                    _ => (Role::Control, &self.control),
                };
                let repeat = a.repeat.as_ref().ok();
                Check {
                    role,
                    request: original.id.clone(),
                    repeat: repeat.map(|r| r.id.clone()),
                    identity: original.identity.clone(),
                    status: repeat.and_then(|r| r.status),
                    // A control with the normal page is as it should be.
                    outcome: match (outcome, role) {
                        (Outcome::Shown, Role::Control) => Outcome::Absent,
                        (o, _) => o,
                    },
                    note: match (&a.repeat, a.truth) {
                        (Err(e), _) => e.clone(),
                        (_, None) => "the normal value".into(),
                        (_, Some(t)) => format!("a {t} condition: {}", a.value),
                    },
                }
            })
            .collect();
        Receipt {
            verdict: match outcome {
                Outcome::Shown => Verdict::Reproduced,
                Outcome::Absent => Verdict::Fixed,
                Outcome::Unclear => Verdict::Inconclusive,
            },
            reason: format!("asked again with new numbers, {why}"),
            checks,
            by: None,
            at: Utc::now(),
        }
    }
}

// ---------- calculations ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    Template,
    Command,
}

/// `A*B` stands for the calculation, `MUL` for one a shell does.
const TEMPLATES: &[&str] = &[
    "{{A*B}}",
    "${A*B}",
    "<%= A*B %>",
    "#{A*B}",
    "{A*B}",
    "*{A*B}",
    "@(A*B)",
];
const COMMANDS: &[&str] = &[
    ";echo $((A*B))",
    "|echo $((A*B))",
    "$(echo $((A*B)))",
    "`expr A \\* B`",
    "';echo $((A*B));'",
    "\";echo $((A*B));\"",
    "\necho $((A*B))\n",
    "&set /a A*B",
];

/// Values to send and the text that shows one ran. `n` makes the numbers. The
/// product fits 32 bits, which is all that `set /a` can hold.
pub fn calculations(kind: Runs, normal: &str, n: u32) -> (Vec<String>, String) {
    let a = 10_007 + n % 35_000;
    let b = 10_009 + (n / 7) % 35_000;
    let list = match kind {
        Runs::Template => TEMPLATES,
        Runs::Command => COMMANDS,
    };
    let values = list
        .iter()
        .map(|p| {
            let p = p.replace('A', &a.to_string()).replace('B', &b.to_string());
            format!("{normal}{p}")
        })
        .collect();
    (values, (u64::from(a) * u64::from(b)).to_string())
}

// ---------- error text ----------

/// Texts that database drivers put in an error, in lower case.
const DB_ERRORS: &[(&str, &str)] = &[
    ("you have an error in your sql syntax", "MySQL"),
    ("mysql_fetch", "MySQL"),
    ("mysqli_", "MySQL"),
    ("unterminated quoted string", "PostgreSQL"),
    ("syntax error at or near", "PostgreSQL"),
    ("invalid input syntax for", "PostgreSQL"),
    ("pg_query", "PostgreSQL"),
    ("unclosed quotation mark", "SQL Server"),
    ("incorrect syntax near", "SQL Server"),
    ("quoted string not properly terminated", "Oracle"),
    ("ora-00933", "Oracle"),
    ("ora-01756", "Oracle"),
    ("ora-00921", "Oracle"),
    ("sqlite_error", "SQLite"),
    ("unrecognized token:", "SQLite"),
    ("sqlite3.operationalerror", "SQLite"),
    ("near \"'\": syntax error", "SQLite"),
    ("sqlstate[", "a SQL database"),
    ("sqlsyntaxerrorexception", "a SQL database"),
    ("sequelizedatabaseerror", "a SQL database"),
    ("org.hibernate.query", "Hibernate"),
];

/// The database error in an answer: product, and the text as the answer has it.
pub fn database_error(ex: &Exchange) -> Option<(&'static str, &str)> {
    let body = &ex.response_body;
    // Lower-cased byte for byte, so places are the same in both.
    let low = body.to_ascii_lowercase();
    DB_ERRORS.iter().find_map(|(text, product)| {
        let at = low.find(text)?;
        Some((*product, &body[at..at + text.len()]))
    })
}

#[cfg(test)]
#[path = "probe_tests.rs"]
mod tests;
