//! The inputs of a request: every value a client can choose, with its place
//! and name. Nothing here sends anything.

use std::fmt;
use std::sync::LazyLock;

use david_core::Exchange;
use david_core::delay::SECONDS;
use david_core::probe::{Template, VALUE};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use url::{Url, form_urlencoded};

use crate::endpoints::HOLE;

/// Inputs read from one request.
const PER_REQUEST: usize = 60;
/// How deep a JSON body is read.
const DEPTH: usize = 8;
const NAME_MAX: usize = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    Path,
    Query,
    Form,
    Json,
    /// A part of a multipart form with a file name.
    File,
    /// A whole XML body.
    Xml,
    Cookie,
    Header,
    /// In a body that nobody has sent yet, so its form is not known.
    Body,
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Form => "form",
            Self::Json => "JSON",
            Self::File => "file",
            Self::Xml => "XML",
            Self::Cookie => "cookie",
            Self::Header => "header",
            Self::Body => "body",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub place: Place,
    pub name: String,
    pub value: String,
}

/// A name as it may be shown: the target or a worker chose it.
pub fn tidy(name: &str) -> String {
    let fits = |c: char| c.is_alphanumeric() || "_-.[]{}$:@/".contains(c);
    name.chars()
        .take(NAME_MAX)
        .map(|c| if fits(c) { c } else { '?' })
        .collect()
}

fn push(out: &mut Vec<Input>, place: Place, name: &str, value: String) {
    if !name.is_empty() && out.len() < PER_REQUEST {
        out.push(Input {
            place,
            name: tidy(name),
            value,
        });
    }
}

/// `user[$ne]=1` asks something of `user`: the operator belongs to the value.
fn pairs(text: &str, place: Place, out: &mut Vec<Input>) {
    for (name, value) in form_urlencoded::parse(text.as_bytes()) {
        match name.split_once("[$") {
            Some((of, op)) => push(out, place, of, format!("[${op}={value}")),
            None => push(out, place, &name, value.into_owned()),
        }
    }
}

fn json(v: &Value, name: &str, depth: usize, out: &mut Vec<Input>) {
    let below = |k: &str| match name {
        "" => k.to_string(),
        _ => format!("{name}.{k}"),
    };
    match v {
        _ if depth > DEPTH || out.len() >= PER_REQUEST => {}
        Value::Object(o) if o.keys().any(|k| k.starts_with('$')) => {
            push(out, Place::Json, name, v.to_string());
        }
        Value::Object(o) => {
            for (k, v) in o {
                json(v, &below(k), depth + 1, out);
            }
        }
        Value::Array(a) => {
            for v in a {
                json(v, &format!("{name}[]"), depth + 1, out);
            }
        }
        Value::String(s) => push(out, Place::Json, name, s.clone()),
        Value::Null => push(out, Place::Json, name, String::new()),
        other => push(out, Place::Json, name, other.to_string()),
    }
}

/// Reads a GraphQL request: its variables and the arguments written into it.
fn graphql(v: &Value, out: &mut Vec<Input>) -> bool {
    static CALL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:\{|query\b|mutation\b|subscription\b)").expect("valid pattern")
    });
    static ARGUMENT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(\w+)\s*:\s*(?:"((?:[^"\\]|\\.)*)"|(-?\d[\d.]*))"#).expect("valid pattern")
    });
    let Some(query) = v["query"].as_str().filter(|q| CALL.is_match(q)) else {
        return false;
    };
    for a in ARGUMENT.captures_iter(query) {
        let value = a.get(2).or(a.get(3)).map_or("", |m| m.as_str());
        push(out, Place::Json, &a[1], value.replace("\\\"", "\""));
    }
    json(&v["variables"], "variables", 1, out);
    out.retain(|i| i.name != "variables");
    true
}

/// The value of `key="..."` in a header line.
fn quoted<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let at = line.find(&format!(" {key}=\""))? + key.len() + 3;
    line[at..].split('"').next()
}

fn multipart(body: &str, boundary: &str, out: &mut Vec<Input>) {
    for part in body.split(&format!("--{boundary}")).skip(1) {
        let Some((head, value)) = part.split_once("\r\n\r\n") else {
            continue;
        };
        let Some(line) = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-disposition"))
        else {
            continue;
        };
        let name = quoted(line, "name").unwrap_or_default();
        match quoted(line, "filename") {
            Some(file) => push(out, Place::File, name, file.to_string()),
            None => {
                let value = value.strip_suffix("\r\n").unwrap_or(value);
                push(out, Place::Form, name, value.to_string());
            }
        }
    }
}

/// The inputs of a body, by its content type or, without one, by its look.
pub fn in_body(content_type: &str, body: &str) -> Vec<Input> {
    let mut out = Vec::new();
    let kind = content_type.to_ascii_lowercase();
    let start = body.trim_start().chars().next();
    if kind.contains("multipart/") {
        // The boundary keeps its case.
        let boundary = content_type
            .split(';')
            .filter_map(|p| p.trim().split_once('='))
            .find(|(k, _)| k.eq_ignore_ascii_case("boundary"));
        if let Some((_, b)) = boundary {
            multipart(body, b.trim_matches('"'), &mut out);
        }
    } else if matches!(start, Some('{' | '['))
        && let Ok(v) = serde_json::from_str(body)
    {
        if !graphql(&v, &mut out) {
            json(&v, "", 0, &mut out);
        }
    } else if kind.contains("xml") || start == Some('<') {
        push(&mut out, Place::Xml, "body", body.to_string());
    } else if (kind.contains("urlencoded") || kind.is_empty()) && body.contains('=') {
        pairs(body, Place::Form, &mut out);
    }
    out
}

/// Everything in a request but its path.
pub fn in_parts(url: &Url, headers: &[(String, String)], body: Option<&str>) -> Vec<Input> {
    let mut out = Vec::new();
    pairs(url.query().unwrap_or(""), Place::Query, &mut out);
    let mut kind = "";
    for (k, v) in headers {
        let k = k.trim().to_ascii_lowercase();
        if k == "content-type" {
            kind = v;
        } else if k == "cookie" {
            for (name, value) in v.split(';').filter_map(|c| c.split_once('=')) {
                push(&mut out, Place::Cookie, name.trim(), value.trim().into());
            }
        } else {
            push(&mut out, Place::Header, &k, v.trim().to_string());
        }
    }
    if let Some(body) = body {
        out.extend(in_body(kind, body));
        out.truncate(PER_REQUEST);
    }
    out
}

/// Headers and body of a recorded request.
fn parts(ex: &Exchange) -> (Vec<(String, String)>, Option<String>) {
    if let Some(r) = &ex.replay {
        let body = r.bytes().ok().flatten();
        let body = body.map(|b| String::from_utf8_lossy(&b).into_owned());
        if body.is_some() || !r.headers.is_empty() {
            return (r.headers.clone(), body);
        }
    }
    let raw = ex.request_raw.as_str();
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw, ""));
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    (headers, (!body.is_empty()).then(|| body.to_string()))
}

/// The inputs of a recorded request, but for its path.
pub fn of(ex: &Exchange, url: &Url) -> Vec<Input> {
    // Written in another way to get past a filter, a condition cannot be read
    // from what was sent; the test kept how the request normally looks.
    if let Some(p) = ex.probe.as_ref().filter(|p| p.template.through.is_some()) {
        let value = match p.truth {
            Some(t) => david_core::probe::condition(&p.normal, &p.context, t, 1),
            None => Some(p.normal.clone()),
        };
        if let (Ok(url), Some(value)) = (Url::parse(&p.template.url), value) {
            let mut all = in_parts(&url, &p.template.headers, p.template.body.as_deref());
            for i in &mut all {
                i.value = i.value.replace(VALUE, &value);
            }
            return all;
        }
    }
    let (headers, body) = parts(ex);
    let mut all = in_parts(url, &headers, body.as_deref());
    // What a repeat fills in anew is kept as a marker.
    for i in all.iter_mut().filter(|i| i.value.contains("{{")) {
        if let Some(t) = &ex.timed {
            i.value = i.value.replace(SECONDS, &t.seconds.to_string());
        }
        if let Some(filled) = ex.callback.as_ref().and_then(|c| c.fill(&i.value).ok()) {
            i.value = filled;
        }
    }
    all
}

/// The holes of an endpoint's path, each named after the parts before it.
pub fn holes(path: &str) -> Vec<(usize, String)> {
    let names: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut out = Vec::new();
    for (n, _) in names.iter().enumerate().filter(|(_, s)| **s == HOLE) {
        let from = names[..n].iter().rposition(|s| *s != HOLE).unwrap_or(0);
        out.push((n, tidy(&names[from..=n].join("/"))));
    }
    out
}

/// `a=1&b=2` with the marker as the value of `name`, and the value it had.
fn mark_pair(raw: &str, name: &str) -> Option<(String, String)> {
    let mut had = None;
    let all: Vec<String> = raw
        .split('&')
        .map(|p| match form_urlencoded::parse(p.as_bytes()).next() {
            Some((k, v)) if had.is_none() && !k.contains("[$") && tidy(&k) == name => {
                had = Some(v.into_owned());
                format!("{}={VALUE}", p.split('=').next().unwrap_or(p))
            }
            _ => p.to_string(),
        })
        .collect();
    Some((all.join("&"), had?))
}

/// Puts the marker in the place of the first value called `name`.
fn mark_json(v: &mut Value, at: &str, name: &str, depth: usize) -> Option<Value> {
    match v {
        _ if depth > DEPTH => None,
        Value::Object(o) if o.keys().any(|k| k.starts_with('$')) => None,
        Value::Object(o) => o.iter_mut().find_map(|(k, v)| {
            let below = match at {
                "" => k.clone(),
                _ => format!("{at}.{k}"),
            };
            mark_json(v, &below, name, depth + 1)
        }),
        Value::Array(a) => a
            .iter_mut()
            .find_map(|v| mark_json(v, &format!("{at}[]"), name, depth + 1)),
        Value::String(_) | Value::Number(_) if tidy(at) == name => {
            Some(std::mem::replace(v, Value::from(VALUE)))
        }
        _ => None,
    }
}

/// A recorded request with the marker in the place of one input, and the value
/// it had. `path` is the endpoint's. `None` when that cannot be written so.
pub fn template(ex: &Exchange, path: &str, place: Place, name: &str) -> Option<(Template, String)> {
    let r = ex.replay.as_ref().filter(|r| r.wire.is_none())?;
    let mut url = Url::parse(&ex.url).ok()?;
    url.set_fragment(None);
    let mut t = Template {
        url: url.to_string(),
        headers: r.headers.clone(),
        body: r.body.clone(),
        through: None,
    };
    t.headers
        .retain(|(k, _)| !k.trim().eq_ignore_ascii_case("content-length"));
    let had = match place {
        Place::Query => {
            let (query, had) = mark_pair(url.query()?, name)?;
            t.url = format!("{}?{query}", &url[..url::Position::AfterPath]);
            had
        }
        Place::Path => {
            let (n, _) = holes(path).into_iter().find(|(_, h)| h == name)?;
            let mut segs: Vec<&str> = url.path().split('/').filter(|s| !s.is_empty()).collect();
            let v = format!("v={}", segs.get(n)?.replace('+', "%2B"));
            segs[n] = VALUE;
            let query = url.query().map_or(String::new(), |q| format!("?{q}"));
            t.url = format!(
                "{}/{}{query}",
                url.origin().ascii_serialization(),
                segs.join("/")
            );
            form_urlencoded::parse(v.as_bytes()).next()?.1.into_owned()
        }
        Place::Form => {
            let form = |(k, v): &(String, String)| {
                k.eq_ignore_ascii_case("content-type") && v.contains("multipart")
            };
            if t.headers.iter().any(form) {
                return None;
            }
            let (body, had) = mark_pair(t.body.as_deref()?, name)?;
            t.body = Some(body);
            had
        }
        Place::Json => {
            let mut v: Value = serde_json::from_str(t.body.as_deref()?).ok()?;
            let had = mark_json(&mut v, "", name, 0)?;
            let body = v.to_string();
            let (body, had) = match had {
                Value::String(s) => (body, s),
                // Without quotes a number stays one.
                other => (
                    body.replace(&format!("\"{VALUE}\""), VALUE),
                    other.to_string(),
                ),
            };
            t.body = Some(body);
            had
        }
        Place::Cookie | Place::Header | Place::File | Place::Xml | Place::Body => return None,
    };
    (t.marks() == 1).then_some((t, had))
}

/// Words of a name: `returnUrl` and `return_url` are `return`, `url`.
pub fn words(name: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut lower = false;
    for c in name.chars() {
        if !c.is_alphanumeric() || (c.is_uppercase() && lower) {
            out.push(String::new());
        }
        lower = c.is_lowercase() || c.is_numeric();
        if c.is_alphanumeric() {
            out.last_mut()
                .expect("never empty")
                .extend(c.to_lowercase());
        }
    }
    out.retain(|w| !w.is_empty());
    out
}
