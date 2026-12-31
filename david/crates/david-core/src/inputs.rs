//! The values a recorded request carries, and the same request with one of
//! them changed. The checks in code and the passive signals both work on
//! these, so they agree on what a parameter is.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::evidence::{Exchange, Replayable};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    Query,
    Form,
    Json,
    /// A path segment; its name is the value it had.
    Path,
    Header,
}

impl Place {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "query" => Self::Query,
            "form" => Self::Form,
            "json" => Self::Json,
            "path" => Self::Path,
            "header" => Self::Header,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Form => "form",
            Self::Json => "json",
            Self::Path => "path",
            Self::Header => "header",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub place: Place,
    pub name: String,
    pub value: String,
}

/// What was sent, for an exchange that was not kept in a form to repeat, such
/// as one a sandboxed tool made.
pub fn sent(ex: &Exchange) -> Replayable {
    if let Some(r) = &ex.replay {
        return r.clone();
    }
    let (head, body) = ex
        .request_raw
        .split_once("\n\n")
        .unwrap_or((&ex.request_raw, ""));
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Replayable::new(headers, Some(body.as_bytes()).filter(|b| !b.is_empty()))
}

fn content_type(r: &Replayable) -> String {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default()
}

fn json_body(r: &Replayable) -> Option<Value> {
    serde_json::from_str(r.body.as_deref()?)
        .ok()
        .filter(|v: &Value| v.is_object() || v.is_array())
}

fn is_form(r: &Replayable) -> bool {
    content_type(r).contains("x-www-form-urlencoded") && r.body.is_some()
}

fn leaves(v: &Value, path: &str, out: &mut Vec<Input>) {
    let below = |k: &str| {
        if path.is_empty() {
            k.to_string()
        } else {
            format!("{path}.{k}")
        }
    };
    let value = match v {
        Value::Object(o) => {
            o.iter().for_each(|(k, v)| leaves(v, &below(k), out));
            return;
        }
        Value::Array(a) => {
            for (k, v) in a.iter().enumerate() {
                leaves(v, &below(&k.to_string()), out);
            }
            return;
        }
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    out.push(Input {
        place: Place::Json,
        name: path.to_string(),
        value,
    });
}

/// Query, form and JSON values of a request. Path segments and headers are
/// not listed, but can be changed by name.
pub fn inputs(url: &str, r: &Replayable) -> Vec<Input> {
    let pair = |place| {
        move |(k, v): (std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>)| Input {
            place,
            name: k.into_owned(),
            value: v.into_owned(),
        }
    };
    let mut out: Vec<Input> = url::Url::parse(url)
        .map(|u| u.query_pairs().map(pair(Place::Query)).collect())
        .unwrap_or_default();
    if let Some(v) = json_body(r) {
        leaves(&v, "", &mut out);
    } else if is_form(r) {
        let body = r.body.as_deref().unwrap_or_default().as_bytes();
        out.extend(url::form_urlencoded::parse(body).map(pair(Place::Form)));
    }
    out
}

fn swap_pair(old: &str, name: &str, value: &str) -> Option<String> {
    let mut found = false;
    let mut new = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in url::form_urlencoded::parse(old.as_bytes()) {
        if !found && k == name {
            found = true;
            new.append_pair(&k, value);
        } else {
            new.append_pair(&k, &v);
        }
    }
    found.then(|| new.finish())
}

fn percent_path(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Finds the input that is meant, and its present value.
pub fn find(url: &str, r: &Replayable, name: &str, place: Option<Place>) -> Result<Input, String> {
    let name = name.trim();
    let all = inputs(url, r);
    let here = |p: Place| place.is_none_or(|w| w == p);
    if let Some(i) = all.iter().find(|i| i.name == name && here(i.place)) {
        return Ok(i.clone());
    }
    if here(Place::Path)
        && let Ok(u) = url::Url::parse(url)
        && u.path_segments().is_some_and(|mut s| s.any(|s| s == name))
        && !name.is_empty()
    {
        return Ok(Input {
            place: Place::Path,
            name: name.into(),
            value: name.into(),
        });
    }
    if place == Some(Place::Header)
        && let Some((k, v)) = r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name))
    {
        return Ok(Input {
            place: Place::Header,
            name: k.clone(),
            value: v.clone(),
        });
    }
    let names: Vec<String> = all
        .iter()
        .take(20)
        .map(|i| format!("{} ({})", i.name, i.place.as_str()))
        .collect();
    Err(format!(
        "the request has no parameter {name:?}. It has: {}. For a path segment, give its present \
         value as parameter; for a header, set location to \"header\"",
        if names.is_empty() {
            "none".into()
        } else {
            names.join(", ")
        }
    ))
}

/// The request with `input` set to `value`, encoded for its place.
pub fn with_value(
    url: &str,
    r: &Replayable,
    input: &Input,
    value: &str,
) -> Result<(String, Replayable), String> {
    let gone = || format!("the request has no {} any more", input.name);
    let mut u = url::Url::parse(url).map_err(|e| format!("{url:?} is not a URL: {e}"))?;
    let mut r = r.clone();
    match input.place {
        Place::Query => {
            let q =
                swap_pair(u.query().unwrap_or_default(), &input.name, value).ok_or_else(gone)?;
            u.set_query(Some(&q));
        }
        Place::Form => {
            let body = r.body.as_deref().unwrap_or_default();
            r.body = Some(swap_pair(body, &input.name, value).ok_or_else(gone)?);
        }
        Place::Json => {
            let mut v = json_body(&r).ok_or_else(gone)?;
            let mut names = Vec::new();
            leaves(&v, "", &mut names);
            if !names.iter().any(|i| i.name == input.name) {
                return Err(gone());
            }
            // Keys may hold a dot, so the leaf is found by its whole name.
            set_leaf(&mut v, "", &input.name, value);
            r.body = Some(v.to_string());
        }
        Place::Path => {
            let mut done = false;
            let path: Vec<String> = u
                .path()
                .split('/')
                .map(|s| {
                    if !done && s == input.name {
                        done = true;
                        percent_path(value)
                    } else {
                        s.to_string()
                    }
                })
                .collect();
            if !done {
                return Err(gone());
            }
            u.set_path(&path.join("/"));
        }
        Place::Header => {
            if value.contains(['\r', '\n']) {
                return Err("a header value cannot hold a line break".into());
            }
            let h = r.headers.iter_mut().find(|(k, _)| *k == input.name);
            h.ok_or_else(gone)?.1 = value.to_string();
        }
    }
    // A length set by hand no longer fits.
    r.headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
    Ok((u.to_string(), r))
}

fn set_leaf(v: &mut Value, path: &str, name: &str, value: &str) {
    let below = |k: &str| {
        if path.is_empty() {
            k.to_string()
        } else {
            format!("{path}.{k}")
        }
    };
    match v {
        Value::Object(o) => {
            for (k, v) in o.iter_mut() {
                set_leaf(v, &below(k), name, value);
            }
        }
        Value::Array(a) => {
            for (k, v) in a.iter_mut().enumerate() {
                set_leaf(v, &below(&k.to_string()), name, value);
            }
        }
        leaf if path == name => *leaf = Value::String(value.to_string()),
        _ => {}
    }
}

/// Error texts of database engines, lowercase. They say that a value reached a
/// query and broke it.
const DB_ERRORS: &[&str] = &[
    "error in your sql syntax",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "unterminated quoted string at or near",
    "syntax error at or near",
    "syntax error in query expression",
    "incorrect syntax near",
    "unrecognized token:",
    "sqlite_error",
    "sqlite3::",
    "sqlite3.operationalerror",
    "ora-00933",
    "ora-00936",
    "ora-01756",
    "ora-00921",
    "sqlstate[42",
    "sqlsyntaxerrorexception",
    "psqlexception",
    "psycopg2.errors",
    "warning: mysql",
    "warning: pg_query",
    "microsoft ole db provider for sql server",
    "sequelizedatabaseerror",
    "you have an error in your sql",
];

/// The database error a text shows, as written there.
pub fn db_error(text: &str) -> Option<&str> {
    // Lowercasing ASCII keeps every position.
    let lower = text.to_ascii_lowercase();
    DB_ERRORS
        .iter()
        .find_map(|e| lower.find(e).map(|at| &text[at..at + e.len()]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(ctype: &str, body: Option<&str>) -> Replayable {
        Replayable::new(
            vec![
                ("Content-Type".into(), ctype.into()),
                ("X-Id".into(), "7".into()),
            ],
            body.map(str::as_bytes),
        )
    }

    fn changed(
        url: &str,
        r: &Replayable,
        name: &str,
        place: Option<Place>,
        v: &str,
    ) -> (String, Replayable) {
        let i = find(url, r, name, place).unwrap();
        with_value(url, r, &i, v).unwrap()
    }

    #[test]
    fn changes_only_the_named_value() {
        let none = req("text/plain", None);
        let (u, _) = changed("https://a.com/i?a=1&b=2&a=3", &none, "a", None, "1' x");
        assert_eq!(u, "https://a.com/i?a=1%27+x&b=2&a=3");
        let (u, _) = changed("https://a.com/o/42/lines", &none, "42", None, "42'/..");
        assert_eq!(u, "https://a.com/o/42%27%2F../lines");
        let (_, r) = changed("https://a.com/", &none, "x-id", Some(Place::Header), "8");
        assert_eq!(r.headers[1].1, "8");

        let form = req("application/x-www-form-urlencoded", Some("u=a&p=b%26c"));
        let (_, r) = changed("https://a.com/", &form, "u", None, "a&b");
        assert_eq!(r.body.unwrap(), "u=a%26b&p=b%26c");

        let json = req(
            "application/json",
            Some(r#"{"user":{"id":5,"a.b":"x"},"l":[1]}"#),
        );
        let mut names: Vec<String> = inputs("https://a.com/?q=z", &json)
            .into_iter()
            .map(|i| i.name)
            .collect();
        names.sort();
        assert_eq!(names, ["l.0", "q", "user.a.b", "user.id"]);
        let (_, r) = changed("https://a.com/", &json, "user.id", None, "5'");
        let v: Value = serde_json::from_str(&r.body.unwrap()).unwrap();
        assert_eq!(v["user"]["id"], "5'");
        assert_eq!(v["user"]["a.b"], "x");
        let (_, r) = changed("https://a.com/", &json, "user.a.b", None, "y");
        assert!(r.body.unwrap().contains(r#""a.b":"y""#));

        let e = find("https://a.com/?q=1", &none, "z", None).unwrap_err();
        assert!(e.contains("q (query)"), "{e}");
    }

    #[test]
    fn finds_database_errors_as_written() {
        let t = "é <b>You have an Error in your SQL syntax near</b>";
        assert_eq!(db_error(t), Some("Error in your SQL syntax"));
        assert_eq!(db_error("an error in your form"), None);
    }
}
