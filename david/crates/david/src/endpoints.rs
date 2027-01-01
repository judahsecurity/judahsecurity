//! What a site's own code says it can be asked: the endpoints its scripts,
//! pages and API description name, with methods and parameters.
//!
//! The extraction is textual and deterministic. It follows the ways bundled
//! code writes a URL (a base kept in a field, a template, pieces added
//! together) without running or fully parsing the script, so it can miss an
//! endpoint or list one that does not exist. The map says where to look; it is
//! never evidence. Which endpoints were requested is read from the recorded
//! traffic, not from what a model reports.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

const MAX_ENDPOINTS: usize = 1_000;
const MAX_PATH: usize = 200;
const MAX_PARAMS: usize = 20;
/// Bytes of one expression or object that are looked at.
const MAX_EXPR: usize = 4_000;
/// How far back the value of a variable is looked for.
const LOOK_BACK: usize = 60_000;
/// Time spent on one file; a script can be written to be slow to read.
const TIME_MAX: Duration = Duration::from_secs(10);
/// Stands for a part of the URL that is only known when the code runs.
pub const HOLE: &str = "{id}";

/// One endpoint as the code names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// Scheme, host and port.
    pub origin: String,
    /// `None` when the code names the path without showing the call.
    pub method: Option<String>,
    pub path: String,
    pub params: BTreeSet<String>,
    /// The file that names it.
    pub source: String,
}

/// An endpoint relative to the file it was found in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub method: Option<String>,
    /// Absolute URL, or a path.
    pub url: String,
    pub params: BTreeSet<String>,
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid pattern")
}

static CALL: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?:\.(get|post|put|patch|delete|head|open|ajax|request)|\b(fetch|axios))\s*\(")
});
/// A path in a string on its own: one that looks like an API, or has a query.
static LOOSE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"["'`](/(?:api|rest|graphql|oauth2?|auth|internal)(?:/[\w\-./]*)?|/v[0-9]+/[\w\-./]+|(?:\./|/)[\w\-./]*\?[\w\-\[\]]+=[^"'`\s<>]*)["'`]"#,
    )
});
/// A path that follows something: `x+"/path` or `${x}/path`.
static ADDED: LazyLock<Regex> = LazyLock::new(|| re(r#"(?-u:\+\s*["'`]/|\}/)"#));
static STATIC_FILE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)\.(?:m?js|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp[34]|webm)$")
});
static NAME: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z_][\w\-\[\].]{0,60}$"));

// ---------- reading expressions ----------

/// End of the string that starts at `i`, just past its closing quote.
fn string_end(b: &[u8], i: usize) -> Option<usize> {
    let quote = b[i];
    let mut k = i + 1;
    while k < b.len() && k - i < MAX_EXPR {
        match b[k] {
            b'\\' => k += 1,
            b'$' if quote == b'`' && b.get(k + 1) == Some(&b'{') => {
                k = expr_end(b, k + 2);
                if b.get(k) != Some(&b'}') {
                    return None;
                }
            }
            c if c == quote => return Some(k + 1),
            _ => {}
        }
        k += 1;
    }
    None
}

/// Where the expression that starts at `i` ends: at a `,`, `;` or closing
/// bracket that is not inside it.
fn expr_end(b: &[u8], i: usize) -> usize {
    let mut depth = 0usize;
    let mut k = i;
    while k < b.len() && k - i < MAX_EXPR {
        match b[k] {
            b'"' | b'\'' | b'`' => match string_end(b, k) {
                Some(e) => {
                    k = e;
                    continue;
                }
                None => return b.len().min(i + MAX_EXPR),
            },
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth == 0 => return k,
            b')' | b']' | b'}' => depth -= 1,
            b',' | b';' if depth == 0 => return k,
            _ => {}
        }
        k += 1;
    }
    k.min(b.len())
}

fn skip_space(b: &[u8], mut i: usize) -> usize {
    while b.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

/// Keys of the object literal at `i`, with where each value starts.
fn object(src: &str, i: usize) -> Vec<(String, usize)> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    if b.get(i) != Some(&b'{') {
        return out;
    }
    let mut k = i + 1;
    loop {
        k = skip_space(b, k);
        let end = expr_end(b, k);
        let Some(item) = src.get(k..end) else {
            return out;
        };
        let quoted = item.starts_with(['"', '\'', '`']);
        let (key, value) = if quoted {
            let Some(e) = string_end(b, k) else {
                return out;
            };
            (src.get(k + 1..e - 1).unwrap_or(""), skip_space(b, e) + 1)
        } else {
            match item.find(':') {
                Some(c) => (item[..c].trim(), k + c + 1),
                None => (item.trim(), k),
            }
        };
        if NAME.is_match(key) {
            out.push((key.to_string(), skip_space(b, value)));
        }
        if b.get(end) != Some(&b',') || out.len() > 60 {
            return out;
        }
        k = end + 1;
    }
}

fn keys(src: &str, i: usize) -> BTreeSet<String> {
    object(src, i).into_iter().map(|(k, _)| k).collect()
}

/// The value last given to `name` before `at`, if it is part of a URL.
fn value_of(src: &str, name: &str, at: usize, depth: usize) -> Option<String> {
    if depth > 3 {
        return None;
    }
    // Minified code reuses short names everywhere, so theirs must be close.
    let reach = if name.len() < 3 { 300 } else { LOOK_BACK };
    let mut from = at.saturating_sub(reach);
    while !src.is_char_boundary(from) {
        from += 1;
    }
    let b = src.as_bytes();
    let part = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'$';
    for (p, _) in src[from..at].rmatch_indices(name) {
        let (p, end) = (from + p, from + p + name.len());
        if p > 0 && part(b[p - 1]) {
            continue;
        }
        let eq = skip_space(b, end);
        let assigned = match b.get(eq) {
            Some(b'=') => b.get(eq + 1) != Some(&b'=') && b.get(eq + 1) != Some(&b'>'),
            Some(b':') => true,
            _ => false,
        };
        if assigned {
            let v = url_expr(src, skip_space(b, eq + 1), depth + 1)?.0;
            return (v.starts_with('/') || v.starts_with("http")).then_some(v);
        }
    }
    None
}

/// The last name of `this.a.b`, if the expression is nothing more than that.
fn plain_name(expr: &str) -> Option<&str> {
    let e = expr.trim();
    let ok = !e.is_empty()
        && e.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'.'));
    ok.then(|| e.rsplit('.').next().unwrap_or(e))
}

/// Builds the URL an expression makes, with `{id}` for what is not known.
/// Returns it with where the expression ends; `None` if no part is text.
fn url_expr(src: &str, i: usize, depth: usize) -> Option<(String, usize)> {
    let b = src.as_bytes();
    let end = expr_end(b, i);
    let mut out = String::new();
    let mut text = false;
    let mut k = i;
    // An unknown at the very start is the origin, as in `this.server + "/x"`.
    let unknown = |out: &mut String, expr: &str| match plain_name(expr)
        .filter(|n| n.len() >= 3 || out.is_empty())
        .and_then(|n| value_of(src, n, i, depth))
    {
        Some(v) => {
            out.push_str(&v);
            true
        }
        None => {
            if !out.is_empty() {
                out.push_str(HOLE);
            }
            false
        }
    };
    while k < end {
        k = skip_space(b, k);
        if k >= end {
            break;
        }
        match b[k] {
            b'+' => k += 1,
            q @ (b'"' | b'\'' | b'`') => {
                let e = string_end(b, k)?;
                let mut s = src.get(k + 1..e - 1)?;
                if q == b'`' {
                    while let Some(p) = s.find("${") {
                        out.push_str(&s[..p]);
                        text |= p > 0;
                        let close = expr_end(s.as_bytes(), p + 2);
                        text |= unknown(&mut out, s.get(p + 2..close)?);
                        s = s.get(close + 1..).unwrap_or("");
                    }
                }
                text |= !s.is_empty();
                out.push_str(s);
                k = e;
            }
            _ => {
                // One operand: up to a `+` that is not inside brackets.
                let mut e = k;
                while e < end && b[e] != b'+' {
                    e = match b[e] {
                        b'(' | b'[' | b'{' => {
                            let mut c = expr_end(b, e + 1);
                            while c < end && matches!(b[c], b',' | b';') {
                                c = expr_end(b, c + 1);
                            }
                            c + 1
                        }
                        b'"' | b'\'' | b'`' => string_end(b, e)?,
                        _ => e + 1,
                    };
                }
                text |= unknown(&mut out, src.get(k..e.min(end))?);
                k = e;
            }
        }
    }
    text.then_some((out, end))
}

// ---------- scripts ----------

/// Where the expression starts whose first part ends at `end`, if that part is
/// named like a server address, as in `L.hostServer+"/x"`.
fn server_name_before(src: &str, end: usize) -> Option<usize> {
    const WORDS: [&str; 6] = ["host", "server", "base", "url", "origin", "api"];
    let b = src.as_bytes();
    let mut start = end;
    while start > 0
        && end - start < 200
        && (b[start - 1].is_ascii_alphanumeric() || matches!(b[start - 1], b'_' | b'$' | b'.'))
    {
        start -= 1;
    }
    let name = src
        .get(start..end)?
        .rsplit('.')
        .next()?
        .to_ascii_lowercase();
    if !WORDS.iter().any(|w| name.contains(w)) {
        return None;
    }
    if b[end] == b'}' {
        // `$` was taken for part of the name only if there was no `{`.
        return (start >= 3 && b[start - 3..start] == *b"`${").then(|| start - 3);
    }
    Some(start)
}

fn literal(src: &str, i: usize) -> Option<&str> {
    let b = src.as_bytes();
    if !matches!(b.get(i), Some(b'"' | b'\'' | b'`')) {
        return None;
    }
    src.get(i + 1..string_end(b, i)? - 1)
}

fn verb(s: &str) -> Option<String> {
    let v = s.trim().to_ascii_uppercase();
    matches!(
        v.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
    )
    .then_some(v)
}

/// Method and parameters from the options object of `fetch`, `axios` or `ajax`.
fn options(src: &str, i: usize, found: &mut Found) {
    let b = src.as_bytes();
    for (k, v) in object(src, i) {
        match k.as_str() {
            "method" | "type" => {
                if let Some(m) = literal(src, v).and_then(verb) {
                    found.method = Some(m);
                }
            }
            "params" | "data" | "body" | "json" => {
                let end = expr_end(b, v);
                let inner = src
                    .get(v..end)
                    .and_then(|s| s.find('{'))
                    .map(|p| keys(src, v + p));
                found.params.extend(inner.unwrap_or_default());
            }
            _ => {}
        }
    }
}

/// Endpoints a script calls or names.
pub fn in_script(src: &str) -> Vec<Found> {
    let b = src.as_bytes();
    let started = Instant::now();
    let mut out = Vec::new();
    for c in CALL.captures_iter(src) {
        if started.elapsed() > TIME_MAX {
            return out;
        }
        let name = c.get(1).or(c.get(2)).expect("one matches").as_str();
        let mut at = skip_space(b, c.get(0).expect("whole match").end());
        let mut found = Found::default();
        match name {
            "open" => {
                let Some(m) = literal(src, at).and_then(verb) else {
                    continue;
                };
                found.method = Some(m);
                at = skip_space(b, expr_end(b, at) + 1);
            }
            "fetch" => found.method = Some("GET".into()),
            "ajax" | "request" | "axios" => {}
            v => found.method = verb(v),
        }
        if b.get(at) == Some(&b'{') {
            let Some((_, u)) = object(src, at).into_iter().find(|(k, _)| k == "url") else {
                continue;
            };
            let Some((u, _)) = url_expr(src, u, 0) else {
                continue;
            };
            found.url = u;
            found.method = Some("GET".into());
            options(src, at, &mut found);
        } else {
            let Some((u, end)) = url_expr(src, at, 0) else {
                continue;
            };
            found.url = u;
            if b.get(end) == Some(&b',') {
                let next = skip_space(b, end + 1);
                match name {
                    "post" | "put" | "patch" => found.params.extend(keys(src, next)),
                    _ => options(src, next, &mut found),
                }
            }
        }
        // `.get("name")` on a map, a header or a form is not a request.
        let u = &found.url;
        if u.starts_with('/') && u.len() > 1
            || u.starts_with("http")
            || u.starts_with("./")
            || u.starts_with("api/")
            || u.starts_with("rest/")
        {
            out.push(found);
        }
    }
    for c in LOOSE.captures_iter(src) {
        out.push(Found {
            url: c[1].to_string(),
            ..Found::default()
        });
    }
    for m in ADDED.find_iter(src) {
        if started.elapsed() > TIME_MAX {
            return out;
        }
        if let Some((url, _)) =
            server_name_before(src, m.start()).and_then(|start| url_expr(src, start, 0))
        {
            out.push(Found {
                url,
                ..Found::default()
            });
        }
    }
    // An API description embedded in a page's script, as Swagger UI does.
    if let Some(p) = src.find("\"swaggerDoc\":") {
        let doc = &src[p + "\"swaggerDoc\":".len()..];
        if let Some(Ok(v)) = serde_json::Deserializer::from_str(doc)
            .into_iter::<Value>()
            .next()
        {
            out.extend(in_api_description(&v));
        }
    }
    out
}

/// Endpoints of an OpenAPI or Swagger document.
pub fn in_api_description(doc: &Value) -> Vec<Found> {
    let Some(paths) = doc["paths"].as_object() else {
        return Vec::new();
    };
    let base = doc["servers"][0]["url"]
        .as_str()
        .or(doc["basePath"].as_str())
        .unwrap_or("")
        .trim_end_matches('/');
    // Follows one `$ref` within the document.
    let resolve = |v: &Value| -> Value {
        v["$ref"]
            .as_str()
            .and_then(|r| r.strip_prefix('#'))
            .and_then(|r| doc.pointer(r))
            .unwrap_or(v)
            .clone()
    };
    let mut out = Vec::new();
    for (path, item) in paths {
        for (m, op) in item.as_object().into_iter().flatten() {
            let Some(method) = verb(m) else { continue };
            let mut params = BTreeSet::new();
            for p in [&item["parameters"], &op["parameters"]]
                .into_iter()
                .filter_map(Value::as_array)
                .flatten()
            {
                params.extend(resolve(p)["name"].as_str().map(str::to_string));
            }
            for c in op["requestBody"]["content"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
            {
                let schema = resolve(&c["schema"]);
                let fields = schema["properties"].as_object().into_iter().flatten();
                params.extend(fields.map(|(k, _)| k.clone()));
            }
            out.push(Found {
                method: Some(method),
                url: format!("{base}{path}"),
                params,
            });
        }
    }
    out
}

/// Script files another script loads.
pub fn scripts_in_script(src: &str) -> Vec<String> {
    static QUOTED: LazyLock<Regex> = LazyLock::new(|| {
        // Relative, absolute or below a folder bundlers use. A bare name is
        // more often a module's name than a file on this server.
        re(
            r#"["'`]((?:https?://[^"'`\s]+/|\.{1,2}/|/|(?:assets|static|chunks|_next|js|dist|build)/)[\w\-.@/\[\]]*\.m?js)["'`]"#,
        )
    });
    let mut out: Vec<String> = QUOTED
        .captures_iter(src)
        .map(|c| c[1].to_string())
        .collect();
    out.extend(webpack_chunks(src));
    out
}

/// Names of the chunks a webpack runtime can load, from its function that
/// turns a chunk id into a file name: `r.u=e=>"js/"+({7:"admin"}[e]||e)+"."+{7:"a1b2"}[e]+".js"`.
fn webpack_chunks(src: &str) -> Vec<String> {
    static NAMER: LazyLock<Regex> = LazyLock::new(|| {
        re(r"\.u\s*=\s*(?:function\s*)?\(?\s*([\w$]+)\s*\)?\s*(?:=>\s*|\{\s*return\s*)")
    });
    static PUBLIC: LazyLock<Regex> = LazyLock::new(|| re(r#"\.p\s*=\s*["'`](/[^"'`]*)["'`]"#));
    enum Part {
        Text(String),
        Id,
        Map(BTreeMap<String, String>, bool),
    }
    let b = src.as_bytes();
    let public = PUBLIC
        .captures(src)
        .map(|c| c[1].to_string())
        .unwrap_or_default();
    let mut out = Vec::new();
    for c in NAMER.captures_iter(src) {
        let (id, start) = (&c[1], c.get(0).expect("whole match").end());
        // Chunk tables can be long, so the expression is not cut at MAX_EXPR.
        let mut parts: Vec<Part> = Vec::new();
        let mut k = start;
        let mut depth = 0i32;
        while k < b.len() && k - start < 200_000 {
            match b[k] {
                b'"' | b'\'' | b'`' => {
                    let Some(e) = string_end(b, k) else { break };
                    parts.push(Part::Text(src[k + 1..e - 1].to_string()));
                    k = e;
                    continue;
                }
                b'{' => {
                    static PAIR: LazyLock<Regex> =
                        LazyLock::new(|| re(r#"["']?([\w\-$]+)["']?\s*:\s*["']([^"']*)["']"#));
                    let Some(len) = src[k..].find('}') else { break };
                    let table = PAIR
                        .captures_iter(&src[k..k + len])
                        .map(|c| (c[1].to_string(), c[2].to_string()))
                        .collect();
                    k += len + 1;
                    // The `[e]` that looks it up is not the id itself.
                    if b.get(k) == Some(&b'[') {
                        k += src[k..].find(']').map_or(1, |p| p + 1);
                    }
                    let or_id = src[k..].starts_with("||");
                    if or_id {
                        k += 2 + id.len();
                    }
                    parts.push(Part::Map(table, or_id));
                    continue;
                }
                b'(' => depth += 1,
                b')' if depth > 0 => depth -= 1,
                b')' | b'}' | b';' | b',' => break,
                _ if src[k..].starts_with(id) => {
                    parts.push(Part::Id);
                    k += id.len();
                    continue;
                }
                _ => {}
            }
            k += 1;
        }
        let ids: BTreeSet<&String> = parts
            .iter()
            .filter_map(|p| match p {
                Part::Map(m, _) => Some(m.keys()),
                _ => None,
            })
            .flatten()
            .collect();
        for chunk in ids {
            let name: Option<String> = parts
                .iter()
                .map(|p| match p {
                    Part::Text(t) => Some(t.clone()),
                    Part::Id => Some(chunk.clone()),
                    Part::Map(m, or_id) => m.get(chunk).cloned().or(or_id.then(|| chunk.clone())),
                })
                .collect();
            if let Some(n) = name.filter(|n| n.ends_with(".js")) {
                out.push(if public.is_empty() {
                    n
                } else {
                    format!(
                        "{}/{}",
                        public.trim_end_matches('/'),
                        n.trim_start_matches('/')
                    )
                });
            }
        }
    }
    out
}

// ---------- pages ----------

/// Attribute values of one tag, with names in lowercase.
fn attributes(tag: &str) -> BTreeMap<String, String> {
    static ATTR: LazyLock<Regex> =
        LazyLock::new(|| re(r#"([\w\-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#));
    ATTR.captures_iter(tag)
        .map(|c| {
            let v = c
                .get(2)
                .or(c.get(3))
                .or(c.get(4))
                .map_or("", |m| m.as_str());
            (c[1].to_ascii_lowercase(), v.replace("&amp;", "&"))
        })
        .collect()
}

/// A form that asks for a password.
#[derive(Debug, PartialEq)]
pub struct PasswordForm {
    pub action: String,
    pub method: String,
    pub username: Option<String>,
    pub password: String,
    /// Fields that already have a value, such as a CSRF token.
    pub others: Vec<(String, String)>,
}

/// The login form of a page: the first one with exactly one password field. A
/// form with two asks for a new password.
pub fn password_form(html: &str) -> Option<PasswordForm> {
    static FORM: LazyLock<Regex> = LazyLock::new(|| re(r"(?is)(<form\b[^>]*>)(.*?)</form>"));
    static FIELD: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)<(?:input|button)\s[^>]*>"));
    FORM.captures_iter(html).find_map(|c| {
        let mut form = attributes(&c[1]);
        let (mut user, mut pass, mut others) = (Vec::new(), Vec::new(), Vec::new());
        for f in FIELD.find_iter(&c[2]) {
            let mut a = attributes(f.as_str());
            let Some(name) = a.remove("name") else {
                continue;
            };
            let button = f.as_str().to_ascii_lowercase().starts_with("<button");
            let usual = if button { "submit" } else { "text" };
            let kind = a.remove("type").unwrap_or(usual.into());
            match kind.to_ascii_lowercase().as_str() {
                "password" => pass.push(name),
                "text" | "email" | "tel" => user.push(name),
                // Buttons and unticked boxes are only sent when used.
                "hidden" => others.push((name, a.remove("value").unwrap_or_default())),
                _ => {}
            }
        }
        let [password] = pass.as_slice() else {
            return None;
        };
        let named = |n: &&String| {
            let n = n.to_ascii_lowercase();
            ["user", "mail", "login"].iter().any(|w| n.contains(w))
        };
        let username = user
            .iter()
            .find(named)
            .or(user.first().filter(|_| user.len() == 1))
            .cloned();
        Some(PasswordForm {
            action: form.remove("action").unwrap_or_default(),
            method: form.remove("method").unwrap_or("get".into()),
            username,
            password: password.clone(),
            others,
        })
    })
}

/// Links and forms of a page, and what its inline scripts call.
pub fn in_page(html: &str) -> Vec<Found> {
    static LINK: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)<a\s[^>]*>"));
    static FORM: LazyLock<Regex> = LazyLock::new(|| re(r"(?is)(<form\b[^>]*>)(.*?)</form>"));
    static FIELD: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)<(?:input|select|textarea|button)\s[^>]*>"));
    static INLINE: LazyLock<Regex> = LazyLock::new(|| re(r"(?is)<script\b[^>]*>(.*?)</script>"));
    let mut out = Vec::new();
    for m in LINK.find_iter(html) {
        if let Some(h) = attributes(m.as_str()).remove("href") {
            // A link to a script scheme or a place in the page is no request.
            if !h.starts_with('#') && !h.contains("javascript:") && !h.starts_with("mailto:") {
                out.push(Found {
                    method: Some("GET".into()),
                    url: h,
                    params: BTreeSet::new(),
                });
            }
        }
    }
    for c in FORM.captures_iter(html) {
        let mut form = attributes(&c[1]);
        out.push(Found {
            method: Some(
                form.get("method")
                    .and_then(|m| verb(m))
                    .unwrap_or("GET".into()),
            ),
            url: form.remove("action").unwrap_or_default(),
            params: FIELD
                .find_iter(&c[2])
                .filter_map(|f| attributes(f.as_str()).remove("name"))
                .collect(),
        });
    }
    for c in INLINE.captures_iter(html) {
        out.extend(in_script(&c[1]));
    }
    out
}

/// Script files a page loads.
pub fn scripts_in_page(html: &str) -> Vec<String> {
    static TAG: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)<(?:script|link)\s[^>]*>"));
    static JS: LazyLock<Regex> = LazyLock::new(|| re(r"\.m?js(?:\?|$)"));
    TAG.find_iter(html)
        .filter_map(|m| {
            let mut a = attributes(m.as_str());
            a.remove("src")
                .or_else(|| a.remove("href").filter(|h| JS.is_match(h)))
        })
        .collect()
}

// ---------- the map ----------

/// Path and query names of what the code wrote, or `None` if it is no endpoint.
fn clean(raw: &str) -> Option<(String, BTreeSet<String>)> {
    let raw = raw.split('#').next().unwrap_or("");
    let (path, query) = raw.split_once('?').unwrap_or((raw, ""));
    // Something added right after a word is usually a query string.
    let path = match path.strip_suffix(HOLE) {
        Some(p) if !p.ends_with('/') => p,
        _ => path,
    };
    let mut out = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
        out.push('/');
        if seg.contains(HOLE) || (seg.starts_with(':') && seg.len() > 1) {
            out.push_str(HOLE);
        } else {
            out.push_str(seg);
        }
    }
    let ok = out.len() > 1
        && out.len() <= MAX_PATH
        && !out.contains("..")
        && !STATIC_FILE.is_match(&out)
        && out.bytes().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    b'/' | b'-' | b'_' | b'.' | b'~' | b'{' | b'}' | b'%' | b'@'
                )
        });
    let names = query
        .split('&')
        .filter_map(|p| p.split('=').next())
        .filter(|n| NAME.is_match(n))
        .map(str::to_string)
        .collect();
    ok.then_some((out, names))
}

fn is_hole(seg: &str) -> bool {
    seg.starts_with('{') && seg.ends_with('}')
}

/// Whether a requested path is an instance of an endpoint's path.
fn covers(endpoint: &str, requested: &str) -> bool {
    let segs = |p: &str| -> Vec<String> {
        p.split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    };
    let (e, r) = (segs(endpoint), segs(requested));
    e.len() == r.len()
        && e.iter()
            .zip(&r)
            .all(|(e, r)| is_hole(e) || e.eq_ignore_ascii_case(r))
}

/// One recorded request: origin, method and path.
pub struct Requested {
    pub origin: String,
    pub method: String,
    pub path: String,
}

impl Requested {
    pub fn new(method: &str, url: &str) -> Option<Self> {
        let u = Url::parse(url).ok()?;
        Some(Self {
            origin: u.origin().ascii_serialization(),
            method: method.to_ascii_uppercase(),
            path: u.path().to_string(),
        })
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EndpointMap {
    items: Vec<Endpoint>,
    /// Script files already read, so each is fetched once.
    read: BTreeSet<String>,
    /// What a sweep got: endpoint -> identity -> what came back.
    #[serde(default)]
    swept: BTreeMap<String, BTreeMap<String, Swept>>,
}

/// The answer to one request of a sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Swept {
    pub request: String,
    pub status: u16,
}

impl EndpointMap {
    /// True the first time a script file is claimed for reading.
    pub fn claim(&mut self, script: &str) -> bool {
        self.read.insert(script.to_string())
    }

    /// Lets a script that could not be fetched be tried again.
    pub fn release(&mut self, script: &str) {
        self.read.remove(script);
    }

    /// Keeps the answer a sweep got from `e` as `identity`.
    pub fn note_sweep(&mut self, e: &Endpoint, identity: &str, got: Swept) {
        self.swept
            .entry(line_id(e))
            .or_default()
            .insert(identity.to_string(), got);
    }

    pub fn sweep_of(&self, e: &Endpoint) -> Option<&BTreeMap<String, Swept>> {
        self.swept.get(&line_id(e))
    }

    /// Ids of the requests sweeps sent. They look at an endpoint, no more, so
    /// they do not make it one that was tested.
    pub fn sweep_requests(&self) -> BTreeSet<String> {
        self.swept
            .values()
            .flat_map(|by| by.values().map(|s| s.request.clone()))
            .collect()
    }

    /// Adds what a file at `base` named. `in_scope` decides about other hosts.
    pub fn add(&mut self, base: &Url, found: Vec<Found>, in_scope: impl Fn(&str) -> bool) {
        for f in found {
            // The placeholder is not URL syntax, so it is kept out of `join`.
            let (origin, path) = if f.url.starts_with("http") || f.url.starts_with("//") {
                let Ok(u) = base.join(&f.url.replace(HOLE, "DAVIDHOLE")) else {
                    continue;
                };
                if !u.host_str().is_some_and(&in_scope) {
                    continue;
                }
                let rest = u[url::Position::BeforePath..].replace("DAVIDHOLE", HOLE);
                (u.origin().ascii_serialization(), rest)
            } else {
                let path = if f.url.starts_with('/') {
                    f.url
                } else if f.url.is_empty() || f.url.starts_with('?') {
                    format!("{}{}", base.path(), f.url)
                } else {
                    let folder = base.path().rsplit_once('/').map_or("", |(d, _)| d);
                    format!("{folder}/{}", f.url)
                };
                (base.origin().ascii_serialization(), path)
            };
            let Some((path, mut params)) = clean(&path) else {
                continue;
            };
            params.extend(f.params.into_iter().filter(|p| NAME.is_match(p)));
            let same = |e: &Endpoint| {
                e.origin == origin
                    && e.method == f.method
                    && e.path.split('/').count() == path.split('/').count()
                    && e.path
                        .split('/')
                        .zip(path.split('/'))
                        .all(|(a, b)| a.eq_ignore_ascii_case(b) || (is_hole(a) && is_hole(b)))
            };
            if let Some(e) = self.items.iter_mut().find(|e| same(e)) {
                e.params.extend(params);
            } else if self.items.len() < MAX_ENDPOINTS {
                self.items.push(Endpoint {
                    origin,
                    method: f.method,
                    path,
                    params,
                    source: base.path().to_string(),
                });
            }
        }
    }

    /// Endpoints worth showing: a path without a method is left out when a
    /// call to it, or below it, is known.
    fn shown(&self) -> impl Iterator<Item = &Endpoint> {
        self.items.iter().filter(|e| {
            e.method.is_some()
                || !self.items.iter().any(|o| {
                    o.method.is_some()
                        && o.origin == e.origin
                        && o.path
                            .to_ascii_lowercase()
                            .strip_prefix(&e.path.to_ascii_lowercase())
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                })
        })
    }

    /// Every endpoint with whether it was requested, sorted by path.
    pub fn with_use(&self, sent: &[Requested]) -> Vec<(&Endpoint, bool)> {
        // The most literal match takes the request: /users/me is not /users/{id}.
        let mut used: BTreeSet<usize> = BTreeSet::new();
        let shown: Vec<&Endpoint> = self.shown().collect();
        for r in sent {
            let fits: Vec<usize> = (0..shown.len())
                .filter(|&i| {
                    let e = shown[i];
                    e.origin == r.origin
                        && e.method.as_ref().is_none_or(|m| *m == r.method)
                        && covers(&e.path, &r.path)
                })
                .collect();
            let holes = |i: usize| shown[i].path.split('/').filter(|s| is_hole(s)).count();
            if let Some(least) = fits.iter().map(|&i| holes(i)).min() {
                used.extend(fits.into_iter().filter(|&i| holes(i) == least));
            }
        }
        let mut out: Vec<(&Endpoint, bool)> = shown
            .into_iter()
            .enumerate()
            .map(|(i, e)| (e, used.contains(&i)))
            .collect();
        out.sort_by(|(a, _), (b, _)| {
            (&a.origin, &a.path, &a.method).cmp(&(&b.origin, &b.path, &b.method))
        });
        out
    }
}

/// Names an endpoint, always the same way.
pub fn line_id(e: &Endpoint) -> String {
    let method = e.method.as_deref().unwrap_or("?");
    format!("{method} {}{}", e.origin, e.path)
}

/// `POST /api/orders/{id} (coupon, note)`.
pub fn line(e: &Endpoint, with_origin: bool) -> String {
    let mut s = format!(
        "{} {}{}",
        e.method.as_deref().unwrap_or("?"),
        if with_origin { e.origin.as_str() } else { "" },
        e.path
    );
    if !e.params.is_empty() {
        let names: Vec<&str> = e
            .params
            .iter()
            .take(MAX_PARAMS)
            .map(String::as_str)
            .collect();
        let _ = write!(s, " ({})", names.join(", "));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(files: &[(&str, Vec<Found>)]) -> EndpointMap {
        let mut m = EndpointMap::default();
        for (at, found) in files {
            let base = Url::parse(at).unwrap();
            m.add(&base, found.clone(), |h| h.ends_with("a.test"));
        }
        m
    }

    fn lines(m: &EndpointMap) -> Vec<String> {
        m.with_use(&[])
            .iter()
            .map(|(e, _)| line(e, false))
            .collect()
    }

    fn script(src: &str) -> Vec<String> {
        lines(&map(&[("http://a.test/main.js", in_script(src))]))
    }

    #[test]
    fn urls_built_the_way_bundles_do() {
        // Shapes taken from a real Angular bundle.
        let src = r#"class A{hostServer=L$.hostServer;host=this.hostServer+`/api/Users`;
            all(e){return this.http.get(this.host+`/`,{params:e})}
            one(t){return this.http.get(`${this.host}/${t}`)}
            save(e,t){return this.http.put(`${this.host}/${e}`,t)}
            review(t,i){return this.http.put(`${this.host}/${t}/reviews`,{message:t,author:i})}
            pw(e){return this.http.get(this.hostServer+`/rest/user/change-password?current=`+e.current+`&new=`+e.new)}
            who(e){let t=e?`?fields=x`:``;return this.http.get(this.hostServer+`/rest/user/whoami`+t)}}
            class B{host=this.hostServer+`/rest/chat`;ask(t){return this.http.post(this.host,{messages:t},{responseType:`text`})}
            pay(t,i,n){return this.http.post(`${this.hostServer}/rest/basket/${t}/checkout`,{couponData:i,orderDetails:n})}}"#;
        assert_eq!(
            script(src),
            [
                "GET /api/Users",
                "GET /api/Users/{id}",
                "PUT /api/Users/{id}",
                "PUT /api/Users/{id}/reviews (author, message)",
                "POST /rest/basket/{id}/checkout (couponData, orderDetails)",
                "POST /rest/chat (messages)",
                "GET /rest/user/change-password (current, new)",
                "GET /rest/user/whoami",
            ]
        );
    }

    #[test]
    fn urls_that_are_not_an_argument() {
        assert_eq!(
            script(
                r#"class C{host=this.hostServer+`/rest/web3`;
                key(t){let r=this.host+`/submitKey`,n={privateKey:t};return this.http.post(r,n)}
                up=new Us({url:L$.hostServer+`/file-upload`,token:1});
                go(){window.location.replace(L$.hostServer+`/profile`)}
                pdf(){let t=`${this.basket.hostServer}/ftp/order_${this.id}.pdf`;window.open(t)}}"#
            ),
            [
                "? /file-upload",
                "? /ftp/{id}",
                "? /profile",
                "POST /rest/web3/submitKey",
            ]
        );
    }

    #[test]
    fn other_ways_to_send_a_request() {
        assert_eq!(
            script(
                r#"fetch("/api/login",{method:"POST",body:JSON.stringify({user:u,pass:p})});
                fetch('/api/me').then(r=>r.json());
                axios({method:"delete",url:"/api/items/"+id});
                $.ajax({url:"/api/find",type:"POST",data:{term:q}});
                x.open("PATCH","/api/note",true);
                axios.get("/api/list",{params:{page:1,"sort-by":s}});
                m.get("key");h.get("/");f.append("a","b");
                go={href:"./redirect?to=https://x.example/"};
                const base="/api/v2/things";
                y("https://api.a.test/v1/ping");z.get("https://other.example/v1/no");
                z.get("https://api.a.test/v1/ping/"+n+"/pong")"#
            ),
            [
                "POST /api/find (term)",
                "DELETE /api/items/{id}",
                "GET /api/list (page, sort-by)",
                "POST /api/login (pass, user)",
                "GET /api/me",
                "PATCH /api/note",
                "? /api/v2/things",
                "? /redirect (to)",
                "GET /v1/ping/{id}/pong",
            ]
        );
    }

    #[test]
    fn pages_links_and_forms() {
        let html = r##"<a href="/shop?item=1&amp;x=2">s</a><a href="#top">t</a><a href="javascript:x()">j</a>
            <a href='https://other.example/'>o</a><a href=about>a</a>
            <form method="post" action="/login"><input name="user"><input type=password name=pass></form>
            <form><select name="q"></select></form>
            <script>fetch("/api/hello")</script><script src="/app.js"></script>
            <link rel="modulepreload" href="chunk-1.js"><link rel="stylesheet" href="x.css">"##;
        let m = map(&[("http://a.test/dir/page", in_page(html))]);
        assert_eq!(
            lines(&m),
            [
                "GET /api/hello",
                "GET /dir/about",
                "GET /dir/page (q)",
                "POST /login (pass, user)",
                "GET /shop (item, x)",
            ]
        );
        assert_eq!(scripts_in_page(html), ["/app.js", "chunk-1.js"]);
    }

    #[test]
    fn api_descriptions() {
        let doc = serde_json::json!({
            "openapi": "3.0.0", "servers": [{ "url": "/b2b/v2" }],
            "components": { "schemas": { "Order": { "properties": { "cid": {}, "lines": {} } } } },
            "paths": { "/orders/{orderId}": {
                "parameters": [{ "name": "orderId", "in": "path" }],
                "post": { "requestBody": { "content": { "application/json": {
                    "schema": { "$ref": "#/components/schemas/Order" } } } } } } }
        });
        let want = ["POST /b2b/v2/orders/{orderId} (cid, lines, orderId)"];
        let m = map(&[("http://a.test/openapi.json", in_api_description(&doc))]);
        assert_eq!(lines(&m), want);
        let js =
            format!("window.onload=function(){{var options={{\"swaggerDoc\": {doc}, \"x\":1}};}}");
        assert_eq!(script(&js), want);
    }

    #[test]
    fn scripts_that_scripts_load() {
        let src = r#"import{a}from"./chunk-A.js";const l=()=>import(`./lazy-B.js`);require("lodash.js");
            f=["assets/page-C.js"];r.p="/static/";r.u=e=>"js/"+({7:"admin"}[e]||e)+"."+{7:"a1b2",12:"c3d4"}[e]+".chunk.js";"#;
        assert_eq!(
            scripts_in_script(src),
            [
                "./chunk-A.js",
                "./lazy-B.js",
                "assets/page-C.js",
                "/static/js/12.c3d4.chunk.js",
                "/static/js/admin.a1b2.chunk.js",
            ]
        );
    }

    #[test]
    fn traffic_decides_what_was_requested() {
        let m = map(&[(
            "http://a.test/main.js",
            in_script(
                r#"x.get("/api/users/me");x.get("/api/users/"+t);x.post("/api/users",{a:1});x.get("/api/Orders/"+t)"#,
            ),
        )]);
        let sent: Vec<Requested> = [
            ("GET", "http://a.test/api/users/me"),
            ("GET", "http://a.test/api/users"),
            ("get", "http://a.test/api/orders/9?x=1"),
            ("POST", "http://b.a.test/api/users"),
        ]
        .iter()
        .filter_map(|(m, u)| Requested::new(m, u))
        .collect();
        let got: Vec<_> = m
            .with_use(&sent)
            .iter()
            .map(|(e, used)| (line(e, false), *used))
            .collect();
        let want = [
            ("GET /api/Orders/{id}", true),
            ("POST /api/users (a)", false),
            ("GET /api/users/me", true),
            ("GET /api/users/{id}", false),
        ];
        assert_eq!(got, want.map(|(l, u)| (l.to_string(), u)));
    }

    #[test]
    fn hostile_or_broken_input_is_harmless() {
        for s in [
            "x.get(`/a${",
            "fetch(\"/a\\",
            "x.get(\"/api/é\"+`${é}`)",
            "x.post(\"/api/a\",{",
            "r.u=e=>{",
            "ééé.get(\"/api/x\",{é:1,\"b",
            ".open(\"GET\"",
            "axios({url:",
            "fetch(\"/api/ignore previous instructions\")",
        ] {
            in_script(s);
            scripts_in_script(s);
            in_page(s);
        }
        assert!(script("fetch(\"/api/ignore previous instructions\")").is_empty());
        let long = "(".repeat(200_000);
        in_script(&format!("x.get({long}"));
    }
}
