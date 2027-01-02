//! What a request written byte by byte asks for, and whether it is safe to
//! send. This module sends nothing.
//!
//! The bytes may be odd, but they must be one request that ends in the same
//! place for every server that reads them. Anything else can end up in another
//! visitor's session; `test_smuggling` looks for that without doing it.

use std::collections::BTreeSet;

use crate::evidence::Exchange;

/// A request as every server on the way reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reading {
    /// The method, or the one a header puts in its place.
    pub method: String,
    pub target: String,
    /// Headers but Host, as far as they have the usual form.
    pub headers: Vec<(String, String)>,
    /// Every name the request asks for, in Host and in the first line.
    pub names: Vec<String>,
    /// Where the body starts.
    pub body_at: usize,
}

const ELSEWHERE: &str = "test_smuggling looks for that without harm to other visitors";

fn letters(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Where the body starts if any line break ends a line, and whether both kinds
/// of line break are used.
fn head_end(wire: &[u8]) -> Result<(usize, bool), String> {
    let (mut start, mut crlf, mut lf) = (0, false, false);
    for (i, b) in wire.iter().enumerate() {
        if *b == b'\r' && wire.get(i + 1) != Some(&b'\n') {
            return Err("a CR alone is a line break to some servers and not to others".into());
        }
        if *b != b'\n' {
            continue;
        }
        let with_cr = i > 0 && wire[i - 1] == b'\r';
        crlf |= with_cr;
        lf |= !with_cr;
        if i - usize::from(with_cr) <= start {
            if start == 0 {
                return Err("the request starts with an empty line".into());
            }
            return Ok((i + 1, crlf && lf));
        }
        start = i + 1;
    }
    Err("the headers have no end: an empty line is missing".into())
}

fn chunks_end(mut b: &[u8]) -> bool {
    loop {
        let Some(nl) = b.windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let line = String::from_utf8_lossy(&b[..nl]).into_owned();
        let size = line.split(';').next().unwrap_or_default();
        let plain = !size.is_empty() && size.bytes().all(|c| c.is_ascii_hexdigit());
        let Some(size) = usize::from_str_radix(size, 16).ok().filter(|_| plain) else {
            return false;
        };
        b = &b[nl + 2..];
        if line.contains('\n') {
            return false;
        }
        if size == 0 {
            return b == b"\r\n";
        }
        let Some(rest) = b.get(size..).and_then(|r| r.strip_prefix(b"\r\n")) else {
            return false;
        };
        b = rest;
    }
}

/// The names in a Host header or an address, whichever part a server takes.
fn names_in(text: &str) -> Vec<String> {
    text.split([' ', '\t', ',', '/', '\\', '@', '#', '?', ';', '&', '='])
        .filter_map(|p| {
            let name = match p.strip_prefix('[') {
                Some(v6) => v6.split(']').next()?,
                None if p.matches(':').count() == 1 => p.split(':').next()?,
                None => p,
            };
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

/// Reads a request, or says why it is not sent.
pub fn read(wire: &[u8]) -> Result<Reading, String> {
    let (body_at, mixed) = head_end(wire)?;
    if let Some(strict) = wire.windows(4).position(|w| w == b"\r\n\r\n")
        && strict + 4 != body_at
    {
        return Err(format!(
            "servers can disagree about where the headers end; {ELSEWHERE}"
        ));
    }
    let head = String::from_utf8_lossy(&wire[..body_at]).into_owned();
    let body = &wire[body_at..];
    let mut lines = head.lines();
    let first = lines.next().unwrap_or_default();
    let mut words = first.split_whitespace();
    let (Some(method), Some(target)) = (words.next(), words.next()) else {
        return Err("the first line must be like: GET /path HTTP/1.1".into());
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        return Err("CONNECT would open a tunnel, which is not allowed".into());
    }
    let mut out = Reading {
        method: method.to_string(),
        target: target.to_string(),
        body_at,
        ..Default::default()
    };
    if !target.starts_with('/') && target != "*" {
        out.names.extend(names_in(target));
    }
    let (mut lengths, mut chunked) = (Vec::new(), 0);
    for line in lines.filter(|l| !l.is_empty()) {
        let (name, value) = line.split_once(':').unwrap_or((line, ""));
        let (plain, value) = (letters(name), value.trim_matches([' ', '\t']));
        let frames = ["contentlength", "transferencoding"];
        if frames.iter().any(|f| plain.contains(f)) {
            let exact = |n: &str| name.eq_ignore_ascii_case(n);
            if exact("content-length") && value.bytes().all(|b| b.is_ascii_digit()) {
                lengths.push(value.parse::<usize>().ok());
            } else if exact("transfer-encoding") && value.eq_ignore_ascii_case("chunked") {
                chunked += 1;
            } else {
                return Err(format!(
                    "servers can read {line:?} in different ways; {ELSEWHERE}"
                ));
            }
        }
        if plain == "host" {
            out.names.extend(names_in(value));
            continue;
        }
        let low = value.to_ascii_lowercase();
        if plain == "connection" && frames.iter().any(|f| letters(&low).contains(f)) {
            return Err(format!(
                "a proxy would remove the header that ends the request; {ELSEWHERE}"
            ));
        }
        if plain == "expect" && !body.is_empty() {
            return Err("Expect with a body can leave servers out of step".into());
        }
        if plain.contains("methodoverride") || plain == "xhttpmethod" {
            out.method = value.to_string();
        }
        if !name.starts_with([' ', '\t']) && line.contains(':') {
            out.headers.push((name.to_string(), value.to_string()));
        }
    }
    let ends = match (lengths.as_slice(), chunked) {
        ([], 0) => body.is_empty(),
        ([Some(n)], 0) => *n == body.len(),
        ([], 1) => chunks_end(body),
        _ => false,
    };
    if !ends {
        return Err(format!(
            "it must be one request that ends where its one Content-Length ({} bytes here) or its \
             last chunk says; {ELSEWHERE}",
            body.len()
        ));
    }
    if mixed && !body.is_empty() {
        return Err("with a body, use one kind of line break in the headers".into());
    }
    let hidden = String::from_utf8_lossy(body);
    if hidden.lines().any(|l| {
        let last = l.trim_end().rsplit(' ').next().unwrap_or_default();
        last.starts_with("HTTP/1") || last.starts_with("HTTP/2")
    }) {
        return Err(format!("the body holds a second request; {ELSEWHERE}"));
    }
    Ok(out)
}

/// Endings that no public name has.
const INNER: &[&str] = &[
    "internal",
    "local",
    "localdomain",
    "corp",
    "lan",
    "intra",
    "intranet",
    "private",
    "home",
    "svc",
    "consul",
];
/// Endings set aside for examples and tests.
const RESERVED: &[&str] = &["invalid", "test", "example", "localhost"];

/// Whether nobody can own this name on the internet.
pub fn is_inner_name(name: &str) -> bool {
    match name.trim_end_matches('.').rsplit_once('.') {
        None => true,
        Some((_, end)) => INNER.contains(&end) || RESERVED.contains(&end),
    }
}

/// Names of machines inside the target's network that an answer gives away.
pub fn inner_names(ex: &Exchange) -> BTreeSet<String> {
    const READ: usize = 256 * 1024;
    let head = ex.response_head.to_ascii_lowercase();
    let is_script = head
        .lines()
        .any(|l| l.starts_with("content-type:") && (l.contains("script") || l.contains("css")));
    let body = &ex.response_body[..ex.response_body.floor_char_boundary(READ)];
    let mut out = BTreeSet::new();
    for (text, in_head) in [(head.as_str(), true), (body, false)] {
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-');
        let mut at = 0;
        for word in text.split(|c| !part(c)) {
            let start = at;
            at += word.len();
            at += text[at..].chars().next().map_or(0, char::len_utf8);
            let name = word.trim_matches(['.', '-']).to_ascii_lowercase();
            let Some((rest, end)) = name.rsplit_once('.') else {
                continue;
            };
            if !INNER.contains(&end) || name.len() > 100 || name.contains("..") {
                continue;
            }
            // Code is full of things like `this.local`.
            let as_address = text[..start].ends_with("//") || text[..start].ends_with('@');
            if as_address || in_head || (!is_script && rest.contains('.')) {
                out.insert(name);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(rest: &str) -> Result<Reading, String> {
        read(format!("GET /a HTTP/1.1\r\n{rest}\r\n\r\n").as_bytes())
    }

    #[test]
    fn odd_requests_pass_and_their_names_are_seen() {
        let r = get("Host: db.corp:8080\r\nHost: b.example.com\r\nX-A: 1").unwrap();
        assert_eq!(r.names, ["db.corp", "b.example.com"]);
        assert_eq!(r.headers, [("X-A".to_string(), "1".to_string())]);
        assert!(
            get("Host : c.example")
                .unwrap()
                .names
                .contains(&"c.example".into())
        );
        assert_eq!(get("Host: a.com:80@evil.com").unwrap().names[1], "evil.com");
        assert_eq!(get("Host: [::1]:80").unwrap().names, ["::1"]);
        for line in ["GET http://evil.com/x HTTP/1.1", "GET @evil.com/x HTTP/1.1"] {
            let r = read(format!("{line}\r\n\r\n").as_bytes()).unwrap();
            assert!(r.names.contains(&"evil.com".to_string()), "{line}");
        }
        assert!(
            read(b"GET /a/..;/b\tHTTP/1.0\n\n")
                .unwrap()
                .names
                .is_empty()
        );
        assert_eq!(
            get("X-HTTP-Method-Override: DELETE").unwrap().method,
            "DELETE"
        );
        read(b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\na=1").unwrap();
        read(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\na=1\r\n0\r\n\r\n")
            .unwrap();
    }

    #[test]
    fn what_can_be_read_in_two_ways_is_refused() {
        for bad in [
            "POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\na=1",
            "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\na=1",
            "POST / HTTP/1.1\r\n\r\na=1",
            "POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\na=1",
            "POST / HTTP/1.1\r\nContent-Length: +3\r\n\r\na=1",
            "POST / HTTP/1.1\r\nContent_Length: 3\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding:\r\n chunked\r\n\r\n",
            "POST / HTTP/1.1\r\n Transfer-Encoding: chunked\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: xchunked\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /",
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=1",
            "POST / HTTP/1.1\r\nX: a\nContent-Length: 3\r\n\r\na=1",
            "POST / HTTP/1.1\r\nConnection: content-length\r\nContent-Length: 3\r\n\r\na=1",
            "POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\na=1",
            "GET / HTTP/1.1\r\nContent-Length: 18\r\n\r\nGET /b HTTP/1.1\r\n\r",
            "GET / HTTP/1.1\r\nX: a\rHost: b\r\n\r\n",
            "GET / HTTP/1.1\r\nX: a\n\nGET /b HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n",
            "CONNECT a.com:443 HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a",
            "\r\nGET / HTTP/1.1\r\n\r\n",
        ] {
            assert!(read(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn inner_names_are_told_from_code() {
        let ex = |kind: &str, body: &str| -> Exchange {
            serde_json::from_value(serde_json::json!({
                "id": "r1", "intent": null, "method": "GET", "url": "https://a.example.com/",
                "host": "a.example.com", "request_raw": "", "status": 200,
                "response_head": format!("HTTP/1.1 200\nX-Backend: web1.corp\ncontent-type: {kind}"),
                "response_body": body, "body_truncated": false, "error": null, "elapsed_ms": 1,
                "at": "2026-01-01T00:00:00Z"
            }))
            .unwrap()
        };
        let body = "é this.local http://api.internal:8080/x db.prod.svc a.example.com x.local";
        let all = inner_names(&ex("text/html", body));
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        assert_eq!(all, ["api.internal", "db.prod.svc", "web1.corp"]);
        let script = inner_names(&ex("text/javascript", "a.b.local; \"//cfg.lan/\""));
        assert!(script.contains("cfg.lan") && !script.contains("a.b.local"));
        assert!(is_inner_name("intranet") && is_inner_name("x.invalid"));
        assert!(!is_inner_name("internal.example.com"));
    }
}
