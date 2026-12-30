//! Other ways to write the same request. A filter in front of an application
//! that reads fewer of them than the application lets values through that it
//! would refuse. Whether the application does read one is tested, not assumed:
//! each must give the known answers to two harmless values. This module sends
//! nothing.

use serde_json::Value;
use url::form_urlencoded;

use crate::probe::{Bytes, Template, VALUE, has, percent, put};

pub const INSIDE: &str = "sent as if from inside";
const EVERY: &str = "every byte percent-encoded";
const TWICE: &str = "percent-encoded twice";
const PERCENT_U: &str = "%u escapes";
const LAST: &str = "given twice, the last one counts";
const FIRST: &str = "given twice, the first one counts";
const PADDED: &str = "behind padding";
const MULTIPART: &str = "form as multipart";
const AS_JSON: &str = "form as JSON";
const AS_FORM: &str = "JSON as a form";
const AS_TEXT: &str = "JSON called text/plain";
const EBCDIC: &str = "charset ibm037";
const UTF16: &str = "charset utf-16";
const JSON_U: &str = "\\u escapes";
const ENTITIES: &str = "numeric entities";
const CHUNKS: &str = "body in small chunks";

/// What filters commonly read at most of a body, and a bit more.
const BODY_PAD: usize = 130 * 1024;
const QUERY_PAD: usize = 6 * 1024;
const BOUNDARY: &str = "----david7c1f04be92";

/// Printable ASCII from the space on, in code page 037.
const CP037: [u8; 95] = [
    0x40, 0x5a, 0x7f, 0x7b, 0x5b, 0x6c, 0x50, 0x7d, 0x4d, 0x5d, 0x5c, 0x4e, 0x6b, 0x60, 0x4b, 0x61,
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0x7a, 0x5e, 0x4c, 0x7e, 0x6e, 0x6f,
    0x7c, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6,
    0xd7, 0xd8, 0xd9, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xba, 0xe0, 0xbb, 0xb0, 0x6d,
    0x79, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96,
    0x97, 0x98, 0x99, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xc0, 0x4f, 0xd0, 0xa1,
];

#[derive(Clone, Copy, PartialEq)]
enum Place {
    Path,
    Query,
    Header,
    Cookie,
    Form,
    Json,
    Xml,
    Body,
}

fn place(t: &Template) -> Place {
    if let Some(b) = t.body.as_deref().filter(|b| has(b)) {
        let kind = t.header("content-type").to_ascii_lowercase();
        let first = b.trim_start().chars().next();
        return match kind.as_str() {
            k if k.contains("json") => Place::Json,
            k if k.contains("form-urlencoded") => Place::Form,
            k if k.contains("xml") => Place::Xml,
            "" => match first {
                Some('{' | '[') => Place::Json,
                Some('<') => Place::Xml,
                _ => Place::Form,
            },
            _ => Place::Body,
        };
    }
    if has(&t.url) {
        return match t.url.split_once('?') {
            Some((path, _)) if !has(path) => Place::Query,
            _ => Place::Path,
        };
    }
    let cookie = |(k, v): &(String, String)| k.eq_ignore_ascii_case("cookie") && has(v);
    match t.headers.iter().any(cookie) {
        true => Place::Cookie,
        false => Place::Header,
    }
}

/// The ways that fit the place of the tested value.
pub fn names(t: &Template) -> Vec<&'static str> {
    let place = place(t);
    let mut out: Vec<&'static str> = match place {
        Place::Path => vec![EVERY, TWICE],
        Place::Cookie => vec![EVERY],
        Place::Query => vec![EVERY, TWICE, PERCENT_U, LAST, FIRST, PADDED],
        Place::Form => vec![
            EVERY, TWICE, PERCENT_U, LAST, FIRST, PADDED, MULTIPART, AS_JSON, EBCDIC, UTF16,
        ],
        Place::Json => vec![JSON_U, LAST, FIRST, PADDED, AS_FORM, AS_TEXT, UTF16],
        Place::Xml => vec![ENTITIES],
        Place::Header | Place::Body => vec![],
    };
    if matches!(place, Place::Form | Place::Json | Place::Xml | Place::Body) {
        out.push(CHUNKS);
    }
    out.push(INSIDE);
    out
}

fn every_byte(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("%{b:02X}")).collect()
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn cp037(text: &str) -> Result<Vec<u8>, String> {
    let one = |c: char| match c {
        ' '..='~' => Ok(CP037[c as usize - 32]),
        '\t' => Ok(0x05),
        '\n' => Ok(0x25),
        '\r' => Ok(0x0d),
        _ => Err(format!("{c:?} is not written in this charset here")),
    };
    text.chars().map(one).collect()
}

/// `a=1&b=2`, with the pair that holds the marker given twice.
fn doubled(pairs: &str, value: &str, last: bool) -> String {
    let pair = |p: &str| {
        if !has(p) {
            return p.to_string();
        }
        let name = p.split('=').next().unwrap_or_default();
        let (real, other) = (put(p, &percent(value)), format!("{name}=1"));
        match last {
            true => format!("{other}&{real}"),
            false => format!("{real}&{other}"),
        }
    };
    pairs.split('&').map(pair).collect::<Vec<_>>().join("&")
}

fn padded(pairs: &str, value: &str, size: usize) -> String {
    format!("zz={}&{}", "a".repeat(size), put(pairs, &percent(value)))
}

/// Pairs that hold the value, written by `how`.
fn in_pairs(pairs: &str, value: &str, how: &str, pad: usize) -> Option<String> {
    Some(match how {
        EVERY => put(pairs, &every_byte(value.as_bytes())),
        TWICE => put(pairs, &percent(&percent(value))),
        PERCENT_U => {
            let one = |u: u16| match u8::try_from(u) {
                Ok(b) if b.is_ascii_alphanumeric() => (b as char).to_string(),
                _ => format!("%u{u:04X}"),
            };
            put(pairs, &value.encode_utf16().map(one).collect::<String>())
        }
        LAST => doubled(pairs, value, true),
        FIRST => doubled(pairs, value, false),
        PADDED => padded(pairs, value, pad),
        _ => return None,
    })
}

fn decoded(pairs: &str) -> Vec<(String, String)> {
    form_urlencoded::parse(pairs.as_bytes())
        .into_owned()
        .collect()
}

fn in_json(body: &str, value: &str, how: &str) -> Result<Vec<u8>, String> {
    // The marker stands in quotes, or takes the place of a whole value.
    let quoted = serde_json::from_str::<Value>(body).is_ok();
    let as_text = match quoted {
        true => body.to_string(),
        false => put(body, &format!("\"{VALUE}\"")),
    };
    let fill = |s: &str| {
        let text = Value::from(s).to_string();
        put(&as_text, &text[1..text.len() - 1])
    };
    if how == JSON_U {
        let text: String = value
            .encode_utf16()
            .map(|u| format!("\\u{u:04x}"))
            .collect();
        return Ok(put(&as_text, &text).into_bytes());
    }
    let no = || "the value is not in a field of its own at the top".to_string();
    let Ok(Value::Object(mut all)) = serde_json::from_str(&as_text) else {
        return Err(no());
    };
    let key = all
        .iter()
        .find(|(_, v)| v.as_str().is_some_and(has))
        .map(|(k, _)| k.clone())
        .ok_or_else(no)?;
    if how == AS_FORM {
        let Ok(Value::Object(all)) = serde_json::from_str(&fill(value)) else {
            return Err(no());
        };
        let mut form = form_urlencoded::Serializer::new(String::new());
        for (k, v) in &all {
            match v {
                Value::String(s) => form.append_pair(k, s),
                Value::Object(_) | Value::Array(_) => return Err("the body is nested".into()),
                v => form.append_pair(k, &v.to_string()),
            };
        }
        return Ok(form.finish().into_bytes());
    }
    let text = all.remove(&key).unwrap_or_default();
    let real = put(text.as_str().unwrap_or_default(), value);
    let pair = |v: &str| format!("{}:{}", Value::from(key.as_str()), Value::from(v));
    let rest: Vec<String> = all
        .iter()
        .map(|(k, v)| format!("{}:{v}", Value::from(k.as_str())))
        .collect();
    let (a, b) = match how == LAST {
        true => (pair("1"), pair(&real)),
        false => (pair(&real), pair("1")),
    };
    let parts: Vec<String> = [a].into_iter().chain(rest).chain([b]).collect();
    Ok(format!("{{{}}}", parts.join(",")).into_bytes())
}

/// The request with `value` in it, written in the way called `how`.
pub fn fill(t: &Template, how: &str, value: &str) -> Result<Bytes, String> {
    if !names(t).contains(&how) {
        return Err(format!("{how:?} is no way to write this request"));
    }
    let (mut url, mut headers, body) = t.fill_plain(value)?;
    let mut set = |name: &str, value: &str| {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        headers.push((name.to_string(), value.to_string()));
    };
    let mut body = body.map(String::into_bytes);
    if how == INSIDE {
        for name in [
            "X-Forwarded-For",
            "X-Real-IP",
            "X-Client-IP",
            "X-Originating-IP",
            "True-Client-IP",
        ] {
            set(name, "127.0.0.1");
        }
        return Ok((url, headers, body));
    }
    if how == CHUNKS {
        set("Transfer-Encoding", "chunked");
        return Ok((url, headers, body));
    }
    let raw = t.body.as_deref().unwrap_or_default();
    match place(t) {
        Place::Path => {
            url = match how {
                EVERY => put(&t.url, &every_byte(value.as_bytes())),
                _ => put(&t.url, &percent(&percent(value))),
            };
        }
        Place::Cookie => {
            for (k, v) in t.headers.iter().filter(|(_, v)| has(v)) {
                set(k, &put(v, &every_byte(value.as_bytes())));
            }
        }
        Place::Query => {
            let (path, rest) = t.url.split_once('?').unwrap_or((&t.url, ""));
            let query = in_pairs(rest, value, how, QUERY_PAD).unwrap_or_default();
            url = format!("{path}?{query}");
        }
        Place::Form => {
            const FORM: &str = "application/x-www-form-urlencoded";
            let pairs = decoded(&put(raw, &percent(value)));
            let coded = |f: &dyn Fn(&str) -> Result<Vec<u8>, String>| -> Result<Vec<u8>, String> {
                let mut out = Vec::new();
                for (k, v) in &pairs {
                    out.push(format!("{}={}", every_byte(&f(k)?), every_byte(&f(v)?)));
                }
                Ok(out.join("&").into_bytes())
            };
            let (kind, new) = match how {
                MULTIPART => {
                    let mut out = String::new();
                    for (k, v) in &pairs {
                        let k = k.replace('"', "%22").replace(['\r', '\n'], " ");
                        out.push_str(&format!(
                            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n\
                             {v}\r\n"
                        ));
                    }
                    out.push_str(&format!("--{BOUNDARY}--\r\n"));
                    let kind = format!("multipart/form-data; boundary={BOUNDARY}");
                    (kind, out.into_bytes())
                }
                AS_JSON => {
                    let all: serde_json::Map<String, Value> = pairs
                        .iter()
                        .map(|(k, v)| (k.clone(), v.as_str().into()))
                        .collect();
                    (
                        "application/json".into(),
                        Value::Object(all).to_string().into_bytes(),
                    )
                }
                EBCDIC => (format!("{FORM}; charset=ibm037"), coded(&cp037)?),
                UTF16 => (
                    format!("{FORM}; charset=utf-16le"),
                    coded(&|s| Ok(utf16(s)))?,
                ),
                _ => {
                    let new = in_pairs(raw, value, how, BODY_PAD).unwrap_or_default();
                    (FORM.into(), new.into_bytes())
                }
            };
            set("Content-Type", &kind);
            body = Some(new);
        }
        Place::Json => {
            let plain = || body.clone().unwrap_or_default();
            let (kind, new) = match how {
                PADDED => {
                    let mut b = vec![b' '; BODY_PAD];
                    b.extend(plain());
                    ("application/json", b)
                }
                AS_TEXT => ("text/plain", plain()),
                UTF16 => {
                    let mut b = vec![0xff, 0xfe];
                    b.extend(utf16(&String::from_utf8_lossy(&plain())));
                    ("application/json; charset=utf-16", b)
                }
                AS_FORM => (
                    "application/x-www-form-urlencoded",
                    in_json(raw, value, how)?,
                ),
                _ => ("application/json", in_json(raw, value, how)?),
            };
            set("Content-Type", kind);
            body = Some(new);
        }
        Place::Xml => {
            let text: String = value
                .chars()
                .map(|c| format!("&#x{:x};", c as u32))
                .collect();
            body = Some(put(raw, &text).into_bytes());
        }
        Place::Header | Place::Body => {}
    }
    Ok((url, headers, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(url: &str, kind: &str, body: Option<&str>) -> Template {
        let headers = vec![("Content-Type".into(), kind.to_string())];
        Template {
            url: url.into(),
            headers: if kind.is_empty() { vec![] } else { headers },
            body: body.map(str::to_string),
            through: None,
        }
    }

    fn sent(t: &Template, how: &str, value: &str) -> (String, String, String) {
        let (url, headers, body) = fill(t, how, value).unwrap();
        let kind = headers.iter().find(|(k, _)| k == "Content-Type");
        (
            url,
            kind.map_or(String::new(), |(_, v)| v.clone()),
            String::from_utf8_lossy(&body.unwrap_or_default()).into_owned(),
        )
    }

    #[test]
    fn a_query_is_written_in_other_ways() {
        let q = t("https://a.example.com/x?a=b&id={{value}}", "", None);
        let url = |how: &str| sent(&q, how, "1'").0.split_once('?').unwrap().1.to_string();
        assert_eq!(url(EVERY), "a=b&id=%31%27");
        assert_eq!(url(TWICE), "a=b&id=1%2527");
        assert_eq!(url(PERCENT_U), "a=b&id=1%u0027");
        assert_eq!(url(LAST), "a=b&id=1&id=1%27");
        assert_eq!(url(FIRST), "a=b&id=1%27&id=1");
        assert!(url(PADDED).len() > QUERY_PAD && url(PADDED).ends_with("&a=b&id=1%27"));
        assert!(fill(&q, MULTIPART, "1").is_err());
    }

    #[test]
    fn every_way_of_a_body_says_the_same() {
        let form = t(
            "https://a.example.com/x",
            "application/x-www-form-urlencoded",
            Some("n=a+b&id={{value}}"),
        );
        let want = vec![
            ("n".to_string(), "a b".to_string()),
            ("id".into(), "1' é".into()),
        ];
        assert_eq!(decoded(&sent(&form, EVERY, "1' é").2), want);
        let (_, kind, body) = sent(&form, MULTIPART, "1'");
        assert!(kind.ends_with(BOUNDARY) && body.contains("name=\"id\"\r\n\r\n1'\r\n--"));
        // The order of JSON fields depends on how serde_json was built.
        let body: Value = serde_json::from_str(&sent(&form, AS_JSON, "1'").2).unwrap();
        assert_eq!(body, serde_json::json!({ "id": "1'", "n": "a b" }));
        let (_, kind, body) = sent(&form, EBCDIC, "1'");
        assert_eq!(kind, "application/x-www-form-urlencoded; charset=ibm037");
        assert_eq!(body, "%95=%81%40%82&%89%84=%F1%7D");
        assert!(fill(&form, EBCDIC, "é").is_err());
        assert!(
            sent(&form, UTF16, "1'")
                .2
                .ends_with("%69%00%64%00=%31%00%27%00")
        );
        assert!(sent(&form, PADDED, "1").2.len() > 128 * 1024);

        for (text, value) in [
            (r#"{"n":1,"id":"{{value}}"}"#, "x\"'"),
            (r#"{"n":1,"id":{{value}}}"#, "7'"),
        ] {
            let json = t("https://a.example.com/x", "application/json", Some(text));
            for how in [JSON_U, LAST, PADDED, AS_TEXT] {
                let body = sent(&json, how, value).2;
                let v: Value = serde_json::from_str(&body).unwrap();
                assert_eq!(
                    (&v["id"], &v["n"]),
                    (&Value::from(value), &Value::from(1)),
                    "{how}"
                );
            }
            assert!(!sent(&json, JSON_U, value).2.contains('\''));
            assert!(sent(&json, FIRST, "7").2.starts_with(r#"{"id":"7","#));
            let pair = ("id".to_string(), value.to_string());
            assert!(decoded(&sent(&json, AS_FORM, value).2).contains(&pair));
            let (_, _, body) = fill(&json, UTF16, value).unwrap();
            assert_eq!(body.unwrap()[..4], [0xff, 0xfe, b'{', 0]);
        }
        let xml = t(
            "https://a.example.com/x",
            "text/xml",
            Some("<a>{{value}}</a>"),
        );
        assert_eq!(sent(&xml, ENTITIES, "<").2, "<a>&#x3c;</a>");
        let (_, h, _) = fill(&xml, CHUNKS, "1").unwrap();
        assert!(h.contains(&("Transfer-Encoding".into(), "chunked".into())));
        for t in [&form, &xml] {
            for how in names(t) {
                assert!(fill(t, how, "1").is_ok(), "{how}");
            }
        }
    }
}
