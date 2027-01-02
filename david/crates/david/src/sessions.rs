//! Reads the session out of a recorded login response, so an account David
//! registered or logged into during a run can be used like a configured one.
//!
//! The value always comes from a response the target sent. A token the model
//! wrote or changed itself is not somebody's session, and must not count as a
//! second account when a finding is checked.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use david_core::Exchange;
use serde_json::Value;

/// JSON fields that hold a session token, most specific first. Compared in
/// lowercase without `_` and `-`.
const TOKEN_FIELDS: &[&str] = &[
    "accesstoken",
    "authtoken",
    "sessiontoken",
    "bearertoken",
    "authenticationtoken",
    "idtoken",
    "jwt",
    "token",
];
const MIN_TOKEN_LEN: usize = 12;
/// Claims that say who a JWT belongs to.
const SUBJECT_CLAIMS: &[&str] = &["sub", "user_id", "userid", "uid", "id", "email", "username"];

fn find_field<'a>(v: &'a Value, wanted: &str) -> Option<&'a str> {
    match v {
        Value::Object(m) => m
            .iter()
            .find_map(|(k, v)| {
                let k = k.to_ascii_lowercase().replace(['_', '-'], "");
                (k == wanted)
                    .then(|| v.as_str())
                    .flatten()
                    .filter(|t| t.len() >= MIN_TOKEN_LEN && !t.contains(char::is_whitespace))
            })
            .or_else(|| m.values().find_map(|v| find_field(v, wanted))),
        Value::Array(a) => a.iter().find_map(|v| find_field(v, wanted)),
        _ => None,
    }
}

/// The token in a JSON response body.
pub fn token_in(body: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    TOKEN_FIELDS
        .iter()
        .find_map(|f| find_field(&v, f))
        .map(str::to_string)
}

/// The token in a field that the caller names.
pub fn token_at(body: &str, field: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    let wanted = field.to_ascii_lowercase().replace(['_', '-'], "");
    find_field(&v, &wanted).map(str::to_string)
}

/// Whether the response set a cookie with a value.
pub fn sets_cookie(head: &str) -> bool {
    head.lines().any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("set-cookie")
                && v.split(';')
                    .next()
                    .and_then(|c| c.split_once('='))
                    .is_some_and(|(_, v)| !v.trim().is_empty())
        })
    })
}

/// Whether a response looks like it logged somebody in.
pub fn issues_session(ex: &Exchange) -> bool {
    matches!(ex.status, Some(200..=399))
        && (token_in(&ex.response_body).is_some() || sets_cookie(&ex.response_head))
}

fn claims(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let (_, payload, _) = (parts.next()?, parts.next()?, parts.next()?);
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Who a JWT says it belongs to: its identifying claims, at the top or one
/// object down. Empty when it is not a JWT or names nobody.
pub fn subject(token: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(Value::Object(top)) = claims(token) else {
        return out;
    };
    let nested = top.iter().filter_map(|(k, v)| Some((k, v.as_object()?)));
    let mut take = |prefix: &str, m: &serde_json::Map<String, Value>| {
        for (k, v) in m {
            let name = k.to_ascii_lowercase();
            if !SUBJECT_CLAIMS.contains(&name.as_str()) {
                continue;
            }
            match v {
                Value::String(s) if !s.is_empty() => {
                    out.insert(format!("{prefix}{name}"), s.to_ascii_lowercase());
                }
                Value::Number(n) => {
                    out.insert(format!("{prefix}{name}"), n.to_string());
                }
                _ => {}
            }
        }
    };
    take("", &top);
    for (k, m) in nested {
        take(&format!("{k}."), m);
    }
    out
}

fn percent_decoded(s: &str) -> String {
    let form: String = s
        .lines()
        .last()
        .unwrap_or_default()
        .chars()
        .map(|c| if c == '&' { '\n' } else { c })
        .collect();
    form.lines()
        .flat_map(|p| {
            url::form_urlencoded::parse(p.as_bytes())
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether the login exchange names `account`, in what was sent, what came
/// back, or the token itself.
pub fn names_account(ex: &Exchange, token: Option<&str>, account: &str) -> bool {
    let want = account.to_ascii_lowercase();
    let has = |t: &str| t.to_ascii_lowercase().contains(&want);
    has(&ex.request_raw)
        || has(&ex.response_body)
        || has(&percent_decoded(&ex.request_raw))
        || token.is_some_and(|t| subject(t).values().any(|v| *v == want))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// An unsigned stand-in for a server's JWT.
    pub fn jwt(payload: Value, signature: &str) -> String {
        let part = |v: &str| URL_SAFE_NO_PAD.encode(v);
        format!(
            "{}.{}.{signature}",
            part(r#"{"alg":"RS256"}"#),
            part(&payload.to_string())
        )
    }

    #[test]
    fn finds_the_token_wherever_it_is() {
        let t = "abcdefghijklmnop";
        for body in [
            format!(r#"{{"authentication":{{"token":"{t}","bid":1}}}}"#),
            format!(r#"{{"csrf":"x","data":[{{"access_token":"{t}"}}]}}"#),
            format!(r#"{{"token":"another-token-here","accessToken":"{t}"}}"#),
        ] {
            assert_eq!(token_in(&body).as_deref(), Some(t), "{body}");
        }
        assert_eq!(token_in(r#"{"token":"short"}"#), None);
        assert_eq!(token_in(r#"{"token":null}"#), None);
        assert_eq!(token_in("<html>token</html>"), None);
        assert!(sets_cookie("HTTP/1.1 200\nSet-Cookie: sid=1; Path=/"));
        assert!(!sets_cookie("HTTP/1.1 200\nset-cookie: sid=; Max-Age=0"));
    }

    #[test]
    fn a_jwt_names_its_account() {
        let who = |id: u32, sig: &str| {
            subject(&jwt(
                serde_json::json!({ "iat": sig.len(), "data": { "id": id, "email": format!("U{id}@x.test") } }),
                sig,
            ))
        };
        assert_eq!(who(1, "a"), who(1, "bbb"), "two logins, one account");
        assert_ne!(who(1, "a"), who(2, "a"));
        assert_eq!(who(1, "a")["data.email"], "u1@x.test");
        assert!(subject("not.a.jwt").is_empty());
        assert!(subject("opaque").is_empty());
    }

    #[test]
    fn form_logins_are_decoded() {
        assert_eq!(
            percent_decoded("POST /login HTTP/1.1\nHost: x\n\nuser=bob%40x.test&pw=1"),
            "user=bob@x.test\npw=1"
        );
    }
}
