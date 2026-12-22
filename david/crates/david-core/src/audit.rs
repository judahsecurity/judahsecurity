//! Audit of negative claims: a dead end closes an area for every later
//! worker, so it must not claim more than its evidence tested.
//!
//! A dead end is refused when its wording sweeps beyond what it records
//! ("anywhere", "the whole application"), or when its cited requests did
//! not exercise it: none went to the endpoint, none carried the parameter,
//! none was sent as the account it is recorded for, or (for classes found by
//! trying payloads) a single request stands for the whole test.

use crate::dedup::{Target, normalize_endpoint};
use crate::evidence::Exchange;

/// Words that claim more than one class on one endpoint and parameter.
const SWEEPING: &[&str] = &[
    "anywhere",
    "everywhere",
    "any endpoint",
    "all endpoints",
    "every endpoint",
    "no endpoint",
    "other endpoints",
    "any other",
    "no other",
    "entire application",
    "entire site",
    "entire app",
    "whole application",
    "whole site",
    "whole app",
    "site-wide",
    "sitewide",
    "application-wide",
    "across the application",
    "across the site",
    "across the app",
    "fully secure",
    "completely secure",
    "not vulnerable at all",
];

/// Classes found by trying payloads: one request cannot rule them out.
const PAYLOAD_CLASSES: &[&str] = &[
    "sqli",
    "nosqli",
    "xss",
    "ssti",
    "lfi",
    "rce",
    "xxe",
    "ssrf",
    "crlf",
    "open-redirect",
];

/// Requests at least, on the endpoint, for a payload class.
pub const MIN_PAYLOAD_REQUESTS: usize = 2;

fn carries(ex: &Exchange, parameter: &str) -> bool {
    let p = parameter.trim().to_ascii_lowercase();
    if p.is_empty() {
        return true;
    }
    let url = ex.url.to_ascii_lowercase();
    let query = url.split_once('?').map(|q| q.1).unwrap_or("");
    let in_query = query
        .split('&')
        .any(|kv| kv.split('=').next() == Some(p.as_str()));
    let raw = ex.request_raw.to_ascii_lowercase();
    let body = raw.split_once("\n\n").map(|b| b.1).unwrap_or("");
    let in_body = body
        .split('&')
        .any(|kv| kv.split('=').next() == Some(p.as_str()))
        || body.contains(&format!("\"{p}\""));
    let in_headers = raw.lines().take_while(|l| !l.trim().is_empty()).any(|l| {
        l.split_once(':')
            .is_some_and(|(k, v)| k.trim() == p || v.contains(&format!("{p}=")))
    });
    in_query || in_body || in_headers
}

/// Why `claim` about `target` is not backed by `cited`, if it is not.
pub fn audit_dead_end(target: &Target, claim: &str, cited: &[Exchange]) -> Result<(), String> {
    let lower = claim.to_ascii_lowercase();
    if let Some(w) = SWEEPING.iter().find(|w| lower.contains(*w)) {
        return Err(format!(
            "the claim says {w:?}, but a dead end closes only one class on one endpoint{}; \
             state only what the cited requests tested",
            target
                .parameter
                .as_deref()
                .map(|p| format!(" and parameter {p}"))
                .unwrap_or_default()
        ));
    }
    let Some(endpoint) = target.endpoint.as_deref().and_then(normalize_endpoint) else {
        return Ok(());
    };
    let on: Vec<&Exchange> = cited
        .iter()
        .filter(|e| normalize_endpoint(&e.url).as_deref() == Some(endpoint.as_str()))
        .collect();
    if on.is_empty() {
        return Err(format!(
            "none of the cited requests went to {endpoint}; cite the requests that tested it"
        ));
    }
    let as_account: Vec<&&Exchange> = on
        .iter()
        .filter(|e| e.identity == target.identity)
        .collect();
    if as_account.is_empty() {
        return Err(format!(
            "none of the cited requests to {endpoint} was sent {}; a dead end closes only the \
             account it was tested as",
            target
                .identity
                .as_deref()
                .map(|i| format!("as {i}"))
                .unwrap_or_else(|| "without a test account (give identity)".into())
        ));
    }
    // A parameter named as a path placeholder is carried by the path itself.
    let in_path = target.parameter.as_deref().is_some_and(|p| {
        let p = p.trim().to_ascii_lowercase();
        target.endpoint.as_deref().is_some_and(|e| {
            let e = e.to_ascii_lowercase();
            e.contains(&format!("{{{p}}}")) || e.contains(&format!(":{p}"))
        })
    });
    let tested: Vec<&&&Exchange> = match target.parameter.as_deref() {
        Some(p) if !in_path => as_account.iter().filter(|e| carries(e, p)).collect(),
        _ => as_account.iter().collect(),
    };
    if tested.is_empty() {
        return Err(format!(
            "none of the cited requests to {endpoint} carried the parameter {}",
            target.parameter.as_deref().unwrap_or_default()
        ));
    }
    if let Some(class) = target.class.as_deref()
        && PAYLOAD_CLASSES.contains(&class)
        && tested.len() < MIN_PAYLOAD_REQUESTS
    {
        return Err(format!(
            "one request cannot rule out {class}; cite at least {MIN_PAYLOAD_REQUESTS} that \
             tried it on {endpoint}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(url: &str, body: Option<&str>, identity: Option<&str>) -> Exchange {
        Exchange {
            id: String::new(),
            intent: None,
            method: if body.is_some() { "POST" } else { "GET" }.into(),
            url: url.into(),
            host: "a.example.com".into(),
            request_raw: format!("GET x HTTP/1.1\nhost: a\n\n{}", body.unwrap_or("")),
            status: Some(200),
            response_head: "HTTP/1.1 200".into(),
            response_body: String::new(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: identity.map(str::to_string),
            replay: None,
            at: chrono::Utc::now(),
        }
    }

    fn target(endpoint: &str, parameter: Option<&str>, identity: Option<&str>) -> Target {
        Target::new(
            Some("sqli"),
            Some("a.example.com"),
            Some(endpoint),
            parameter,
            "",
        )
        .with_identity(identity)
    }

    const A: &str = "https://a.example.com/item?id=1'";
    const B: &str = "https://a.example.com/item?id=1%20and%201=1";

    #[test]
    fn backed_claims_pass() {
        let t = target("/item", Some("id"), None);
        let cited = [ex(A, None, None), ex(B, None, None)];
        audit_dead_end(&t, "id on /item is not injectable", &cited).unwrap();
        // In a form body, in JSON, in the path.
        let form = [
            ex("https://a.example.com/login", Some("user=a'&pw=x"), None),
            ex("https://a.example.com/login", Some("user=a\"&pw=x"), None),
        ];
        audit_dead_end(
            &target("/login", Some("user"), None),
            "user is bound",
            &form,
        )
        .unwrap();
        let json = [
            ex("https://a.example.com/api", Some("{\"q\": \"'\"}"), None),
            ex("https://a.example.com/api", Some("{\"q\": \"\\\"\"}"), None),
        ];
        audit_dead_end(&target("/api", Some("q"), None), "q is bound", &json).unwrap();
        let path = [
            ex("https://a.example.com/orders/1001", None, Some("alice")),
            ex("https://a.example.com/orders/1002", None, Some("alice")),
        ];
        audit_dead_end(
            &target("/orders/{id}", Some("id"), Some("alice")),
            "order ids are checked",
            &path,
        )
        .unwrap();
    }

    #[test]
    fn overbroad_or_untested_claims_are_refused() {
        let t = target("/item", Some("id"), None);
        let cited = [ex(A, None, None), ex(B, None, None)];
        let refused = |t: &Target, claim: &str, cited: &[Exchange], why: &str| {
            let e = audit_dead_end(t, claim, cited).unwrap_err();
            assert!(e.contains(why), "{e}");
        };
        refused(
            &t,
            "No SQL injection anywhere on the site",
            &cited,
            "\"anywhere\"",
        );
        refused(
            &t,
            "The whole application is safe",
            &cited,
            "\"whole application\"",
        );
        refused(
            &t,
            "id is bound; no other endpoint is injectable",
            &cited,
            "\"no other\"",
        );
        // Evidence elsewhere.
        let elsewhere = [
            ex("https://a.example.com/search?id=1'", None, None),
            ex("https://a.example.com/search?id=2'", None, None),
        ];
        refused(&t, "id is bound", &elsewhere, "went to /item");
        // The parameter was never sent.
        let other = [
            ex("https://a.example.com/item?sort=1'", None, None),
            ex("https://a.example.com/item?sort=2'", None, None),
        ];
        refused(&t, "id is bound", &other, "carried the parameter id");
        // Tested as one account, recorded for another (or for none).
        let as_bob = [ex(A, None, Some("bob")), ex(B, None, Some("bob"))];
        refused(
            &target("/item", Some("id"), Some("alice")),
            "id is bound",
            &as_bob,
            "as alice",
        );
        refused(&t, "id is bound", &as_bob, "give identity");
        // One payload is not a test.
        refused(&t, "id is bound", &cited[..1], "at least 2");
    }
}
