//! The list of state-changing requests a run may send while it is otherwise
//! read-only, such as `POST /login`.
//!
//! A rule names one method, one host and one path. Anything it does not name
//! exactly is refused, so a mistake in a rule blocks a request and never lets
//! an extra one out.

use std::fmt;

use crate::scope::normalize_host;

/// Rules in one run. The list is meant to be narrow and read by a person.
pub const MAX_RULES: usize = 50;

const METHODS: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];

/// Headers with which some servers take another method or path than the one in
/// the request line, or answer for another host.
const OVERRIDES: &[&str] = &[
    "host",
    "x-forwarded-host",
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
];

/// The parameter with which some frameworks take another method.
const METHOD_PARAMETER: &str = "_method";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    method: String,
    host: String,
    /// Starts with `/`. A segment that is `*` stands for one plain value.
    path: String,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}{}", self.method, self.host, self.path)
    }
}

impl Rule {
    fn parse(text: &str, target: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("permitted write {text:?}: {why}");
        let mut words = text.split_whitespace();
        let (Some(method), Some(place), None) = (words.next(), words.next(), words.next()) else {
            return Err(bad("write a method and a path, such as POST /login"));
        };
        let method = method.to_ascii_uppercase();
        if !METHODS.contains(&method.as_str()) {
            return Err(bad("the method must be POST, PUT, PATCH or DELETE"));
        }
        if place.contains("://") {
            return Err(bad(
                "leave out the scheme, such as POST api.example.com/login",
            ));
        }
        let slash = place
            .find('/')
            .ok_or_else(|| bad("the path must start with /"))?;
        let (host, path) = place.split_at(slash);
        if host.contains(['*', '@', '?', '#']) {
            return Err(bad("the host must be one exact host"));
        }
        // A port would suggest a limit that the scope does not have either.
        if host.contains(':') && !host.starts_with('[') || host.contains("]:") {
            return Err(bad("leave out the port; a rule covers every port"));
        }
        if path.contains(['?', '#']) {
            return Err(bad("leave out the query; a rule covers every query"));
        }
        // Compared with paths the URL parser has already normalized.
        let normal = url::Url::parse(&format!("http://h{path}"))
            .map(|u| u.path().to_string())
            .map_err(|e| bad(&e.to_string()))?;
        if normal != path {
            return Err(bad(&format!("write the path as it is sent, {normal}")));
        }
        if path.split('/').any(|s| s.contains('*') && s != "*") {
            return Err(bad(
                "* stands for one whole path segment, such as /orders/*/cancel",
            ));
        }
        Ok(Self {
            method,
            host: normalize_host(if host.is_empty() { target } else { host }),
            path: path.to_string(),
        })
    }

    fn covers(&self, method: &str, host: &str, path: &str) -> bool {
        self.method.eq_ignore_ascii_case(method.trim())
            && self.host == normalize_host(host)
            && self.path.split('/').count() == path.split('/').count()
            && self
                .path
                .split('/')
                .zip(path.split('/'))
                .all(|(rule, sent)| {
                    if rule == "*" {
                        plain(sent)
                    } else {
                        rule == sent
                    }
                })
    }
}

/// A value such as an id. Encoded characters are left out: a server may decode
/// them to a slash and take another path.
fn plain(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PermittedWrites {
    rules: Vec<Rule>,
}

impl PermittedWrites {
    /// Reads rules such as `POST /login` or `DELETE api.example.com/items/*`.
    /// Without a host, a rule is about `target`.
    pub fn parse<S: AsRef<str>>(rules: &[S], target: &str) -> Result<Self, String> {
        let mut list: Vec<Rule> = Vec::new();
        for text in rules.iter().map(|r| r.as_ref().trim()) {
            if text.is_empty() {
                continue;
            }
            let rule = Rule::parse(text, target)?;
            if !list.contains(&rule) {
                list.push(rule);
            }
        }
        if list.len() > MAX_RULES {
            return Err(format!("at most {MAX_RULES} permitted writes can be given"));
        }
        Ok(Self { rules: list })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The hosts the rules are about.
    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        self.rules.iter().map(|r| r.host.as_str())
    }

    /// Whether a rule names this method, host and path.
    pub fn covers(&self, method: &str, host: &str, path: &str) -> bool {
        self.rules.iter().any(|r| r.covers(method, host, path))
    }

    /// Whether this exact request may be sent. `Err` says why not.
    pub fn check(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<(), String> {
        let url = url::Url::parse(url).map_err(|e| format!("the URL is not valid: {e}"))?;
        let host = url.host_str().ok_or("the URL has no host")?;
        if !self.covers(method, host, url.path()) {
            return Err(format!(
                "{} {host}{} is not on this run's list of permitted writes ({self})",
                method.trim().to_ascii_uppercase(),
                url.path()
            ));
        }
        if let Some((name, _)) = headers
            .iter()
            .find(|(n, _)| OVERRIDES.iter().any(|o| n.trim().eq_ignore_ascii_case(o)))
        {
            return Err(format!(
                "the {name} header could turn a permitted write into another one; leave it out"
            ));
        }
        if url.query_pairs().any(|(n, _)| is_method_parameter(&n)) || body.is_some_and(names_method)
        {
            return Err(format!(
                "the {METHOD_PARAMETER} parameter could turn a permitted write into another one; \
                 leave it out"
            ));
        }
        Ok(())
    }
}

impl fmt::Display for PermittedWrites {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, r) in self.rules.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{r}")?;
        }
        Ok(())
    }
}

fn is_method_parameter(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(METHOD_PARAMETER)
}

/// Whether a form, multipart or JSON body has the method parameter.
fn names_method(body: &[u8]) -> bool {
    if url::form_urlencoded::parse(body).any(|(n, _)| is_method_parameter(&n)) {
        return true;
    }
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    text.contains("name=\"_method\"")
        || text.contains("name=_method")
        || serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                v.as_object()
                    .map(|o| o.keys().any(|k| is_method_parameter(k)))
            })
            .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(rules: &[&str]) -> PermittedWrites {
        PermittedWrites::parse(rules, "Shop.example.com").unwrap()
    }

    fn sent(l: &PermittedWrites, method: &str, url: &str) -> bool {
        l.check(method, url, &[], None).is_ok()
    }

    #[test]
    fn only_the_named_requests_are_permitted() {
        let l = list(&["post /login", "DELETE api.example.com/items/*/note"]);
        assert!(sent(&l, "POST", "https://shop.example.com/login"));
        assert!(sent(
            &l,
            "post",
            "https://SHOP.example.com:8443/login?next=/"
        ));
        assert!(sent(&l, "DELETE", "https://api.example.com/items/7/note"));
        for (method, url) in [
            ("PUT", "https://shop.example.com/login"),
            ("DELETE", "https://shop.example.com/login"),
            ("POST", "https://api.example.com/login"),
            ("POST", "https://shop.example.com.evil.test/login"),
            ("POST", "https://shop.example.com/Login"),
            ("POST", "https://shop.example.com/login/"),
            ("POST", "https://shop.example.com/login/admin"),
            ("POST", "https://shop.example.com/"),
            ("POST", "https://shop.example.com/login/../admin"),
            ("POST", "https://shop.example.com/login/%2e%2e/admin"),
            ("POST", "https://shop.example.com/login;x=1"),
            ("DELETE", "https://api.example.com/items/7"),
            ("DELETE", "https://api.example.com/items//note"),
            ("DELETE", "https://api.example.com/items/7/8/note"),
            ("DELETE", "https://api.example.com/items/7%2f..%2f8/note"),
            ("DELETE", "https://api.example.com/items/..;/note"),
            ("DELETE", "https://api.example.com/items/7%5c8/note"),
        ] {
            assert!(!sent(&l, method, url), "{method} {url}");
        }
        assert!(!sent(&list(&[]), "POST", "https://shop.example.com/login"));
    }

    #[test]
    fn a_permitted_request_cannot_ask_for_another() {
        let l = list(&["POST /login"]);
        let url = "https://shop.example.com/login";
        for name in ["X-HTTP-Method-Override", "x-original-url", "Host"] {
            let h = [(name.to_string(), "DELETE".to_string())];
            assert!(l.check("POST", url, &h, None).is_err(), "{name}");
        }
        assert!(!sent(&l, "POST", &format!("{url}?_method=DELETE")));
        for body in [
            "user=a&_method=DELETE",
            "user=a&%5Fmethod=DELETE",
            r#"{"_method":"DELETE"}"#,
            "--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE",
        ] {
            assert!(
                l.check("POST", url, &[], Some(body.as_bytes())).is_err(),
                "{body}"
            );
        }
        let h = [("Content-Type".to_string(), "text/plain".to_string())];
        assert!(l.check("POST", url, &h, Some(b"user=a&pass=b")).is_ok());
    }

    #[test]
    fn unclear_rules_are_refused() {
        for rule in [
            "/login",
            "POST",
            "POST login",
            "* /login",
            "GET /login",
            "POST /login now",
            "POST https://shop.example.com/login",
            "POST *.example.com/login",
            "POST shop.example.com:8443/login",
            "POST /login?a=1",
            "POST /a/../b",
            "POST /orders/a*",
            "POST /**",
        ] {
            assert!(PermittedWrites::parse(&[rule], "h").is_err(), "{rule}");
        }
        let many: Vec<String> = (0..=MAX_RULES).map(|n| format!("POST /{n}")).collect();
        assert!(PermittedWrites::parse(&many, "h").is_err());
        let l = list(&["POST /login", "", "POST shop.example.com/login"]);
        assert_eq!(l.to_string(), "POST shop.example.com/login");
    }
}
