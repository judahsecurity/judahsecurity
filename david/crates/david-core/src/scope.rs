//! Which hosts David may touch.
//!
//! A scope is a list of rules. A rule is an exact host (`app.example.com`), an
//! exact IP address, or a wildcard (`*.example.com`) that matches every
//! subdomain but not the apex itself. List the apex separately if it is in
//! scope. Anything not matched by a rule is out of scope: the default is deny.

use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Rule {
    Exact(String),
    Subdomains(String),
    Ip(IpAddr),
}

#[derive(Debug, Clone, Default)]
pub struct Scope {
    allow: Vec<Rule>,
    deny: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeError(pub String);

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ScopeError {}

/// Lowercases a host and strips one trailing dot and IPv6 brackets.
pub fn normalize_host(host: &str) -> String {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h.trim_start_matches('[').trim_end_matches(']').to_string()
}

fn parse_rule(raw: &str) -> Result<Rule, ScopeError> {
    let r = normalize_host(raw);
    if r.is_empty() {
        return Err(ScopeError("empty scope rule".into()));
    }
    if let Ok(ip) = r.parse::<IpAddr>() {
        return Ok(Rule::Ip(ip));
    }
    if let Some(rest) = r.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') || !rest.contains('.') {
            return Err(ScopeError(format!(
                "wildcard rule {raw:?} must look like *.example.com"
            )));
        }
        return Ok(Rule::Subdomains(rest.to_string()));
    }
    if r.contains('*') || r.contains('/') || r.contains(':') || r.contains('@') {
        return Err(ScopeError(format!(
            "scope rule {raw:?} must be a host, an IP address or *.domain"
        )));
    }
    Ok(Rule::Exact(r))
}

impl Rule {
    fn matches(&self, host: &str) -> bool {
        match self {
            Rule::Exact(h) => host == h,
            Rule::Subdomains(apex) => host
                .strip_suffix(apex.as_str())
                .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.')),
            Rule::Ip(ip) => host.parse::<IpAddr>().is_ok_and(|h| h == *ip),
        }
    }
}

impl Scope {
    /// Builds a scope from allow rules and deny rules. Deny always wins.
    pub fn new<I, J, S, T>(allow: I, deny: J) -> Result<Self, ScopeError>
    where
        I: IntoIterator<Item = S>,
        J: IntoIterator<Item = T>,
        S: AsRef<str>,
        T: AsRef<str>,
    {
        let allow = allow
            .into_iter()
            .map(|r| parse_rule(r.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        let deny = deny
            .into_iter()
            .map(|r| parse_rule(r.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        if allow.is_empty() {
            return Err(ScopeError("scope needs at least one allow rule".into()));
        }
        Ok(Self { allow, deny })
    }

    /// True when `host` is matched by an allow rule and by no deny rule.
    pub fn allows(&self, host: &str) -> bool {
        let h = normalize_host(host);
        if h.is_empty() {
            return false;
        }
        !self.deny.iter().any(|r| r.matches(&h)) && self.allow.iter().any(|r| r.matches(&h))
    }

    /// Returns an error naming the host when it is out of scope.
    pub fn check(&self, host: &str) -> Result<(), ScopeError> {
        if self.allows(host) {
            Ok(())
        } else {
            Err(ScopeError(format!(
                "{host} is out of scope; allowed: {}",
                self.describe()
            )))
        }
    }

    /// Human- and model-readable summary of the rules.
    pub fn describe(&self) -> String {
        let fmt_rules = |rules: &[Rule]| {
            rules
                .iter()
                .map(|r| match r {
                    Rule::Exact(h) => h.clone(),
                    Rule::Subdomains(a) => format!("*.{a}"),
                    Rule::Ip(ip) => ip.to_string(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        if self.deny.is_empty() {
            fmt_rules(&self.allow)
        } else {
            format!(
                "{} (excluding {})",
                fmt_rules(&self.allow),
                fmt_rules(&self.deny)
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(allow: &[&str], deny: &[&str]) -> Scope {
        Scope::new(allow, deny).unwrap()
    }

    #[test]
    fn exact_and_wildcard() {
        let s = scope(&["example.com", "*.example.com"], &[]);
        assert!(s.allows("example.com"));
        assert!(s.allows("API.Example.com."));
        assert!(s.allows("a.b.example.com"));
        assert!(!s.allows("evilexample.com"));
        assert!(!s.allows("example.com.evil.net"));
        assert!(!s.allows(""));
    }

    #[test]
    fn wildcard_does_not_cover_apex() {
        let s = scope(&["*.example.com"], &[]);
        assert!(!s.allows("example.com"));
        assert!(s.allows("www.example.com"));
    }

    #[test]
    fn deny_wins() {
        let s = scope(&["*.example.com"], &["vpn.example.com"]);
        assert!(!s.allows("vpn.example.com"));
        assert!(s.allows("www.example.com"));
    }

    #[test]
    fn ip_rules() {
        let s = scope(&["10.0.0.5", "::1"], &[]);
        assert!(s.allows("10.0.0.5"));
        assert!(s.allows("[::1]"));
        assert!(!s.allows("10.0.0.6"));
    }

    #[test]
    fn rejects_bad_rules() {
        assert!(Scope::new(["*"], [""; 0]).is_err());
        assert!(Scope::new(["*.com"], [""; 0]).is_err());
        assert!(Scope::new(["https://x.com/"], [""; 0]).is_err());
        assert!(Scope::new(Vec::<String>::new(), Vec::<String>::new()).is_err());
    }
}
