//! What a confirmed finding opens up next. A fixed table, no model: each entry
//! says which class of finding leads where, and what else must be known first.
//!
//! These are suggestions to the planner. They widen neither the scope nor the
//! write policy, and an intent made from one is tested and proved like any
//! other.

use crate::finding::{Finding, Verification};
use crate::graph::NodeId;

/// Something a step needs besides the finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Need {
    Login,
    TwoAccounts,
    Writes,
    Sso,
    Upload,
    Admin,
    Fetches,
    Browser,
}

struct Step {
    from: &'static [&'static str],
    slug: &'static str,
    /// Class of the intent it suggests.
    class: &'static str,
    title: &'static str,
    needs: &'static [Need],
}

const fn step(
    from: &'static [&'static str],
    slug: &'static str,
    class: &'static str,
    title: &'static str,
    needs: &'static [Need],
) -> Step {
    Step {
        from,
        slug,
        class,
        title,
        needs,
    }
}

const STEPS: &[Step] = &[
    step(
        &["sqli", "nosqli"],
        "login",
        "auth-bypass",
        "Test whether the login takes the same injection and lets one in without a password",
        &[Need::Login],
    ),
    step(
        &["sqli"],
        "impact",
        "sqli",
        "Show what the injection can read: database version, current user and table names. No bulk data",
        &[],
    ),
    step(
        &["lfi", "xxe"],
        "secrets",
        "info-disclosure",
        "See whether the file read reaches the application's configuration or signing keys, and name them without using them",
        &[],
    ),
    step(
        &["xxe", "open-redirect"],
        "ssrf",
        "ssrf",
        "See whether this makes the server fetch a URL an attacker chooses",
        &[Need::Fetches],
    ),
    step(
        &["ssrf"],
        "reach",
        "ssrf",
        "Map what the server-side fetch reaches (loopback, internal names, cloud metadata). Read no credentials",
        &[],
    ),
    step(
        &["open-redirect"],
        "sso",
        "auth-bypass",
        "Test whether the redirect is accepted as a sign-in return address, which would hand over the code or token",
        &[Need::Sso],
    ),
    step(
        &["xss"],
        "takeover",
        "access-control",
        "With two accounts of your own, show what the script can do as its victim, such as changing the email without the password",
        &[Need::TwoAccounts, Need::Writes, Need::Browser],
    ),
    step(
        &["cors"],
        "read",
        "access-control",
        "Find an endpoint with private data that the allowed foreign origin can read with the victim's session",
        &[Need::Login],
    ),
    step(
        &["idor", "access-control"],
        "write",
        "idor",
        "Test whether the same object can also be changed or deleted by the other account, on objects of your own accounts",
        &[Need::TwoAccounts, Need::Writes],
    ),
    step(
        &["idor", "access-control"],
        "siblings",
        "idor",
        "Test the sibling endpoints that take the same kind of id: the missing check is often missing there too",
        &[],
    ),
    step(
        &["auth-bypass", "jwt"],
        "admin",
        "access-control",
        "Test whether the bypass also gives an administrator's functions, for example by a changed role or user id",
        &[Need::Admin],
    ),
    step(
        &["info-disclosure"],
        "use",
        "auth-bypass",
        "If what leaked is a credential, session or signing key of this application, test whether it is still accepted",
        &[Need::Login],
    ),
    step(
        &["ssti", "deserialization", "prototype-pollution"],
        "exec",
        "rce",
        "See whether it runs a command, shown by a harmless one such as id",
        &[],
    ),
    step(
        &["file-upload"],
        "script",
        "xss",
        "Upload an HTML or SVG file and see whether it is served from the application's origin and runs",
        &[Need::Writes],
    ),
    step(
        &["lfi"],
        "upload",
        "rce",
        "See whether the file inclusion runs a harmless file that was uploaded",
        &[Need::Upload, Need::Writes],
    ),
    step(
        &["csrf"],
        "account",
        "csrf",
        "Test whether the account's email or password change is open to the same forgery",
        &[Need::Login, Need::Writes],
    ),
    step(
        &["graphql"],
        "authz",
        "access-control",
        "Test the operations of the schema one by one as an ordinary account and anonymously",
        &[],
    ),
    step(
        &["race"],
        "limits",
        "race",
        "Test other one-time or limited actions (balance, votes, invitations) for the same race",
        &[Need::Writes],
    ),
];

/// What the run knows, as far as steps depend on it.
#[derive(Debug, Default)]
pub struct Known {
    /// Endpoints and facts, in any form.
    pub text: String,
    pub accounts: usize,
    pub writes: bool,
    pub browser: bool,
}

impl Known {
    fn has(&self, lower: &str, need: Need) -> bool {
        let any = |words: &[&str]| words.iter().any(|w| lower.contains(w));
        match need {
            Need::Login => any(&["login", "signin", "sign-in", "/session", "/token"]),
            Need::TwoAccounts => self.accounts >= 2,
            Need::Writes => self.writes,
            Need::Browser => self.browser,
            Need::Sso => any(&["oauth", "openid", "saml", "redirect_uri", "/sso"]),
            Need::Upload => any(&["upload", "attachment", "multipart"]),
            Need::Admin => any(&["admin", "\"role\"", "isadmin"]),
            Need::Fetches => any(&[
                "webhook", "imageurl", "callback", "?url", "url,", "[url", "/fetch", "/import",
                "/proxy",
            ]),
        }
    }
}

fn wording(n: Need) -> &'static str {
    match n {
        Need::Login => "a known login endpoint",
        Need::TwoAccounts => "two saved accounts",
        Need::Writes => "permission to change data",
        Need::Sso => "a sign-in through OAuth, OpenID or SAML",
        Need::Upload => "a file upload",
        Need::Admin => "a known administrator function",
        Need::Fetches => "a function that fetches a URL",
        Need::Browser => "the browser tool",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    /// Names the step in `dispatch_intent`, such as `n12-login`.
    pub id: String,
    pub from: NodeId,
    pub class: &'static str,
    pub title: &'static str,
    /// What is not known yet; empty when it can be tried now.
    pub missing: Vec<&'static str>,
}

impl Chain {
    pub fn line(&self) -> String {
        let wait = if self.missing.is_empty() {
            "ready".into()
        } else {
            format!("waits for {}", self.missing.join(" and "))
        };
        format!("- {} ({}; {wait}): {}", self.id, self.class, self.title)
    }
}

/// Steps the confirmed findings open, those that can be tried now first.
/// `taken` holds the ids an intent was already made from.
pub fn next_steps(findings: &[Finding], known: &Known, taken: &[String]) -> Vec<Chain> {
    let lower = known.text.to_ascii_lowercase();
    let mut out = Vec::new();
    for f in findings
        .iter()
        .filter(|f| f.verification == Verification::Verified)
    {
        let Some(class) = crate::dedup::normalize_class(&f.vuln_type) else {
            continue;
        };
        for s in STEPS.iter().filter(|s| s.from.contains(&class.as_str())) {
            let id = format!("n{}-{}", f.node, s.slug);
            if taken.contains(&id) {
                continue;
            }
            out.push(Chain {
                id,
                from: f.node,
                class: s.class,
                title: s.title,
                missing: s
                    .needs
                    .iter()
                    .filter(|n| !known.has(&lower, **n))
                    .map(|n| wording(*n))
                    .collect(),
            });
        }
    }
    out.sort_by_key(|c| c.missing.len());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Severity;

    fn finding(node: NodeId, class: &str, confirmed: bool) -> Finding {
        Finding {
            node,
            intent: None,
            title: "t".into(),
            severity: Severity::High,
            vuln_type: class.into(),
            cwe_id: None,
            host: "a.com".into(),
            url: None,
            description: String::new(),
            reproduction: String::new(),
            remediation: None,
            request_ids: vec![],
            quotes: vec![],
            control_id: None,
            verification: if confirmed {
                Verification::Verified
            } else {
                Verification::Unverified("x".into())
            },
            proof: None,
            retests: vec![],
            at: chrono::Utc::now(),
        }
    }

    #[test]
    fn steps_follow_confirmed_findings_and_say_what_they_wait_for() {
        let f = [finding(4, "SQL Injection", true), finding(5, "ssrf", false)];
        let ids = |k: &Known, taken: &[String]| -> Vec<(String, bool)> {
            next_steps(&f, k, taken)
                .into_iter()
                .map(|c| (c.id, c.missing.is_empty()))
                .collect()
        };
        let none = Known::default();
        assert_eq!(
            ids(&none, &[]),
            [("n4-impact".into(), true), ("n4-login".into(), false)]
        );
        let login = Known {
            text: "POST /api/Login [email]".into(),
            ..Known::default()
        };
        assert!(ids(&login, &[]).iter().all(|c| c.1));
        assert_eq!(
            ids(&login, &["n4-login".into()]),
            [("n4-impact".into(), true)]
        );
        let line = next_steps(&f, &none, &[])[1].line();
        assert!(line.contains("waits for a known login endpoint"), "{line}");
    }

    #[test]
    fn the_table_uses_known_classes_and_unique_ids() {
        let mut seen = std::collections::BTreeSet::new();
        for s in STEPS {
            for c in s.from.iter().chain([&s.class]) {
                assert_eq!(crate::dedup::normalize_class(c).as_deref(), Some(*c));
            }
            for c in s.from {
                assert!(seen.insert((*c, s.slug)), "{c} {}", s.slug);
            }
        }
    }
}
