//! Finds claims that say more than a test can show.
//!
//! "No SQL injection anywhere" after three requests closes work that nobody
//! did: the planner reads it and moves on. A negative claim about a class of
//! vulnerability has to name where it was tested.

use crate::dedup::infer_class;

/// Words after which "no <class>" is about something else, such as a missing
/// CSRF token.
const NOT_A_CLAIM: &[&str] = &[
    "token",
    "tokens",
    "protection",
    "filter",
    "filters",
    "filtering",
    "header",
    "headers",
    "error",
    "errors",
    "payload",
    "payloads",
    "check",
    "checks",
    "policy",
    "defence",
    "defense",
    "prevention",
    "tested",
    "tests",
    "testing",
];

/// Words that extend a claim to everything, even if it names a place.
const EVERYWHERE: &[&str] = &[
    "anywhere",
    "everywhere",
    "whole site",
    "entire",
    "any endpoint",
    "any parameter",
    "all endpoints",
    "all parameters",
    "all inputs",
    "any input",
    "site-wide",
    "across the",
];

const PLACES: &[&str] = &[
    "parameter",
    "param",
    "field",
    "form",
    "page",
    "endpoint",
    "cookie",
    "route",
    "input",
];

/// The class a statement rules out too broadly, if it does.
pub fn overbroad(text: &str) -> Option<String> {
    text.split(['.', ';', '\n'].as_slice())
        .find_map(overbroad_clause)
        // A path such as /a.php is split above; judge the whole then.
        .filter(|_| !names_place(text) || everywhere(text))
}

fn everywhere(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    EVERYWHERE.iter().any(|w| t.contains(w))
}

/// Whether text names a path, or a place such as "the q parameter".
fn names_place(text: &str) -> bool {
    let path = text.split_whitespace().any(|w| {
        let w = w.trim_start_matches(['(', '`', '"', '\'']);
        let rest = w
            .split_once("://")
            .and_then(|(_, r)| r.find('/').map(|i| &r[i..]))
            .unwrap_or(w);
        rest.starts_with('/') && rest.len() > 1
    });
    path || text
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| PLACES.contains(&w))
}

fn overbroad_clause(clause: &str) -> Option<String> {
    let lower = clause.to_ascii_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| !w.is_empty())
        .collect();
    let class = infer_class(clause)?;
    // Where the class is named: the shortest run of words that still names it.
    let (from, to) = (1..=6)
        .flat_map(|n| (0..words.len().saturating_sub(n - 1)).map(move |i| (i, i + n)))
        .find(|(a, b)| infer_class(&words[*a..*b].join(" ")).as_ref() == Some(&class))?;
    if words.get(to).is_some_and(|w| NOT_A_CLAIM.contains(w)) {
        return None;
    }
    let before = &words[from.saturating_sub(3)..from];
    let after = words[to..words.len().min(to + 4)].join(" ");
    let denied = before
        .iter()
        .any(|w| matches!(*w, "no" | "not" | "without" | "immune" | "zero"))
        || ["not ", "absent", "impossible", "ruled out"]
            .iter()
            .any(|w| format!("{after} ").contains(w));
    // "No rate limit, so XSS ..." has the no far from the class.
    denied.then_some(class)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_about_everything_are_overbroad() {
        for t in [
            "No SQL injection",
            "The application is not vulnerable to XSS",
            "SSRF is not possible",
            "No SQLi anywhere, tested /search",
            "Mapped the shop. No IDOR found",
        ] {
            assert!(overbroad(t).is_some(), "{t}");
        }
        assert_eq!(overbroad("No SQL injection").as_deref(), Some("sqli"));
    }

    #[test]
    fn claims_that_say_where_are_fine() {
        for t in [
            "No SQL injection in /search",
            "No SQL injection in /item.php",
            "The q parameter is not vulnerable to XSS",
            "No IDOR at https://a.test/api/orders/1",
            "Login form: no SQL injection",
        ] {
            assert_eq!(overbroad(t), None, "{t}");
        }
    }

    #[test]
    fn other_uses_of_no_are_not_claims() {
        for t in [
            "No CSRF token on the transfer request",
            "SQL injection in the search",
            "No login needed",
            "Stored XSS, no filter at all",
            "The server returns no version",
            "",
        ] {
            assert_eq!(overbroad(t), None, "{t}");
        }
    }
}
