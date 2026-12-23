//! Capabilities a confirmed finding proves, and the next steps they open.
//!
//! When a finding is confirmed, its vulnerability class maps to a *primitive*:
//! a thing the tester can now do (read a file, reach an internal service, run
//! a query as the database). Each primitive has a small table of escalation
//! steps that turn it into higher impact, so the planner can chain proven
//! capabilities into a multi-step attack.
//!
//! This is derived only from a finding's declared class, never from prose, and
//! only for findings the proof check confirmed. It is deterministic: no model,
//! no network. Pursuing an escalation is the planner's choice, and every new
//! step still has to be proved on its own.

use serde::{Deserialize, Serialize};

/// Something a confirmed finding shows the tester can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Primitive {
    SqlInjection,
    Authorization,
    FileRead,
    FileUpload,
    Ssrf,
    Xss,
    TemplateInjection,
    Xxe,
    CodeExecution,
    SecretExposure,
    OpenRedirect,
}

impl Primitive {
    pub fn as_str(self) -> &'static str {
        match self {
            Primitive::SqlInjection => "SQL injection",
            Primitive::Authorization => "broken access control",
            Primitive::FileRead => "arbitrary file read",
            Primitive::FileUpload => "file upload",
            Primitive::Ssrf => "server-side request forgery",
            Primitive::Xss => "cross-site scripting",
            Primitive::TemplateInjection => "template injection",
            Primitive::Xxe => "XML external entity",
            Primitive::CodeExecution => "code execution",
            Primitive::SecretExposure => "exposed secret",
            Primitive::OpenRedirect => "open redirect",
        }
    }
}

/// A next step that escalates a proven primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Escalation {
    /// Stable short name of the pattern, such as `ssrf_to_internal`.
    pub name: &'static str,
    /// What to attempt next, in plain words, as a line of testing.
    pub attempt: &'static str,
}

/// The primitive a finding's vulnerability class proves, if the class is one
/// that opens a next step. Matching ignores case, spaces and `_`/`-`, so
/// `sql_injection`, `SQL-Injection` and `sqli` all map the same.
pub fn primitive(vuln_type: &str) -> Option<Primitive> {
    let key: String = vuln_type
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let has = |needle: &str| key.contains(needle);
    // Order matters: the more specific class wins.
    Some(match key.as_str() {
        _ if has("sqli") || has("sqlinjection") => Primitive::SqlInjection,
        _ if has("ssti") || has("templateinjection") => Primitive::TemplateInjection,
        _ if has("xxe") || has("xmlexternalentity") => Primitive::Xxe,
        _ if has("ssrf") || has("requestforgery") => Primitive::Ssrf,
        _ if has("xss") || has("crosssitescripting") => Primitive::Xss,
        _ if has("openredirect") => Primitive::OpenRedirect,
        _ if has("rce")
            || has("commandinjection")
            || has("commandexec")
            || has("codeexecution")
            || has("codeinjection")
            || has("deserial") =>
        {
            Primitive::CodeExecution
        }
        _ if has("upload") => Primitive::FileUpload,
        _ if has("lfi")
            || has("pathtraversal")
            || has("directorytraversal")
            || has("fileread")
            || has("filedisclosure")
            || has("arbitraryfileread") =>
        {
            Primitive::FileRead
        }
        _ if has("idor")
            || has("bola")
            || has("bfla")
            || has("authz")
            || has("authorization")
            || has("accesscontrol")
            || has("authbypass")
            || has("authenticationbypass")
            || has("privilegeescalation")
            || has("privesc") =>
        {
            Primitive::Authorization
        }
        _ if has("credential")
            || has("secret")
            || has("apikey")
            || has("sensitivedata")
            || has("infodisclosure")
            || has("informationdisclosure")
            || has("exposedsecret") =>
        {
            Primitive::SecretExposure
        }
        _ => return None,
    })
}

/// The escalation steps a confirmed finding of this class opens, strongest
/// impact first. Empty when the class opens no further step on its own.
pub fn escalations(vuln_type: &str) -> &'static [Escalation] {
    macro_rules! esc {
        ($name:literal, $attempt:literal) => {
            Escalation {
                name: $name,
                attempt: $attempt,
            }
        };
    }
    match primitive(vuln_type) {
        None => &[],
        Some(Primitive::SqlInjection) => &[
            esc!(
                "sqli_to_auth",
                "use the proven SQL injection to read the credential store or bypass the \
                 authentication check (read the users table, or alter the query that logs a user \
                 in), then confirm access with the account it yields"
            ),
            esc!(
                "sqli_to_read",
                "read other application data through the proven injection to show the scope of \
                 what it exposes, with a benign marker row rather than a bulk dump"
            ),
        ],
        Some(Primitive::Authorization) => &[esc!(
            "authz_matrix",
            "widen the proven access-control gap across the identity \u{d7} operation matrix: the \
             other test accounts, write operations as well as reads, and neighbouring object ids, \
             to show how far one account's reach extends over another's"
        )],
        Some(Primitive::FileRead) => &[esc!(
            "read_to_secrets",
            "read application secrets through the proven file read (config, environment, key and \
             deployment files), then use a credential it yields to authenticate or reach a \
             further capability"
        )],
        Some(Primitive::Ssrf) => &[esc!(
            "ssrf_to_internal",
            "point the proven request forgery at an internal-only service (cloud metadata, an \
             admin port, an internal API) to read data that is not otherwise reachable; use an \
             oob_probe URL first to confirm the fetch"
        )],
        Some(Primitive::FileUpload) => &[esc!(
            "upload_to_exec",
            "turn the proven upload into execution or stored script: a file the server runs, or \
             one it later serves with an active content type to another user"
        )],
        Some(Primitive::Xss) => &[esc!(
            "xss_to_account",
            "use the proven script execution to act as the victim: read a session or CSRF token, \
             or drive one privileged action (an admin function, an account change), shown with a \
             harmless marker"
        )],
        Some(Primitive::TemplateInjection) => &[esc!(
            "ssti_to_exec",
            "escalate the proven template injection to command execution on the server, shown \
             with a harmless command such as printing an identifier"
        )],
        Some(Primitive::Xxe) => &[esc!(
            "xxe_to_read_or_ssrf",
            "use the proven external-entity parsing to read a local file, or to reach an internal \
             service (an oob_probe URL confirms the outbound fetch)"
        )],
        Some(Primitive::CodeExecution) => &[esc!(
            "exec_to_impact",
            "establish concrete, non-disruptive impact from the proven execution: read an \
             application secret, reach a data store, or show access to another in-scope host"
        )],
        Some(Primitive::SecretExposure) => &[esc!(
            "secret_to_access",
            "use the exposed secret or credential to authenticate and reach the data or function \
             it protects, confirming it is live and in scope"
        )],
        Some(Primitive::OpenRedirect) => &[esc!(
            "redirect_to_takeover",
            "chain the open redirect into token or credential capture (an OAuth or SSO return URL \
             that leaks a code or token) or into server-side request forgery"
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_map_through_aliases() {
        for (c, p) in [
            ("sqli", Primitive::SqlInjection),
            ("SQL Injection", Primitive::SqlInjection),
            ("sql_injection", Primitive::SqlInjection),
            ("idor", Primitive::Authorization),
            ("broken-access-control", Primitive::Authorization),
            ("auth-bypass", Primitive::Authorization),
            ("lfi", Primitive::FileRead),
            ("path_traversal", Primitive::FileRead),
            ("ssrf", Primitive::Ssrf),
            ("file-upload", Primitive::FileUpload),
            ("stored-xss", Primitive::Xss),
            ("ssti", Primitive::TemplateInjection),
            ("xxe", Primitive::Xxe),
            ("os-command-injection", Primitive::CodeExecution),
            ("insecure-deserialization", Primitive::CodeExecution),
            ("info-disclosure", Primitive::SecretExposure),
            ("open_redirect", Primitive::OpenRedirect),
        ] {
            assert_eq!(primitive(c), Some(p), "{c}");
            assert!(!escalations(c).is_empty(), "{c} should open a step");
        }
    }

    #[test]
    fn specific_class_beats_a_substring() {
        // "ssti" contains no "ssrf"; make sure the forgery alias is not greedy.
        assert_eq!(primitive("ssti"), Some(Primitive::TemplateInjection));
        // An upload that leads to RCE is classed by the proven primitive.
        assert_eq!(
            primitive("unrestricted-file-upload"),
            Some(Primitive::FileUpload)
        );
    }

    #[test]
    fn unknown_or_low_value_classes_open_nothing() {
        for c in [
            "misconfig",
            "missing-header",
            "clickjacking",
            "cors",
            "",
            "verbose-error",
        ] {
            assert_eq!(primitive(c), None, "{c}");
            assert!(escalations(c).is_empty(), "{c}");
        }
    }

    #[test]
    fn names_are_unique_and_stable() {
        let mut names: Vec<&str> = [
            "sqli",
            "lfi",
            "ssrf",
            "file-upload",
            "xss",
            "ssti",
            "xxe",
            "rce",
            "secret",
            "open-redirect",
        ]
        .iter()
        .flat_map(|c| escalations(c).iter().map(|e| e.name))
        .collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count, "escalation names must be unique");
    }
}
