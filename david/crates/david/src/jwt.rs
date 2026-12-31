//! Reading a JSON Web Token and judging what is worth testing, all locally.
//!
//! Nothing here sends a request or decides a finding. It decodes the header
//! and claims, names the weaknesses worth trying with `http_request`, and for
//! an HS256 token tries a short list of common secrets, because a token signed
//! with a guessable secret can be forged outright.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;

/// Secrets weak enough that a token signed with one is as good as unsigned.
/// A short, generic list: this is a sanity check, not a cracking tool.
const WEAK_SECRETS: &[&str] = &[
    "secret",
    "secretkey",
    "secret_key",
    "password",
    "changeme",
    "change-me",
    "admin",
    "test",
    "jwt",
    "jwtsecret",
    "jwt_secret",
    "key",
    "private",
    "default",
    "supersecret",
    "super-secret",
    "mysecret",
    "token",
    "123456",
    "qwerty",
    "letmein",
    "s3cr3t",
    "P@ssw0rd",
];

pub struct Report {
    pub header: Value,
    pub claims: Value,
    pub alg: String,
    /// Weaknesses worth testing, each a line.
    pub leads: Vec<String>,
    /// The secret found, if an HS256 token was signed with a weak one.
    pub weak_secret: Option<String>,
}

fn decode_part(part: &str) -> Option<Value> {
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Reads a `header.payload.signature` token. `None` if it is not a JWT.
pub fn read(token: &str) -> Option<Report> {
    let token = token.trim().trim_start_matches("Bearer ").trim();
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let header = decode_part(parts[0])?;
    let claims = decode_part(parts[1])?;
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut leads = Vec::new();
    let mut weak_secret = None;

    match alg.to_ascii_uppercase().as_str() {
        "NONE" => leads.push(
            "alg is \"none\": test whether the server accepts this token with the signature \
             removed and alg set to none — if so, every claim is forgeable."
                .into(),
        ),
        a if a.starts_with("HS") => {
            leads.push(
                "HS* (symmetric): if the server also accepts an RS*/ES* public key as an HMAC \
                 secret (alg confusion), or the HMAC secret is guessable, the token is forgeable."
                    .into(),
            );
            if a == "HS256" {
                let signing_input = format!("{}.{}", parts[0], parts[1]);
                if let Some(found) = crack_hs256(&signing_input, parts[2]) {
                    leads.push(format!(
                        "the HS256 signature is valid under the common secret {found:?}: forge a \
                         token for another account or a higher role with it and show what is \
                         accepted. Control with an invalid signature, which must be refused."
                    ));
                    weak_secret = Some(found);
                }
            }
        }
        a if a.starts_with("RS") || a.starts_with("ES") || a.starts_with("PS") => leads.push(
            "asymmetric signature: test alg confusion (resubmit as HS256 signed with the server's \
             public key as the secret) and whether a key id (kid) or jku/x5u header can point the \
             server at a key you control."
                .into(),
        ),
        "" => {
            leads.push("no alg in the header: unusual; inspect how the server verifies it.".into())
        }
        other => leads.push(format!(
            "algorithm {other}: check how the server verifies it."
        )),
    }

    if header.get("kid").is_some() {
        leads.push(
            "a kid header is present: test path traversal and injection in it, since the server \
             uses it to choose the verification key."
                .into(),
        );
    }
    if header.get("jku").is_some() || header.get("x5u").is_some() {
        leads.push(
            "a jku/x5u header points at a key URL: test whether it can be pointed at a host you \
             control (in scope)."
                .into(),
        );
    }
    for claim in [
        "role", "roles", "admin", "is_admin", "scope", "scopes", "groups",
    ] {
        if claims.get(claim).is_some() {
            leads.push(format!(
                "the claims carry {claim:?}: if the signature is forgeable, raising it is a \
                 privilege escalation to prove across your own accounts."
            ));
            break;
        }
    }

    Some(Report {
        header,
        claims,
        alg,
        leads,
        weak_secret,
    })
}

/// The common secret the HS256 signature validates under, if any.
fn crack_hs256(signing_input: &str, signature: &str) -> Option<String> {
    let want = URL_SAFE_NO_PAD.decode(signature).ok()?;
    for secret in WEAK_SECRETS {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes any key length");
        mac.update(signing_input.as_bytes());
        if mac.verify_slice(&want).is_ok() {
            return Some((*secret).to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(header: &str, payload: &str, secret: &str) -> String {
        let h = URL_SAFE_NO_PAD.encode(header);
        let p = URL_SAFE_NO_PAD.encode(payload);
        let signing = format!("{h}.{p}");
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(signing.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{signing}.{sig}")
    }

    #[test]
    fn reads_header_and_claims() {
        let t = sign(
            r#"{"alg":"HS256","typ":"JWT"}"#,
            r#"{"sub":"u1","role":"user"}"#,
            "x",
        );
        let r = read(&t).unwrap();
        assert_eq!(r.alg, "HS256");
        assert_eq!(r.claims["sub"], "u1");
        assert!(r.leads.iter().any(|l| l.contains("role")));
    }

    #[test]
    fn finds_a_weak_hs256_secret_but_not_a_strong_one() {
        let weak = sign(r#"{"alg":"HS256"}"#, r#"{"sub":"a"}"#, "secret");
        assert_eq!(read(&weak).unwrap().weak_secret.as_deref(), Some("secret"));
        let strong = sign(
            r#"{"alg":"HS256"}"#,
            r#"{"sub":"a"}"#,
            "f8s9-Zx2Q-not-in-any-list-7731",
        );
        assert_eq!(read(&strong).unwrap().weak_secret, None);
    }

    #[test]
    fn flags_alg_none() {
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
        let p = URL_SAFE_NO_PAD.encode(r#"{"sub":"a"}"#);
        let r = read(&format!("{h}.{p}.")).unwrap();
        assert!(r.leads.iter().any(|l| l.contains("none")));
    }

    #[test]
    fn a_bearer_prefix_and_non_jwts() {
        let t = sign(r#"{"alg":"HS256"}"#, r#"{"a":1}"#, "k");
        assert!(read(&format!("Bearer {t}")).is_some());
        assert!(read("not.a.jwt").is_none());
        assert!(read("onlyonepart").is_none());
    }

    #[test]
    fn flags_kid_for_injection() {
        let t = sign(r#"{"alg":"HS256","kid":"../../key"}"#, r#"{"a":1}"#, "k");
        assert!(read(&t).unwrap().leads.iter().any(|l| l.contains("kid")));
    }
}
