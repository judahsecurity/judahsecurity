//! `verify_jwt`: does the server check the signature of the token it accepts?
//!
//! A recorded request that carries a JWT is repeated with the token's
//! signature changed in several ways. The claims stay the same, so nothing is
//! asked for that the session may not read already. The model gives a request
//! id and never sees the token.

use std::sync::{Arc, LazyLock};

use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use david_core::NodeId;
use rand::Rng as _;
use regex::Regex;
use serde_json::{Value, json};

use crate::probe::{Answer, Base, clear, fire};
use crate::run::Run;
use crate::tools::VerifyJwtInput;

static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*").expect("valid pattern")
});

/// Keys found in tutorials and defaults. Tried without sending anything.
const WEAK_KEYS: &[&str] = &[
    "secret",
    "secretkey",
    "secret_key",
    "secret-key",
    "mysecret",
    "my_secret",
    "my-secret",
    "jwt",
    "jwtsecret",
    "jwt_secret",
    "jwt-secret",
    "jwtkey",
    "your-256-bit-secret",
    "your_jwt_secret",
    "your-secret-key",
    "supersecret",
    "super_secret",
    "super-secret",
    "changeme",
    "changeit",
    "password",
    "passw0rd",
    "123456",
    "12345678",
    "1234567890",
    "admin",
    "test",
    "key",
    "private",
    "default",
    "token",
    "qwerty",
    "development",
    "dev",
    "example",
];

/// The JSON part of a token at `n` (0 the header, 1 the claims).
pub fn part(token: &str, n: usize) -> Option<Value> {
    serde_json::from_slice(&B64.decode(token.split('.').nth(n)?).ok()?).ok()
}

pub fn find(text: &str) -> Option<&str> {
    JWT.find_iter(text)
        .map(|m| m.as_str())
        .find(|t| part(t, 0).is_some_and(|h| h.get("alg").is_some()) && part(t, 1).is_some())
}

fn hs256(key: &[u8], signed: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    B64.encode(hmac::sign(&key, signed.as_bytes()))
}

/// The key of an HS256 token, if it is one everybody tries.
fn weak_key(token: &str) -> Option<&'static str> {
    if part(token, 0)?["alg"] != "HS256" {
        return None;
    }
    let (signed, signature) = token.rsplit_once('.')?;
    WEAK_KEYS
        .iter()
        .find(|k| hs256(k.as_bytes(), signed) == signature)
        .copied()
}

fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rand::rng().fill_bytes(&mut b);
    b
}

/// The token without a valid signature, in the ways libraries have accepted.
fn forged(token: &str) -> Option<Vec<(&'static str, String)>> {
    let header = part(token, 0)?;
    let mut parts = token.split('.');
    let (head, claims, signature) = (parts.next()?, parts.next()?, parts.next()?);
    let with_alg = |alg: &str| {
        let mut h = header.clone();
        h["alg"] = json!(alg);
        format!("{}.{claims}", B64.encode(h.to_string()))
    };
    let size = B64.decode(signature).map_or(32, |s| s.len().max(16));
    let hs = with_alg("HS256");
    Some(vec![
        // Random and not one byte changed: the record must not give the
        // account's token away.
        (
            "another signature",
            format!("{head}.{claims}.{}", B64.encode(random(size))),
        ),
        ("no signature", format!("{head}.{claims}.")),
        ("alg none", format!("{}.", with_alg("none"))),
        ("alg None", format!("{}.", with_alg("None"))),
        (
            "HS256 with an empty key",
            format!("{hs}.{}", hs256(b"", &hs)),
        ),
        (
            "HS256 with a random key",
            format!("{hs}.{}", hs256(&random(32), &hs)),
        ),
    ])
}

pub async fn verify(run: &Arc<Run>, intent: NodeId, i: VerifyJwtInput) -> Result<String, String> {
    let base = Base::load(run, &i.request_id)?;
    // The request as it goes out, with the account's session in it. The
    // variants are sent as nobody, since no account holds a forged token.
    let mut whole = base.clone();
    if let Some(id) = whole.identity.take() {
        id.apply(&mut whole.headers);
    }
    let token = whole
        .headers
        .iter()
        .find_map(|(_, v)| find(v))
        .map(str::to_string)
        .ok_or("the request carries no JWT in a header or cookie")?;
    let with = |new: &str| {
        let mut b = whole.clone();
        for (_, v) in &mut b.headers {
            *v = v.replace(&token, new);
        }
        b
    };
    let mut bare = whole.clone();
    bare.headers.retain(|(_, v)| !v.contains(&token));
    let variants = forged(&token).ok_or("the token cannot be read")?;

    let header = part(&token, 0).unwrap_or_default();
    let claims = part(&token, 1).unwrap_or_default();
    let mut notes = vec![format!("alg {}", header["alg"])];
    for k in ["kid", "jku", "x5u", "jwk"] {
        if header.get(k).is_some() {
            notes.push(format!("header has {k}, which is not tested here"));
        }
    }
    match (claims["exp"].as_i64(), claims["iat"].as_i64()) {
        (None, _) => notes.push("it never expires (no exp)".into()),
        (Some(e), Some(i)) if e - i > 30 * 86_400 => {
            notes.push(format!("it is valid for {} days", (e - i) / 86_400))
        }
        _ => {}
    }
    let weak = weak_key(&token);
    if let Some(k) = weak {
        notes.push(format!(
            "its signing key is {k:?}, so anyone can make a token for any user"
        ));
    }
    let notes = run.boundary.wrap("token", &notes.join("; "));

    clear(run, intent, &base, "verify_jwt").await?;
    let good = fire(run, intent, &base).await?;
    let normal = Answer::of(&good, &[]);
    if !matches!(good.status, Some(200..=299)) {
        return Ok(format!(
            "verdict: inconclusive. The request itself now gets {} ({}): the session may have \
             ended.\n{notes}",
            good.status.map_or("no answer".into(), |s| s.to_string()),
            good.id
        ));
    }
    let like = |a: &david_core::Exchange| {
        a.status == good.status
            && crate::identities::similarity(&a.response_body, &good.response_body) >= 0.9
    };
    let without = fire(run, intent, &bare).await?;
    let junk = fire(run, intent, &with("not.a.token")).await?;
    if without.status.is_none() || junk.status.is_none() {
        return Ok(format!(
            "verdict: inconclusive. A control got no answer ({}, {}).\n{notes}",
            without.id, junk.id
        ));
    }
    if like(&without) || like(&junk) {
        return Ok(format!(
            "verdict: not_decisive. The answer does not depend on the token: without one {} ({}), \
             with one that is none {} ({}). Give a request that only works when logged in.\n{notes}",
            without.status.unwrap_or(0),
            without.id,
            junk.status.unwrap_or(0),
            junk.id
        ));
    }

    let mut lines = Vec::new();
    let mut taken = Vec::new();
    let mut lost = false;
    for (name, forged) in variants {
        let b = with(&forged);
        let a = fire(run, intent, &b).await?;
        let status = a.status.map_or("no answer".into(), |s| s.to_string());
        lost |= a.status.is_none_or(|s| s >= 500 || s == 429);
        if like(&a) {
            let again = fire(run, intent, &b).await?;
            if like(&again) {
                lines.push(format!("{name}: ACCEPTED twice ({}, {})", a.id, again.id));
                taken.push((name, a.id));
                continue;
            }
        }
        lines.push(format!("{name}: {status} ({})", a.id));
    }
    let after = fire(run, intent, &base).await?;
    let verdict = if !like(&after) {
        format!(
            "inconclusive. The request itself no longer gets its answer ({}), so refusals decide \
             nothing",
            after.id
        )
    } else if let Some((name, id)) = taken.first() {
        format!(
            "confirmed. The server accepts a token with {name}, so anyone can act as any user. To \
             record it as auth-bypass, cite {id}, quote private data from its response, and give \
             {} as control",
            junk.id
        )
    } else if weak.is_some() {
        "confirmed offline. The signing key is a well-known one".into()
    } else if lost {
        "inconclusive. Some forged tokens got an error instead of a refusal".into()
    } else {
        "not_detected. Every forged token was refused".into()
    };
    Ok(format!(
        "verdict: {verdict}.\nnormal: {} ({})\n{}\n{notes}",
        normal.status.unwrap_or(0),
        normal.id,
        lines.join("\n")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(key: &[u8]) -> String {
        let signed = format!(
            "{}.{}",
            B64.encode(r#"{"alg":"HS256","typ":"JWT"}"#),
            B64.encode(r#"{"sub":"1234567890"}"#)
        );
        format!("{signed}.{}", hs256(key, &signed))
    }

    #[test]
    fn tokens_are_found_and_weak_keys_named() {
        let t = token(b"secret");
        assert_eq!(find(&format!("Bearer {t}")), Some(t.as_str()));
        assert_eq!(find("Bearer eyJabcdefgh.ijk.lmn"), None);
        assert_eq!(weak_key(&t), Some("secret"));
        assert_eq!(weak_key(&token(b"k3v9-not-in-the-list")), None);
    }

    #[test]
    fn forged_tokens_keep_the_claims_and_not_the_signature() {
        let t = token(b"k");
        let signature = t.rsplit('.').next().unwrap();
        let all = forged(&t).unwrap();
        assert_eq!(all.len(), 6);
        for (name, f) in all {
            assert_eq!(part(&f, 1), part(&t, 1), "{name}");
            assert!(!f.contains(signature), "{name}");
        }
    }
}
