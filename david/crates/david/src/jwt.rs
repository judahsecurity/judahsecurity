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

// ---------- keys the provider publishes ----------

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = vec![tag];
    match n {
        0..=127 => out.push(n as u8),
        128..=255 => out.extend([0x81, n as u8]),
        _ => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

fn pem(label: &str, der: &[u8]) -> String {
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// A published RSA key in the forms a server may hold it as text in.
fn key_texts(jwk: &Value) -> Vec<(&'static str, String)> {
    let number = |k: &str| -> Option<Vec<u8>> {
        let mut b = B64.decode(jwk[k].as_str()?.trim_end_matches('=')).ok()?;
        if b.first()? & 0x80 != 0 {
            b.insert(0, 0);
        }
        Some(der(2, &b))
    };
    let (Some(n), Some(e)) = (number("n"), number("e")) else {
        return Vec::new();
    };
    let rsa = der(0x30, &[n, e].concat());
    // The algorithm identifier of RSA, then the key as a bit string.
    let alg = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let bits = der(3, &[&[0u8][..], &rsa].concat());
    let public = pem("PUBLIC KEY", &der(0x30, &[&alg[..], &bits].concat()));
    vec![
        ("the published key", public.clone()),
        (
            "the published key without its last line break",
            public.trim_end().into(),
        ),
        ("the published key as PKCS#1", pem("RSA PUBLIC KEY", &rsa)),
    ]
}

/// Signs the claims with a key made here and puts that key into the header.
fn own_key(header: &Value, claims: &str) -> Option<String> {
    use aws_lc_rs::rsa::{KeyPair, KeySize};
    use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256};
    let pair = KeyPair::generate(KeySize::Rsa2048).ok()?;
    let key = pair.public_key();
    let n = B64.encode(key.modulus().big_endian_without_leading_zero());
    let e = B64.encode(key.exponent().big_endian_without_leading_zero());
    let mut h = header.clone();
    h["alg"] = json!("RS256");
    h["jwk"] = json!({"kty": "RSA", "n": n, "e": e, "alg": "RS256", "use": "sig"});
    if let Some(kid) = header.get("kid") {
        h["jwk"]["kid"] = kid.clone();
    }
    let signed = format!("{}.{claims}", B64.encode(h.to_string()));
    let mut sig = vec![0; pair.public_modulus_len()];
    let rng = aws_lc_rs::rand::SystemRandom::new();
    pair.sign(&RSA_PKCS1_SHA256, &rng, signed.as_bytes(), &mut sig)
        .ok()?;
    Some(format!("{signed}.{}", B64.encode(sig)))
}

/// What the provider announces: its keys, and remarks on its settings.
async fn provider(
    run: &Arc<Run>,
    intent: NodeId,
    base: &Base,
    issuer: Option<&str>,
) -> (Vec<Value>, Vec<String>) {
    let mut roots = vec![
        base.url
            .join("/")
            .map(|u| u.to_string())
            .unwrap_or_default(),
    ];
    if let Some(i) = issuer.filter(|i| run.net.check_url(i).is_ok()) {
        let i = format!("{}/", i.trim_end_matches('/'));
        if !roots.contains(&i) {
            roots.insert(0, i);
        }
    }
    let get = async |u: String| -> Option<Value> {
        let b = Base {
            method: "GET".into(),
            url: run.net.check_url(&u).ok()?.0,
            headers: vec![],
            body: None,
            identity: None,
        };
        let ex = fire(run, intent, &b).await.ok()?;
        (ex.status == Some(200))
            .then(|| serde_json::from_str(&ex.response_body).ok())
            .flatten()
    };
    let (mut keys, mut notes) = (Vec::new(), Vec::new());
    for root in roots {
        let meta = get(format!("{root}.well-known/openid-configuration")).await;
        let at = meta
            .as_ref()
            .and_then(|m| m["jwks_uri"].as_str())
            .map_or(format!("{root}.well-known/jwks.json"), str::to_string);
        if let Some(m) = &meta {
            notes.push(format!("provider {} announces itself", m["issuer"]));
            let has = |k: &str, v: &str| {
                m[k].as_array()
                    .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(v)))
            };
            if has("id_token_signing_alg_values_supported", "none") {
                notes.push("it offers unsigned tokens (alg none)".into());
            }
            if !has("code_challenge_methods_supported", "S256") {
                notes.push("it does not announce PKCE with S256".into());
            }
            if has("grant_types_supported", "password") {
                notes.push("it takes passwords directly (password grant)".into());
            }
            if let Some(r) = m["registration_endpoint"].as_str() {
                notes.push(format!("clients may be able to register themselves at {r}"));
            }
        }
        if let Some(k) = get(at).await.and_then(|d| d["keys"].as_array().cloned()) {
            keys.extend(k);
            break;
        }
    }
    (keys, notes)
}

fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rand::rng().fill_bytes(&mut b);
    b
}

/// The token without a valid signature, in the ways libraries have accepted.
fn forged(token: &str, keys: &[Value]) -> Option<Vec<(&'static str, String)>> {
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
    let mut all = vec![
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
    ];
    if header.get("kid").is_some() {
        // An empty file as the key, where kid is taken for a file name.
        let mut h = header.clone();
        h["alg"] = json!("HS256");
        h["kid"] = json!("../../../../../../../../dev/null");
        let signed = format!("{}.{claims}", B64.encode(h.to_string()));
        all.push((
            "kid naming an empty file",
            format!("{signed}.{}", hs256(b"", &signed)),
        ));
    }
    if header["alg"]
        .as_str()
        .is_some_and(|a| a.starts_with(['R', 'P', 'E']))
    {
        all.extend(own_key(&header, claims).map(|t| ("a key of our own in its header", t)));
        for (name, text) in keys
            .iter()
            .filter(|k| header["kid"].is_null() || k["kid"].is_null() || k["kid"] == header["kid"])
            .take(1)
            .flat_map(key_texts)
        {
            all.push((name, format!("{hs}.{}", hs256(text.as_bytes(), &hs))));
        }
    }
    Some(all)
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

    let header = part(&token, 0).unwrap_or_default();
    let claims = part(&token, 1).unwrap_or_default();
    let mut notes = vec![format!("alg {}", header["alg"])];
    for k in ["jku", "x5u"] {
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
    clear(run, intent, &base, "verify_jwt").await?;
    let mut keys = Vec::new();
    if header["alg"]
        .as_str()
        .is_some_and(|a| a.starts_with(['R', 'P', 'E']))
    {
        let (k, n) = provider(run, intent, &base, claims["iss"].as_str()).await;
        notes.extend(n);
        if k.is_empty() {
            notes.push("no published key was found, so it was not tried as an HS256 key".into());
        }
        keys = k;
    }
    let variants = forged(&token, &keys).ok_or("the token cannot be read")?;
    let weak = weak_key(&token);
    if let Some(k) = weak {
        notes.push(format!(
            "its signing key is {k:?}, so anyone can make a token for any user"
        ));
    }
    let notes = run.boundary.wrap("token", &notes.join("; "));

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
        let all = forged(&t, &[]).unwrap();
        assert_eq!(all.len(), 6);
        for (name, f) in all {
            assert_eq!(part(&f, 1), part(&t, 1), "{name}");
            assert!(!f.contains(signature), "{name}");
        }
    }
}
