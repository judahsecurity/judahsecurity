//! Whether the target checks the signature of the JWT it accepts: the same
//! request with no token, with a signature of zeros, with `alg: none`, and,
//! for a shared-secret signature, with a token signed with the secret if it is
//! a well-known one. Guessing the secret needs no request.

use std::sync::Arc;

use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use david_core::{Exchange, NodeId, Replayable};
use serde_json::{Value, json};

use super::{Base, sent_lines, status, telling_text};
use crate::identities::similarity;
use crate::run::Run;
use crate::tools::CheckJwtInput;

const MOST: usize = 6;

/// Secrets from documentation, tutorials and defaults.
const SECRETS: &[&str] = &[
    "secret",
    "secretkey",
    "secret_key",
    "secret-key",
    "secretKey",
    "mysecret",
    "mysecretkey",
    "my-secret",
    "my_secret_key",
    "supersecret",
    "super-secret",
    "supersecretkey",
    "super_secret_key",
    "your-256-bit-secret",
    "your-384-bit-secret",
    "your-512-bit-secret",
    "your_jwt_secret",
    "your-secret-key",
    "your-secret",
    "your_secret_key",
    "jwt",
    "jwtsecret",
    "jwt_secret",
    "jwt-secret",
    "JWT_SECRET",
    "jwt_secret_key",
    "jwtSecretKey",
    "key",
    "test",
    "testing",
    "password",
    "Password1",
    "changeme",
    "change-me",
    "change_me",
    "changeit",
    "admin",
    "root",
    "default",
    "example",
    "example_key",
    "private",
    "privatekey",
    "token",
    "tokensecret",
    "access_token_secret",
    "auth",
    "authsecret",
    "dev",
    "development",
    "local",
    "123456",
    "12345678",
    "1234567890",
    "qwerty",
    "abc123",
    "hello",
    "shhhhh",
    "shhhhhhared-secret",
    "a-string-secret-at-least-256-bits-long",
    "gutzuzz",
    "keyboard cat",
    "node",
    "express",
    "django-insecure",
    "laravel",
    "none",
    "null",
    "undefined",
    "",
];

struct Token {
    raw: String,
    header: Value,
    payload: String,
    signature: String,
}

impl Token {
    fn parse(raw: &str) -> Option<Self> {
        let mut p = raw.trim().split('.');
        let (h, payload, signature) = (p.next()?, p.next()?, p.next()?);
        if p.next().is_some() {
            return None;
        }
        let header: Value = serde_json::from_slice(&B64.decode(h).ok()?).ok()?;
        header.get("alg")?.as_str()?;
        Some(Self {
            raw: raw.trim().into(),
            header,
            payload: payload.into(),
            signature: signature.into(),
        })
    }

    fn alg(&self) -> &str {
        self.header["alg"].as_str().unwrap_or_default()
    }

    fn claims(&self) -> Option<Value> {
        serde_json::from_slice(&B64.decode(&self.payload).ok()?).ok()
    }

    fn header_with_alg(&self, alg: &str) -> String {
        let mut h = self.header.clone();
        h["alg"] = json!(alg);
        B64.encode(h.to_string())
    }

    /// Never made from the real signature, which would then show in the record.
    fn unsigned(&self) -> String {
        let signed = self.raw.rsplit_once('.').map_or("", |s| s.0);
        let len = B64.decode(&self.signature).map_or(32, |s| s.len().max(32));
        format!("{signed}.{}", B64.encode(vec![0u8; len]))
    }

    fn algorithm(&self) -> Option<hmac::Algorithm> {
        Some(match self.alg() {
            "HS256" => hmac::HMAC_SHA256,
            "HS384" => hmac::HMAC_SHA384,
            "HS512" => hmac::HMAC_SHA512,
            _ => return None,
        })
    }

    /// The well-known secret it is signed with, if it is one.
    fn weak_secret(&self) -> Option<&'static str> {
        let alg = self.algorithm()?;
        let signed = self.raw.rsplit_once('.')?.0;
        let signature = B64.decode(&self.signature).ok()?;
        SECRETS.iter().copied().find(|s| {
            let key = hmac::Key::new(alg, s.as_bytes());
            hmac::verify(&key, signed.as_bytes(), &signature).is_ok()
        })
    }

    /// The same claims with one more, signed with `secret`.
    fn signed_with(&self, secret: &str) -> Option<String> {
        let mut claims = self.claims()?;
        claims
            .as_object_mut()?
            .insert("jti".into(), json!("david-check"));
        let text = format!(
            "{}.{}",
            self.header_with_alg(self.alg()),
            B64.encode(claims.to_string())
        );
        let key = hmac::Key::new(self.algorithm()?, secret.as_bytes());
        let tag = hmac::sign(&key, text.as_bytes());
        Some(format!("{text}.{}", B64.encode(tag.as_ref())))
    }
}

/// Where a request carries the token: a header, or a cookie in one.
enum Spot {
    Header { name: String, prefix: String },
    Cookie(String),
}

fn find_token(headers: &[(String, String)]) -> Option<(Token, Vec<Spot>)> {
    let mut found: Option<Token> = None;
    let mut spots = Vec::new();
    let mut take = |raw: &str, spot: Spot| {
        let Some(t) = Token::parse(raw) else { return };
        if found.as_ref().is_none_or(|f| f.raw == t.raw) {
            found = Some(t);
            spots.push(spot);
        }
    };
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("cookie") {
            for (name, value) in v.split(';').filter_map(|c| c.split_once('=')) {
                take(value, Spot::Cookie(name.trim().into()));
            }
        } else {
            let at = v.rfind(' ').map_or(0, |p| p + 1);
            take(
                &v[at..],
                Spot::Header {
                    name: k.clone(),
                    prefix: v[..at].into(),
                },
            );
        }
    }
    Some((found?, spots))
}

/// Headers that carry `token` where the real one was.
fn carrying(spots: &[Spot], token: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut cookies = Vec::new();
    for s in spots {
        match s {
            Spot::Header { name, prefix } => out.push((name.clone(), format!("{prefix}{token}"))),
            Spot::Cookie(name) => cookies.push(format!("{name}={token}")),
        }
    }
    if !cookies.is_empty() {
        out.push(("Cookie".into(), cookies.join("; ")));
    }
    out
}

pub async fn check(run: &Arc<Run>, intent: NodeId, i: CheckJwtInput) -> Result<String, String> {
    let base = Base::new(run, intent, &i.request_id)?;
    let who = base.ex.identity.clone();
    let account = run.identities.resolve_name(who.as_deref())?;
    let carried = || {
        let mut headers = base.recipe.headers.clone();
        if let Some(id) = &account {
            id.apply(&mut headers);
        }
        headers
    };
    const NO_TOKEN: &str =
        "the request carries no JWT; name one that needs a session and was sent with as_identity";
    find_token(&carried()).ok_or(NO_TOKEN)?;
    base.leave("check_jwt", MOST).await?;
    // First, because an account whose session has ended signs in again here,
    // and an expired token is refused whoever signed it.
    let real = base.send(&base.recipe, who.as_deref()).await?;
    let headers = carried();
    let (token, spots) = find_token(&headers).ok_or(NO_TOKEN)?;

    // Everything of the request but its session.
    let bare: Vec<(String, String)> = base
        .recipe
        .headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("cookie")
                && !k.eq_ignore_ascii_case("authorization")
                && !spots
                    .iter()
                    .any(|s| matches!(s, Spot::Header { name, .. } if name.eq_ignore_ascii_case(k)))
        })
        .cloned()
        .collect();
    let with = |token: Option<&str>| Replayable {
        headers: bare
            .iter()
            .cloned()
            .chain(token.map(|t| carrying(&spots, t)).unwrap_or_default())
            .collect(),
        ..base.recipe.clone()
    };
    let url = base.ex.url.clone();
    let mut sent = vec![("the real token".to_string(), real.clone())];
    macro_rules! send {
        ($what:expr, $recipe:expr) => {{
            let e = base.send($recipe, None).await?;
            sent.push(($what.to_string(), e.clone()));
            e
        }};
    }

    // Offline, and worth telling whatever the target answers.
    let weak = token.weak_secret();
    let mut notes = vec![format!("algorithm {}", token.alg())];
    if let Some(c) = token.claims() {
        if c.get("exp").is_none() {
            notes.push("the token never expires (no exp claim)".into());
        }
        let names: Vec<&str> = c
            .as_object()
            .map(|o| o.keys().map(String::as_str).take(20).collect())
            .unwrap_or_default();
        notes.push(format!("claims: {}", names.join(", ")));
    }
    if let Some(s) = weak {
        notes.push(format!("SIGNED WITH A WELL-KNOWN SECRET: {s:?}"));
    }
    let notes = run.boundary.wrap("token", &notes.join("; "));
    let done = |verdict: String, sent: &[(String, Exchange)]| {
        Ok(format!(
            "check_jwt on {}: {verdict}\nToken: {notes}\nRequests:\n{}",
            base.ex.id,
            sent_lines(sent)
        ))
    };

    if !matches!(real.status, Some(200..=299)) {
        return done(
            format!(
                "INCONCLUSIVE: with the real token the answer is {}; the session may have expired",
                status(&real)
            ),
            &sent,
        );
    }
    let accepted = |e: &Exchange| {
        e.status == real.status && similarity(&e.response_body, &real.response_body) >= 0.9
    };
    let none = send!("no token", &with(None));
    if accepted(&none) {
        return done(
            "INCONCLUSIVE: the endpoint answers the same without a token; use one that needs it"
                .into(),
            &sent,
        );
    }
    let shown = |how: &str, forged: &Exchange, control: &Exchange| {
        let quote = match telling_text(&[&real, forged], &[control, &none], &[]) {
            Some(q) => format!(
                "Quote exactly the text between the markers:\n{}",
                run.boundary.wrap(&url, &q)
            ),
            None => "Quote text that only the accepted answer has (read_response)".into(),
        };
        let refused = if matches!(control.status, Some(401 | 403)) {
            String::new()
        } else {
            format!(
                " The control was answered {} and not 401 or 403, so the finding may stay \
                 unverified.",
                status(control)
            )
        };
        format!(
            "SHOWN: {how}, so anyone can write their own token.\nTo record it: vuln_type \
             auth-bypass, request_ids [\"{}\"], control_request_id \"{}\".{refused} {quote}",
            forged.id, control.id
        )
    };

    let zeros = send!("a signature of zeros", &with(Some(&token.unsigned())));
    if accepted(&zeros) {
        return done(shown("the signature is not checked", &zeros, &none), &sent);
    }
    for alg in ["none", "NONE"] {
        let forged = format!("{}.{}.", token.header_with_alg(alg), token.payload);
        let e = send!(format!("alg {alg}, no signature"), &with(Some(&forged)));
        if accepted(&e) {
            let how = format!("a token with alg {alg} and no signature is accepted");
            return done(shown(&how, &e, &zeros), &sent);
        }
    }
    if let Some(forged) = weak.and_then(|s| token.signed_with(s)) {
        let e = send!("signed with the well-known secret", &with(Some(&forged)));
        if accepted(&e) {
            let how = "a token signed here with the well-known secret is accepted";
            return done(shown(how, &e, &zeros), &sent);
        }
    }
    let other = headers.len() > bare.len() + spots.len()
        || headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("cookie") && v.contains(';'));
    let caveat = if other {
        " The account also sends other cookies or headers, which the forged requests leave out; \
         the refusals may come from that."
    } else {
        ""
    };
    done(
        format!(
            "NOT SHOWN: forged tokens are refused.{caveat} Not tested: signing with the public key \
             (RS256 to HS256), and the kid, jku and jwk header fields"
        ),
        &sent,
    )
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn hs256(claims: Value, secret: &str) -> String {
        let text = format!(
            "{}.{}",
            B64.encode(r#"{"alg":"HS256","typ":"JWT"}"#),
            B64.encode(claims.to_string())
        );
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        format!("{text}.{}", B64.encode(hmac::sign(&key, text.as_bytes())))
    }

    #[test]
    fn known_secrets_are_found_offline() {
        // The example of jwt.io's documentation, made elsewhere.
        let example = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let t = Token::parse(example).unwrap();
        assert_eq!(t.weak_secret(), Some("your-256-bit-secret"));
        let mine = Token::parse(&t.signed_with("secret").unwrap()).unwrap();
        assert_eq!(mine.weak_secret(), Some("secret"));
        let strong = Token::parse(&hs256(json!({"sub": 1}), "9f8a7b6c5d4e")).unwrap();
        assert_eq!(strong.weak_secret(), None);
        assert!(!strong.unsigned().contains(&strong.signature));
        assert!(Token::parse("a.b.c").is_none());
    }

    #[test]
    fn the_token_is_replaced_wherever_it_was() {
        let t = hs256(json!({"sub": 1}), "x");
        let headers = [
            ("Authorization".to_string(), format!("Bearer {t}")),
            ("Cookie".to_string(), format!("a=1; token={t}")),
        ];
        let (_, spots) = find_token(&headers).unwrap();
        let new = carrying(&spots, "T");
        assert_eq!(new[0].1, "Bearer T");
        assert_eq!(new[1], ("Cookie".into(), "token=T".into()));
        assert!(find_token(&[("Authorization".into(), "Bearer opaque".into())]).is_none());
    }
}
