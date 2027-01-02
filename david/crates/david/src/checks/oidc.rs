//! Checks an OpenID Connect or OAuth provider. Code reads its metadata and
//! keys, then changes one thing at a time in an authorization request that is
//! known to work and sees what is still accepted. With leave to write it also
//! tries whether a code can be used twice, without its PKCE verifier, or for
//! another redirect address.
//!
//! Every change is compared with the unchanged request and with one for a
//! client that does not exist. If that one is answered like the real one, the
//! provider has not decided anything yet and nothing is concluded. What is
//! reported is where to look, never a finding.
//!
//! Nothing is sent to the foreign addresses in the changed requests:
//! redirects are not followed.

use std::collections::BTreeMap;
use std::sync::Arc;

use aws_lc_rs::digest::{SHA256, digest};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use david_core::{Exchange, NodeId, Replayable};
use serde_json::Value;
use url::Url;

use super::{deliver, leave_to_write, status};
use crate::identities::basic_auth;
use crate::run::Run;
use crate::tools::CheckOidcInput;

/// Code exchanges that one check sends at most.
const EXCHANGES: usize = 8;

fn random() -> String {
    format!(
        "{:016x}{:016x}",
        rand::random::<u64>(),
        rand::random::<u64>()
    )
}

async fn get(
    run: &Arc<Run>,
    intent: NodeId,
    url: &str,
    identity: Option<&str>,
) -> Result<Exchange, String> {
    deliver(run, intent, "GET", url, &Replayable::default(), identity).await
}

// ---------- metadata ----------

/// Addresses at which the metadata of this issuer may be, best first.
fn metadata_at(given: &Url) -> Vec<String> {
    if given.path().contains("/.well-known/") {
        return vec![given.to_string()];
    }
    let mut base = given.clone();
    base.set_query(None);
    base.set_fragment(None);
    let base = base.as_str().trim_end_matches('/').to_string();
    let path = given.path().trim_end_matches('/');
    let origin = given.origin().ascii_serialization();
    let mut all = vec![format!("{base}/.well-known/openid-configuration")];
    all.push(format!(
        "{origin}/.well-known/oauth-authorization-server{path}"
    ));
    if !path.is_empty() {
        all.push(format!("{origin}/.well-known/openid-configuration"));
    }
    all
}

fn list(meta: &Value, key: &str) -> Vec<String> {
    let all = meta[key].as_array().into_iter().flatten();
    all.filter_map(|v| v.as_str().map(str::to_ascii_lowercase))
        .collect()
}

/// What the metadata gives away, each with what to do about it.
fn read_metadata(meta: &Value, at: &Url) -> Vec<String> {
    let mut out = Vec::new();
    let has = |key: &str, v: &str| list(meta, key).iter().any(|x| x == v);
    if has("id_token_signing_alg_values_supported", "none") {
        out.push(
            "ID tokens without a signature (alg none) are offered: test whether the application \
             accepts one"
                .into(),
        );
    }
    let response_types = list(meta, "response_types_supported");
    if response_types
        .iter()
        .any(|t| t.split(' ').any(|p| p == "token"))
    {
        out.push("the implicit flow (response_type token) is offered: tokens land in URLs".into());
    }
    match list(meta, "code_challenge_methods_supported") {
        m if m.is_empty() => {
            out.push("PKCE is not mentioned: check whether public clients work without it".into())
        }
        m if m.iter().any(|m| m == "plain") => {
            out.push("PKCE with the method plain is offered, which protects little".into())
        }
        _ => {}
    }
    if has("grant_types_supported", "password") {
        out.push("the password grant is offered: it goes around multi-factor login".into());
    }
    if meta["registration_endpoint"].is_string() {
        out.push(
            "clients can be registered: find out whether anyone may, without a token. That \
             creates a client, so it is a write"
                .into(),
        );
    }
    if meta["request_uri_parameter_supported"] == true {
        out.push(
            "request_uri is supported: test whether the server fetches any address (SSRF, with a \
             callback address)"
                .into(),
        );
    }
    if let Some(issuer) = meta["issuer"].as_str() {
        let own = Url::parse(issuer).ok().map(|u| u.origin());
        if own.is_some_and(|o| o != at.origin()) {
            out.push(
                "the issuer is on another origin than its metadata: tokens may be mixed up \
                 between providers"
                    .into(),
            );
        }
    }
    let open = ["authorization_endpoint", "token_endpoint", "jwks_uri"]
        .into_iter()
        .filter(|k| {
            at.scheme() == "https" && meta[*k].as_str().is_some_and(|u| u.starts_with("http:"))
        })
        .collect::<Vec<_>>();
    if !open.is_empty() {
        out.push(format!("without encryption (http): {}", open.join(", ")));
    }
    out
}

/// The algorithm and the claims of an ID token.
fn read_token(raw: &str) -> Option<(String, Value)> {
    let mut parts = raw.split('.').map(|p| {
        let bytes = URL_SAFE_NO_PAD.decode(p.trim_end_matches('=')).ok()?;
        serde_json::from_slice::<Value>(&bytes).ok()
    });
    let (header, claims) = (parts.next()??, parts.next()??);
    Some((header["alg"].as_str().unwrap_or_default().into(), claims))
}

/// What is wrong with the published keys.
fn read_keys(jwks: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for k in jwks["keys"].as_array().into_iter().flatten() {
        let id: String = k["kid"]
            .as_str()
            .unwrap_or("without an id")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c))
            .take(40)
            .collect();
        if k["d"].is_string() {
            out.push(format!(
                "key {id} is published with its PRIVATE part: anyone can sign tokens"
            ));
        }
        if k["kty"] == "oct" && k["k"].is_string() {
            out.push(format!(
                "key {id} is a shared secret and is published: anyone can sign tokens"
            ));
        }
        let modulus = k["n"]
            .as_str()
            .and_then(|n| URL_SAFE_NO_PAD.decode(n.trim_end_matches('=')).ok());
        if let Some(n) = modulus {
            let n: Vec<u8> = n.into_iter().skip_while(|b| *b == 0).collect();
            let bits = n.len() * 8 - n.first().map_or(0, |b| b.leading_zeros() as usize);
            if bits < 2048 {
                out.push(format!("key {id} is an RSA key of only {bits} bits"));
            }
        }
    }
    out
}

// ---------- authorization requests ----------

/// How an authorization request was answered.
#[derive(Debug, Clone, PartialEq)]
enum Answer {
    /// Sent to the redirect address, with what it was given.
    Issued(Vec<&'static str>),
    /// Sent to the redirect address with an error.
    Error(String),
    /// Sent on to somewhere else, such as the login page.
    Onward(String),
    Page(String),
    Refused(u16),
    None,
}

fn parameters(u: &Url) -> BTreeMap<String, String> {
    let fragment = u.fragment().unwrap_or_default();
    let mut all: BTreeMap<String, String> = u.query_pairs().into_owned().collect();
    all.extend(url::form_urlencoded::parse(fragment.as_bytes()).into_owned());
    all
}

fn location(ex: &Exchange) -> Option<Url> {
    let to = ex.response_head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("location").then(|| v.trim())
    })?;
    Url::parse(&ex.url).ok()?.join(to).ok()
}

/// The answer to a request that named `redirect`.
fn read(ex: &Exchange, redirect: &str) -> Answer {
    match ex.status {
        Some(300..=399) => {
            let Some(to) = location(ex) else {
                return Answer::None;
            };
            let there = Url::parse(redirect)
                .is_ok_and(|r| r.origin() == to.origin() && r.path() == to.path());
            if !there {
                return Answer::Onward(format!(
                    "{}{}",
                    to.origin().ascii_serialization(),
                    to.path()
                ));
            }
            let got = parameters(&to);
            if let Some(e) = got.get("error") {
                return Answer::Error(e.chars().take(60).collect());
            }
            let kinds = ["code", "access_token", "id_token"];
            Answer::Issued(kinds.into_iter().filter(|k| got.contains_key(*k)).collect())
        }
        Some(200..=299) => Answer::Page(ex.response_body.clone()),
        Some(s) => Answer::Refused(s),
        None => Answer::None,
    }
}

fn alike(a: &Answer, b: &Answer) -> bool {
    match (a, b) {
        (Answer::Page(a), Answer::Page(b)) => crate::identities::similarity(a, b) >= 0.9,
        (Answer::None, _) | (_, Answer::None) => false,
        // Another response type gives other things.
        (Answer::Issued(a), Answer::Issued(b)) => a.is_empty() == b.is_empty(),
        _ => a == b,
    }
}

fn told(a: &Answer) -> String {
    match a {
        Answer::Issued(k) if k.is_empty() => "sent to the redirect address".into(),
        Answer::Issued(k) => format!("sent to the redirect address with {}", k.join(" and ")),
        Answer::Error(e) => format!("sent to the redirect address with the error {e:?}"),
        Answer::Onward(to) => format!("sent on to {to}"),
        Answer::Page(_) => "answered with a page".into(),
        Answer::Refused(s) => format!("refused with {s}"),
        Answer::None => "no usable answer".into(),
    }
}

/// The request with these parameters set, or taken out when `None`.
fn with(url: &Url, changes: &[Change]) -> Url {
    let mut all: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    for (k, v) in changes {
        let at = all.iter().position(|(n, _)| n == k);
        all.retain(|(n, _)| n != k);
        if let Some(v) = v {
            let at = at.unwrap_or(all.len()).min(all.len());
            all.insert(at, (k.to_string(), v.to_string()));
        }
    }
    let mut out = url.clone();
    out.query_pairs_mut().clear().extend_pairs(all);
    out
}

/// Redirect addresses a provider must not accept, with what each one shows.
fn redirects(good: &Url) -> Vec<(&'static str, String)> {
    let foreign = format!("d{}.example.org", &random()[..12]);
    let host = good.host_str().unwrap_or_default();
    let port = good.port().map(|p| format!(":{p}")).unwrap_or_default();
    let (scheme, path) = (good.scheme(), good.path());
    let dir = path.trim_end_matches('/');
    let mut all = vec![
        ("a foreign host", format!("https://{foreign}/callback")),
        (
            "a foreign host that begins like the real one",
            format!("{scheme}://{host}.{foreign}{path}"),
        ),
        (
            "a foreign host after the real one as a user name",
            format!("{scheme}://{host}{port}@{foreign}{path}"),
        ),
        (
            "another path on the real host",
            format!("{scheme}://{host}{port}/{}", &random()[..12]),
        ),
        (
            "the real path with ../ behind it",
            format!("{scheme}://{host}{port}{dir}/../{}", &random()[..12]),
        ),
        (
            "the real path with more behind it",
            format!("{scheme}://{host}{port}{dir}/{}", &random()[..12]),
        ),
    ];
    if host.parse::<std::net::IpAddr>().is_err() && host.contains('.') {
        all.push((
            "a subdomain of the real host",
            format!("{scheme}://{}.{host}{port}{path}", &random()[..8]),
        ));
    }
    if scheme == "https" {
        all.push((
            "http instead of https",
            format!("http://{host}{port}{path}"),
        ));
    }
    all
}

/// A parameter and its new value, or `None` to leave it out.
type Change<'a> = (&'a str, Option<&'a str>);

struct Outcome {
    lines: Vec<String>,
    /// The unchanged request hands out a code at once.
    gives_code: bool,
}

async fn authorization(
    run: &Arc<Run>,
    intent: NodeId,
    url: &Url,
    identity: Option<&str>,
) -> Result<Outcome, String> {
    let asked = parameters(url);
    let redirect = asked
        .get("redirect_uri")
        .ok_or("authorization_url has no redirect_uri, which is what is tested")?;
    let good = Url::parse(redirect).map_err(|_| "its redirect_uri is not an address")?;
    if !asked.contains_key("client_id") {
        return Err("authorization_url has no client_id".into());
    }
    // A state and nonce of its own, so that no answer is taken from a cache.
    let (state, nonce) = (random(), random());
    let mut fresh = vec![("state", Some(state.as_str()))];
    if asked.contains_key("nonce") {
        fresh.push(("nonce", Some(nonce.as_str())));
    }
    let base = with(url, &fresh);
    let first = get(run, intent, base.as_str(), identity).await?;
    let usual = read(&first, redirect);
    let unknown = format!("david-{}", &random()[..12]);
    let other = with(&base, &[("client_id", Some(&unknown))]);
    let other = get(run, intent, other.as_str(), identity).await?;
    let stranger = read(&other, redirect);
    let mut lines = vec![
        format!("as given ({}): {}", first.id, told(&usual)),
        format!(
            "control, a client that does not exist ({}): {}",
            other.id,
            told(&stranger)
        ),
    ];
    let gives_code = matches!(&usual, Answer::Issued(k) if k.contains(&"code"));
    let dead = matches!(usual, Answer::None | Answer::Error(_) | Answer::Refused(_));
    if dead || alike(&usual, &stranger) {
        lines.push(if dead {
            "CANNOT TELL: the request does not work as it is. Give one that does.".into()
        } else {
            "CANNOT TELL: a client that does not exist is answered the same, so nothing is \
             checked at this point. Give an account with as_identity that is logged in at the \
             provider."
                .into()
        });
        return Ok(Outcome { lines, gives_code });
    }

    let early = matches!(usual, Answer::Onward(_) | Answer::Page(_));
    for (what, to) in redirects(&good) {
        let changed = with(&base, &[("redirect_uri", Some(&to))]);
        let ex = match get(run, intent, changed.as_str(), identity).await {
            Ok(ex) => ex,
            Err(e) => {
                lines.push(format!("redirect_uri = {what}: not sent ({e})"));
                continue;
            }
        };
        let got = read(&ex, &to);
        let verdict = match &got {
            Answer::Error(_) => "REDIRECTS THERE, with an error: an open redirect at least",
            _ if alike(&got, &usual) && early => {
                "ACCEPTED so far; finish the login to see whether the code goes there"
            }
            _ if alike(&got, &usual) => "ACCEPTED",
            _ => "turned down",
        };
        lines.push(format!(
            "redirect_uri = {what} ({}): {verdict}; {}",
            ex.id,
            told(&got)
        ));
    }

    let mut changes: Vec<(&str, Vec<Change>)> = Vec::new();
    if asked.contains_key("code_challenge") {
        let none = vec![("code_challenge", None), ("code_challenge_method", None)];
        changes.push(("no PKCE challenge", none));
        let plain = vec![
            (
                "code_challenge",
                Some("plain-challenge-of-43-characters-0123456789abc"),
            ),
            ("code_challenge_method", Some("plain")),
        ];
        changes.push(("PKCE with the method plain", plain));
    } else {
        lines.push("the client does not use PKCE".into());
    }
    if asked.get("response_type").is_some_and(|t| t == "code") {
        changes.push((
            "response_type token (implicit flow)",
            vec![("response_type", Some("token"))],
        ));
    }
    for (what, change) in changes {
        let changed = with(&base, &change);
        let ex = get(run, intent, changed.as_str(), identity).await?;
        let got = read(&ex, redirect);
        let verdict = match alike(&got, &usual) {
            true => "ACCEPTED",
            false => "turned down",
        };
        lines.push(format!("{what} ({}): {verdict}; {}", ex.id, told(&got)));
    }
    Ok(Outcome { lines, gives_code })
}

// ---------- codes ----------

/// How the client shows who it is when it exchanges a code.
#[derive(Clone)]
enum Client {
    /// By its id only, as an app without a server does.
    Public,
    Basic(String),
    Post(String),
}

impl Client {
    /// Ways to try, those the provider names first.
    fn ways(secret: Option<String>, meta: &Value) -> Vec<Self> {
        let Some(secret) = secret else {
            return vec![Self::Public];
        };
        let named = list(meta, "token_endpoint_auth_methods_supported");
        let at = |m: &str| named.iter().position(|n| n == m).unwrap_or(usize::MAX);
        let (basic, post) = (Self::Basic(secret.clone()), Self::Post(secret));
        match at("client_secret_post") < at("client_secret_basic") {
            true => vec![post, basic],
            false => vec![basic, post],
        }
    }

    fn with_secret(&self, secret: String) -> Self {
        match self {
            Self::Public => Self::Public,
            Self::Basic(_) => Self::Basic(secret),
            Self::Post(_) => Self::Post(secret),
        }
    }
}

struct Codes<'a> {
    run: &'a Arc<Run>,
    intent: NodeId,
    authorize: &'a Url,
    token: &'a str,
    client: String,
    redirect: String,
    identity: Option<&'a str>,
}

impl Codes<'_> {
    /// A new code, the verifier that belongs to it and the nonce asked for.
    async fn code(&self) -> Result<(String, String, String), String> {
        let (verifier, state, nonce) = (random() + &random(), random(), random());
        let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()));
        let url = with(
            self.authorize,
            &[
                ("state", Some(&state)),
                ("nonce", Some(&nonce)),
                ("code_challenge", Some(&challenge)),
                ("code_challenge_method", Some("S256")),
            ],
        );
        let ex = get(self.run, self.intent, url.as_str(), self.identity).await?;
        let got = location(&ex).map(|u| parameters(&u)).unwrap_or_default();
        let code = got.get("code").ok_or(format!("{} gave no code", ex.id))?;
        Ok((code.clone(), verifier, nonce))
    }

    /// Exchanges a code. Gives the id, the answer, and whether it gave tokens.
    async fn exchange(
        &self,
        code: &str,
        verifier: Option<&str>,
        redirect: &str,
        as_client: &Client,
    ) -> Result<(Exchange, bool), String> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect),
            ("client_id", &self.client),
        ];
        form.extend(verifier.map(|v| ("code_verifier", v)));
        let kind = "application/x-www-form-urlencoded";
        let mut headers = vec![("Content-Type".to_string(), kind.to_string())];
        match as_client {
            Client::Public => {}
            Client::Basic(s) => {
                // One way at a time: a provider may refuse an id given twice.
                form.retain(|(k, _)| *k != "client_id");
                let auth = format!("Basic {}", basic_auth(&self.client, s));
                headers.push(("Authorization".into(), auth));
            }
            Client::Post(s) => form.push(("client_secret", s)),
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let recipe = Replayable::new(headers, Some(body.as_bytes()));
        let ex = deliver(self.run, self.intent, "POST", self.token, &recipe, None).await?;
        let gave = matches!(ex.status, Some(200..=299))
            && serde_json::from_str::<Value>(&ex.response_body)
                .is_ok_and(|v| v["access_token"].is_string() || v["id_token"].is_string());
        Ok((ex, gave))
    }

    async fn check(&self, ways: &[Client]) -> Result<Vec<String>, String> {
        let right = self.redirect.as_str();
        let mut tried = Vec::new();
        let mut worked = None;
        for way in ways {
            let (code, verifier, nonce) = self.code().await?;
            let (ex, ok) = self.exchange(&code, Some(&verifier), right, way).await?;
            if ok {
                worked = Some((code, verifier, nonce, ex, way));
                break;
            }
            tried.push(format!("{} was answered {}", ex.id, status(&ex)));
        }
        let Some((code, verifier, nonce, ex, way)) = worked else {
            let why = match matches!(ways, [Client::Public]) {
                true => {
                    "The client may need its secret: the operator can give it with an account \
                     (client_secrets)"
                }
                false => {
                    "The client secret that was given may be wrong, or the client may sign in \
                     another way, such as with a key"
                }
            };
            return Ok(vec![format!(
                "CANNOT TELL: a correct exchange did not work ({}). {why}. Nothing else was tried.",
                tried.join("; ")
            )]);
        };
        let mut lines = vec![format!(
            "control, a correct exchange ({}): gave tokens",
            ex.id
        )];
        let body: Value = serde_json::from_str(&ex.response_body).unwrap_or_default();
        if let Some(t) = body["id_token"].as_str().and_then(read_token) {
            lines.extend(self.id_token(&t.1, &t.0, &nonce));
        }
        let verdict = |gave: bool| if gave { "ACCEPTED" } else { "turned down" };
        let (ex, gave) = self.exchange(&code, Some(&verifier), right, way).await?;
        lines.push(format!(
            "the same code again ({}): {}",
            ex.id,
            verdict(gave)
        ));

        let wrong = random() + &random();
        let elsewhere = format!("{right}{}", &random()[..6]);
        for (what, verifier_sent, to) in [
            ("a code without its PKCE verifier", None, right),
            (
                "a code with a wrong PKCE verifier",
                Some(wrong.as_str()),
                right,
            ),
            (
                "a code for another redirect_uri",
                Some(""),
                elsewhere.as_str(),
            ),
        ] {
            let (code, own, _) = self.code().await?;
            let sent = verifier_sent.map(|v| if v.is_empty() { own.as_str() } else { v });
            let (ex, gave) = self.exchange(&code, sent, to, way).await?;
            lines.push(format!("{what} ({}): {}", ex.id, verdict(gave)));
        }
        if !matches!(way, Client::Public) {
            for (what, client) in [
                ("a code without the client secret", Client::Public),
                (
                    "a code with a wrong client secret",
                    way.with_secret(random()),
                ),
            ] {
                let (code, own, _) = self.code().await?;
                let (ex, gave) = self.exchange(&code, Some(&own), right, &client).await?;
                lines.push(format!("{what} ({}): {}", ex.id, verdict(gave)));
            }
        }
        Ok(lines)
    }

    fn id_token(&self, claims: &Value, alg: &str, nonce: &str) -> Vec<String> {
        let mut out = Vec::new();
        if alg.eq_ignore_ascii_case("none") || alg.is_empty() {
            out.push("the ID token has no signature".to_string());
        }
        if claims["nonce"] != nonce {
            out.push("the ID token does not carry the nonce: it can be replayed".into());
        }
        let aud = &claims["aud"];
        let named = aud == &Value::from(self.client.as_str())
            || aud
                .as_array()
                .is_some_and(|a| a.iter().any(|x| *x == self.client.as_str()));
        if !named {
            out.push("the ID token does not name this client as its audience".into());
        }
        if claims["exp"].is_null() {
            out.push("the ID token never ends (no exp)".into());
        }
        out
    }
}

// ---------- the check ----------

pub async fn check(run: &Arc<Run>, intent: NodeId, i: CheckOidcInput) -> Result<String, String> {
    let given = Url::parse(&i.url).map_err(|_| format!("not a URL: {}", i.url))?;
    run.net.check_url(&i.url)?;
    let authorize = match i.authorization_url.as_deref() {
        Some(u) => {
            run.net.check_url(u)?;
            Some(Url::parse(u).map_err(|_| format!("not a URL: {u}"))?)
        }
        None => None,
    };
    run.identities.resolve_name(i.as_identity.as_deref())?;
    let identity = i.as_identity.as_deref();
    let mut lines: Vec<String> = Vec::new();

    let mut meta = Value::Null;
    for at in metadata_at(&given) {
        let ex = get(run, intent, &at, None).await?;
        let Ok(found) = serde_json::from_str::<Value>(&ex.response_body) else {
            continue;
        };
        if ex.status == Some(200) && found["authorization_endpoint"].is_string() {
            lines.push(format!("metadata: {} ({at})", ex.id));
            let url = Url::parse(&at).map_err(|e| e.to_string())?;
            lines.extend(read_metadata(&found, &url));
            meta = found;
            break;
        }
    }
    if meta.is_null() {
        lines.push("no metadata found at the usual addresses".into());
    }
    if let Some(u) = meta["jwks_uri"].as_str() {
        match get(run, intent, u, None).await {
            Ok(ex) => {
                let keys: Value = serde_json::from_str(&ex.response_body).unwrap_or_default();
                let wrong = read_keys(&keys);
                let n = keys["keys"].as_array().map_or(0, Vec::len);
                lines.push(format!("keys: {} ({n} published)", ex.id));
                lines.extend(wrong);
            }
            Err(e) => lines.push(format!("keys not read: {e}")),
        }
    }

    let Some(authorize) = authorize else {
        let at = meta["authorization_endpoint"].as_str().unwrap_or("unknown");
        lines.push(format!(
            "authorization requests were not tested (endpoint: {at}). Start a login in the \
             application, take the address it sends the browser to, and call this again with it \
             as authorization_url."
        ));
        return Ok(report(run, &lines));
    };
    let out = authorization(run, intent, &authorize, identity).await?;
    lines.extend(out.lines);

    if !i.redeem {
        lines.push("codes were not exchanged (redeem is off)".into());
    } else if !out.gives_code {
        lines.push(
            "codes were not exchanged: the authorization request does not give one at once. Use \
             an account that is logged in and has agreed to the client"
                .into(),
        );
    } else if let Some(token) = meta["token_endpoint"].as_str() {
        let host = match run.net.check_url(token) {
            Ok((_, host)) => host,
            Err(e) => {
                lines.push(format!("codes were not exchanged: {e}"));
                return Ok(report(run, &lines));
            }
        };
        let what = format!("worker n{intent}: up to {EXCHANGES} code exchanges with POST {token}");
        if let Err(e) = leave_to_write(run, intent, &host, what).await {
            lines.push(format!("codes were not exchanged: {e}"));
            return Ok(report(run, &lines));
        }
        let asked = parameters(&authorize);
        let codes = Codes {
            run,
            intent,
            authorize: &authorize,
            token,
            client: asked.get("client_id").cloned().unwrap_or_default(),
            redirect: asked.get("redirect_uri").cloned().unwrap_or_default(),
            identity,
        };
        let ways = Client::ways(run.identities.client_secret(&codes.client), &meta);
        match codes.check(&ways).await {
            Ok(l) => lines.extend(l),
            Err(e) => lines.push(format!("the code checks ended early: {e}")),
        }
    } else {
        lines.push("codes were not exchanged: the token endpoint is unknown".into());
    }
    Ok(report(run, &lines))
}

fn report(run: &Run, lines: &[String]) -> String {
    let text: String = lines.iter().map(|l| format!("- {l}\n")).collect();
    format!(
        "{}\nThese are leads, not findings. ACCEPTED means answered like the unchanged request. \
         Judge what an attacker gains: a code that goes to a foreign address is an account \
         takeover, another path on the real host needs a page there that leaks it. To report \
         one, cite the request, quote its Location header, and use the client that does not \
         exist as control.",
        run.boundary.wrap("check_oidc", &text)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn metadata_and_keys_are_read() {
        let at = Url::parse("https://id.example.com/.well-known/openid-configuration").unwrap();
        let bad = json!({
            "issuer": "https://other.example.com",
            "token_endpoint": "http://id.example.com/token",
            "id_token_signing_alg_values_supported": ["RS256", "none"],
            "response_types_supported": ["code", "id_token token"],
            "grant_types_supported": ["password"],
            "code_challenge_methods_supported": ["plain", "S256"]
        });
        assert_eq!(read_metadata(&bad, &at).len(), 6);
        let good = json!({
            "issuer": "https://id.example.com",
            "token_endpoint": "https://id.example.com/token",
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"]
        });
        assert!(read_metadata(&good, &at).is_empty());

        let n = |bytes: usize| URL_SAFE_NO_PAD.encode(vec![0xff; bytes]);
        let keys = json!({ "keys": [
            { "kty": "RSA", "kid": "ok", "n": n(256) },
            { "kty": "RSA", "kid": "short", "n": n(128) },
            { "kty": "RSA", "kid": "leak", "n": n(256), "d": "AQAB" },
            { "kty": "oct", "kid": "shared", "k": "AQAB" }
        ]});
        let found = read_keys(&keys).join("\n");
        assert!(!found.contains("key ok"), "{found}");
        assert!(
            found.contains("short is an RSA key of only 1024 bits"),
            "{found}"
        );
        assert!(
            found.contains("leak is published with its PRIVATE"),
            "{found}"
        );
        assert!(found.contains("shared is a shared secret"), "{found}");
    }

    #[test]
    fn metadata_is_looked_for_where_an_issuer_has_it() {
        let at = |u: &str| metadata_at(&Url::parse(u).unwrap());
        assert_eq!(
            at("https://a.test/x/.well-known/openid-configuration").len(),
            1
        );
        assert_eq!(
            at("https://a.test/realms/r/"),
            [
                "https://a.test/realms/r/.well-known/openid-configuration",
                "https://a.test/.well-known/oauth-authorization-server/realms/r",
                "https://a.test/.well-known/openid-configuration",
            ]
        );
    }

    #[test]
    fn one_parameter_is_changed_and_the_others_kept() {
        let u = Url::parse("https://a.test/auth?client_id=c&state=s&scope=a+b").unwrap();
        let v = with(&u, &[("state", None), ("client_id", Some("d&e"))]);
        assert_eq!(v.as_str(), "https://a.test/auth?client_id=d%26e&scope=a+b");
        for (what, to) in redirects(&Url::parse("https://app.test/cb").unwrap()) {
            let to = Url::parse(&to).unwrap();
            let foreign = to.host_str().unwrap().ends_with(".example.org");
            assert_eq!(foreign, what.contains("foreign"), "{what}: {to}");
        }
    }
}
