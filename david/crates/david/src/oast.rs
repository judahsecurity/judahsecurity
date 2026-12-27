//! Callback hosts for blind vulnerabilities, from an Interactsh server.
//!
//! The server answers DNS, HTTP, SMTP and more for every name under its domain
//! and keeps what it received for whoever registered the first part of the
//! name. David registers once per run, gives every request its own name, and
//! asks for the contacts. They arrive encrypted with a key only David has.
//!
//! The server learns the addresses and requests of the targets that contact
//! it. So there is no default: David uses only the one the operator configured.
//!
//! What a contact contains was written by the target and is not to be trusted.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use aws_lc_rs::cipher::{AES_256, DecryptingKey, DecryptionContext, UnboundCipherKey};
use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::rsa::{
    KeySize, OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey, PrivateDecryptingKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Utc};
use david_core::NodeId;
use david_core::blind::{Callbacks, SELF_TEST};
use serde::Deserialize;
use serde_json::json;
use url::Url;

/// How Interactsh divides a name: whose it is, then what the owner likes.
pub const OWNER_LEN: usize = 20;
pub const REST_LEN: usize = 13;
/// Most that one answer of the server may hold.
const MAX_ANSWER: usize = 16 * 1024 * 1024;

/// How long a check waits for callbacks.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    pub poll: Duration,
    /// A callback may take three times as long as the first one did, within
    /// these limits.
    pub min_wait: Duration,
    pub max_wait: Duration,
    /// The harmless request gets at least this long to cause one.
    pub control: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            poll: Duration::from_secs(2),
            min_wait: Duration::from_secs(20),
            max_wait: Duration::from_secs(90),
            control: Duration::from_secs(6),
        }
    }
}

/// Which callback server to use.
#[derive(Clone)]
pub struct OastConfig {
    server: Url,
    /// The names' domain; the server's own host unless that is reached under
    /// another name.
    domain: String,
    token: Option<String>,
    pub pace: Pace,
}

impl std::fmt::Debug for OastConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OastConfig({}, {})", self.server, self.domain)
    }
}

fn given(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Checks and normalises the domain that callback names are under.
pub fn callback_domain(domain: &str) -> Result<String> {
    let d = domain.trim().trim_matches('.').to_ascii_lowercase();
    let label = |l: &str| {
        (1..=63).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    // The names under it must still fit into DNS's 253 characters.
    if d.len() > 200 || !d.split('.').all(label) || d.parse::<std::net::IpAddr>().is_ok() {
        bail!("the callback domain must be a domain name, not {domain:?}");
    }
    Ok(d)
}

impl OastConfig {
    /// `None` without a server.
    pub fn optional(
        server: Option<String>,
        domain: Option<String>,
        token: Option<String>,
    ) -> Result<Option<Self>> {
        let Some(server) = given(server) else {
            return Ok(None);
        };
        let full = match server.contains("://") {
            true => server.clone(),
            false => format!("https://{server}"),
        };
        let url = Url::parse(&full).with_context(|| format!("callback server {server:?}"))?;
        if !matches!(url.scheme(), "http" | "https") {
            bail!("the callback server must be an http or https URL");
        }
        if !url.username().is_empty() || url.password().is_some() {
            bail!("give the callback server's token on its own, not in the URL");
        }
        let host = url
            .host_str()
            .context("the callback server has no host name")?;
        let domain = given(domain).unwrap_or_else(|| host.to_string());
        let domain = callback_domain(&domain)?;
        Ok(Some(Self {
            server: url,
            domain,
            token: given(token),
            pace: Pace::default(),
        }))
    }

    pub fn from_env() -> Result<Option<Self>> {
        let var = |k: &str| std::env::var(k).ok();
        Self::optional(
            var("DAVID_OAST_SERVER"),
            var("DAVID_OAST_DOMAIN"),
            var("DAVID_OAST_TOKEN"),
        )
    }

    #[cfg(test)]
    pub fn domain(&self) -> &str {
        &self.domain
    }
}

struct Session {
    key: OaepPrivateDecryptingKey,
    public: String,
    owner: String,
    secret: String,
}

pub struct Oast {
    cfg: OastConfig,
    http: reqwest::Client,
    /// Registered when the first host is needed. Held during a request, so
    /// contacts handed over to one caller are filed before another looks.
    session: tokio::sync::Mutex<Option<Session>>,
}

#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    data: Option<Vec<String>>,
    #[serde(default)]
    aes_key: String,
}

#[derive(Deserialize)]
struct Interaction {
    #[serde(default)]
    protocol: String,
    #[serde(rename = "unique-id", default)]
    unique_id: String,
    #[serde(rename = "raw-request", default)]
    raw_request: String,
    #[serde(rename = "remote-address", default)]
    remote_address: String,
    timestamp: Option<DateTime<Utc>>,
}

fn random_name(len: usize) -> String {
    const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..len)
        .map(|_| LETTERS[rand::random_range(0..LETTERS.len())] as char)
        .collect()
}

fn new_session() -> Result<Session> {
    let private = PrivateDecryptingKey::generate(KeySize::Rsa2048)
        .ok()
        .context("could not make a key")?;
    let der: PublicKeyX509Der<'_> = private
        .public_key()
        .as_der()
        .ok()
        .context("could not encode the key")?;
    let mut pem = String::from("-----BEGIN RSA PUBLIC KEY-----\n");
    let text = BASE64.encode(der.as_ref());
    for line in text.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END RSA PUBLIC KEY-----\n");
    Ok(Session {
        key: OaepPrivateDecryptingKey::new(private)
            .ok()
            .context("could not use the key")?,
        public: BASE64.encode(pem),
        owner: random_name(OWNER_LEN),
        secret: random_name(36),
    })
}

fn open_key(key: &OaepPrivateDecryptingKey, wrapped: &str) -> Result<Vec<u8>> {
    let wrapped = BASE64.decode(wrapped).context("the key is not base64")?;
    let mut out = vec![0; key.min_output_size()];
    let plain = key
        .decrypt(&OAEP_SHA256_MGF1SHA256, &wrapped, &mut out, None)
        .ok()
        .context("the key was not made for this session")?;
    Ok(plain.to_vec())
}

/// Decrypts one interaction. Servers before version 1.3 used CFB and later
/// ones CTR; nothing says which, but only the right one gives JSON.
fn open(key: &[u8], sealed: &str) -> Result<Interaction> {
    let sealed = BASE64.decode(sealed).context("not base64")?;
    let Some((iv, text)) = sealed.split_first_chunk::<16>() else {
        bail!("too short");
    };
    let modes: [fn(UnboundCipherKey) -> Result<DecryptingKey, _>; 2] =
        [DecryptingKey::ctr, DecryptingKey::cfb128];
    for mode in modes {
        let bound = UnboundCipherKey::new(&AES_256, key)
            .and_then(mode)
            .ok()
            .context("not an AES-256 key")?;
        let mut buf = text.to_vec();
        let iv = DecryptionContext::Iv128(FixedLength::from(*iv));
        if let Ok(plain) = bound.decrypt(&mut buf, iv)
            && let Ok(i) = serde_json::from_slice(plain)
        {
            return Ok(i);
        }
    }
    bail!("not an interaction")
}

impl Oast {
    pub fn new(cfg: OastConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            // The Host header of a test decides which name was contacted.
            .http1_only()
            .build()?;
        Ok(Self {
            cfg,
            http,
            session: Default::default(),
        })
    }

    pub fn pace(&self) -> Pace {
        self.cfg.pace
    }

    async fn call(&self, req: reqwest::RequestBuilder) -> Result<(u16, Vec<u8>)> {
        let req = match &self.cfg.token {
            Some(t) => req.header("Authorization", t),
            None => req,
        };
        // The URL of a poll holds the session's secret.
        let mut resp = req.send().await.map_err(|e| e.without_url())?;
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| e.without_url())? {
            if body.len() + chunk.len() > MAX_ANSWER {
                bail!("the callback server's answer is too long");
            }
            body.extend_from_slice(&chunk);
        }
        Ok((resp.status().as_u16(), body))
    }

    fn url(&self, path: &str) -> Url {
        self.cfg
            .server
            .join(path)
            .expect("a plain path fits any http URL")
    }

    async fn register(&self, s: &Session) -> Result<()> {
        let body = json!({
            "public-key": s.public, "secret-key": s.secret, "correlation-id": s.owner,
        });
        let (status, body) = self
            .call(self.http.post(self.url("/register")).json(&body))
            .await
            .context("the callback server cannot be reached")?;
        match status {
            200 => Ok(()),
            401 => bail!("the callback server refused the token"),
            _ => bail!(
                "the callback server refused to register: {status} {}",
                String::from_utf8_lossy(&body[..body.len().min(200)])
            ),
        }
    }

    /// Hands out a new host. Registers with the server the first time.
    pub async fn issue(
        &self,
        book: &Callbacks,
        intent: Option<NodeId>,
        used_in: &str,
    ) -> Result<String, String> {
        let mut held = self.session.lock().await;
        if held.is_none() {
            let s = tokio::task::spawn_blocking(new_session)
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("{e:#}"))?;
            self.register(&s).await.map_err(|e| format!("{e:#}"))?;
            *held = Some(s);
        }
        let owner = &held.as_ref().expect("just registered").owner;
        let host = format!("{owner}{}.{}", random_name(REST_LEN), self.cfg.domain);
        book.issue(&host, intent, used_in);
        Ok(host)
    }

    /// Fetches new contacts and files them in `book`.
    pub async fn poll(&self, book: &Callbacks) -> Result<(), String> {
        let held = self.session.lock().await;
        // No host was handed out yet, so nothing can have been contacted.
        let Some(s) = held.as_ref() else {
            return Ok(());
        };
        self.fetch(s, book).await.map_err(|e| format!("{e:#}"))
    }

    async fn fetch(&self, s: &Session, book: &Callbacks) -> Result<()> {
        let mut url = self.url("/poll");
        url.query_pairs_mut()
            .append_pair("id", &s.owner)
            .append_pair("secret", &s.secret);
        let get = || self.http.get(url.clone());
        let (mut status, mut body) = self
            .call(get())
            .await
            .context("the callback server cannot be reached")?;
        if status == 400 {
            // It restarted or forgot the session. The same names stay valid.
            self.register(s).await?;
            (status, body) = self.call(get()).await?;
        }
        if status != 200 {
            bail!("the callback server answered {status} when asked for callbacks");
        }
        let answer: Answer = serde_json::from_slice(&body)
            .context("the callback server's answer is not Interactsh's")?;
        let sealed = answer.data.unwrap_or_default();
        if sealed.is_empty() {
            return Ok(());
        }
        let key = open_key(&s.key, &answer.aes_key)?;
        for one in &sealed {
            match open(&key, one) {
                Ok(i) => book.hit(
                    &format!("{}.{}", i.unique_id, self.cfg.domain),
                    &i.protocol,
                    &i.remote_address,
                    i.timestamp.unwrap_or_else(Utc::now),
                    &i.raw_request,
                ),
                Err(e) => tracing::warn!("a callback could not be read: {e:#}"),
            }
        }
        Ok(())
    }

    /// Contacts a new host itself, to see whether the server records it.
    pub async fn works(&self, book: &Callbacks) -> Result<(), String> {
        let host = self.issue(book, None, SELF_TEST).await?;
        let test = self.http.get(self.url("/")).header("Host", &host);
        // Without the token: this request plays the target.
        test.send().await.map_err(|e| e.without_url().to_string())?;
        for _ in 0..5 {
            self.poll(book).await?;
            if !book.hits(&host).is_empty() {
                return Ok(());
            }
            tokio::time::sleep(self.cfg.pace.poll).await;
        }
        Err("it did not record a request made to it".into())
    }

    /// Tells the server to forget the session.
    pub async fn close(&self) {
        let Some(s) = self.session.lock().await.take() else {
            return;
        };
        let body = json!({ "correlation-id": s.owner, "secret-key": s.secret });
        if let Err(e) = self
            .call(self.http.post(self.url("/deregister")).json(&body))
            .await
        {
            tracing::warn!("the callback server was not told that the run ended: {e:#}");
        }
    }
}
