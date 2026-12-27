//! A callback server of one's own: `david callback-server`.
//!
//! It answers DNS for one domain with its own address, so every name under it
//! leads back here, and it takes any HTTP request. What contacts a name that a
//! run handed out is kept for that run, which fetches it over Interactsh's
//! protocol (see `oast`). Interactsh's own client can use it as well.
//!
//! DNS and HTTP are open to the internet. The API is a listener of its own that
//! must not be: only David needs it, and it asks for a token.
//!
//! Nothing is written to disk. After a restart, runs register again.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use aws_lc_rs::cipher::{AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PublicEncryptingKey};
use axum::body::{Body, HttpBody};
use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;

use crate::oast::{OWNER_LEN, REST_LEN};

pub const MIN_TOKEN: usize = 24;
/// Runs registered at a time, and contacts kept for each until it asks.
const MAX_OWNERS: usize = 1_000;
const MAX_WAITING: usize = 500;
/// A run asks at least once per planner round; one that died is forgotten.
const FORGET_AFTER: Duration = Duration::from_secs(24 * 3600);
const MAX_BODY: usize = 8 * 1024;
const MAX_HEAD: usize = 8 * 1024;
const SLOW: Duration = Duration::from_secs(10);
const MAX_DNS_CONNECTIONS: usize = 100;
const TTL: u32 = 60;

pub struct ServerConfig {
    pub domain: String,
    /// Where every name leads: the address targets reach this server at.
    pub public_ip: IpAddr,
    pub token: String,
    /// Take the source address from `X-Real-IP`, which the proxy in front sets.
    pub behind_proxy: bool,
}

struct Owner {
    key: OaepPublicEncryptingKey,
    secret: String,
    waiting: VecDeque<Value>,
    asked: Instant,
}

pub struct CallbackServer {
    cfg: ServerConfig,
    owners: Mutex<HashMap<String, Owner>>,
}

fn same(a: &str, b: &str) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

fn public_key(text: &str) -> Result<OaepPublicEncryptingKey> {
    let pem = String::from_utf8(BASE64.decode(text)?)?;
    let der: String = pem.lines().filter(|l| !l.starts_with('-')).collect();
    PublicEncryptingKey::from_der(&BASE64.decode(der.trim())?)
        .ok()
        .and_then(|k| OaepPublicEncryptingKey::new(k).ok())
        .context("not an RSA public key")
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    aws_lc_rs::rand::fill(&mut b)
        .ok()
        .context("no randomness")?;
    Ok(b)
}

/// Encrypts contacts so that only the run that registered the key reads them.
fn seal(rsa: &OaepPublicEncryptingKey, items: &[Value]) -> Result<Value> {
    let key = random::<32>()?;
    let mut wrapped = vec![0; rsa.ciphertext_size()];
    let wrapped = rsa
        .encrypt(&OAEP_SHA256_MGF1SHA256, &key, &mut wrapped, None)
        .ok()
        .context("could not encrypt the key")?;
    let mut data = Vec::new();
    for i in items {
        let iv = random::<16>()?;
        let mut text = i.to_string().into_bytes();
        UnboundCipherKey::new(&AES_256, &key)
            .and_then(EncryptingKey::ctr)
            .and_then(|k| {
                let iv = EncryptionContext::Iv128(FixedLength::from(iv));
                k.less_safe_encrypt(&mut text, iv).map(|_| ())
            })
            .ok()
            .context("could not encrypt a contact")?;
        data.push(BASE64.encode([&iv[..], &text].concat()));
    }
    Ok(json!({ "data": data, "extra": null, "aes_key": BASE64.encode(wrapped) }))
}

impl CallbackServer {
    pub fn new(mut cfg: ServerConfig) -> Result<Self> {
        cfg.domain = crate::oast::callback_domain(&cfg.domain)?;
        cfg.token = cfg.token.trim().to_string();
        if cfg.token.len() < MIN_TOKEN {
            bail!("the token must have at least {MIN_TOKEN} characters");
        }
        Ok(Self {
            cfg,
            owners: Default::default(),
        })
    }

    /// Keeps a contact, if a run handed out the name. Returns whether it did.
    fn contact(&self, name: &str, protocol: &str, from: IpAddr, raw: String, more: Value) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let Some(under) = name
            .strip_suffix(&self.cfg.domain)
            .and_then(|n| n.strip_suffix('.'))
        else {
            return false;
        };
        let is_id = |l: &&str| {
            l.len() == OWNER_LEN + REST_LEN && l.bytes().all(|b| b.is_ascii_alphanumeric())
        };
        let Some(id) = under.rsplit('.').find(is_id) else {
            return false;
        };
        let mut owners = self.owners.lock().expect("owners poisoned");
        let Some(o) = owners.get_mut(&id[..OWNER_LEN]) else {
            return false;
        };
        // The first contacts tell the most; a flood is not worth keeping.
        if o.waiting.len() < MAX_WAITING {
            let mut item = json!({
                "protocol": protocol,
                "unique-id": id,
                "full-id": under,
                "raw-request": raw,
                "remote-address": from.to_string(),
                "timestamp": Utc::now(),
            });
            if let (Value::Object(i), Value::Object(m)) = (&mut item, more) {
                i.extend(m);
            }
            o.waiting.push_back(item);
        }
        true
    }
}

// ---------- the API ----------

type Shared = State<Arc<CallbackServer>>;

fn refuse(status: StatusCode, why: &str) -> Response {
    (status, Json(json!({ "error": why }))).into_response()
}

fn allowed(s: &CallbackServer, h: &HeaderMap) -> bool {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| same(t, &s.cfg.token))
}

fn valid_owner(id: &str) -> bool {
    id.len() == OWNER_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

#[derive(Deserialize)]
struct Registration {
    #[serde(rename = "public-key")]
    public_key: String,
    #[serde(rename = "secret-key")]
    secret: String,
    #[serde(rename = "correlation-id")]
    id: String,
}

async fn register(State(s): Shared, h: HeaderMap, body: String) -> Response {
    if !allowed(&s, &h) {
        return refuse(StatusCode::UNAUTHORIZED, "wrong token");
    }
    let Ok(r) = serde_json::from_str::<Registration>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, "not a registration");
    };
    if !valid_owner(&r.id) || r.secret.len() < 16 {
        return refuse(StatusCode::BAD_REQUEST, "unsuitable id or secret");
    }
    let Ok(key) = public_key(&r.public_key) else {
        return refuse(StatusCode::BAD_REQUEST, "unsuitable public key");
    };
    let mut owners = s.owners.lock().expect("owners poisoned");
    owners.retain(|_, o| o.asked.elapsed() < FORGET_AFTER);
    let full = owners.len() >= MAX_OWNERS;
    match owners.get_mut(&r.id) {
        Some(o) if !same(&o.secret, &r.secret) => {
            return refuse(StatusCode::BAD_REQUEST, "the id is taken");
        }
        Some(o) => (o.key, o.asked) = (key, Instant::now()),
        None if full => {
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "too many registrations");
        }
        None => {
            let owner = Owner {
                key,
                secret: r.secret,
                waiting: VecDeque::new(),
                asked: Instant::now(),
            };
            owners.insert(r.id, owner);
        }
    }
    Json(json!({ "message": "registration successful" })).into_response()
}

#[derive(Deserialize)]
struct Poll {
    id: String,
    secret: String,
}

async fn poll(State(s): Shared, h: HeaderMap, Query(q): Query<Poll>) -> Response {
    if !allowed(&s, &h) {
        return refuse(StatusCode::UNAUTHORIZED, "wrong token");
    }
    let mut owners = s.owners.lock().expect("owners poisoned");
    let Some(o) = owners.get_mut(&q.id).filter(|o| same(&o.secret, &q.secret)) else {
        return refuse(StatusCode::BAD_REQUEST, "not registered");
    };
    o.asked = Instant::now();
    let items: Vec<Value> = std::mem::take(&mut o.waiting).into();
    match seal(&o.key, &items) {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            tracing::error!("{e:#}");
            refuse(StatusCode::INTERNAL_SERVER_ERROR, "could not encrypt")
        }
    }
}

#[derive(Deserialize)]
struct Leaving {
    #[serde(rename = "correlation-id")]
    id: String,
    #[serde(rename = "secret-key")]
    secret: String,
}

async fn deregister(State(s): Shared, h: HeaderMap, body: String) -> Response {
    if !allowed(&s, &h) {
        return refuse(StatusCode::UNAUTHORIZED, "wrong token");
    }
    let Ok(l) = serde_json::from_str::<Leaving>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, "not a registration");
    };
    let mut owners = s.owners.lock().expect("owners poisoned");
    if !owners
        .get(&l.id)
        .is_some_and(|o| same(&o.secret, &l.secret))
    {
        return refuse(StatusCode::BAD_REQUEST, "not registered");
    }
    owners.remove(&l.id);
    Json(json!({ "message": "deregistration successful" })).into_response()
}

// ---------- contacts by HTTP ----------

/// Takes any request. The answer is the same whether or not the name is known.
async fn any_request(
    State(s): Shared,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let (head, body) = req.into_parts();
    let header = |n: &str| head.headers.get(n).and_then(|v| v.to_str().ok());
    let host = head
        .uri
        .host()
        .or(header("host"))
        .unwrap_or_default()
        .to_string();
    let name = host.split(':').next().unwrap_or_default();
    let from = header("x-real-ip")
        .filter(|_| s.cfg.behind_proxy)
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(peer.ip());
    let mut raw = format!("{} {} {:?}\n", head.method, head.uri, head.version);
    for (k, v) in &head.headers {
        if s.cfg.behind_proxy && k == "x-real-ip" {
            continue;
        }
        raw.push_str(&format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes())));
    }
    raw.truncate(raw.floor_char_boundary(MAX_HEAD));
    raw.push('\n');
    raw.push_str(&start_of(body).await);
    s.contact(name, "http", from, raw, json!({}));
    (
        [("content-type", "text/html; charset=utf-8")],
        "<html><head></head><body></body></html>",
    )
        .into_response()
}

/// The first bytes of a body, or what of them came in time.
async fn start_of(mut body: Body) -> String {
    let mut got: Vec<u8> = Vec::new();
    let read = async {
        while got.len() < MAX_BODY {
            let next = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx));
            match next.await {
                Some(Ok(frame)) => {
                    if let Ok(chunk) = frame.into_data() {
                        let room = MAX_BODY - got.len();
                        got.extend_from_slice(&chunk[..chunk.len().min(room)]);
                    }
                }
                _ => break,
            }
        }
    };
    let _ = tokio::time::timeout(SLOW, read).await;
    String::from_utf8_lossy(&got).into_owned()
}

// ---------- contacts by DNS ----------

const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_SOA: u16 = 6;
const TYPE_AAAA: u16 = 28;
const TYPE_ANY: u16 = 255;

fn type_name(t: u16) -> String {
    match t {
        TYPE_A => "A".into(),
        TYPE_NS => "NS".into(),
        5 => "CNAME".into(),
        TYPE_SOA => "SOA".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        TYPE_AAAA => "AAAA".into(),
        33 => "SRV".into(),
        65 => "HTTPS".into(),
        TYPE_ANY => "ANY".into(),
        n => format!("TYPE{n}"),
    }
}

/// The name, type and end of the only question of a query.
fn question(q: &[u8]) -> Option<(String, u16, usize)> {
    let counted = q.get(4..6)? == [0, 1];
    // A response, or an operation other than a plain query, is not answered.
    if !counted || q[2] & 0xF8 != 0 {
        return None;
    }
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let len = *q.get(at)? as usize;
        at += 1;
        match len {
            0 => break,
            1..=63 => labels.push(q.get(at..at + len)?),
            // A question has nothing before it to point to.
            _ => return None,
        }
        at += len;
        if at > 12 + 255 {
            return None;
        }
    }
    let kind = u16::from_be_bytes(q.get(at..at + 2)?.try_into().ok()?);
    q.get(at + 2..at + 4)?;
    let labels: Vec<_> = labels.iter().map(|l| String::from_utf8_lossy(l)).collect();
    Some((labels.join("."), kind, at + 4))
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for l in name.split('.') {
        out.push(l.len() as u8);
        out.extend(l.bytes());
    }
    out.push(0);
    out
}

fn record(name: &[u8], kind: u16, data: &[u8]) -> Vec<u8> {
    let mut r = name.to_vec();
    r.extend(kind.to_be_bytes());
    r.extend(1u16.to_be_bytes());
    r.extend(TTL.to_be_bytes());
    r.extend((data.len() as u16).to_be_bytes());
    r.extend(data);
    r
}

impl CallbackServer {
    /// Notes who asked for a name and answers with this server's address.
    /// `None` for what is not a query: it gets no answer.
    fn answer(&self, q: &[u8], from: IpAddr) -> Option<Vec<u8>> {
        let (name, kind, end) = question(q)?;
        let domain = &self.cfg.domain;
        let lower = name.to_ascii_lowercase();
        let ours = lower == *domain || lower.ends_with(&format!(".{domain}"));
        let kind_name = type_name(kind);
        if ours {
            let raw = format!("query {kind_name} {}", name.escape_debug());
            self.contact(&name, "dns", from, raw, json!({ "q-type": kind_name }));
        }
        // Our answers name the question by a pointer to it.
        let asked = [0xC0, 12];
        let ns = encode_name(&format!("ns.{domain}"));
        let mut answers = Vec::new();
        let mut authority = Vec::new();
        let any = kind == TYPE_ANY;
        if ours {
            match self.cfg.public_ip {
                IpAddr::V4(ip) if kind == TYPE_A || any => {
                    answers.push(record(&asked, TYPE_A, &ip.octets()));
                }
                IpAddr::V6(ip) if kind == TYPE_AAAA || any => {
                    answers.push(record(&asked, TYPE_AAAA, &ip.octets()));
                }
                _ => {}
            }
            let mut soa = ns.clone();
            soa.extend(encode_name(&format!("hostmaster.{domain}")));
            for n in [1, 3600, 600, 86_400, TTL] {
                soa.extend(n.to_be_bytes());
            }
            if lower == *domain && kind == TYPE_NS {
                answers.push(record(&asked, TYPE_NS, &ns));
            } else if lower == *domain && kind == TYPE_SOA {
                answers.push(record(&asked, TYPE_SOA, &soa));
            }
            if answers.is_empty() {
                authority.push(record(&encode_name(domain), TYPE_SOA, &soa));
            }
        }
        let mut out = q[..2].to_vec();
        // Response, authoritative, recursion desired as asked; refused if not ours.
        out.push(0x80 | if ours { 0x04 } else { 0 } | (q[2] & 0x01));
        out.push(if ours { 0 } else { 5 });
        out.extend([0, 1, 0, answers.len() as u8, 0, authority.len() as u8, 0, 0]);
        out.extend(&q[12..end]);
        for r in answers.iter().chain(&authority) {
            out.extend(r);
        }
        Some(out)
    }

    async fn dns_udp(self: Arc<Self>, socket: UdpSocket) {
        let mut buf = [0u8; 1500];
        loop {
            // An error here is about one packet, such as an unreachable asker.
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            if let Some(a) = self.answer(&buf[..n], from.ip()) {
                let _ = socket.send_to(&a, from).await;
            }
        }
    }

    async fn dns_tcp(self: Arc<Self>, listener: TcpListener) {
        let room = Arc::new(Semaphore::new(MAX_DNS_CONNECTIONS));
        loop {
            let place = room.clone().acquire_owned().await.expect("never closed");
            let Ok((mut sock, from)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let me = self.clone();
            tokio::spawn(async move {
                let _place = place;
                let serve = async {
                    loop {
                        let len = sock.read_u16().await?;
                        let mut q = vec![0; len as usize];
                        sock.read_exact(&mut q).await?;
                        let Some(a) = me.answer(&q, from.ip()) else {
                            break;
                        };
                        sock.write_u16(a.len() as u16).await?;
                        sock.write_all(&a).await?;
                    }
                    std::io::Result::Ok(())
                };
                let _ = tokio::time::timeout(SLOW, serve).await;
            });
        }
    }
}

// ---------- running it ----------

pub struct Listeners {
    pub dns_udp: UdpSocket,
    pub dns_tcp: TcpListener,
    pub http: TcpListener,
    pub api: TcpListener,
}

impl Listeners {
    pub async fn bind(dns: SocketAddr, http: SocketAddr, api: SocketAddr) -> Result<Self> {
        let dns_udp = UdpSocket::bind(dns)
            .await
            .with_context(|| format!("listening for DNS on {dns}"))?;
        Ok(Self {
            // The same port for both, also when the system chose it.
            dns_tcp: TcpListener::bind(dns_udp.local_addr()?)
                .await
                .with_context(|| format!("listening for DNS over TCP on {dns}"))?,
            dns_udp,
            http: TcpListener::bind(http)
                .await
                .with_context(|| format!("listening for HTTP on {http}"))?,
            api: TcpListener::bind(api)
                .await
                .with_context(|| format!("listening for the API on {api}"))?,
        })
    }
}

/// Serves until a listener fails.
pub async fn serve(server: CallbackServer, l: Listeners) -> Result<()> {
    let s = Arc::new(server);
    tracing::info!(
        domain = %s.cfg.domain,
        address = %s.cfg.public_ip,
        "callback server: DNS on {}, HTTP on {}, API on {} (keep the API private)",
        l.dns_udp.local_addr()?,
        l.http.local_addr()?,
        l.api.local_addr()?,
    );
    let contacts = Router::new().fallback(any_request).with_state(s.clone());
    // Other paths of the API take contacts too: David tests the server that way.
    let api = Router::new()
        .route("/register", post(register))
        .route("/poll", get(poll))
        .route("/deregister", post(deregister))
        .route("/health", get(async || "ok"))
        .fallback(any_request)
        .with_state(s.clone());
    let service = |r: Router| r.into_make_service_with_connect_info::<SocketAddr>();
    tokio::select! {
        r = axum::serve(l.http, service(contacts)) => r?,
        r = axum::serve(l.api, service(api)) => r?,
        _ = s.clone().dns_udp(l.dns_udp) => {}
        _ = s.dns_tcp(l.dns_tcp) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: &str = "cb.example.com";
    const ID: &str = "aaaaaaaaaaaaaaaaaaaa0123456789abc";

    fn server(ip: &str) -> CallbackServer {
        let cfg = |token: &str, domain: &str| ServerConfig {
            domain: domain.into(),
            public_ip: ip.parse().unwrap(),
            token: token.into(),
            behind_proxy: false,
        };
        assert!(CallbackServer::new(cfg("short", DOMAIN)).is_err());
        assert!(CallbackServer::new(cfg(&"t".repeat(24), "10.0.0.1")).is_err());
        CallbackServer::new(cfg(&"t".repeat(24), "CB.example.com.")).unwrap()
    }

    fn query(name: &str, kind: u16) -> Vec<u8> {
        let mut q = vec![0xAB, 0xCD, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend(encode_name(name));
        q.extend(kind.to_be_bytes());
        q.extend([0, 1]);
        q
    }

    #[test]
    fn dns_answers() {
        let s = server("192.0.2.9");
        let from = "198.51.100.1".parse().unwrap();
        let ask = |name: &str, kind| s.answer(&query(name, kind), from).unwrap();
        // (code, answers, authority)
        let shape = |a: &[u8]| (a[3] & 15, a[7], a[9]);
        let name = format!("X.{ID}.Cb.example.com");
        let a = ask(&name, TYPE_A);
        assert_eq!(&a[..2], &[0xAB, 0xCD]);
        assert_eq!(a[2], 0x85, "a response, authoritative, recursion desired");
        assert_eq!(shape(&a), (0, 1, 0));
        assert!(a.ends_with(&[0, 4, 192, 0, 2, 9]));
        assert_eq!(a[12..12 + name.len() + 2], encode_name(&name), "same case");
        assert_eq!(
            shape(&ask(&name, TYPE_AAAA)),
            (0, 0, 1),
            "none, not unknown"
        );
        assert_eq!(shape(&ask(DOMAIN, TYPE_NS)), (0, 1, 0));
        assert_eq!(shape(&ask(DOMAIN, TYPE_SOA)), (0, 1, 0));
        assert_eq!(shape(&ask("example.com", TYPE_A)), (5, 0, 0));
        assert_eq!(shape(&ask("xcb.example.com", TYPE_A)), (5, 0, 0));
        let six = server("2001:db8::1");
        let a = six.answer(&query(DOMAIN, TYPE_AAAA), from).unwrap();
        assert_eq!(shape(&a), (0, 1, 0));
    }

    #[test]
    fn broken_queries_get_no_answer() {
        let s = server("192.0.2.9");
        let from = "198.51.100.1".parse().unwrap();
        let good = query(DOMAIN, TYPE_A);
        for n in 0..good.len() {
            assert!(s.answer(&good[..n], from).is_none(), "{n} bytes");
        }
        let mut response = good.clone();
        response[2] |= 0x80;
        let mut pointer = good.clone();
        pointer[12] = 0xC0;
        let mut two = good.clone();
        two[5] = 2;
        let mut long = good[..12].to_vec();
        long.extend([1, b'a'].repeat(700));
        for q in [response, pointer, two, long] {
            assert!(s.answer(&q, from).is_none());
        }
        // Any bytes at all.
        for seed in 0..20_000u32 {
            let bytes: Vec<u8> = (0..seed % 60)
                .map(|i| (seed.wrapping_mul(2_654_435_761).rotate_left(i) >> 7) as u8)
                .collect();
            s.answer(&bytes, from);
        }
    }

    #[test]
    fn only_names_that_a_run_handed_out_are_kept() {
        let s = server("192.0.2.9");
        let from = "198.51.100.1".parse().unwrap();
        let hit = |name: &str| s.contact(name, "http", from, "x".into(), json!({}));
        let good = format!("{ID}.{DOMAIN}");
        assert!(!hit(&good), "nobody registered");
        let private =
            aws_lc_rs::rsa::PrivateDecryptingKey::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
                .unwrap();
        let owner = Owner {
            key: OaepPublicEncryptingKey::new(private.public_key()).unwrap(),
            secret: "s".into(),
            waiting: VecDeque::new(),
            asked: Instant::now(),
        };
        s.owners.lock().unwrap().insert(ID[..20].into(), owner);
        assert!(hit(&good) && hit(&format!("data.{}.", good.to_uppercase())));
        for bad in [
            DOMAIN.to_string(),
            format!("{ID}.example.com"),
            format!("{ID}{DOMAIN}"),
            format!("é{}.{DOMAIN}", &ID[2..]),
            format!("b{}.{DOMAIN}", &ID[1..]),
        ] {
            assert!(!hit(&bad), "{bad}");
        }
        for _ in 0..2 * MAX_WAITING {
            hit(&good);
        }
        assert_eq!(
            s.owners.lock().unwrap()[&ID[..20]].waiting.len(),
            MAX_WAITING
        );
    }
}
