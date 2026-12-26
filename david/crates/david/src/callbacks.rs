//! David's callback server. Some vulnerabilities show nothing in the response:
//! the only sign is that the target contacts an address the request named.
//! This listens at such an address, for HTTP and optionally DNS, and records
//! what arrives as evidence tied to the request that caused it.
//!
//! It runs inside David, so nothing about the target goes to a third party. It
//! answers every request the same way, serves no files, and keeps only what
//! arrives at an address it gave out.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use david_core::callback::{Address, CALLBACK, Received, TOKEN_LEN, TOKEN_MARK};
use david_core::{Exchange, NodeId, Scope, TrafficLedger};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::Instant;

use crate::identities::{Identities, scrub};

/// Bytes read of one contact, and characters of it kept.
const READ_MAX: usize = 16 * 1024;
const KEEP_MAX: usize = 4 * 1024;
/// How long one contact may take to send its request.
const READ_TIME: Duration = Duration::from_secs(5);
const CONNECTIONS: usize = 256;
/// Different contacts kept per address. A page that polls would fill the log.
const PER_ADDRESS: usize = 10;
/// Shortest wait before "no callback" is believed.
const PATIENCE: Duration = Duration::from_millis(if cfg!(test) { 700 } else { 6000 });

#[derive(clap::Args, Clone, Debug, Default)]
pub struct CallbackArgs {
    /// Address at which the target can reach David, such as
    /// http://callbacks.example.net:8791. Turns the callback server on, for
    /// vulnerabilities that show only when the target contacts an outside
    /// address. It must not be in the run's scope.
    #[arg(long, env = "DAVID_OOB_URL")]
    oob_url: Option<String>,
    /// Where the callback server listens.
    #[arg(long, env = "DAVID_OOB_LISTEN", default_value = "0.0.0.0:8791")]
    oob_listen: String,
    /// Domain whose name server is David, such as cb.example.net. Adds DNS
    /// callbacks, for targets that can resolve names but not connect out.
    #[arg(long, env = "DAVID_OOB_DOMAIN")]
    oob_domain: Option<String>,
    /// Where the DNS part listens, over UDP. The domain's queries arrive on port 53.
    #[arg(long, env = "DAVID_OOB_DNS_LISTEN", default_value = "0.0.0.0:5353")]
    oob_dns_listen: String,
    /// Public IPv4 address given in DNS answers. Needed with --oob-domain.
    #[arg(long, env = "DAVID_OOB_IP")]
    oob_ip: Option<String>,
}

impl CallbackArgs {
    /// Starts the server, or returns `None` if it is not configured.
    pub async fn start(self) -> Result<Option<Arc<CallbackServer>>> {
        let set = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let (domain, ip) = (set(self.oob_domain), set(self.oob_ip));
        let Some(url) = set(self.oob_url) else {
            if domain.is_some() {
                bail!("--oob-domain also needs --oob-url");
            }
            return Ok(None);
        };
        let dns = match domain {
            Some(domain) => Some(Dns {
                domain: domain.trim_matches('.').to_ascii_lowercase(),
                listen: self
                    .oob_dns_listen
                    .trim()
                    .parse()
                    .context("bad --oob-dns-listen")?,
                ip: ip
                    .context("--oob-domain also needs --oob-ip")?
                    .parse()
                    .context("bad --oob-ip")?,
            }),
            None => None,
        };
        let listen = self.oob_listen.trim().parse().context("bad --oob-listen")?;
        let server = CallbackServer::start(&url, listen, dns).await?;
        server.clone().check_reachable();
        Ok(Some(server))
    }
}

pub struct Dns {
    pub domain: String,
    pub listen: SocketAddr,
    pub ip: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq)]
struct Hit {
    /// HTTP, DNS, or TCP for anything else.
    kind: &'static str,
    /// What was received, with the token replaced.
    text: String,
    from: String,
    at: DateTime<Utc>,
}

/// Listens for all runs of this process.
pub struct CallbackServer {
    base: url::Url,
    domain: Option<String>,
    /// Addresses given out, and what arrived there and was not yet collected.
    slots: Mutex<HashMap<String, Slot>>,
}

#[derive(Default)]
struct Slot {
    waiting: Vec<Hit>,
    seen: Vec<String>,
}

impl CallbackServer {
    pub async fn start(url: &str, listen: SocketAddr, dns: Option<Dns>) -> Result<Arc<Self>> {
        let tcp = TcpListener::bind(listen)
            .await
            .with_context(|| format!("the callback server cannot listen on {listen}"))?;
        let dns = match dns {
            Some(d) => {
                let udp = UdpSocket::bind(d.listen).await.with_context(|| {
                    format!("the callback server cannot listen on {}/udp", d.listen)
                })?;
                Some((udp, d))
            }
            None => None,
        };
        Self::on(tcp, url, dns)
    }

    /// Serves on sockets that are already open.
    pub fn on(tcp: TcpListener, url: &str, dns: Option<(UdpSocket, Dns)>) -> Result<Arc<Self>> {
        let mut base = url::Url::parse(url).with_context(|| format!("bad callback URL {url:?}"))?;
        if !matches!(base.scheme(), "http" | "https") || base.host_str().is_none() {
            bail!("the callback URL must be http or https: {url:?}");
        }
        base.set_query(None);
        base.set_fragment(None);
        let server = Arc::new(Self {
            base,
            domain: dns.as_ref().map(|(_, d)| d.domain.clone()),
            slots: Mutex::default(),
        });
        tracing::info!("callback server for {}", server.base);
        tokio::spawn(server.clone().accept(tcp));
        if let Some((udp, dns)) = dns {
            tracing::info!("callback DNS for {}", dns.domain);
            tokio::spawn(server.clone().answer_dns(udp, dns));
        }
        Ok(server)
    }

    /// Whether the scope covers the server itself. Workers could then contact
    /// it, and a callback would say nothing about the target.
    pub fn in_scope(&self, scope: &Scope) -> bool {
        self.base.host_str().is_some_and(|h| scope.allows(h))
            || self
                .domain
                .as_ref()
                .is_some_and(|d| scope.allows(d) || scope.allows(&format!("x.{d}")))
    }

    fn mint(&self) -> Address {
        const LETTERS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let token: String = (0..TOKEN_LEN)
            .map(|i| {
                let from = if i == 0 { 26 } else { LETTERS.len() };
                LETTERS[rand::random_range(0..from)] as char
            })
            .collect();
        let host = self.domain.as_ref().map(|d| format!("{token}.{d}"));
        let mut url = self.base.clone();
        // A name of its own shows in DNS even if the connection is blocked. No
        // certificate covers it, so https keeps the plain host.
        if let (Some(h), "http") = (&host, url.scheme()) {
            let _ = url.set_host(Some(h));
        }
        url.set_path(&format!("{}/{token}", url.path().trim_end_matches('/')));
        self.expect(&token);
        Address {
            token,
            url: url.to_string(),
            host,
        }
    }

    fn expect(&self, token: &str) {
        let mut slots = self.slots.lock().expect("slots poisoned");
        slots.entry(token.into()).or_default();
    }

    /// Keeps a contact if it names an address that was given out.
    fn note(&self, kind: &'static str, raw: &str, from: String) -> bool {
        let mut slots = self.slots.lock().expect("slots poisoned");
        let lower = raw.to_ascii_lowercase();
        let Some(token) = lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find(|w| w.len() == TOKEN_LEN && slots.contains_key(*w))
        else {
            return false;
        };
        // Names in DNS arrive in any mixture of cases.
        let mut text = String::new();
        let mut rest = 0;
        for (at, _) in lower.match_indices(token) {
            text.push_str(&raw[rest..at]);
            text.push_str(TOKEN_MARK);
            rest = at + token.len();
        }
        text.push_str(&raw[rest..]);
        let text: String = text.chars().take(KEEP_MAX).collect();
        let slot = slots.get_mut(token).expect("checked");
        if slot.seen.len() < PER_ADDRESS && !slot.seen.contains(&text) {
            slot.seen.push(text.clone());
            slot.waiting.push(Hit {
                kind,
                text,
                from,
                at: Utc::now(),
            });
        }
        true
    }

    async fn accept(self: Arc<Self>, tcp: TcpListener) {
        let room = Arc::new(tokio::sync::Semaphore::new(CONNECTIONS));
        loop {
            let Ok(ticket) = room.clone().acquire_owned().await else {
                return;
            };
            match tcp.accept().await {
                Ok((stream, from)) => {
                    let server = self.clone();
                    tokio::spawn(async move {
                        server.contact(stream, from).await;
                        drop(ticket);
                    });
                }
                Err(e) => {
                    tracing::warn!("callback server: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    }

    async fn contact(&self, mut stream: TcpStream, from: SocketAddr) {
        let data = read_request(&mut stream).await;
        let text = String::from_utf8_lossy(&data);
        let first = text.lines().next().unwrap_or_default();
        let http = first.contains(" HTTP/");
        let known = self.note(
            if http { "HTTP" } else { "TCP" },
            &text,
            source(from.ip(), &text),
        );
        if http {
            let (status, body) = if known {
                ("200 OK", "ok\n")
            } else {
                ("404 Not Found", "")
            };
            let shown = if first.starts_with("HEAD ") { "" } else { body };
            let answer = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{shown}",
                body.len()
            );
            let send = async {
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
            };
            let _ = tokio::time::timeout(READ_TIME, send).await;
        }
    }

    async fn answer_dns(self: Arc<Self>, udp: UdpSocket, dns: Dns) {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, from)) = udp.recv_from(&mut buf).await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Some((q, answer)) = dns_answer(&buf[..n], &dns.domain, dns.ip) else {
                continue;
            };
            self.note(
                "DNS",
                &format!("{} {}", q.kind, q.name),
                from.ip().to_string(),
            );
            let _ = udp.send_to(&answer, from).await;
        }
    }

    /// Contacts its own public address once and logs if that did not work. The
    /// target may still reach it where this machine cannot, so it is a hint.
    fn check_reachable(self: Arc<Self>) {
        tokio::spawn(async move {
            let address = self.mint();
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .build();
            let sent = match client {
                Ok(c) => c.get(&address.url).send().await.map(|r| r.status()),
                Err(e) => Err(e),
            };
            let slot = self
                .slots
                .lock()
                .expect("slots poisoned")
                .remove(&address.token);
            if slot.is_some_and(|s| s.seen.is_empty()) {
                tracing::warn!(
                    "the callback server could not reach itself at {} ({}). If targets cannot \
                     either, blind vulnerabilities will be missed",
                    self.base,
                    match sent {
                        Ok(status) => format!("something else answered {status}"),
                        Err(e) => e.without_url().to_string(),
                    }
                );
            }
        });
    }
}

/// The address a contact came from. A proxy in front of David is on a private
/// address and names the real one.
fn source(peer: IpAddr, text: &str) -> String {
    let private = match peer {
        IpAddr::V4(a) => a.is_private() || a.is_loopback(),
        IpAddr::V6(a) => a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00,
    };
    let named = text
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("x-real-ip"))
        .and_then(|(_, v)| v.trim().parse::<IpAddr>().ok());
    named.filter(|_| private).unwrap_or(peer).to_string()
}

/// Reads one HTTP request with its body, or whatever else is sent.
async fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let read = async {
        let mut buf = [0u8; 4096];
        while data.len() < READ_MAX && !is_whole(&data) {
            match stream.read(&mut buf).await {
                Ok(n) if n > 0 => data.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
    };
    let _ = tokio::time::timeout(READ_TIME, read).await;
    data.truncate(READ_MAX);
    data
}

fn is_whole(data: &[u8]) -> bool {
    let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let length = String::from_utf8_lossy(&data[..end])
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    data.len() - (end + 4) >= length
}

struct Question {
    kind: String,
    name: String,
}

/// The question in a DNS query, and the answer to send: David's address for
/// every name of its domain, and a refusal for all others.
fn dns_answer(query: &[u8], domain: &str, ip: Ipv4Addr) -> Option<(Question, Vec<u8>)> {
    // Exactly one question, and a query rather than an answer.
    if query.len() < 12 || query[2] & 0x80 != 0 || query[4..6] != [0, 1] {
        return None;
    }
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let n = *query.get(at)? as usize;
        at += 1;
        if n == 0 {
            break;
        }
        if n > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(query.get(at..at + n)?).into_owned());
        at += n;
    }
    let kind = query.get(at..at + 2)?;
    let kind = u16::from_be_bytes([kind[0], kind[1]]);
    let question = query.get(12..at + 4)?;
    let name = labels.join(".");
    let lower = name.to_ascii_lowercase();
    let ours = lower == domain
        || lower
            .strip_suffix(domain)
            .is_some_and(|sub| sub.ends_with('.'));
    let answers = ours && kind == 1;

    let mut out = query[..2].to_vec();
    // An answer with authority; the "recursion desired" bit is copied.
    out.push(0x80 | 0x04 | (query[2] & 0x01));
    out.push(if ours { 0 } else { 5 });
    out.extend([0, 1, 0, u8::from(answers), 0, 0, 0, 0]);
    out.extend(question);
    if answers {
        // The name in the question, type A, class IN, 1 second, 4 bytes.
        out.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
        out.extend(ip.octets());
    }
    let kind = match kind {
        1 => "A".into(),
        5 => "CNAME".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        n => format!("type {n}"),
    };
    Some((Question { kind, name }, out))
}

struct Planted {
    /// The request, without what was answered.
    request: Exchange,
    /// Ids of the callbacks recorded for it.
    came: Vec<String>,
}

/// The addresses one run (or retest) gave out.
pub struct Callbacks {
    server: Arc<CallbackServer>,
    /// By token, once the request was sent.
    planted: Mutex<HashMap<String, Planted>>,
    /// Callbacks no worker was shown yet.
    news: Mutex<Vec<String>>,
    given: Mutex<Vec<String>>,
}

impl Drop for Callbacks {
    fn drop(&mut self) {
        let given = self.given.get_mut().expect("tokens poisoned");
        if let Ok(mut slots) = self.server.slots.lock() {
            for t in given {
                slots.remove(t);
            }
        }
    }
}

impl Callbacks {
    /// For a new run, or one that goes on with what `ledger` holds. `None`
    /// without a server, or if the server is itself in scope.
    pub fn new(
        server: Option<&Arc<CallbackServer>>,
        scope: &Scope,
        ledger: &TrafficLedger,
    ) -> Option<Self> {
        let server = server?;
        if server.in_scope(scope) {
            tracing::warn!(
                "no callbacks in this run: the callback server {} is in its scope, so a callback \
                 could come from David itself",
                server.base
            );
            return None;
        }
        let all = Self {
            server: server.clone(),
            planted: Mutex::default(),
            news: Mutex::default(),
            given: Mutex::default(),
        };
        for ex in ledger.all() {
            match (&ex.callback, &ex.received) {
                (Some(a), None) => {
                    all.server.expect(&a.token);
                    all.given
                        .lock()
                        .expect("tokens poisoned")
                        .push(a.token.clone());
                    all.plant(&ex);
                }
                (Some(a), Some(_)) => {
                    let mut planted = all.planted.lock().expect("callbacks poisoned");
                    if let Some(p) = planted.get_mut(&a.token) {
                        p.came.push(ex.id.clone());
                    }
                }
                _ => {}
            }
        }
        Some(all)
    }

    /// An address for one request.
    pub fn address(&self) -> Address {
        let a = self.server.mint();
        self.given
            .lock()
            .expect("tokens poisoned")
            .push(a.token.clone());
        a
    }

    /// Whether callbacks to names are seen, so `{{callback_host}}` works.
    pub fn dns(&self) -> bool {
        self.server.domain.is_some()
    }

    /// Notes which recorded request carries an address.
    pub fn plant(&self, ex: &Exchange) {
        let Some(a) = &ex.callback else { return };
        let request = Exchange {
            response_head: String::new(),
            response_body: String::new(),
            ..ex.clone()
        };
        self.planted.lock().expect("callbacks poisoned").insert(
            a.token.clone(),
            Planted {
                request,
                came: Vec::new(),
            },
        );
    }

    /// Records what has arrived since the last time.
    pub fn collect(&self, ledger: &TrafficLedger, identities: &Identities) {
        let mut planted = self.planted.lock().expect("callbacks poisoned");
        let mut arrived = Vec::new();
        {
            let mut slots = self.server.slots.lock().expect("slots poisoned");
            for token in planted.keys() {
                if let Some(slot) = slots.get_mut(token) {
                    arrived.extend(slot.waiting.drain(..).map(|h| (token.clone(), h)));
                }
            }
        }
        if arrived.is_empty() {
            return;
        }
        arrived.sort_by_key(|(_, h)| h.at);
        let secrets = identities.secrets();
        for (token, hit) in arrived {
            let p = planted.get_mut(&token).expect("collected by token");
            let after = (hit.at - p.request.at).num_milliseconds().max(0) as u64;
            let id = ledger.record(Exchange {
                method: CALLBACK.into(),
                response_head: format!("{} callback", hit.kind),
                response_body: scrub(&hit.text, &secrets),
                body_truncated: false,
                error: None,
                elapsed_ms: after,
                received: Some(Received {
                    request: p.request.id.clone(),
                    method: p.request.method.clone(),
                    from: hit.from,
                    after_ms: after,
                }),
                at: hit.at,
                ..p.request.clone()
            });
            p.came.push(id.clone());
            self.news.lock().expect("news poisoned").push(id);
        }
    }

    fn came(&self, token: &str) -> Vec<String> {
        let planted = self.planted.lock().expect("callbacks poisoned");
        planted
            .get(token)
            .map(|p| p.came.clone())
            .unwrap_or_default()
    }

    /// Waits until a callback to this address passes `enough`, at most until
    /// `limit`. Returns every callback that came.
    pub async fn wait(
        &self,
        token: &str,
        limit: Duration,
        ledger: &TrafficLedger,
        identities: &Identities,
        enough: impl Fn(&Exchange) -> bool,
    ) -> Vec<Exchange> {
        let until = Instant::now() + limit;
        loop {
            self.collect(ledger, identities);
            let came: Vec<Exchange> = self
                .came(token)
                .iter()
                .filter_map(|id| ledger.get(id))
                .collect();
            if came.iter().any(&enough) || Instant::now() >= until {
                return came;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// `wait` for a worker: until something new comes, and what follows at once,
    /// as an HTTP request follows its DNS lookup.
    pub async fn look(
        &self,
        token: &str,
        limit: Duration,
        ledger: &TrafficLedger,
        identities: &Identities,
    ) -> Vec<Exchange> {
        let fresh = |c: &Exchange| self.is_news(&c.id);
        let came = self.wait(token, limit, ledger, identities, fresh).await;
        if came.is_empty() {
            return came;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        self.wait(token, Duration::ZERO, ledger, identities, |_| true)
            .await
    }

    /// How long to wait for a callback that took `after_ms` the first time.
    pub fn patience(&self, after_ms: u64) -> Duration {
        Duration::from_millis(after_ms.saturating_mul(3)).clamp(PATIENCE, Duration::from_secs(60))
    }

    /// Whether no worker was shown this callback yet.
    pub fn is_news(&self, id: &str) -> bool {
        self.news
            .lock()
            .expect("news poisoned")
            .iter()
            .any(|n| n == id)
    }

    /// Marks callbacks as shown to a worker.
    pub fn shown(&self, ids: &[Exchange]) {
        self.news
            .lock()
            .expect("news poisoned")
            .retain(|n| !ids.iter().any(|e| e.id == *n));
    }

    /// Callbacks that came after their worker stopped looking, for the planner.
    pub fn news(
        &self,
        ledger: &TrafficLedger,
        identities: &Identities,
        running: impl Fn(NodeId) -> bool,
    ) -> Vec<Exchange> {
        self.collect(ledger, identities);
        let mut news = self.news.lock().expect("news poisoned");
        let (late, keep): (Vec<_>, Vec<_>) = news
            .drain(..)
            .filter_map(|id| ledger.get(&id))
            .partition(|e| !e.intent.is_some_and(&running));
        *news = keep.into_iter().map(|e| e.id).collect();
        late
    }
}

/// One line about a callback. What was sent is text from outside.
pub fn line(ex: &Exchange) -> String {
    let Some(r) = &ex.received else {
        return String::new();
    };
    format!(
        "{}: {} for request {} ({} {}), from {}, {:.1} s after it",
        ex.id,
        ex.response_head,
        r.request,
        r.method,
        ex.url,
        r.from,
        r.after_ms as f64 / 1000.0
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn server(dns: bool) -> Arc<CallbackServer> {
        let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let dns = dns.then(|| Dns {
            domain: "cb.example.net".into(),
            listen: any,
            ip: Ipv4Addr::new(192, 0, 2, 7),
        });
        CallbackServer::start("http://203.0.113.9:8791/oob/", any, dns)
            .await
            .unwrap()
    }

    fn query(name: &str, kind: u8) -> Vec<u8> {
        let mut q = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
        for l in name.split('.') {
            q.push(l.len() as u8);
            q.extend(l.as_bytes());
        }
        q.extend([0, 0, kind, 0, 1]);
        // An EDNS record, as resolvers send.
        q.extend([0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
        q
    }

    #[tokio::test]
    async fn addresses_carry_their_token() {
        let plain = server(false).await.mint();
        assert_eq!(plain.token.len(), TOKEN_LEN);
        assert_eq!(
            plain.url,
            format!("http://203.0.113.9:8791/oob/{}", plain.token)
        );
        assert_eq!(plain.host, None);
        let named = server(true).await.mint();
        assert_eq!(named.host, Some(format!("{}.cb.example.net", named.token)));
        assert!(
            named
                .url
                .starts_with(&format!("http://{}.cb.example.net:8791/", named.token))
        );
    }

    #[tokio::test]
    async fn only_known_addresses_are_kept_and_repeats_dropped() {
        let s = server(true).await;
        let a = s.mint();
        assert!(!s.note(
            "HTTP",
            "GET /aaaaaaaaaaaaaaaaaaaa HTTP/1.1",
            "1.2.3.4".into()
        ));
        let mixed = a.token.to_ascii_uppercase();
        for _ in 0..3 {
            assert!(s.note("DNS", &format!("A root.{mixed}.cb.example.net"), "x".into()));
        }
        for i in 0..50 {
            s.note(
                "HTTP",
                &format!("GET /{}/{i} HTTP/1.1", a.token),
                "x".into(),
            );
        }
        let slots = s.slots.lock().unwrap();
        let kept = &slots[&a.token].waiting;
        assert_eq!(kept.len(), PER_ADDRESS);
        assert_eq!(kept[0].text, "A root.TOKEN.cb.example.net");
        assert_eq!(kept[1].text, "GET /TOKEN/0 HTTP/1.1");
    }

    #[test]
    fn dns_answers_only_for_its_domain() {
        let ip = Ipv4Addr::new(192, 0, 2, 7);
        let ask = |name: &str, kind| dns_answer(&query(name, kind), "cb.example.net", ip).unwrap();
        let (q, a) = ask("Tok.CB.example.net", 1);
        assert_eq!(
            (q.kind.as_str(), q.name.as_str()),
            ("A", "Tok.CB.example.net")
        );
        assert_eq!(a[..4], [0xab, 0xcd, 0x85, 0]);
        assert_eq!(a[6..12], [0, 1, 0, 0, 0, 0], "one answer and nothing else");
        assert_eq!(a[a.len() - 4..], ip.octets());
        let (_, a) = ask("tok.cb.example.net", 28);
        assert_eq!((a[3], a[7]), (0, 0), "no IPv6 address, but the name exists");
        let (_, a) = ask("evilcb.example.net", 1);
        assert_eq!((a[3], a[7]), (5, 0), "refused");
        for cut in 0..query("a.b", 1).len() - 11 {
            assert!(dns_answer(&query("a.b", 1)[..cut], "b", ip).is_none());
        }
        let mut reply = query("a.b", 1);
        reply[2] |= 0x80;
        assert!(
            dns_answer(&reply, "b", ip).is_none(),
            "never answers answers"
        );
    }

    #[test]
    fn a_proxy_names_the_source() {
        let text = "GET / HTTP/1.1\r\nX-Real-IP: 198.51.100.4\r\n\r\n";
        assert_eq!(source([172, 18, 0, 2].into(), text), "198.51.100.4");
        assert_eq!(source([198, 51, 100, 9].into(), text), "198.51.100.9");
    }

    #[test]
    fn a_request_is_read_with_its_body() {
        assert!(!is_whole(b"GET / HTTP/1.1\r\n"));
        assert!(is_whole(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(!is_whole(b"POST / HTTP/1.1\r\ncontent-length: 5\r\n\r\nab"));
        assert!(is_whole(
            b"POST / HTTP/1.1\r\ncontent-length: 5\r\n\r\nabcde"
        ));
    }
}
