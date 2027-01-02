//! The only way David reaches a target.
//!
//! Every request is checked against the scope, paced per host, recorded in the
//! traffic ledger, and never follows redirects on its own: a redirect comes
//! back to the model with its `Location`, and following it is a new request
//! that is checked again. Names are resolved by a resolver that refuses
//! loopback, private, link-local and metadata addresses unless the operator
//! allowed them, so an in-scope name that points inside the network cannot be
//! used to reach it.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use david_core::{Exchange, Scope};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::governor::{Governor, Limits, parse_retry_after};

/// Bytes of a response body that are stored.
pub const BODY_STORE_MAX: usize = 512 * 1024;

pub fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_internal(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
        }
    }
}

/// Resolver that drops internal addresses.
struct GuardedResolver {
    allow_internal: bool,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_internal = self.allow_internal;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| allow_internal || !is_internal(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!(
                    "{host} resolves only to internal addresses, which are not allowed"
                )
                .into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// A body sent in chunks: small ones first, where a filter looks.
struct Pieces(std::collections::VecDeque<bytes::Bytes>);

impl Pieces {
    fn of(body: &[u8]) -> Self {
        let (first, rest) = body.split_at(body.len().min(1024));
        let parts = first.chunks(3).chain(rest.chunks(16 * 1024));
        Self(parts.map(bytes::Bytes::copy_from_slice).collect())
    }
}

impl http_body::Body for Pieces {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let next = self.0.pop_front();
        std::task::Poll::Ready(next.map(|b| Ok(http_body::Frame::data(b))))
    }
}

#[derive(Debug, Clone)]
pub struct HttpCall {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// Secret values (an identity's session) and the labels that replace them
    /// in the recorded request and response.
    pub redact: Vec<(String, String)>,
}

pub struct Net {
    client: reqwest::Client,
    scope: Arc<Scope>,
    allow_internal: bool,
    governor: Governor,
}

impl Net {
    pub fn new(scope: Arc<Scope>, allow_internal: bool, limits: Limits) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .dns_resolver(Arc::new(GuardedResolver { allow_internal }))
            .user_agent(concat!(
                "Mozilla/5.0 (compatible; JudahDavid/",
                env!("CARGO_PKG_VERSION"),
                "; authorized security test)"
            ))
            .build()?;
        Ok(Self {
            client,
            scope,
            allow_internal,
            governor: Governor::new(limits),
        })
    }

    /// Validates the URL against scope and returns its host.
    pub fn check_url(&self, raw: &str) -> Result<(url::Url, String), String> {
        let url = url::Url::parse(raw).map_err(|e| format!("invalid URL {raw:?}: {e}"))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(format!(
                "only http and https URLs are allowed, not {}",
                url.scheme()
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(
                "URLs with embedded credentials are not allowed; send an Authorization header"
                    .into(),
            );
        }
        let host = url
            .host_str()
            .ok_or_else(|| format!("URL {raw:?} has no host"))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        self.scope.check(&host).map_err(|e| e.to_string())?;
        if let Ok(ip) = host.parse::<IpAddr>()
            && !self.allow_internal
            && is_internal(ip)
        {
            return Err(format!("{ip} is an internal address, which is not allowed"));
        }
        Ok((url, host))
    }

    /// Whether a request to an in-scope server may ask for this name: one in
    /// scope, or one that is nobody else's. A shared server or proxy could
    /// pass a request for a foreign public name on to its owner. `server` is
    /// where the request goes.
    pub async fn check_name(&self, name: &str, server: &str) -> Result<(), String> {
        if self.scope.allows(name) {
            return Ok(());
        }
        let refuse = |why: &str| Err(format!("Host {name} is out of scope: {why}"));
        if self.scope.excludes(name) {
            return refuse("it is excluded");
        }
        if let Ok(ip) = name.parse::<IpAddr>() {
            return match is_internal(ip) {
                true => Ok(()),
                false => refuse("it is a public address"),
            };
        }
        if david_core::rawhttp::is_inner_name(name) {
            return Ok(());
        }
        match tokio::net::lookup_host((name, 0)).await {
            Ok(mut a) => match a.any(|a| !is_internal(a.ip())) {
                true => refuse("it has a public address"),
                false => Ok(()),
            },
            // Only a clear "no such name" shows that nobody has it, and only
            // where names are answered at all.
            Err(e) => {
                let e = e.to_string();
                let none = ["not known", "No address associated"];
                let dns_works = server.parse::<IpAddr>().is_err()
                    && tokio::net::lookup_host((server, 0)).await.is_ok();
                match dns_works && none.iter().any(|n| e.contains(n)) {
                    true => Ok(()),
                    false => refuse(&format!("it could not be looked up ({e})")),
                }
            }
        }
    }

    pub fn allow_internal(&self) -> bool {
        self.allow_internal
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn governor(&self) -> &Governor {
        &self.governor
    }

    /// Sends the request. Out-of-scope requests return `Err` without any
    /// network traffic; network failures still produce an `Exchange`.
    pub async fn send(&self, call: &HttpCall, intent: Option<usize>) -> Result<Exchange, String> {
        self.send_up_to(call, intent, BODY_STORE_MAX).await
    }

    /// `send`, reading up to `body_max` bytes of the response.
    pub async fn send_up_to(
        &self,
        call: &HttpCall,
        intent: Option<usize>,
        body_max: usize,
    ) -> Result<Exchange, String> {
        let (url, host) = self.check_url(&call.url)?;
        let method =
            reqwest::Method::from_bytes(call.method.trim().to_ascii_uppercase().as_bytes())
                .map_err(|_| format!("invalid HTTP method {:?}", call.method))?;

        let mut req = self.client.request(method.clone(), url.clone());
        let mut raw_headers = String::new();
        // Over HTTP/2 there are no chunks, only small frames.
        let mut pieces = false;
        for (name, value) in &call.headers {
            if name.eq_ignore_ascii_case("host") {
                return Err("only raw_request and test_hosts can send another Host".into());
            }
            if name.eq_ignore_ascii_case("transfer-encoding") {
                if !value.eq_ignore_ascii_case("chunked") || call.body.is_none() {
                    return Err("test_smuggling is there for odd Transfer-Encoding headers".into());
                }
                pieces = true;
            } else {
                req = req.header(name.as_str(), value.as_str());
            }
            raw_headers.push_str(&format!("{name}: {value}\n"));
        }
        if let Some(b) = &call.body {
            req = match pieces {
                true => req.body(reqwest::Body::wrap(Pieces::of(b))),
                false => req.body(b.clone()),
            };
        }

        let path = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let request_raw = format!(
            "{method} {path} HTTP/1.1\nhost: {}\n{raw_headers}\n{}",
            url.host_str().unwrap_or_default(),
            recorded(call.body.as_deref().unwrap_or_default())
        );

        // Waits for the host's rate limit, in-flight cap and any backoff;
        // refuses if the host has asked David to stay away for too long.
        let _ticket = self.governor.acquire(&host).await?;
        let started = Instant::now();
        let mut ex = Exchange {
            id: String::new(),
            intent,
            method: method.to_string(),
            url: url.to_string(),
            host,
            request_raw,
            status: None,
            response_head: String::new(),
            response_body: String::new(),
            body_truncated: false,
            error: None,
            elapsed_ms: 0,
            identity: None,
            replay: None,
            visit: None,
            callback: None,
            timed: None,
            probe: None,
            desync: None,
            race: None,
            received: None,
            at: Utc::now(),
        };

        match req.send().await {
            Ok(mut resp) => {
                let status = resp.status();
                let retry_after = resp
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_retry_after);
                self.governor
                    .record(&ex.host, Some(status.as_u16()), retry_after);
                let mut head = format!("{:?} {}\n", resp.version(), status);
                for (k, v) in resp.headers() {
                    head.push_str(&format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes())));
                }
                let mut body = Vec::new();
                let mut truncated = false;
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            let room = body_max.saturating_sub(body.len());
                            if chunk.len() > room {
                                body.extend_from_slice(&chunk[..room]);
                                truncated = true;
                                break;
                            }
                            body.extend_from_slice(&chunk);
                        }
                        Ok(None) => break,
                        Err(e) => {
                            ex.error = Some(format!("body read failed: {e}"));
                            break;
                        }
                    }
                }
                ex.status = Some(status.as_u16());
                ex.response_head = head;
                ex.response_body = String::from_utf8_lossy(&body).into_owned();
                ex.body_truncated = truncated;
            }
            Err(e) => {
                self.governor.record(&ex.host, None, None);
                ex.error = Some(error_chain(&e));
            }
        }
        ex.elapsed_ms = started.elapsed().as_millis() as u64;
        if !call.redact.is_empty() {
            let scrub = |t: &str| crate::identities::scrub(t, &call.redact);
            ex.request_raw = scrub(&ex.request_raw);
            ex.response_head = scrub(&ex.response_head);
            ex.response_body = scrub(&ex.response_body);
        }
        Ok(ex)
    }

    /// Resolves an in-scope name. Returns every address with a note on the
    /// internal ones; it does not refuse them, because knowing that a public
    /// name points inside is itself useful.
    pub async fn resolve(&self, host: &str) -> Result<Vec<(IpAddr, bool)>, String> {
        self.scope.check(host).map_err(|e| e.to_string())?;
        let addrs = tokio::net::lookup_host((host, 0))
            .await
            .map_err(|e| format!("lookup of {host} failed: {e}"))?;
        let mut ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
        ips.sort();
        ips.dedup();
        Ok(ips.into_iter().map(|ip| (ip, is_internal(ip))).collect())
    }
}

/// Takes the body of an exchange read with `send_up_to` and leaves in it what
/// the ledger keeps of any response.
pub fn take_body(ex: &mut Exchange) -> String {
    if ex.response_body.len() <= BODY_STORE_MAX {
        return ex.response_body.clone();
    }
    let end = ex.response_body.floor_char_boundary(BODY_STORE_MAX);
    let kept = ex.response_body[..end].to_string();
    ex.body_truncated = true;
    std::mem::replace(&mut ex.response_body, kept)
}

/// Bytes of a sent body shown in the record. A repeat uses the whole body.
const SENT_SHOWN_MAX: usize = 64 * 1024;

/// What was sent, as text for the record.
pub fn recorded(sent: &[u8]) -> String {
    let shown = &sent[..sent.len().min(SENT_SHOWN_MAX)];
    let mut s = String::from_utf8_lossy(shown).into_owned();
    if shown.len() < sent.len() {
        s.push_str(&format!("\n[{} more bytes sent]", sent.len() - shown.len()));
    }
    s
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(inner) = src {
        s.push_str(": ");
        s.push_str(&inner.to_string());
        src = inner.source();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net() -> Net {
        let scope = Scope::new(
            ["*.example.com", "example.com", "10.1.2.3"],
            ["admin.example.com"],
        )
        .unwrap();
        Net::new(Arc::new(scope), false, crate::governor::tests_limits()).unwrap()
    }

    #[test]
    fn internal_ranges() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
        ] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "93.184.216.34", "2606:4700::1111"] {
            assert!(!is_internal(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn url_checks() {
        let n = net();
        assert!(n.check_url("https://app.example.com/x?y=1").is_ok());
        assert!(n.check_url("https://APP.example.com./").is_ok());
        assert!(n.check_url("https://evil.com/").is_err());
        assert!(n.check_url("https://admin.example.com/").is_err());
        assert!(n.check_url("https://user:pw@app.example.com/").is_err());
        assert!(n.check_url("ftp://app.example.com/").is_err());
        assert!(n.check_url("file:///etc/passwd").is_err());
        assert!(n.check_url("https://app.example.com.evil.com/").is_err());
        // In scope by rule, refused as internal.
        assert!(n.check_url("http://10.1.2.3/").is_err());
    }

    #[tokio::test]
    async fn out_of_scope_sends_nothing() {
        let n = net();
        let call = HttpCall {
            method: "GET".into(),
            url: "https://evil.com/".into(),
            headers: vec![],
            body: None,
            redact: vec![],
        };
        assert!(n.send(&call, None).await.is_err());
        let call = HttpCall {
            method: "GET".into(),
            url: "https://app.example.com/".into(),
            headers: vec![("Host".into(), "evil.com".into())],
            body: None,
            redact: vec![],
        };
        assert!(n.send(&call, None).await.is_err());
    }
}
