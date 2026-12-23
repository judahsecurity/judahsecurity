//! The only way David reaches a target.
//!
//! Every request is checked against the scope, paced per host, recorded in the
//! traffic ledger, and never follows redirects on its own: a redirect comes
//! back to the model with its `Location`, and following it is a new request
//! that is checked again. Names are resolved by a resolver that refuses
//! loopback, private, link-local and metadata addresses unless the operator
//! allowed them, so an in-scope name that points inside the network cannot be
//! used to reach it.
//!
//! With a traffic proxy (Caido) configured, these requests go through it, so
//! an operator can see and replay them there. The proxy then does its own
//! name lookup, so David looks the name up first and applies the same refusal.
//! The proxy's own error page is never taken for the target's answer.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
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

/// An intercepting proxy between David and the target, such as Caido.
#[derive(Clone)]
pub struct TrafficProxy {
    url: url::Url,
    ca: Vec<reqwest::Certificate>,
}

impl TrafficProxy {
    /// `ca` is the PEM file of the authority the proxy signs with; without it
    /// no HTTPS request could be verified.
    pub fn optional(url: Option<String>, ca: Option<String>) -> anyhow::Result<Option<Self>> {
        let given = |v: Option<String>| v.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let Some(url) = given(url) else {
            return Ok(None);
        };
        let url = url::Url::parse(&url).context("invalid traffic proxy URL")?;
        if url.scheme() != "http"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || !matches!(url.path(), "" | "/")
            || url.query().is_some()
        {
            bail!("the traffic proxy must be a plain http://host:port URL");
        }
        let ca = given(ca).context("a traffic proxy needs its CA certificate (DAVID_PROXY_CA)")?;
        let pem = std::fs::read(&ca).with_context(|| format!("cannot read the proxy CA {ca}"))?;
        let ca = reqwest::Certificate::from_pem_bundle(&pem).context("invalid proxy CA")?;
        if ca.is_empty() {
            bail!("the proxy CA file holds no certificate");
        }
        Ok(Some(Self { url, ca }))
    }
}

/// Whether an answer is the proxy's own error page: nothing came from the
/// target then. The same rule as the platform's (`assessment_proxy.py`).
fn proxy_answered(status: u16, head: &str, body: &str) -> bool {
    if status < 500 {
        return false;
    }
    let head = head.to_ascii_lowercase();
    if head
        .lines()
        .any(|l| l.starts_with("x-caido") || (l.starts_with("server:") && l.contains("caido")))
    {
        return true;
    }
    let start: String = body
        .chars()
        .take(20_000)
        .collect::<String>()
        .to_ascii_lowercase();
    let title = start
        .split_once("<title")
        .and_then(|(_, r)| r.split_once("</title>"));
    title.is_some_and(|(t, _)| t.contains("caido"))
}

/// Addresses of a name, without the internal ones unless they are allowed.
async fn lookup(host: &str, allow_internal: bool) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 0))
        .await
        .map_err(|e| format!("lookup of {host} failed: {e}"))?
        .filter(|a| allow_internal || !is_internal(a.ip()))
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "{host} resolves only to internal addresses, which are not allowed"
        ));
    }
    Ok(addrs)
}

/// Resolver that drops internal addresses.
struct GuardedResolver {
    allow_internal: bool,
    /// With a proxy, the only name the client looks up is the proxy's, which
    /// is on the internal network. Targets were checked before.
    proxy: Option<String>,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let allow_internal = self.allow_internal || self.proxy.as_deref() == Some(host.as_str());
        Box::pin(async move {
            let addrs = lookup(&host, allow_internal).await?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

#[derive(Debug, Clone)]
pub struct HttpCall {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// Secret values (an identity's session) and the labels that replace them
    /// in the recorded request and response.
    pub redact: Vec<(String, String)>,
}

pub struct Net {
    client: reqwest::Client,
    scope: Arc<Scope>,
    allow_internal: bool,
    proxied: bool,
    governor: Governor,
}

impl Net {
    pub fn new(
        scope: Arc<Scope>,
        allow_internal: bool,
        limits: Limits,
        proxy: Option<&TrafficProxy>,
    ) -> anyhow::Result<Self> {
        let host = proxy.and_then(|p| p.url.host_str().map(str::to_string));
        let resolver = GuardedResolver {
            allow_internal,
            proxy: host,
        };
        // The environment's HTTP_PROXY is not used: it would do the lookups
        // that the resolver is there to check.
        let mut client = reqwest::Client::builder().no_proxy();
        if let Some(p) = proxy {
            client = client.proxy(reqwest::Proxy::all(p.url.clone())?);
            for ca in &p.ca {
                client = client.add_root_certificate(ca.clone());
            }
        }
        let client = client
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .dns_resolver(Arc::new(resolver))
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
            proxied: proxy.is_some(),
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

    pub fn allow_internal(&self) -> bool {
        self.allow_internal
    }

    pub fn governor(&self) -> &Governor {
        &self.governor
    }

    /// Sends the request. Out-of-scope requests return `Err` without any
    /// network traffic; network failures still produce an `Exchange`.
    pub async fn send(&self, call: &HttpCall, intent: Option<usize>) -> Result<Exchange, String> {
        let (url, host) = self.check_url(&call.url)?;
        let method =
            reqwest::Method::from_bytes(call.method.trim().to_ascii_uppercase().as_bytes())
                .map_err(|_| format!("invalid HTTP method {:?}", call.method))?;

        let mut req = self.client.request(method.clone(), url.clone());
        let mut raw_headers = String::new();
        for (name, value) in &call.headers {
            if name.eq_ignore_ascii_case("host") {
                return Err("overriding the Host header is not allowed".into());
            }
            req = req.header(name.as_str(), value.as_str());
            raw_headers.push_str(&format!("{name}: {value}\n"));
        }
        if let Some(b) = &call.body {
            req = req.body(b.clone());
        }

        let path = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let request_raw = format!(
            "{method} {path} HTTP/1.1\nhost: {}\n{raw_headers}\n{}",
            url.host_str().unwrap_or_default(),
            call.body.as_deref().unwrap_or("")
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
            at: Utc::now(),
        };

        let refused = match self.proxied {
            true => lookup(&ex.host, self.allow_internal).await.err(),
            false => None,
        };
        if refused.is_some() {
            ex.error = refused;
            return Ok(ex);
        }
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
                            let room = BODY_STORE_MAX.saturating_sub(body.len());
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
                if self.proxied
                    && proxy_answered(status.as_u16(), &ex.response_head, &ex.response_body)
                {
                    ex.status = None;
                    ex.response_head.clear();
                    ex.response_body.clear();
                    ex.error = Some(format!(
                        "the traffic proxy (Caido) answered {status} itself: the target was not \
                         reached, so this says nothing about it"
                    ));
                }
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
        Net::new(
            Arc::new(scope),
            false,
            crate::governor::tests_limits(),
            None,
        )
        .unwrap()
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

    /// A proxy that answers every request itself with `answer`, and what it got.
    async fn proxy(answer: &'static str) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::Mutex::new(vec![]));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = vec![0; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .map(String::from);
                log.lock().unwrap().extend(line);
                let _ = s.write_all(answer.as_bytes()).await;
            }
        });
        (port, seen)
    }

    async fn through(port: u16, allow_internal: bool, url: &str) -> Exchange {
        let scope = Scope::new(["localhost", "93.184.216.34"], [""; 0]).unwrap();
        let proxy = TrafficProxy {
            url: format!("http://localhost:{port}").parse().unwrap(),
            ca: vec![],
        };
        let limits = crate::governor::tests_limits();
        let net = Net::new(Arc::new(scope), allow_internal, limits, Some(&proxy)).unwrap();
        let call = HttpCall {
            method: "GET".into(),
            url: url.into(),
            headers: vec![],
            body: None,
            redact: vec![],
        };
        net.send(&call, None).await.unwrap()
    }

    #[tokio::test]
    async fn requests_go_through_the_proxy_after_the_address_check() {
        let ok = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi";
        let (port, seen) = proxy(ok).await;
        // The proxy's own internal address is fine, the target's is not, even
        // under the proxy's name.
        let ex = through(port, false, "http://93.184.216.34/a?b=1").await;
        assert_eq!((ex.status, ex.response_body.as_str()), (Some(200), "hi"));
        let ex = through(port, false, "http://localhost/admin").await;
        assert!(ex.error.unwrap().contains("internal addresses"));
        assert_eq!(
            *seen.lock().unwrap(),
            ["GET http://93.184.216.34/a?b=1 HTTP/1.1"]
        );
        let ex = through(port, true, "http://localhost/admin").await;
        assert_eq!(ex.status, Some(200));
    }

    #[tokio::test]
    async fn the_proxys_own_error_page_is_not_an_answer() {
        let page = "HTTP/1.1 502 Bad Gateway\r\ncontent-length: 32\r\nconnection: close\r\n\r\n\
                    <html><title>Caido Error</title>";
        let (port, _) = proxy(page).await;
        let ex = through(port, false, "http://93.184.216.34/").await;
        assert_eq!((ex.status, ex.response_body.as_str()), (None, ""));
        assert!(ex.error.unwrap().contains("was not reached"));
        // A target may mention Caido, and may fail by itself.
        assert!(!proxy_answered(200, "server: caido\n", ""));
        assert!(!proxy_answered(
            500,
            "server: nginx\n",
            "<title>Oops</title> caido"
        ));
        assert!(proxy_answered(500, "HTTP/1.1 500\nx-caido-error: 1\n", ""));
    }

    #[test]
    fn proxy_settings() {
        let s = |v: &str| Some(v.to_string());
        assert!(TrafficProxy::optional(s(" "), None).unwrap().is_none());
        for bad in [
            "https://caido:1",
            "http://u:p@caido:1",
            "http://caido:1/x",
            "caido:8082",
        ] {
            assert!(TrafficProxy::optional(s(bad), s("/x")).is_err(), "{bad}");
        }
        let e = TrafficProxy::optional(s("http://caido:8082"), None)
            .err()
            .unwrap();
        assert!(e.to_string().contains("DAVID_PROXY_CA"));
    }
}
