//! Race-condition requests over HTTP/2: every copy is a stream of one
//! connection, and the frames that complete them leave in a single write, so
//! they fit one TLS record and one packet. However uneven the network is, the
//! server has all copies at once.
//!
//! `h2` decides itself when it writes. So the connection runs on a gate that
//! can hold back what is written: the gate closes, the completing frames
//! gather in it, and when all are there it opens and writes them as one.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use h2::client::{ResponseFuture, SendRequest};
use h2::{Ping, PingPong, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, timeout};

use crate::net::BODY_STORE_MAX;
use crate::race::{Io, RESPONSE_TIMEOUT, RaceOutcome, RaceSpec, blank};

/// How long the server may take to answer a step that is not the request.
const STEP_TIMEOUT: Duration = Duration::from_secs(5);
/// A connection may carry 65,535 bytes before the server allows more. All
/// copies have to fit, or their last bytes could not go out together.
const WINDOW: usize = 65_535;
/// Headers the HTTP/2 connection itself stands for.
const HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

#[derive(Default)]
struct Held {
    closed: bool,
    bytes: Vec<u8>,
}

/// The gate. Shared with the code that closes and opens it.
#[derive(Clone, Default)]
struct Gate(Arc<Mutex<Held>>);

impl Gate {
    fn close(&self) {
        self.0.lock().expect("gate poisoned").closed = true;
    }

    fn open(&self) {
        self.0.lock().expect("gate poisoned").closed = false;
    }

    /// Streams completed by the frames held back.
    fn completed(&self) -> usize {
        let held = self.0.lock().expect("gate poisoned");
        let mut b = held.bytes.as_slice();
        let mut n = 0;
        // A frame: 3 bytes of length, its type, its flags, 4 bytes of stream.
        while b.len() >= 9 {
            let len = u32::from_be_bytes([0, b[0], b[1], b[2]]) as usize;
            let (data, end_stream) = (b[3] == 0, b[4] & 1 == 1);
            n += usize::from(data && end_stream);
            b = b.get(9 + len..).unwrap_or_default();
        }
        n
    }
}

struct Gated {
    io: Box<dyn Io>,
    gate: Gate,
}

impl Gated {
    /// Writes what was held back. Ready when there is nothing left of it.
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut held = self.gate.0.lock().expect("gate poisoned");
            if held.closed || held.bytes.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, &held.bytes))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            held.bytes.drain(..n);
        }
    }
}

impl AsyncRead for Gated {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Gated {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.drain(cx))?;
        {
            let mut held = self.gate.0.lock().expect("gate poisoned");
            if held.closed {
                held.bytes.extend_from_slice(buf);
                return Poll::Ready(Ok(buf.len()));
            }
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// An HTTP/2 connection that can carry the race. Nothing of it was sent yet.
pub struct Prepared {
    client: SendRequest<Bytes>,
    ping: PingPong,
    gate: Gate,
    request: http::Request<()>,
    raw: String,
    /// Wakes the connection's task, which ends with the race.
    wake: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Prepared {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The request, and its text for the record.
fn request(spec: &RaceSpec) -> Result<(http::Request<()>, String), String> {
    let method = spec.method.trim().to_ascii_uppercase();
    let mut b = http::Request::builder()
        .method(method.as_str())
        .uri(spec.url.as_str())
        .version(http::Version::HTTP_2);
    let mut headers: Vec<(String, String)> = Vec::new();
    for (k, v) in &spec.headers {
        let k = k.trim().to_ascii_lowercase();
        if k == "host" {
            return Err("overriding the Host header is not allowed".into());
        }
        if !HOP.contains(&k.as_str()) {
            headers.push((k, v.clone()));
        }
    }
    let mut default = |k: &str, v: String| {
        if !headers.iter().any(|(h, _)| h == k) {
            headers.push((k.into(), v));
        }
    };
    default("user-agent", crate::race::USER_AGENT.into());
    // Plain bodies, so responses can be quoted as evidence.
    default("accept-encoding", "identity".into());
    let body = spec.body.as_deref().unwrap_or_default();
    if !body.is_empty() {
        default("content-length", body.len().to_string());
    }
    let mut raw = format!(
        "{method} {} HTTP/2\nhost: {}\n",
        &spec.url[url::Position::BeforePath..url::Position::AfterQuery],
        spec.url[url::Position::BeforeHost..url::Position::AfterPort].to_owned(),
    );
    for (k, v) in &headers {
        b = b.header(k.as_str(), v.as_str());
        raw.push_str(&format!("{k}: {v}\n"));
    }
    raw.push('\n');
    raw.push_str(&crate::net::recorded(body));
    let req = b.body(()).map_err(|e| format!("invalid request: {e}"))?;
    Ok((req, raw))
}

/// Sets the connection up and checks that it can carry every copy at once.
pub async fn prepare(spec: &RaceSpec, io: Box<dyn Io>) -> Result<Prepared, String> {
    let (request, raw) = request(spec)?;
    let body = spec.body.as_ref().map_or(0, Vec::len);
    if body * spec.copies > WINDOW {
        return Err(format!(
            "{} copies of a {body}-byte body do not fit one HTTP/2 window",
            spec.copies
        ));
    }
    let gate = Gate::default();
    let io = Gated {
        io,
        gate: gate.clone(),
    };
    let (client, mut conn) = timeout(
        STEP_TIMEOUT,
        h2::client::Builder::new()
            .enable_push(false)
            .handshake::<_, Bytes>(io),
    )
    .await
    .map_err(|_| "the HTTP/2 handshake timed out".to_string())?
    .map_err(|e| format!("the HTTP/2 handshake failed: {e}"))?;
    let ping = conn.ping_pong().ok_or("no ping on a new connection")?;
    let wake = Arc::new(tokio::sync::Notify::new());
    let woken = wake.clone();
    let task = tokio::spawn(async move {
        let mut conn = std::pin::pin!(conn);
        loop {
            tokio::select! {
                _ = &mut conn => return,
                _ = woken.notified() => {}
            }
        }
    });
    let mut p = Prepared {
        client,
        ping,
        gate,
        request,
        raw,
        wake,
        task,
    };
    // The answer comes after the server's settings, which hold its limits.
    if !p.answers().await {
        return Err("the server did not answer an HTTP/2 ping".into());
    }
    let most = p.client.current_max_send_streams();
    if most < spec.copies {
        return Err(format!("the server takes {most} HTTP/2 requests at once"));
    }
    Ok(p)
}

impl Prepared {
    /// Whether the server has read everything sent so far.
    async fn answers(&mut self) -> bool {
        matches!(
            timeout(STEP_TIMEOUT, self.ping.ping(Ping::opaque())).await,
            Ok(Ok(_))
        )
    }

    pub async fn race(
        mut self,
        spec: &RaceSpec,
        intent: Option<usize>,
    ) -> Result<RaceOutcome, String> {
        // All of every copy but its last byte, or for one without a body but
        // the mark that it is complete.
        let body = Bytes::from(spec.body.clone().unwrap_or_default());
        let (first, last) = (
            body.slice(..body.len().saturating_sub(1)),
            body.slice(body.len().saturating_sub(1)..),
        );
        let mut open: Vec<(ResponseFuture, SendStream<Bytes>)> = Vec::new();
        for _ in 0..spec.copies {
            self.client = timeout(STEP_TIMEOUT, self.client.clone().ready())
                .await
                .map_err(|_| "the server takes no more HTTP/2 requests".to_string())?
                .map_err(|e| format!("priming failed: {e}"))?;
            let (resp, mut body) = self
                .client
                .send_request(self.request.clone(), false)
                .map_err(|e| format!("priming failed: {e}"))?;
            if !first.is_empty() {
                body.send_data(first.clone(), false)
                    .map_err(|e| format!("priming failed: {e}"))?;
            }
            open.push((resp, body));
        }
        if !self.answers().await {
            return Err("the server closed the connection or stalled before the release".into());
        }

        self.gate.close();
        for (_, body) in &mut open {
            body.send_data(last.clone(), true)
                .map_err(|e| format!("release failed: {e}"))?;
        }
        let gathered = async {
            while self.gate.completed() < spec.copies {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let together = timeout(STEP_TIMEOUT, gathered).await.is_ok();
        let (released, at) = (Instant::now(), Utc::now());
        self.gate.open();
        self.wake.notify_one();

        let mut answers = Vec::new();
        for (resp, body) in open {
            answers.push(tokio::spawn(async move {
                let _body = body;
                let got = timeout(RESPONSE_TIMEOUT, answer(resp)).await;
                (got, released.elapsed())
            }));
        }
        let mut exchanges = Vec::new();
        for a in answers {
            let (got, elapsed) = a.await.map_err(|e| format!("race task failed: {e}"))?;
            let mut ex = blank(spec, &self.raw, intent, at);
            match got {
                Ok(Ok(a)) => {
                    ex.status = Some(a.status);
                    ex.response_head = a.head;
                    ex.response_body = String::from_utf8_lossy(&a.body).into_owned();
                    ex.body_truncated = a.cut;
                    ex.elapsed_ms = elapsed.as_millis() as u64;
                }
                Ok(Err(e)) => ex.error = Some(format!("no response: {e}")),
                Err(_) => ex.error = Some("no response before the timeout".into()),
            }
            exchanges.push(ex);
        }
        Ok(RaceOutcome {
            exchanges,
            how: if together {
                "HTTP/2, all completed by one write".into()
            } else {
                "HTTP/2, but not completed by one write".into()
            },
        })
    }
}

struct Answer {
    status: u16,
    head: String,
    body: Vec<u8>,
    cut: bool,
}

async fn answer(resp: ResponseFuture) -> Result<Answer, h2::Error> {
    let resp = resp.await?;
    let status = resp.status();
    let mut head = format!("HTTP/2 {status}\n");
    for (k, v) in resp.headers() {
        head.push_str(&format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes())));
    }
    let mut stream = resp.into_body();
    let (mut body, mut cut) = (Vec::new(), false);
    while let Some(chunk) = stream.data().await {
        let chunk = chunk?;
        let _ = stream.flow_control().release_capacity(chunk.len());
        let room = BODY_STORE_MAX.saturating_sub(body.len());
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if chunk.len() > room {
            cut = true;
            break;
        }
    }
    Ok(Answer {
        status: status.as_u16(),
        head,
        body,
        cut,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::race::{Protocol, race_with};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn tls() -> (rustls::ServerConfig, Arc<rustls::ClientConfig>) {
        let cert = rcgen::generate_simple_self_signed(["127.0.0.1".to_string()]).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (server, Arc::new(client))
    }

    type Times = Arc<Mutex<Vec<Instant>>>;

    /// An HTTPS server over HTTP/2 that redeems a coupon once if asked one
    /// after another: it checks, waits, and then marks it as used. Notes when
    /// each request was complete.
    async fn shop(streams: u32, offer: &[u8]) -> (u16, Arc<rustls::ClientConfig>, Times) {
        let (mut server, client) = tls();
        server.alpn_protocols = vec![offer.to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let used = Arc::new(Mutex::new(false));
        let times: Times = Default::default();
        let seen = times.clone();
        let h2 = offer == b"h2";
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (acceptor, used, seen) = (acceptor.clone(), used.clone(), seen.clone());
                tokio::spawn(async move {
                    let mut tls = acceptor.accept(tcp).await.unwrap();
                    if !h2 {
                        let mut b = [0u8; 4096];
                        let _ = tls.read(&mut b).await;
                        let _ = tokio::io::AsyncWriteExt::write_all(
                            &mut tls,
                            b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nold",
                        )
                        .await;
                        return;
                    }
                    let mut conn = h2::server::Builder::new()
                        .max_concurrent_streams(streams)
                        .handshake::<_, Bytes>(tls)
                        .await
                        .unwrap();
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let (used, seen) = (used.clone(), seen.clone());
                        tokio::spawn(async move {
                            let mut body = Vec::new();
                            let mut stream = req.into_body();
                            while let Some(Ok(c)) = stream.data().await {
                                body.extend_from_slice(&c);
                            }
                            seen.lock().unwrap().push(Instant::now());
                            let free = !*used.lock().unwrap();
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            *used.lock().unwrap() = true;
                            let status = if free { 200 } else { 409 };
                            let resp = http::Response::builder().status(status).body(()).unwrap();
                            let mut out = respond.send_response(resp, false).unwrap();
                            out.send_data(Bytes::from(body), true).unwrap();
                        });
                    }
                });
            }
        });
        (port, client, times)
    }

    fn spec(port: u16, method: &str, body: Option<&str>, copies: usize) -> RaceSpec {
        RaceSpec {
            method: method.into(),
            url: format!("https://127.0.0.1:{port}/redeem?c=1")
                .parse()
                .unwrap(),
            host: "127.0.0.1".into(),
            headers: vec![
                ("Cookie".into(), "s=1".into()),
                ("Connection".into(), "close".into()),
            ],
            body: body.map(|b| b.as_bytes().to_vec()),
            copies,
            protocol: Protocol::Auto,
        }
    }

    #[tokio::test]
    async fn all_copies_complete_at_once() {
        for (method, body) in [("POST", Some("code=SAVE10")), ("GET", None)] {
            let (port, tls, times) = shop(100, b"h2").await;
            let out = race_with(&spec(port, method, body, 20), true, Some(1), &tls)
                .await
                .unwrap();
            assert_eq!(out.how, "HTTP/2, all completed by one write");
            assert_eq!(out.exchanges.len(), 20);
            for ex in &out.exchanges {
                assert_eq!(ex.status, Some(200), "every copy won: {:?}", ex.error);
                assert_eq!(ex.response_body, body.unwrap_or_default());
                assert!(ex.request_raw.starts_with(&format!(
                    "{method} /redeem?c=1 HTTP/2\nhost: 127.0.0.1:{port}\ncookie: s=1\n"
                )));
                assert!(!ex.request_raw.contains("connection"));
            }
            let times = times.lock().unwrap();
            let spread = *times.iter().max().unwrap() - *times.iter().min().unwrap();
            assert!(spread < Duration::from_millis(30), "{spread:?}");
        }
    }

    /// What `h2` writes while the gate is closed leaves as one write.
    #[tokio::test]
    async fn the_gate_makes_one_write_of_many() {
        let (near, mut far) = tokio::io::duplex(1024);
        let gate = Gate::default();
        let mut io = Gated {
            io: Box::new(near),
            gate: gate.clone(),
        };
        use tokio::io::AsyncWriteExt;
        gate.close();
        let done = [0, 0, 1, 0, 1, 0, 0, 0, 3, b'x'];
        let more = [0, 0, 1, 0, 0, 0, 0, 0, 3, b'x'];
        for frame in [done, more, done] {
            io.write_all(&frame).await.unwrap();
            io.flush().await.unwrap();
        }
        assert_eq!(gate.completed(), 2);
        let mut b = [0u8; 64];
        let none = timeout(Duration::from_millis(20), far.read(&mut b)).await;
        assert!(none.is_err(), "nothing passes a closed gate");
        gate.open();
        io.flush().await.unwrap();
        assert_eq!(far.read(&mut b).await.unwrap(), 30);
    }

    /// Where HTTP/2 cannot carry the race, it goes over HTTP/1.1, and says so.
    #[tokio::test]
    async fn falls_back_when_http2_will_not_do() {
        let (port, tls, _) = shop(100, b"http/1.1").await;
        let out = race_with(&spec(port, "GET", None, 3), true, None, &tls)
            .await
            .unwrap();
        assert!(out.how.contains("does not offer HTTP/2"), "{}", out.how);
        assert_eq!(out.exchanges[0].response_body, "old");

        let (port, tls, times) = shop(2, b"h2").await;
        let mut s = spec(port, "GET", None, 3);
        s.protocol = Protocol::Http2;
        let e = race_with(&s, true, None, &tls).await.err().unwrap();
        assert!(e.contains("takes 2 HTTP/2 requests at once"), "{e}");
        assert!(times.lock().unwrap().is_empty(), "nothing was sent");
    }
}
