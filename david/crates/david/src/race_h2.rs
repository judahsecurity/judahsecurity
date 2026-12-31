//! The single-packet race: every copy is a stream of one HTTP/2 connection.
//! Each request is sent except its last frame. The last frames are then held
//! back until all are there, and leave in one write, so they reach the server
//! in one packet and differences in network delay between copies are gone.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, sleep, timeout};

use crate::net::BODY_STORE_MAX;
use crate::race::RaceSpec;

/// Time for the first parts of the requests to arrive and be read.
const SETTLE: Duration = Duration::from_millis(100);
const PRIME_TIMEOUT: Duration = Duration::from_secs(10);
/// The held frames have to fit one packet with room to spare.
const PACKET: usize = 1_200;

/// What one copy got: when it was answered, and the answer.
pub type Answer = (Duration, Result<(u16, String, Vec<u8>, bool), String>);

#[derive(Default)]
struct Gate {
    closed: bool,
    held: Vec<u8>,
    waker: Option<Waker>,
}

/// A stream whose writes can be collected and let go together.
struct Gated<T> {
    io: T,
    gate: Arc<Mutex<Gate>>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Gated<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> Gated<T> {
    /// Writes what was held, once the gate is open. The first write takes it
    /// all unless the connection is backed up.
    fn poll_held(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.gate.lock().expect("gate poisoned");
        g.waker = Some(cx.waker().clone());
        while !g.closed && !g.held.is_empty() {
            match Pin::new(&mut self.io).poll_write(cx, &g.held) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => drop(g.held.drain(..n)),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Gated<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.poll_held(cx))?;
        {
            let mut g = self.gate.lock().expect("gate poisoned");
            if g.closed {
                g.held.extend_from_slice(buf);
                return Poll::Ready(Ok(buf.len()));
            }
        }
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.poll_held(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Streams that the frames in `held` end.
fn streams_ended(held: &[u8]) -> usize {
    const DATA: u8 = 0;
    const END_STREAM: u8 = 1;
    let (mut at, mut n) = (0, 0);
    while let Some(head) = held.get(at..at + 9) {
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        at += 9 + len;
        if at > held.len() {
            break;
        }
        n += usize::from(head[3] == DATA && head[4] & END_STREAM != 0);
    }
    n
}

/// Headers that belong to an HTTP/1.1 connection, and are errors in HTTP/2.
const HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "host",
];

fn request(spec: &RaceSpec) -> Result<http::Request<()>, String> {
    let has = |name: &str| {
        spec.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    };
    let mut url = spec.url.clone();
    url.set_fragment(None);
    let mut r = http::Request::builder()
        .method(spec.method.trim().to_ascii_uppercase().as_str())
        .uri(url.as_str())
        .version(http::Version::HTTP_2);
    for (k, v) in &spec.headers {
        if !HOP.contains(&k.to_ascii_lowercase().as_str()) {
            r = r.header(k.as_str(), v.as_str());
        }
    }
    if !has("user-agent") {
        r = r.header("user-agent", crate::race::USER_AGENT);
    }
    if !has("accept-encoding") {
        r = r.header("accept-encoding", "identity");
    }
    let len = spec.body.as_deref().unwrap_or_default().len();
    if len > 0 && !has("content-length") {
        r = r.header("content-length", len);
    }
    r.body(()).map_err(|e| format!("invalid request: {e}"))
}

async fn send_all(
    stream: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    then: usize,
) -> Result<(), String> {
    // Room for the held part too, so nothing has to be waited for later.
    stream.reserve_capacity(data.len() + then);
    while stream.capacity() < data.len() + then {
        let room = stream.capacity().min(data.len());
        if room > 0 {
            let part = data.split_to(room);
            stream.send_data(part, false).map_err(|e| e.to_string())?;
            stream.reserve_capacity(data.len() + then);
            continue;
        }
        match std::future::poll_fn(|cx| stream.poll_capacity(cx)).await {
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(e.to_string()),
            None => return Err("the server closed the stream".into()),
        }
    }
    if !data.is_empty() {
        stream.send_data(data, false).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Sends the copies over `io`, an established connection that speaks HTTP/2.
pub async fn race<T>(io: T, spec: &RaceSpec) -> Result<Vec<Answer>, String>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let gate = Arc::new(Mutex::new(Gate::default()));
    let io = Gated {
        io,
        gate: gate.clone(),
    };
    let failed = |what: &str, e: h2::Error| format!("HTTP/2 {what} failed: {e}");
    let (mut client, mut conn) = timeout(PRIME_TIMEOUT, h2::client::handshake(io))
        .await
        .map_err(|_| "the HTTP/2 handshake timed out")?
        .map_err(|e| failed("handshake", e))?;
    let mut ping = conn.ping_pong().ok_or("no HTTP/2 ping")?;
    let driver = tokio::spawn(conn);
    // Ends the connection however this returns.
    let _driver = AbortOnDrop(driver.abort_handle());

    // The server's settings come before its answer to a ping, so after this
    // the number of streams it allows is known.
    timeout(PRIME_TIMEOUT, ping.ping(h2::Ping::opaque()))
        .await
        .map_err(|_| "the server did not answer an HTTP/2 ping")?
        .map_err(|e| failed("ping", e))?;
    if client.current_max_send_streams() < spec.copies {
        return Err(format!(
            "the server allows only {} streams at a time; send fewer copies or use last_byte",
            client.current_max_send_streams()
        ));
    }

    let body = Bytes::from(spec.body.clone().unwrap_or_default());
    // Without a body the empty last frame is held back.
    let (most, last) = {
        let at = body.len().saturating_sub(1);
        (body.slice(..at), body.slice(at..))
    };
    let mut streams = Vec::with_capacity(spec.copies);
    let mut answers = Vec::with_capacity(spec.copies);
    let prime = async {
        for _ in 0..spec.copies {
            client = client.ready().await.map_err(|e| failed("stream", e))?;
            let (answer, mut stream) = client
                .send_request(request(spec)?, false)
                .map_err(|e| failed("request", e))?;
            send_all(&mut stream, most.clone(), last.len()).await?;
            answers.push(answer);
            streams.push(stream);
        }
        Ok::<_, String>(())
    };
    timeout(PRIME_TIMEOUT, prime)
        .await
        .map_err(|_| "the server did not take the first part of every copy in time")??;
    sleep(SETTLE).await;

    gate.lock().expect("gate poisoned").closed = true;
    for s in &mut streams {
        s.send_data(last.clone(), true)
            .map_err(|e| failed("last frame", e))?;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let held = loop {
        {
            let g = gate.lock().expect("gate poisoned");
            if streams_ended(&g.held) == spec.copies {
                break g.held.len();
            }
        }
        if Instant::now() > deadline {
            return Err("the last frames could not be brought together; nothing was raced".into());
        }
        sleep(Duration::from_millis(1)).await;
    };
    if held > PACKET {
        return Err(format!(
            "the last frames take {held} bytes, too many for one packet; send fewer copies"
        ));
    }

    let released = Instant::now();
    let waker = {
        let mut g = gate.lock().expect("gate poisoned");
        g.closed = false;
        g.waker.take()
    };
    if let Some(w) = waker {
        w.wake();
    }

    let mut tasks = Vec::with_capacity(spec.copies);
    for a in answers {
        tasks.push(tokio::spawn(async move {
            let got = timeout(crate::race::RESPONSE_TIMEOUT, read(a)).await;
            let got = got.unwrap_or_else(|_| Err("no response before the timeout".into()));
            (released.elapsed(), got)
        }));
    }
    let mut out = Vec::with_capacity(tasks.len());
    for t in tasks {
        out.push(t.await.map_err(|e| format!("race task failed: {e}"))?);
    }
    Ok(out)
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn read(answer: h2::client::ResponseFuture) -> Result<(u16, String, Vec<u8>, bool), String> {
    let r = answer.await.map_err(|e| format!("no response: {e}"))?;
    let status = r.status();
    let mut head = format!("HTTP/2.0 {status}\n");
    for (k, v) in r.headers() {
        head.push_str(&format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes())));
    }
    let mut stream = r.into_body();
    let mut body = Vec::new();
    while let Some(part) = stream.data().await {
        let part = part.map_err(|e| format!("reading the response failed: {e}"))?;
        let _ = stream.flow_control().release_capacity(part.len());
        let room = BODY_STORE_MAX - body.len();
        body.extend_from_slice(&part[..part.len().min(room)]);
        if part.len() > room {
            return Ok((status.as_u16(), head, body, true));
        }
    }
    Ok((status.as_u16(), head, body, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::race::{Technique, race as run_race};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// An HTTP/2 server with a one-time coupon: it checks, waits, then marks
    /// it used. Returns when each request was complete.
    async fn coupon(
        max_streams: u32,
    ) -> (std::net::SocketAddr, Arc<Mutex<Vec<(Instant, String)>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let used = Arc::new(AtomicUsize::new(0));
        let log2 = log.clone();
        tokio::spawn(async move {
            loop {
                let (sock, _) = l.accept().await.unwrap();
                let (log, used) = (log2.clone(), used.clone());
                tokio::spawn(async move {
                    let mut conn = h2::server::Builder::new()
                        .max_concurrent_streams(max_streams)
                        .handshake::<_, Bytes>(sock)
                        .await
                        .unwrap();
                    while let Some(Ok((req, mut tx))) = conn.accept().await {
                        let (log, used) = (log.clone(), used.clone());
                        tokio::spawn(async move {
                            let mut body = req.into_body();
                            let mut got = Vec::new();
                            while let Some(Ok(d)) = body.data().await {
                                let _ = body.flow_control().release_capacity(d.len());
                                got.extend_from_slice(&d);
                            }
                            log.lock()
                                .unwrap()
                                .push((Instant::now(), String::from_utf8(got).unwrap()));
                            let free = used.load(Ordering::SeqCst) == 0;
                            sleep(Duration::from_millis(50)).await;
                            let status = if free { 200 } else { 409 };
                            used.fetch_add(1, Ordering::SeqCst);
                            let r = http::Response::builder().status(status).body(()).unwrap();
                            let mut s = tx.send_response(r, false).unwrap();
                            s.send_data(Bytes::from_static(b"answer"), true).unwrap();
                        });
                    }
                });
            }
        });
        (addr, log)
    }

    /// Passes a connection on and notes the size of each read from the client.
    async fn tap(to: std::net::SocketAddr) -> (std::net::SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let reads = Arc::new(Mutex::new(Vec::new()));
        let reads2 = reads.clone();
        tokio::spawn(async move {
            let (client, _) = l.accept().await.unwrap();
            let server = TcpStream::connect(to).await.unwrap();
            server.set_nodelay(true).unwrap();
            let (mut cr, mut cw) = client.into_split();
            let (mut sr, mut sw) = server.into_split();
            tokio::spawn(async move { tokio::io::copy(&mut sr, &mut cw).await });
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n @ 1..) = cr.read(&mut buf).await {
                reads2.lock().unwrap().push(buf[..n].to_vec());
                sw.write_all(&buf[..n]).await.unwrap();
            }
        });
        (addr, reads)
    }

    fn spec(addr: std::net::SocketAddr, body: Option<&str>, copies: usize) -> RaceSpec {
        RaceSpec {
            method: if body.is_some() { "POST" } else { "GET" }.into(),
            url: format!("http://{addr}/redeem?x=1").parse().unwrap(),
            host: "127.0.0.1".into(),
            headers: vec![("Connection".into(), "keep-alive".into())],
            body: body.map(|b| b.as_bytes().to_vec()),
            copies,
        }
    }

    #[tokio::test]
    async fn all_copies_finish_in_one_packet() {
        for body in [Some("code=ONCE"), None] {
            let (server, log) = coupon(100).await;
            let (addr, reads) = tap(server).await;
            let out = run_race(&spec(addr, body, 20), Technique::SinglePacket, true, None)
                .await
                .unwrap();
            assert_eq!(out.exchanges.len(), 20);
            let won = out
                .exchanges
                .iter()
                .filter(|e| e.status == Some(200))
                .count();
            assert_eq!(won, 20, "every copy passed the check before one marked it");
            assert_eq!(out.exchanges[0].response_body, "answer");
            // One read from the socket ended every stream.
            let most = reads.lock().unwrap().iter().map(|r| streams_ended(r)).max();
            assert_eq!(most, Some(20));
            let log = log.lock().unwrap();
            assert!(log.iter().all(|(_, b)| b == body.unwrap_or_default()));
        }
    }

    #[tokio::test]
    async fn a_body_larger_than_the_window_still_goes_out() {
        let (addr, log) = coupon(100).await;
        let big = "x".repeat(200_000);
        let out = run_race(
            &spec(addr, Some(&big), 3),
            Technique::SinglePacket,
            true,
            None,
        )
        .await
        .unwrap();
        assert!(out.exchanges.iter().all(|e| e.status == Some(200)));
        assert!(log.lock().unwrap().iter().all(|(_, b)| b.len() == 200_000));
    }

    #[tokio::test]
    async fn too_few_streams_and_other_protocols_are_refused() {
        let (addr, log) = coupon(3).await;
        let e = run_race(&spec(addr, None, 5), Technique::SinglePacket, true, None)
            .await
            .err()
            .unwrap();
        assert!(e.contains("only 3 streams"), "{e}");
        assert!(log.lock().unwrap().is_empty());
    }

    /// Over TLS the server chooses. Set RACE_H2_URL and RACE_H1_URL to servers
    /// with and without HTTP/2, and SSL_CERT_FILE to trust their certificate.
    #[tokio::test]
    #[ignore = "needs two TLS servers"]
    async fn tls_servers_get_what_they_speak() {
        for (var, how) in [
            ("RACE_H2_URL", "single packet"),
            ("RACE_H1_URL", "last-byte"),
        ] {
            let spec = RaceSpec {
                url: std::env::var(var).unwrap().parse().unwrap(),
                ..spec(([127, 0, 0, 1], 1).into(), Some("code=ONCE"), 20)
            };
            let out = run_race(&spec, Technique::Auto, true, None).await.unwrap();
            assert!(out.released.contains(how), "{}", out.released);
            assert!(out.exchanges.iter().all(|e| e.status == Some(200)));
        }
    }
}
