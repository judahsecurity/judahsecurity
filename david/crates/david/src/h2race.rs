//! HTTP/2 single-packet race: every copy's request on one connection, all
//! released by one TCP packet.
//!
//! Over HTTP/1.1, last-byte synchronisation (`race.rs`) needs one connection
//! per copy, and the final bytes still leave in separate packets, so network
//! jitter spreads their arrival. Over HTTP/2 every copy is a stream on one
//! connection: each stream's HEADERS (and body, minus its last byte) is sent
//! first, then the final DATA frame of every stream is written in a single
//! write, which leaves as one TLS record and one TCP packet. The server
//! receives the end of all the requests at the same instant, which is a much
//! tighter race window.
//!
//! The connection goes straight to the target over TLS with ALPN `h2`; a
//! server that does not offer HTTP/2 gets a clear error (use the HTTP/1.1
//! mode). Response headers are HPACK-decoded; response bodies are read with
//! flow-control credit returned as they arrive.

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::Utc;
use david_core::Exchange;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::net::BODY_STORE_MAX;
use crate::race::{RaceOutcome, RaceSpec};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const MAX_FRAME: usize = 16_384;
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);

const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const CONTINUATION: u8 = 0x9;

const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY: u8 = 0x20;

/// One frame on the wire.
pub fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut f = Vec::with_capacity(9 + len);
    f.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags]);
    f.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Headers that HTTP/2 forbids or that the stream sets itself.
fn connection_specific(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "upgrade"
            | "te"
            | "content-length"
    )
}

/// The request's header list, pseudo-headers first.
pub fn header_list(spec: &RaceSpec) -> Result<Vec<(String, String)>, String> {
    let method = spec.method.trim().to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!("invalid HTTP method {:?}", spec.method));
    }
    let mut path = spec.url.path().to_string();
    if let Some(q) = spec.url.query() {
        path.push('?');
        path.push_str(q);
    }
    let authority = match spec.url.port() {
        Some(p) => format!("{}:{p}", spec.host),
        None => spec.host.clone(),
    };
    let mut h = vec![
        (":method".to_string(), method),
        (":scheme".to_string(), "https".to_string()),
        (":authority".to_string(), authority),
        (":path".to_string(), path),
    ];
    let has = |n: &str| spec.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    for (k, v) in &spec.headers {
        let k = k.trim().to_ascii_lowercase();
        if k.is_empty() || connection_specific(&k) || k.starts_with(':') {
            continue;
        }
        if v.contains(['\r', '\n']) {
            return Err(format!("header {k} contains a line break"));
        }
        h.push((k, v.clone()));
    }
    if !has("user-agent") {
        h.push((
            "user-agent".into(),
            concat!(
                "Mozilla/5.0 (compatible; JudahDavid/",
                env!("CARGO_PKG_VERSION"),
                "; authorized security test)"
            )
            .into(),
        ));
    }
    if !has("accept-encoding") {
        h.push(("accept-encoding".into(), "identity".into()));
    }
    let body = spec.body.as_deref().unwrap_or("");
    if !body.is_empty() {
        h.push(("content-length".into(), body.len().to_string()));
    }
    Ok(h)
}

/// The frames that prime every stream, and the frames that finish them,
/// meant to be written in one go.
pub fn race_frames(spec: &RaceSpec) -> Result<(Vec<u8>, Vec<u8>), String> {
    let body_len = spec.body.as_deref().map(str::len).unwrap_or(0);
    if body_len > MAX_FRAME {
        return Err(format!(
            "the body is larger than {MAX_FRAME} bytes; the single-packet race keeps each final frame small"
        ));
    }
    let mut encoder = loona_hpack::Encoder::new();
    let (mut prime, mut release) = (Vec::new(), Vec::new());
    for i in 0..spec.copies {
        let stream = 1 + 2 * i as u32;
        let copy = spec.for_copy(i)?;
        let headers = header_list(&copy)?;
        let body = copy.body.as_deref().unwrap_or("").as_bytes();
        let block = encoder.encode(headers.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())));
        if block.len() > MAX_FRAME {
            return Err("the request headers are too large".into());
        }
        prime.extend(frame(HEADERS, END_HEADERS, stream, &block));
        match body.split_last() {
            Some((last, rest)) => {
                if !rest.is_empty() {
                    prime.extend(frame(DATA, 0, stream, rest));
                }
                release.extend(frame(DATA, END_STREAM, stream, std::slice::from_ref(last)));
            }
            None => release.extend(frame(DATA, END_STREAM, stream, &[])),
        }
    }
    Ok((prime, release))
}

#[derive(Default)]
struct StreamState {
    status: Option<u16>,
    head: Vec<(String, String)>,
    body: Vec<u8>,
    done: Option<Duration>,
    error: Option<String>,
    header_block: Vec<u8>,
}

fn tls_config() -> Result<std::sync::Arc<rustls::ClientConfig>, String> {
    let mut cfg = (*crate::race::tls_config()?).clone();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(std::sync::Arc::new(cfg))
}

pub async fn race_h2(
    spec: &RaceSpec,
    allow_internal: bool,
    intent: Option<usize>,
) -> Result<RaceOutcome, String> {
    if !(2..=crate::race::MAX_COPIES).contains(&spec.copies) {
        return Err(format!(
            "copies must be between 2 and {}",
            crate::race::MAX_COPIES
        ));
    }
    if spec.url.scheme() != "https" {
        return Err("the HTTP/2 single-packet race needs an https URL".into());
    }
    let (prime, release) = race_frames(spec)?;
    let addr = crate::race::target_addr(spec, allow_internal).await?;
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connecting to {addr} timed out"))?
        .map_err(|e| format!("connecting to {addr} failed: {e}"))?;
    tcp.set_nodelay(true).map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(spec.host.clone())
        .map_err(|e| format!("invalid TLS name {}: {e}", spec.host))?;
    let mut conn = tokio_rustls::TlsConnector::from(tls_config()?)
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS handshake with {} failed: {e}", spec.host))?;
    if conn.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(format!(
            "{} does not offer HTTP/2; race it with the HTTP/1.1 last-byte mode",
            spec.host
        ));
    }

    // Preface and our settings (no server push), then every stream but its
    // final frame.
    let mut hello = PREFACE.to_vec();
    hello.extend(frame(SETTINGS, 0, 0, &[0x00, 0x02, 0, 0, 0, 0]));
    // Room for the responses on the connection.
    hello.extend(frame(
        WINDOW_UPDATE,
        0,
        0,
        &(16 * 1024 * 1024u32).to_be_bytes(),
    ));
    conn.write_all(&hello)
        .await
        .map_err(|e| format!("HTTP/2 setup failed: {e}"))?;
    conn.write_all(&prime)
        .await
        .map_err(|e| format!("priming failed: {e}"))?;
    conn.flush()
        .await
        .map_err(|e| format!("priming failed: {e}"))?;
    // Let the server take the primed frames before the release.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // The release: every final frame in one write, so one TLS record.
    let released = Instant::now();
    let sent_at = Utc::now();
    conn.write_all(&release)
        .await
        .map_err(|e| format!("release failed: {e}"))?;
    conn.flush()
        .await
        .map_err(|e| format!("release failed: {e}"))?;
    let release_spread = released.elapsed();

    let mut streams: BTreeMap<u32, StreamState> = (0..spec.copies)
        .map(|i| (1 + 2 * i as u32, StreamState::default()))
        .collect();
    let mut decoder = loona_hpack::Decoder::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = vec![0u8; 32 * 1024];
    let deadline = released + RESPONSE_TIMEOUT;
    let mut goaway = None;
    while streams.values().any(|s| s.done.is_none()) && goaway.is_none() {
        // Parse whole frames from the buffer.
        while buf.len() >= 9 {
            let len = ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | buf[2] as usize;
            if buf.len() < 9 + len {
                break;
            }
            let (kind, flags) = (buf[3], buf[4]);
            let stream = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
            let payload: Vec<u8> = buf[9..9 + len].to_vec();
            buf.drain(..9 + len);
            let mut reply = Vec::new();
            match kind {
                SETTINGS if flags & ACK == 0 => reply.extend(frame(SETTINGS, ACK, 0, &[])),
                PING if flags & ACK == 0 => reply.extend(frame(PING, ACK, 0, &payload)),
                GOAWAY => goaway = Some("the server closed the connection (GOAWAY)".to_string()),
                HEADERS | CONTINUATION => {
                    let Some(st) = streams.get_mut(&stream) else {
                        continue;
                    };
                    let mut p = &payload[..];
                    if kind == HEADERS {
                        let pad = if flags & PADDED != 0 && !p.is_empty() {
                            let n = p[0] as usize;
                            p = &p[1..];
                            n
                        } else {
                            0
                        };
                        if flags & PRIORITY != 0 && p.len() >= 5 {
                            p = &p[5..];
                        }
                        p = &p[..p.len().saturating_sub(pad)];
                    }
                    st.header_block.extend_from_slice(p);
                    if flags & END_HEADERS != 0 {
                        let block = std::mem::take(&mut st.header_block);
                        match decoder.decode(&block) {
                            Ok(list) => {
                                for (k, v) in list {
                                    let (k, v) = (
                                        String::from_utf8_lossy(&k).to_string(),
                                        String::from_utf8_lossy(&v).to_string(),
                                    );
                                    if k == ":status" {
                                        st.status = v.parse().ok();
                                    } else {
                                        st.head.push((k, v));
                                    }
                                }
                            }
                            Err(e) => {
                                return Err(format!("could not decode the response headers: {e}"));
                            }
                        }
                    }
                    if flags & END_STREAM != 0 && st.done.is_none() {
                        st.done = Some(released.elapsed());
                    }
                }
                DATA => {
                    let Some(st) = streams.get_mut(&stream) else {
                        continue;
                    };
                    let mut p = &payload[..];
                    if flags & PADDED != 0 && !p.is_empty() {
                        let pad = p[0] as usize;
                        p = &p[1..p.len().saturating_sub(pad).max(1)];
                    }
                    if st.body.len() < BODY_STORE_MAX {
                        st.body.extend_from_slice(p);
                    }
                    if !payload.is_empty() {
                        let n = (payload.len() as u32).to_be_bytes();
                        reply.extend(frame(WINDOW_UPDATE, 0, stream, &n));
                        reply.extend(frame(WINDOW_UPDATE, 0, 0, &n));
                    }
                    if flags & END_STREAM != 0 && st.done.is_none() {
                        st.done = Some(released.elapsed());
                    }
                }
                RST_STREAM => {
                    if let Some(st) = streams.get_mut(&stream) {
                        let code = payload
                            .get(..4)
                            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                            .unwrap_or(0);
                        st.error = Some(format!("the server reset the stream (error code {code})"));
                        st.done.get_or_insert(released.elapsed());
                    }
                }
                _ => {}
            }
            if !reply.is_empty() {
                conn.write_all(&reply)
                    .await
                    .map_err(|e| format!("HTTP/2 write failed: {e}"))?;
                conn.flush()
                    .await
                    .map_err(|e| format!("HTTP/2 write failed: {e}"))?;
            }
        }
        if streams.values().all(|s| s.done.is_some()) {
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, conn.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => {
                goaway.get_or_insert(format!("reading the responses failed: {e}"));
            }
        }
    }

    let raw_of = |copy: &RaceSpec| -> Result<(String, String), String> {
        let headers = header_list(copy)?;
        let body = copy.body.clone().unwrap_or_default();
        Ok((
            headers[0].1.clone(),
            format!(
                "{} {} HTTP/2\n{}\n{}",
                headers[0].1,
                headers[3].1,
                headers
                    .iter()
                    .skip(4)
                    .chain(std::iter::once(&(
                        ":authority".to_string(),
                        headers[2].1.clone()
                    )))
                    .map(|(k, v)| format!("{k}: {v}\n"))
                    .collect::<String>(),
                body
            ),
        ))
    };
    let mut exchanges = Vec::new();
    for (i, st) in streams.into_values().enumerate() {
        let (method, request_raw) = raw_of(&spec.for_copy(i)?)?;
        exchanges.push({
            let truncated = st.body.len() >= BODY_STORE_MAX;
            Exchange {
                id: String::new(),
                intent,
                method: method.clone(),
                url: spec.for_copy(i)?.url.to_string(),
                host: spec.host.clone(),
                request_raw,
                status: st.status.filter(|_| st.error.is_none()),
                response_head: match st.status {
                    Some(s) => format!(
                        "HTTP/2 {s}\n{}",
                        st.head
                            .iter()
                            .map(|(k, v)| format!("{k}: {v}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                    ),
                    None => String::new(),
                },
                response_body: String::from_utf8_lossy(&st.body).to_string(),
                body_truncated: truncated,
                error: st.error.or_else(|| {
                    st.done.is_none().then(|| {
                        goaway
                            .clone()
                            .unwrap_or_else(|| "no response before the timeout".into())
                    })
                }),
                elapsed_ms: st.done.unwrap_or_default().as_millis() as u64,
                identity: None,
                at: sent_at,
                // A race copy is not repeated on its own (as over HTTP/1.1).
                replay: None,
            }
        });
    }
    Ok(RaceOutcome {
        exchanges,
        release_spread,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_hold_back_one_final_frame_per_stream() {
        let spec = RaceSpec {
            method: "post".into(),
            url: url::Url::parse("https://shop.example.com/redeem?c=1").unwrap(),
            host: "shop.example.com".into(),
            headers: vec![
                ("Host".into(), "evil.example.net".into()),
                (
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
                ("Connection".into(), "keep-alive".into()),
            ],
            body: Some("code=SAVE10".into()),
            copies: 3,
            canaries: vec![],
        };
        let h = header_list(&spec).unwrap();
        assert_eq!(h[0], (":method".into(), "POST".into()));
        assert_eq!(h[2], (":authority".into(), "shop.example.com".into()));
        assert_eq!(h[3], (":path".into(), "/redeem?c=1".into()));
        assert!(
            !h.iter().any(|(k, _)| k == "host" || k == "connection"),
            "{h:?}"
        );
        assert!(h.contains(&("content-length".into(), "11".into())));
        let (prime, release) = race_frames(&spec).unwrap();
        // The release is three 10-byte DATA frames (9 header + 1 body byte),
        // each ending its stream.
        assert_eq!(release.len(), 30);
        for (i, f) in release.chunks(10).enumerate() {
            assert_eq!(&f[..5], &[0, 0, 1, DATA, END_STREAM]);
            assert_eq!(
                u32::from_be_bytes([f[5], f[6], f[7], f[8]]),
                1 + 2 * i as u32
            );
            assert_eq!(f[9], b'0');
        }
        // Priming carries every stream's HEADERS and its body minus one byte.
        assert_eq!(prime.windows(10).filter(|w| *w == b"code=SAVE1").count(), 3);
        // A GET's release is an empty DATA frame per stream.
        let get = RaceSpec {
            method: "GET".into(),
            body: None,
            ..spec
        };
        let (_, release) = race_frames(&get).unwrap();
        assert_eq!(release.len(), 27);
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A TLS server for "localhost" with a fresh self-signed certificate,
    /// which the race client is told to trust. `h2`: offer HTTP/2.
    async fn tls_server(h2: bool) -> (u16, Arc<Mutex<Vec<(std::time::Instant, String)>>>) {
        // One certificate for every test: the client's trusted root is shared.
        static CERT: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
        let (der, key) = CERT
            .get_or_init(|| {
                let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                (ck.cert.der().to_vec(), ck.key_pair.serialize_der())
            })
            .clone();
        *crate::race::TEST_ROOT.lock().unwrap() = Some(der.clone());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.into());
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.into()], key)
        .unwrap();
        if h2 {
            cfg.alpn_protocols = vec![b"h2".to_vec()];
        }
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        // Where the race will connect: the first address "localhost" resolves
        // to (::1 on some machines, 127.0.0.1 on others).
        let ip = crate::race::target_addr(&spec(1), true).await.unwrap().ip();
        let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (acceptor, seen) = (acceptor.clone(), seen2.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    let mut n = 0;
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        n += 1;
                        let seen = seen.clone();
                        let path = req.uri().path().to_string();
                        tokio::spawn(async move {
                            let mut body = req.into_body();
                            let mut got = Vec::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                got.extend_from_slice(&chunk);
                            }
                            seen.lock().unwrap().push((
                                std::time::Instant::now(),
                                format!("{path} {}", String::from_utf8_lossy(&got)),
                            ));
                            let resp = anthropic::transport::http::Response::builder()
                                .status(200)
                                .header("x-copy", n.to_string())
                                .body(())
                                .unwrap();
                            let mut send = respond.send_response(resp, false).unwrap();
                            let _ = send.send_data(format!("redeemed by copy {n}").into(), true);
                        });
                    }
                });
            }
        });
        (port, seen)
    }

    fn spec(port: u16) -> RaceSpec {
        RaceSpec {
            method: "POST".into(),
            url: url::Url::parse(&format!("https://localhost:{port}/redeem")).unwrap(),
            host: "localhost".into(),
            headers: vec![(
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            body: Some("code=SAVE10".into()),
            copies: 5,
            canaries: vec![],
        }
    }

    #[tokio::test]
    async fn all_copies_arrive_together_over_one_connection() {
        let (port, seen) = tls_server(true).await;
        let out = race_h2(&spec(port), true, Some(4)).await.unwrap();
        assert_eq!(out.exchanges.len(), 5);
        for e in &out.exchanges {
            assert_eq!(e.status, Some(200), "{:?}", e.error);
            assert!(
                e.response_body.starts_with("redeemed by copy"),
                "{}",
                e.response_body
            );
            assert!(e.response_head.contains("x-copy:"));
            assert!(e.request_raw.starts_with("POST /redeem HTTP/2"));
            assert_eq!(e.intent, Some(4));
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 5);
        assert!(
            seen.iter().all(|(_, s)| s == "/redeem code=SAVE10"),
            "every body arrived whole: {seen:?}"
        );
        let first = seen.iter().map(|(t, _)| *t).min().unwrap();
        let last = seen.iter().map(|(t, _)| *t).max().unwrap();
        assert!(
            last - first < Duration::from_millis(50),
            "the requests completed {:?} apart",
            last - first
        );
    }

    #[tokio::test]
    async fn a_server_without_http2_is_refused_clearly() {
        let (port, _) = tls_server(false).await;
        let e = race_h2(&spec(port), true, None).await.err().unwrap();
        assert!(e.contains("does not offer HTTP/2"), "{e}");
        let mut http = spec(port);
        http.url = url::Url::parse(&format!("http://localhost:{port}/redeem")).unwrap();
        assert!(
            race_h2(&http, true, None)
                .await
                .err()
                .unwrap()
                .contains("needs an https URL")
        );
    }
}
