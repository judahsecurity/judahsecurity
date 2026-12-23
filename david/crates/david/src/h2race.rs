//! The single-packet race over HTTP/2.
//!
//! An HTTP/2 library decides for itself when frames are flushed, and this
//! needs exact control of that, so the few frames required are written here.
//! `http` URLs are spoken to with prior knowledge (h2c).

use std::time::Duration;

use chrono::Utc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::net::BODY_STORE_MAX;
use crate::race::{Item, RaceOutcome};
use crate::wire::{self, Io, Reply, host_header};

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 1;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 0x20;

const FRAME_MAX: usize = 16_384;
/// Bodies must fit the connection window a server starts with.
const BODIES_MAX: usize = 60_000;
/// Decoded response headers kept per stream.
const HEAD_KEEP: usize = 64 * 1024;
const PRIMED: &[u8; 8] = b"primed!!";

fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
}

struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

#[derive(Default)]
struct Stream {
    status: Option<u16>,
    head: String,
    body: Vec<u8>,
    truncated: bool,
    done: Option<(Instant, Result<(), String>)>,
}

struct Conn {
    io: Box<dyn Io>,
    decoder: loona_hpack::Decoder<'static>,
    /// A header block that continues in the next frames.
    block: Option<(u32, bool, Vec<u8>)>,
    streams: Vec<Stream>,
    max_streams: usize,
    settled: bool,
    primed: bool,
}

/// The payload without its padding and priority fields.
fn unpad(f: &Frame) -> Result<&[u8], String> {
    let mut p = f.payload.as_slice();
    let mut pad = 0;
    if f.flags & PADDED != 0 {
        let (n, rest) = p.split_first().ok_or("malformed HTTP/2 frame")?;
        pad = usize::from(*n);
        p = rest;
    }
    if f.kind == HEADERS && f.flags & PRIORITY != 0 {
        p = p.get(5..).ok_or("malformed HTTP/2 frame")?;
    }
    p.len()
        .checked_sub(pad)
        .map(|end| &p[..end])
        .ok_or_else(|| "malformed HTTP/2 frame".into())
}

impl Conn {
    async fn send(&mut self, bytes: &[u8]) -> Result<(), String> {
        let r = async {
            self.io.write_all(bytes).await?;
            self.io.flush().await
        };
        r.await.map_err(|e| format!("sending failed: {e}"))
    }

    async fn read(&mut self) -> Result<Frame, String> {
        let gone = |e| format!("the HTTP/2 connection ended: {e}");
        let mut h = [0u8; 9];
        self.io.read_exact(&mut h).await.map_err(gone)?;
        let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
        if len > FRAME_MAX {
            return Err("the server did not answer in HTTP/2".into());
        }
        let mut payload = vec![0; len];
        self.io.read_exact(&mut payload).await.map_err(gone)?;
        Ok(Frame {
            kind: h[3],
            flags: h[4],
            stream: u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff,
            payload,
        })
    }

    fn stream(&mut self, id: u32) -> Option<&mut Stream> {
        if id.is_multiple_of(2) {
            return None;
        }
        self.streams.get_mut((id as usize - 1) / 2)
    }

    fn end(&mut self, id: u32, res: Result<(), String>) {
        if let Some(s) = self.stream(id) {
            s.done.get_or_insert((Instant::now(), res));
        }
    }

    fn headers(&mut self, id: u32, end: bool, block: &[u8]) -> Result<(), String> {
        let mut fields: Vec<(String, String)> = Vec::new();
        let mut size = 0;
        // Decoded even for unknown streams: the table is shared by all.
        self.decoder
            .decode_with_cb(block, |k, v| {
                size += k.len() + v.len();
                if size <= HEAD_KEEP {
                    fields.push((
                        String::from_utf8_lossy(&k).into_owned(),
                        String::from_utf8_lossy(&v).into_owned(),
                    ));
                }
            })
            .map_err(|e| format!("the response headers could not be decoded: {e:?}"))?;
        if let Some(s) = self.stream(id) {
            let status = fields
                .iter()
                .find(|(k, _)| k == ":status")
                .and_then(|(_, v)| v.parse::<u16>().ok());
            // Interim answers and trailers add nothing to the head.
            if s.status.is_none() && !status.is_some_and(|s| s < 200) {
                s.status = status;
                s.head = format!("HTTP/2 {}", status.unwrap_or_default());
                for (k, v) in fields.iter().filter(|(k, _)| !k.starts_with(':')) {
                    s.head.push_str(&format!("\n{k}: {v}"));
                }
            }
        }
        if end {
            self.end(id, Ok(()));
        }
        Ok(())
    }

    /// Reads and handles one frame.
    async fn step(&mut self) -> Result<(), String> {
        let f = self.read().await?;
        if self.block.is_some() && f.kind != CONTINUATION {
            return Err("malformed HTTP/2 header block".into());
        }
        match f.kind {
            SETTINGS if f.flags & ACK == 0 => {
                for s in f.payload.chunks_exact(6) {
                    let value = u32::from_be_bytes([s[2], s[3], s[4], s[5]]) as usize;
                    if u16::from_be_bytes([s[0], s[1]]) == 3 {
                        self.max_streams = value;
                    }
                }
                self.settled = true;
                let mut out = Vec::new();
                frame(&mut out, SETTINGS, ACK, 0, &[]);
                self.send(&out).await?;
            }
            PING if f.flags & ACK == 0 => {
                let mut out = Vec::new();
                frame(&mut out, PING, ACK, 0, &f.payload);
                self.send(&out).await?;
            }
            PING => self.primed |= f.payload == PRIMED,
            HEADERS => {
                let (part, end) = (unpad(&f)?.to_vec(), f.flags & END_STREAM != 0);
                if f.flags & END_HEADERS != 0 {
                    self.headers(f.stream, end, &part)?;
                } else {
                    self.block = Some((f.stream, end, part));
                }
            }
            CONTINUATION => {
                let (id, end, mut block) =
                    self.block.take().ok_or("malformed HTTP/2 header block")?;
                block.extend_from_slice(&f.payload);
                if id != f.stream || block.len() > 256 * 1024 {
                    return Err("malformed HTTP/2 header block".into());
                }
                if f.flags & END_HEADERS != 0 {
                    self.headers(id, end, &block)?;
                } else {
                    self.block = Some((id, end, block));
                }
            }
            DATA => {
                let part = unpad(&f)?.to_vec();
                if let Some(s) = self.stream(f.stream) {
                    let room = BODY_STORE_MAX.saturating_sub(s.body.len()).min(part.len());
                    s.body.extend_from_slice(&part[..room]);
                    s.truncated |= room < part.len();
                }
                if f.flags & END_STREAM != 0 {
                    self.end(f.stream, Ok(()));
                }
            }
            RST_STREAM => {
                let code = f.payload.get(3).copied().unwrap_or_default();
                self.end(
                    f.stream,
                    Err(format!("the server reset the stream (code {code})")),
                );
            }
            GOAWAY => {
                let last = f
                    .payload
                    .first_chunk::<4>()
                    .map_or(0, |b| u32::from_be_bytes(*b) & 0x7fff_ffff);
                for k in 0..self.streams.len() as u32 {
                    if k * 2 + 1 > last {
                        self.end(k * 2 + 1, Err("the server closed the connection".into()));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Everything of a request but its end: headers, and the body less one byte.
fn opening(id: u32, item: &Item, enc: &mut loona_hpack::Encoder<'_>) -> Result<Vec<u8>, String> {
    let (spec, url) = (&item.spec, &item.peer.url);
    if spec.raw.is_some() {
        return Err("raw_wire is HTTP/1.1 text; use mode last_byte_h1 with it".into());
    }
    // The same checks as for HTTP/1.1, before anything is sent.
    let built = wire::build(spec, url)?;
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let authority = spec
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map_or_else(|| host_header(url), |(_, v)| v.clone());
    let mut fields = vec![
        (":method".to_string(), built.method),
        (":scheme".into(), url.scheme().into()),
        (":authority".into(), authority),
        (":path".into(), path),
    ];
    for (k, v) in &spec.headers {
        let k = k.to_ascii_lowercase();
        // These have no meaning in HTTP/2.
        if !matches!(
            k.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
        ) {
            fields.push((k, v.clone()));
        }
    }
    if !spec.body.is_empty() {
        fields.push(("content-length".into(), spec.body.len().to_string()));
    }
    let block = enc.encode(fields.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())));
    if block.len() > FRAME_MAX {
        return Err("the request headers are too large for one HTTP/2 frame".into());
    }
    let mut out = Vec::new();
    frame(&mut out, HEADERS, END_HEADERS, id, &block);
    let body = spec.body.as_bytes();
    for part in body[..body.len().saturating_sub(1)].chunks(FRAME_MAX) {
        frame(&mut out, DATA, 0, id, part);
    }
    Ok(out)
}

/// Releases the requests together as streams of one connection.
pub async fn single_packet(
    items: &[Item],
    timeout: Duration,
    allow_internal: bool,
    intent: Option<usize>,
) -> Result<RaceOutcome, String> {
    let peer = &items.first().ok_or("no requests")?.peer;
    if items.iter().any(|i| i.peer.origin() != peer.origin()) {
        return Err("h2_single_packet needs every request to go to the same origin".into());
    }
    if items.iter().map(|i| i.spec.body.len()).sum::<usize>() > BODIES_MAX {
        return Err(format!(
            "h2_single_packet bodies may total {BODIES_MAX} bytes"
        ));
    }
    let mut enc = loona_hpack::Encoder::new();
    let mut open = Vec::new();
    let mut last = Vec::new();
    for (k, item) in items.iter().enumerate() {
        let id = k as u32 * 2 + 1;
        open.extend(opening(id, item, &mut enc)?);
        let body = item.spec.body.as_bytes();
        frame(
            &mut last,
            DATA,
            END_STREAM,
            id,
            &body[body.len().saturating_sub(1)..],
        );
    }
    frame(&mut open, PING, 0, 0, PRIMED);

    let addr = wire::resolve(peer, allow_internal).await?;
    let mut c = Conn {
        io: wire::connect(peer, addr, &[b"h2"]).await?,
        decoder: loona_hpack::Decoder::new(),
        block: None,
        streams: items.iter().map(|_| Stream::default()).collect(),
        max_streams: usize::MAX,
        settled: false,
        primed: false,
    };
    // No server push, and windows wide enough that none has to be reopened.
    let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    let window = 0x7fff_ffffu32 - 65_535;
    let mut settings = vec![0, 2, 0, 0, 0, 0, 0, 4];
    settings.extend_from_slice(&0x0100_0000u32.to_be_bytes());
    frame(&mut hello, SETTINGS, 0, 0, &settings);
    frame(&mut hello, WINDOW_UPDATE, 0, 0, &window.to_be_bytes());

    // The answer to the ping shows that the server has read every opening.
    let prime = async {
        c.send(&hello).await?;
        while !c.settled {
            c.step().await?;
        }
        if c.max_streams < items.len() {
            return Err(format!(
                "the server allows only {} requests at once",
                c.max_streams
            ));
        }
        c.send(&open).await?;
        while !c.primed {
            c.step().await?;
        }
        Ok(())
    };
    tokio::time::timeout(timeout, prime)
        .await
        .map_err(|_| "the HTTP/2 connection was not ready before the timeout".to_string())??;

    let released = Instant::now();
    let at = Utc::now();
    let mut broken = c.send(&last).await.err();
    if broken.is_none() {
        let read = async {
            while c.streams.iter().any(|s| s.done.is_none()) {
                c.step().await?;
            }
            Ok::<_, String>(())
        };
        broken = match tokio::time::timeout(timeout, read).await {
            Ok(r) => r.err(),
            Err(_) => Some("no complete response before the timeout".into()),
        };
    }

    let mut exchanges = Vec::with_capacity(items.len());
    for (item, s) in items.iter().zip(c.streams) {
        let mut ex = wire::exchange(peer, &wire::build(&item.spec, &item.peer.url)?, intent);
        ex.url = item.peer.url.to_string();
        ex.request_raw = ex.request_raw.replacen(" HTTP/1.1\n", " HTTP/2\n", 1);
        ex.at = at;
        let (when, res) = s.done.unwrap_or_else(|| {
            let why = broken.clone().unwrap_or_else(|| "no response".into());
            (Instant::now(), Err(why))
        });
        let res = res.and_then(|()| {
            Ok(Reply {
                status: s.status.ok_or("the response has no status")?,
                head: s.head,
                body: s.body,
                truncated: s.truncated,
            })
        });
        wire::settle(&mut ex, res, when - released);
        exchanges.push(ex);
    }
    Ok(RaceOutcome {
        exchanges,
        release_spread: Duration::ZERO,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Peer, Spec};
    use std::sync::{Arc, Mutex};

    fn item(url: &str, body: &str) -> Item {
        let url = url::Url::parse(url).unwrap();
        Item {
            peer: Peer {
                host: url.host_str().unwrap().into(),
                url,
                sni: None,
            },
            spec: Spec {
                method: if body.is_empty() { "GET" } else { "POST" }.into(),
                headers: vec![("X-A".into(), "1".into())],
                body: body.into(),
                ..Spec::default()
            },
        }
    }

    /// Every request ends at the same moment, although each was open before.
    #[tokio::test]
    async fn requests_finish_together_on_one_connection() {
        type Seen = Arc<Mutex<Vec<(String, std::time::Instant, std::time::Instant)>>>;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = Seen::default();
        let log = seen.clone();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(sock).await.unwrap();
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let opened = std::time::Instant::now();
                    assert_eq!(req.headers()["x-a"], "1");
                    let path = req.uri().path().to_string();
                    let mut body = req.into_body();
                    let mut got = Vec::new();
                    while let Some(d) = body.data().await {
                        got.extend_from_slice(&d.unwrap());
                    }
                    let text = format!("{path} {}", String::from_utf8(got).unwrap());
                    log.lock()
                        .unwrap()
                        .push((text.clone(), opened, std::time::Instant::now()));
                    let r = http::Response::builder()
                        .status(if path == "/a" { 201 } else { 200 })
                        .header("x-long", "y".repeat(20_000))
                        .body(())
                        .unwrap();
                    let mut s = respond.send_response(r, false).unwrap();
                    s.send_data(text.into(), true).unwrap();
                });
            }
        });
        let items = [
            item(&format!("{base}/a"), "code=ONCE"),
            item(&format!("{base}/b"), ""),
            item(&format!("{base}/a"), "x"),
        ];
        let out = single_packet(&items, Duration::from_secs(5), true, Some(1))
            .await
            .unwrap();
        let got: Vec<_> = out
            .exchanges
            .iter()
            .map(|e| (e.status, e.response_body.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (Some(201), "/a code=ONCE"),
                (Some(200), "/b "),
                (Some(201), "/a x")
            ]
        );
        assert!(out.exchanges[0].request_raw.starts_with("POST /a HTTP/2\n"));
        let seen = seen.lock().unwrap();
        let opened = seen.iter().map(|s| s.1).max().unwrap();
        let ended: Vec<_> = seen.iter().map(|s| s.2).collect();
        assert!(
            ended.iter().all(|e| *e >= opened),
            "all open before any ended"
        );
        let spread = *ended.iter().max().unwrap() - *ended.iter().min().unwrap();
        assert!(spread < Duration::from_millis(25), "{spread:?}");
    }

    #[tokio::test]
    async fn a_server_without_http2_is_an_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            let _ = s.read(&mut [0; 1024]).await;
        });
        let items = [item(&base, ""), item(&base, "")];
        assert!(
            single_packet(&items, Duration::from_secs(2), true, None)
                .await
                .is_err()
        );
        let far = [item(&base, ""), item("http://127.0.0.2/", "")];
        assert!(
            single_packet(&far, Duration::from_secs(2), true, None)
                .await
                .is_err()
        );
    }
}
