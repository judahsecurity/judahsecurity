//! A small HTTP/2 client that sends exactly the frames it is told to.
//!
//! Libraries keep a client from sending malformed headers and from deciding
//! what goes into one packet. Both are the point here. It handles what a
//! handful of requests on one connection need, and trusts nothing the server
//! sends: frames, header lists and bodies all have a limit.

use std::collections::BTreeMap;
use std::time::Duration;

use loona_hpack::Decoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::net::BODY_STORE_MAX;
use crate::wire::Io;

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub const DATA: u8 = 0;
pub const HEADERS: u8 = 1;
pub const RST_STREAM: u8 = 3;
pub const SETTINGS: u8 = 4;
pub const PING: u8 = 6;
pub const GOAWAY: u8 = 7;
pub const WINDOW_UPDATE: u8 = 8;
pub const CONTINUATION: u8 = 9;
/// Also the ACK of SETTINGS and PING.
pub const END_STREAM: u8 = 1;
pub const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 32;

/// The largest frame either side sends unless told otherwise.
const FRAME_MAX: usize = 16_384;
/// Header bytes of one answer, before and after decompression.
const HEAD_MAX: usize = 128 * 1024;
const SETTINGS_WAIT: Duration = Duration::from_secs(10);
const WINDOW_WAIT: Duration = Duration::from_secs(2);

pub type Header = (Vec<u8>, Vec<u8>);

pub fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(9 + payload.len());
    f.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    f.push(kind);
    f.push(flags);
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Headers as literals, byte for byte, with no compression.
pub fn encode(headers: &[Header]) -> Vec<u8> {
    let mut out = Vec::new();
    let text = |out: &mut Vec<u8>, t: &[u8]| {
        let mut n = t.len();
        if n < 127 {
            out.push(n as u8);
        } else {
            out.push(127);
            n -= 127;
            while n >= 128 {
                out.push((n % 128) as u8 | 128);
                n /= 128;
            }
            out.push(n as u8);
        }
        out.extend_from_slice(t);
    };
    for (k, v) in headers {
        out.push(0);
        text(&mut out, k);
        text(&mut out, v);
    }
    out
}

/// Kind, flags, stream, payload.
pub type Frame = (u8, u8, u32, Vec<u8>);

/// One frame from the front of `buf`, once all of it has arrived.
pub fn take_frame(buf: &mut Vec<u8>) -> Result<Option<Frame>, String> {
    if buf.len() < 9 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]) as usize;
    if len > FRAME_MAX {
        return Err("the server sent an oversized frame, or does not speak HTTP/2".into());
    }
    if buf.len() < 9 + len {
        return Ok(None);
    }
    let stream = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;
    let (kind, flags) = (buf[3], buf[4]);
    let payload = buf[9..9 + len].to_vec();
    buf.drain(..9 + len);
    Ok(Some((kind, flags, stream, payload)))
}

/// What came back on one stream.
#[derive(Debug, Default, Clone)]
pub struct Reply {
    pub status: Option<u16>,
    /// `name: value` lines.
    pub head: String,
    pub body: Vec<u8>,
    pub truncated: bool,
    /// When the status or a refusal came.
    pub first: Option<Instant>,
    pub done: Option<Instant>,
    pub error: Option<String>,
}

pub struct Conn {
    io: Box<dyn Io>,
    buf: Vec<u8>,
    decoder: Decoder<'static>,
    replies: BTreeMap<u32, Reply>,
    /// A header block that is not complete: stream, flags of HEADERS, bytes.
    block: Option<(u32, u8, Vec<u8>)>,
    settled: bool,
    max_streams: usize,
    /// Body bytes the server takes per stream, and on the whole connection.
    stream_window: i64,
    window: i64,
    closed: Option<String>,
}

impl Conn {
    /// Greets the server and waits for its settings.
    pub async fn open(io: Box<dyn Io>) -> Result<Self, String> {
        let mut c = Self {
            io,
            buf: Vec::new(),
            decoder: Decoder::new(),
            replies: BTreeMap::new(),
            block: None,
            settled: false,
            max_streams: usize::MAX,
            stream_window: 65_535,
            window: 65_535,
            closed: None,
        };
        c.decoder.set_max_allowed_table_size(4_096);
        let mut hello = PREFACE.to_vec();
        let mut settings = Vec::new();
        // No push; enough room per stream to know that a body is too long.
        for (id, v) in [(2u16, 0u32), (4, BODY_STORE_MAX as u32 + 1)] {
            settings.extend_from_slice(&id.to_be_bytes());
            settings.extend_from_slice(&v.to_be_bytes());
        }
        hello.extend(frame(SETTINGS, 0, 0, &settings));
        hello.extend(frame(WINDOW_UPDATE, 0, 0, &0x3fff_0000u32.to_be_bytes()));
        c.write(&hello).await?;
        let until = Instant::now() + SETTINGS_WAIT;
        c.pump(until, |c| c.settled).await;
        match (c.settled, c.closed.take()) {
            (true, None) => Ok(c),
            (_, Some(why)) => Err(why),
            (false, None) => Err("the server did not answer in HTTP/2".into()),
        }
    }

    pub fn max_streams(&self) -> usize {
        self.max_streams
    }

    pub async fn write(&mut self, bytes: &[u8]) -> Result<(), String> {
        let sent = async {
            self.io.write_all(bytes).await?;
            self.io.flush().await
        };
        sent.await.map_err(|e| format!("sending failed: {e}"))
    }

    /// Waits until the server takes `count` bodies of `each` bytes.
    pub async fn room(&mut self, count: usize, each: usize) -> Result<(), String> {
        let (each, all) = (each as i64, (each * count) as i64);
        let until = Instant::now() + WINDOW_WAIT;
        self.pump(until, |c| c.stream_window >= each && c.window >= all)
            .await;
        if self.stream_window < each || self.window < all {
            return Err("the bodies are larger than the server takes at once over HTTP/2".into());
        }
        self.window -= all;
        Ok(())
    }

    /// Reads until every stream has its answer, or `until`.
    pub async fn collect(&mut self, streams: &[u32], until: Instant) -> Vec<Reply> {
        let done = |c: &Self, s: &u32| c.replies.get(s).is_some_and(|r| r.done.is_some());
        self.pump(until, |c| streams.iter().all(|s| done(c, s)))
            .await;
        let closed = self.closed.clone();
        streams
            .iter()
            .map(|s| {
                let mut r = self.replies.remove(s).unwrap_or_default();
                if r.done.is_none() && r.error.is_none() {
                    let why = match &closed {
                        Some(why) => why.clone(),
                        None => "no complete answer before the timeout".into(),
                    };
                    r.error = Some(why);
                }
                r
            })
            .collect()
    }

    async fn pump(&mut self, until: Instant, enough: impl Fn(&Self) -> bool) {
        loop {
            match self.step().await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => self.closed = Some(e),
            }
            if enough(self) || self.closed.is_some() {
                return;
            }
            let mut tmp = [0u8; 16 * 1024];
            match tokio::time::timeout_at(until, self.io.read(&mut tmp)).await {
                Err(_) => return,
                Ok(Ok(0)) => self.closed = Some("the server closed the connection".into()),
                Ok(Ok(n)) => self.buf.extend_from_slice(&tmp[..n]),
                Ok(Err(e)) => self.closed = Some(format!("the connection broke: {e}")),
            }
        }
    }

    /// Handles one frame that has arrived; false if there is none.
    async fn step(&mut self) -> Result<bool, String> {
        let Some((kind, flags, stream, payload)) = take_frame(&mut self.buf)? else {
            return Ok(false);
        };
        match kind {
            SETTINGS if flags & END_STREAM == 0 => {
                for s in payload.as_chunks::<6>().0 {
                    let v = u32::from_be_bytes([s[2], s[3], s[4], s[5]]);
                    match u16::from_be_bytes([s[0], s[1]]) {
                        3 => self.max_streams = v as usize,
                        4 => self.stream_window = i64::from(v),
                        _ => {}
                    }
                }
                self.settled = true;
                self.write(&frame(SETTINGS, END_STREAM, 0, &[])).await?;
            }
            PING if flags & END_STREAM == 0 => {
                self.write(&frame(PING, END_STREAM, 0, &payload)).await?;
            }
            WINDOW_UPDATE if stream == 0 && payload.len() == 4 => {
                let n = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                self.window += i64::from(n & 0x7fff_ffff);
            }
            GOAWAY => {
                let code = payload.get(7).copied().unwrap_or_default();
                let last = payload
                    .first_chunk::<4>()
                    .map_or(0, |b| u32::from_be_bytes(*b) & 0x7fff_ffff);
                // Streams it has taken on are still answered.
                if code != 0 || last == 0 {
                    return Err(format!("the server ended the connection (error {code})"));
                }
            }
            RST_STREAM => {
                let r = self.replies.entry(stream).or_default();
                let now = Instant::now();
                r.first.get_or_insert(now);
                // After a whole answer it only means that no more is read.
                if r.done.is_none() {
                    let code = payload.get(3).copied().unwrap_or_default();
                    r.error = Some(format!("the server reset the stream (error {code})"));
                    r.done = Some(now);
                }
            }
            HEADERS => {
                if self.block.is_some() {
                    return Err("the server sent headers inside headers".into());
                }
                let mut p = unpad(&payload, flags)?;
                if flags & PRIORITY != 0 {
                    p = p.get(5..).ok_or("the server sent a broken frame")?;
                }
                self.block = Some((stream, flags, p.to_vec()));
                if flags & END_HEADERS != 0 {
                    self.headers()?;
                }
            }
            CONTINUATION => {
                let Some((s, _, b)) = &mut self.block else {
                    return Err("the server sent a broken header block".into());
                };
                if *s != stream || b.len() + payload.len() > HEAD_MAX {
                    return Err("the server sent a broken header block".into());
                }
                b.extend_from_slice(&payload);
                if flags & END_HEADERS != 0 {
                    self.headers()?;
                }
            }
            DATA => {
                let p = unpad(&payload, flags)?;
                let r = self.replies.entry(stream).or_default();
                let room = BODY_STORE_MAX - r.body.len();
                r.body.extend_from_slice(&p[..p.len().min(room)]);
                r.truncated |= p.len() > room;
                if flags & END_STREAM != 0 || r.truncated {
                    r.done.get_or_insert(Instant::now());
                }
            }
            _ => {}
        }
        Ok(true)
    }

    fn headers(&mut self) -> Result<(), String> {
        let Some((stream, flags, block)) = self.block.take() else {
            return Ok(());
        };
        let mut list: Vec<Header> = Vec::new();
        let mut size = 0;
        // A few bytes can stand for a very long list.
        let read = self.decoder.decode_with_cb(&block, |k, v| {
            size += k.len() + v.len() + 32;
            if size <= HEAD_MAX {
                list.push((k.into_owned(), v.into_owned()));
            }
        });
        if read.is_err() || size > HEAD_MAX {
            return Err("the server sent headers that cannot be read".into());
        }
        let r = self.replies.entry(stream).or_default();
        let status = list
            .iter()
            .find(|(k, _)| k == b":status")
            .and_then(|(_, v)| std::str::from_utf8(v).ok()?.parse::<u16>().ok());
        // 100 Continue and the like come before the answer.
        if status.is_none_or(|s| s >= 200) {
            let now = Instant::now();
            r.first.get_or_insert(now);
            r.status = r.status.or(status);
            for (k, v) in list.iter().filter(|(k, _)| !k.starts_with(b":")) {
                let (k, v) = (String::from_utf8_lossy(k), String::from_utf8_lossy(v));
                r.head.push_str(&format!("{k}: {v}\n"));
            }
            if flags & END_STREAM != 0 {
                r.done.get_or_insert(now);
            }
        }
        Ok(())
    }
}

fn unpad(payload: &[u8], flags: u8) -> Result<&[u8], String> {
    if flags & PADDED == 0 {
        return Ok(payload);
    }
    let pad = payload.first().map_or(0, |n| usize::from(*n));
    let end = payload.len().checked_sub(pad).filter(|e| *e > 0);
    let end = end.ok_or("the server sent a broken frame")?;
    Ok(&payload[1..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(headers: &[(&str, &str)]) -> Vec<u8> {
        let h: Vec<Header> = headers
            .iter()
            .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect();
        encode(&h)
    }

    /// A connection to a server that sends `frames` and then says no more.
    async fn conn(frames: Vec<Vec<u8>>) -> (Result<Conn, String>, tokio::io::DuplexStream) {
        let (ours, mut theirs) = tokio::io::duplex(4 * 1024 * 1024);
        theirs.write_all(&frames.concat()).await.unwrap();
        (Conn::open(Box::new(ours)).await, theirs)
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_millis(200)
    }

    #[test]
    fn literals_survive_the_round_trip_byte_for_byte() {
        let long = "v".repeat(5_000);
        let sent = block(&[("a", "b\r\nc: d"), ("x\r\ny", &long)]);
        let got = Decoder::new().decode(&sent).unwrap();
        assert_eq!(got[0], (b"a".to_vec(), b"b\r\nc: d".to_vec()));
        assert_eq!(got[1], (b"x\r\ny".to_vec(), long.into_bytes()));
    }

    #[tokio::test]
    async fn answers_are_put_together_from_frames() {
        let head = block(&[(":status", "200"), ("server", "x")]);
        let mut padded = vec![2];
        padded.extend(b"lo!\0\0");
        let (c, _io) = conn(vec![
            frame(SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 7]),
            frame(HEADERS, END_HEADERS, 1, &block(&[(":status", "103")])),
            frame(HEADERS, 0, 1, &head[..5]),
            frame(CONTINUATION, END_HEADERS, 1, &head[5..]),
            frame(DATA, 0, 1, b"hel"),
            frame(DATA, END_STREAM | PADDED, 1, &padded),
            frame(RST_STREAM, 0, 3, &[0, 0, 0, 1]),
        ])
        .await;
        let mut c = c.unwrap();
        assert_eq!(c.max_streams(), 7);
        let r = c.collect(&[1, 3, 5], soon()).await;
        assert_eq!(
            (r[0].status, r[0].head.as_str()),
            (Some(200), "server: x\n")
        );
        assert_eq!(r[0].body, b"hello!");
        assert!(r[1].error.as_ref().unwrap().contains("reset"));
        assert!(r[2].error.as_ref().unwrap().contains("timeout"));
    }

    #[tokio::test]
    async fn a_hostile_server_is_limited() {
        let hello = || frame(SETTINGS, 0, 0, &[]);
        let (c, _io) = conn(vec![b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()]).await;
        assert!(c.is_err());
        // One long header put into the table, then named again and again.
        let mut bomb = vec![0x40, 1, b'a', 127, 0x81, 0x1e];
        bomb.extend(vec![b'x'; 127 + 1 + 30 * 128]);
        bomb.extend(vec![0xbe; 10_000]);
        let (c, _io) = conn(vec![hello(), frame(HEADERS, END_HEADERS, 1, &bomb)]).await;
        assert!(c.err().unwrap().contains("cannot be read"));
        for broken in [
            frame(HEADERS, END_HEADERS | PADDED, 1, &[9, 1]),
            frame(HEADERS, END_HEADERS | PRIORITY, 1, &[9, 1]),
            frame(DATA, PADDED, 1, &[]),
            frame(CONTINUATION, END_HEADERS, 1, &[1]),
            frame(GOAWAY, 0, 0, &[]),
        ] {
            let (c, _io) = conn(vec![hello(), broken]).await;
            assert!(c.is_err());
        }
        let mut long = vec![hello()];
        long.extend((0..40).map(|_| frame(DATA, 0, 1, &[b'a'; FRAME_MAX])));
        let (c, _io) = conn(long).await;
        let r = c.unwrap().collect(&[1], soon()).await;
        assert!(r[0].truncated && r[0].body.len() == BODY_STORE_MAX);
    }
}
