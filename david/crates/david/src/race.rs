//! Race-condition requests: up to 32 requests released so they reach the
//! server at the same moment.
//!
//! - **Last-byte synchronisation (HTTP/1.1).** One connection per request is
//!   opened (TLS included) and each request is written except its final byte.
//!   Once every one is primed, the final bytes are written together.
//! - **Single packet (HTTP/2).** Every request is a stream on one connection,
//!   left open by withholding its last frame. The last frames then go out in
//!   one write, small enough for one packet, so network jitter cannot spread
//!   them. See `h2race`.
//!
//! Either way the server finishes reading all of them within a very small
//! window and processes them concurrently. That is what exposes check-then-act
//! bugs such as a single-use coupon redeemed twice.
//!
//! Connections go straight to the target, not through an HTTP proxy, because
//! the technique needs raw control of each socket. Names are resolved with
//! the same internal-address block as every other request.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use david_core::Exchange;
use tokio::io::AsyncWriteExt;
use tokio::sync::Barrier;
use tokio::time::Instant;

use crate::wire::{self, Peer, Reader, Spec};

pub const MAX_REQUESTS: usize = 32;
pub const MAX_ROUNDS: usize = 25;
/// Requests one call may send over all its rounds.
pub const MAX_TOTAL: usize = 256;

#[derive(Debug, Clone)]
pub struct Item {
    pub peer: Peer,
    pub spec: Spec,
}

pub struct RaceOutcome {
    /// One per item, in order.
    pub exchanges: Vec<Exchange>,
    /// Time between the first and the last request being released.
    pub release_spread: Duration,
}

pub const USER_AGENT: &str = concat!(
    "Mozilla/5.0 (compatible; JudahDavid/",
    env!("CARGO_PKG_VERSION"),
    "; authorized security test)"
);

/// Adds the headers David sends unless told otherwise. Plain bodies, so
/// responses can be quoted as evidence.
pub fn with_defaults(mut spec: Spec) -> Spec {
    if spec.raw.is_none() {
        for (name, value) in [("User-Agent", USER_AGENT), ("Accept-Encoding", "identity")] {
            if !spec
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case(name))
            {
                spec.headers.push((name.into(), value.into()));
            }
        }
    }
    spec
}

/// Releases the requests together over HTTP/1.1, one connection each.
pub async fn last_byte(
    items: &[Item],
    timeout: Duration,
    allow_internal: bool,
    intent: Option<usize>,
) -> Result<RaceOutcome, String> {
    let mut primed = Vec::with_capacity(items.len());
    for item in items {
        let req = wire::build(&item.spec, &item.peer.url)?;
        let Some((last, prefix)) = req.bytes.split_last() else {
            return Err("a request is empty".into());
        };
        let addr = wire::resolve(&item.peer, allow_internal).await?;
        let mut c = wire::connect(&item.peer, addr, &[]).await?;
        let write = async {
            c.write_all(prefix).await?;
            c.flush().await
        };
        write.await.map_err(|e| format!("priming failed: {e}"))?;
        let ex = wire::exchange(&item.peer, &req, intent);
        primed.push((c, *last, req.method.clone(), ex));
    }

    let barrier = Arc::new(Barrier::new(primed.len()));
    let mut tasks = Vec::with_capacity(primed.len());
    for (mut c, last, method, mut ex) in primed {
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let released = Instant::now();
            ex.at = Utc::now();
            let sent = async {
                c.write_all(&[last]).await?;
                c.flush().await
            };
            let res = match sent.await {
                Err(e) => Err(format!("release failed: {e}")),
                Ok(()) => {
                    let mut r = Reader::new(c);
                    match tokio::time::timeout(timeout, r.next(&method)).await {
                        Ok(r) => r,
                        Err(_) => Err("no complete response before the timeout".into()),
                    }
                }
            };
            wire::settle(&mut ex, res, released.elapsed());
            (released, ex)
        }));
    }
    let mut exchanges = Vec::with_capacity(tasks.len());
    let mut releases = Vec::with_capacity(tasks.len());
    for t in tasks {
        let (released, ex) = t.await.map_err(|e| format!("race task failed: {e}"))?;
        releases.push(released);
        exchanges.push(ex);
    }
    let release_spread = match (releases.iter().min(), releases.iter().max()) {
        (Some(a), Some(b)) => *b - *a,
        _ => Duration::ZERO,
    };
    Ok(RaceOutcome {
        exchanges,
        release_spread,
    })
}
