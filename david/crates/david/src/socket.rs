//! `websocket`: one WebSocket conversation, recorded as a whole.

use std::sync::Arc;
use std::time::Duration;

use david_core::{Exchange, NodeId, Test};
use futures_util::{SinkExt as _, StreamExt as _};
use serde::{Deserialize, Serialize};
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::{Error, Message};

use crate::measure::Recipe;
use crate::net::BODY_STORE_MAX;
use crate::prove::Sender;
use crate::run::Run;
use crate::tools::WebsocketInput;

const MESSAGES_MAX: usize = 20;
/// Quiet time after which the server is taken to have said all it wants to.
const QUIET: Duration = Duration::from_millis(1_500);
const HANDSHAKE: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Socket {
    headers: Vec<(String, String)>,
    messages: Vec<String>,
    /// Seconds to listen after the last message.
    listen: u64,
}

async fn talk(
    s: &Sender<'_>,
    url: &str,
    identity: Option<&str>,
    w: &Socket,
) -> Result<Exchange, String> {
    let (url, host) = s.net.check_url(url)?;
    let id = s.identities.resolve_name(identity)?;
    let mut headers = w.headers.clone();
    if let Some(id) = &id {
        id.apply(&mut headers);
    }
    let mut req = url
        .as_str()
        .replacen("http", "ws", 1)
        .into_client_request()
        .map_err(|e| format!("invalid WebSocket URL: {e}"))?;
    let mut raw = format!("GET {} HTTP/1.1\nUpgrade: websocket\n", url.path());
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("host") {
            return Err("overriding the Host header is not allowed".into());
        }
        let name = axum::http::HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| format!("header {k:?}: {e}"))?;
        let value =
            axum::http::HeaderValue::from_str(v).map_err(|e| format!("header {k:?}: {e}"))?;
        req.headers_mut().insert(name, value);
        raw.push_str(&format!("{k}: {v}\n"));
    }
    for m in &w.messages {
        raw.push_str(&format!("\n> {m}"));
    }
    let _ticket = s.net.governor().acquire(&host).await?;
    let started = tokio::time::Instant::now();
    let addr = crate::race::address(&url, &host, s.net.allow_internal()).await?;
    let io = crate::race::connect(&url, &host, addr).await?;
    let (mut status, mut head, mut got, mut error) = (None, String::new(), String::new(), None);
    let show = |r: &axum::http::response::Parts| {
        let mut t = format!("HTTP/1.1 {}", r.status);
        for (k, v) in &r.headers {
            t.push_str(&format!("\n{k}: {}", String::from_utf8_lossy(v.as_bytes())));
        }
        (Some(r.status.as_u16()), t)
    };
    match tokio::time::timeout(HANDSHAKE, tokio_tungstenite::client_async(req, io)).await {
        Err(_) => error = Some("no answer to the handshake".to_string()),
        Ok(Err(Error::Http(r))) => {
            let (parts, body) = r.into_parts();
            (status, head) = show(&parts);
            got = String::from_utf8_lossy(&body.unwrap_or_default()).into_owned();
        }
        Ok(Err(e)) => error = Some(format!("the handshake failed: {e}")),
        Ok(Ok((mut ws, r))) => {
            (status, head) = show(&r.into_parts().0);
            let mut open = true;
            for k in 0..=w.messages.len() {
                // First what the server says by itself, then each message.
                if let Some(m) = k.checked_sub(1).map(|k| &w.messages[k]) {
                    got.push_str(&format!("> {m}\n"));
                    if let Err(e) = ws.send(Message::text(m.clone())).await {
                        got.push_str(&format!("[could not be sent: {e}]\n"));
                        break;
                    }
                }
                let last = k == w.messages.len();
                let wait = if last {
                    Duration::from_secs(w.listen)
                } else {
                    QUIET
                };
                let end = tokio::time::Instant::now() + wait;
                while open && got.len() < BODY_STORE_MAX {
                    // After the last message, all of the time it asked for.
                    let until = if last {
                        end
                    } else {
                        tokio::time::Instant::now() + QUIET
                    };
                    match tokio::time::timeout_at(until, ws.next()).await {
                        Err(_) => break,
                        Ok(Some(Ok(Message::Text(t)))) => got.push_str(&format!("< {t}\n")),
                        Ok(Some(Ok(Message::Binary(b)))) => got.push_str(&format!(
                            "< [{} bytes] {}\n",
                            b.len(),
                            String::from_utf8_lossy(&b[..b.len().min(2_000)])
                        )),
                        Ok(Some(Ok(Message::Close(c)))) => {
                            got.push_str(&format!(
                                "[closed by the server{}]\n",
                                c.map(|c| format!(": {} {}", c.code, c.reason))
                                    .unwrap_or_default()
                            ));
                            open = false;
                        }
                        Ok(Some(Ok(_))) => {}
                        Ok(None | Some(Err(_))) => open = false,
                    }
                    if !last && tokio::time::Instant::now() > end + QUIET * 2 {
                        break; // A server that never stops talking.
                    }
                }
                if !open {
                    break;
                }
            }
            let _ = tokio::time::timeout(QUIET, ws.close(None)).await;
        }
    }
    let secrets = s.identities.secrets();
    let clean = |t: &str| crate::identities::scrub(t, &secrets);
    let recipe = serde_json::to_value(Recipe::Socket(w.clone())).expect("plain data");
    let mut ex = Exchange {
        id: String::new(),
        intent: s.intent,
        method: "GET".into(),
        url: url.to_string(),
        host: host.clone(),
        request_raw: clean(&raw),
        status,
        response_head: clean(&head),
        body_truncated: got.len() >= BODY_STORE_MAX,
        response_body: clean(&got),
        error,
        elapsed_ms: started.elapsed().as_millis() as u64,
        identity: None,
        replay: None,
        visit: None,
        callback: None,
        received: None,
        test: Some(Test {
            recipe,
            changes_data: !w.messages.is_empty(),
            passed: true,
        }),
        imported: None,
        at: chrono::Utc::now(),
    };
    if let Some(id) = &id {
        crate::prove::settle_identity(s.identities, id, &mut ex);
    }
    s.net.governor().record(&host, ex.status, None);
    ex.id = s.ledger.record(ex.clone());
    Ok(ex)
}

pub async fn again(s: &Sender<'_>, ex: &Exchange, w: Socket) -> Result<Exchange, String> {
    talk(s, &ex.url, ex.identity.as_deref(), &w).await
}

pub async fn open(run: &Arc<Run>, intent: NodeId, i: WebsocketInput) -> Result<String, String> {
    if i.messages.len() > MESSAGES_MAX {
        return Err(format!("at most {MESSAGES_MAX} messages"));
    }
    let url = match i.url.trim() {
        u if u.starts_with("ws") => u.replacen("ws", "http", 1),
        u => u.to_string(),
    };
    let (_, host) = run.net.check_url(&url)?;
    // What a message does cannot be told from outside, so it counts as a write.
    if !i.messages.is_empty() {
        crate::worker::acquire_mutation_lease(run, intent, &host).await?;
        run.approver
            .approve(format!(
                "worker n{intent}: {} WebSocket message(s) to {url}",
                i.messages.len()
            ))
            .await?;
    }
    let w = Socket {
        headers: i.headers.into_iter().map(|h| (h.name, h.value)).collect(),
        messages: i.messages,
        listen: i.listen_seconds.unwrap_or(3).clamp(1, 30),
    };
    // Kept in the recipe, so it must not hold an operator's session.
    let held = run.identities.configured_secrets();
    if w.headers
        .iter()
        .any(|(_, v)| held.iter().any(|(s, _)| v.contains(s.as_str())))
    {
        return Err("use as_identity instead of copying an account's session".into());
    }
    let ex = talk(&run.sender(intent), &url, i.as_identity.as_deref(), &w).await?;
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&host, Some(intent));
    let what = match (ex.status, &ex.error) {
        (Some(101), _) => "connected".to_string(),
        (Some(s), _) => format!("refused with {s}"),
        (None, e) => e.clone().unwrap_or_default(),
    };
    let shown: String = ex.response_body.chars().take(4_000).collect();
    Ok(format!(
        "websocket {}: {what}. Lines with > were sent, lines with < came back.\n{}",
        ex.id,
        run.boundary
            .wrap(&url, &format!("{}\n\n{shown}", ex.response_head))
    ))
}
