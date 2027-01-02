//! Checks decided in code: a small, fixed set of requests whose answers are
//! compared here and not by the model. Every request passes the scope check,
//! pacing and recording of any other, so a result can be cited in a finding,
//! and the finding is still confirmed by sending its proof again.

pub mod graphql;
pub mod jwt;
pub mod known;
pub mod oidc;
pub mod paths;

use std::sync::Arc;

use david_core::{Exchange, NodeId, Replayable};

use crate::prove::send_filled;
use crate::run::Run;

/// A recorded request that a check sends again with changes.
pub struct Base<'a> {
    run: &'a Arc<Run>,
    intent: NodeId,
    pub ex: Exchange,
    pub recipe: Replayable,
}

impl<'a> Base<'a> {
    pub fn new(run: &'a Arc<Run>, intent: NodeId, request_id: &str) -> Result<Self, String> {
        let id = request_id.trim();
        let ex = run
            .ledger
            .get(id)
            .ok_or_else(|| format!("request {id} does not exist"))?;
        if ex.visit.is_some()
            || ex.received.is_some()
            || ex.timed.is_some()
            || ex.probe.is_some()
            || ex.desync.is_some()
        {
            return Err(format!("{id} is not a plain request; name one of those"));
        }
        if ex.callback.is_some() {
            return Err(format!(
                "request {id} carried a callback address; name one without it"
            ));
        }
        let recipe = ex
            .replay
            .clone()
            .filter(|r| r.wire.is_none())
            .ok_or_else(|| {
                format!(
                    "request {id} was not kept in a form to send again; make it with http_request"
                )
            })?;
        Ok(Self {
            run,
            intent,
            ex,
            recipe,
        })
    }

    /// Asks once for all requests of the check, if they may change data.
    pub async fn leave(&self, what: &str, most: usize) -> Result<(), String> {
        let method = self.ex.sent_method();
        if crate::run::is_safe_method(method) {
            return Ok(());
        }
        let what = format!(
            "worker n{}: {what}, up to {most} x {method} {}",
            self.intent, self.ex.url
        );
        leave_to_write(self.run, self.intent, &self.ex.host, what).await
    }

    /// Sends the request as `identity` with what `recipe` says.
    pub async fn send(
        &self,
        recipe: &Replayable,
        identity: Option<&str>,
    ) -> Result<Exchange, String> {
        let (method, url) = (self.ex.sent_method(), &self.ex.url);
        deliver(self.run, self.intent, method, url, recipe, identity).await
    }
}

/// Asks for the host's write lock and the operator's leave, in that order.
async fn leave_to_write(
    run: &Arc<Run>,
    intent: NodeId,
    host: &str,
    what: String,
) -> Result<(), String> {
    crate::worker::acquire_mutation_lease(run, intent, host).await?;
    // No `Write`: a list of permitted writes cannot vet requests this tool varies.
    run.approver.approve(what, None).await
}

/// Sends a request as `identity` and records it.
async fn deliver(
    run: &Run,
    intent: NodeId,
    method: &str,
    url: &str,
    recipe: &Replayable,
    identity: Option<&str>,
) -> Result<Exchange, String> {
    let filled = (url.to_string(), recipe.headers.clone(), recipe.bytes()?);
    let ex = send_filled(&run.sender(intent), method, identity, filled, |_| {}).await?;
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    Ok(ex)
}

pub fn status(ex: &Exchange) -> String {
    match (ex.status, &ex.error) {
        (Some(s), _) => s.to_string(),
        (None, Some(e)) => format!("no response ({e})"),
        (None, None) => "no response".into(),
    }
}

/// One line per request, for the end of a result.
pub fn sent_lines(sent: &[(String, Exchange)]) -> String {
    sent.iter()
        .map(|(what, e)| {
            format!(
                "- {}: {what} -> {}, {} bytes, {} ms\n",
                e.id,
                status(e),
                e.response_body.len(),
                e.elapsed_ms
            )
        })
        .collect()
}

/// Text that every response in `yes` holds and none in `no` does, to quote as
/// evidence. `not` is text that was sent, which proves nothing.
pub fn telling_text(yes: &[&Exchange], no: &[&Exchange], not: &[&str]) -> Option<String> {
    let first = yes.first()?;
    let fits = |q: &str| {
        (david_core::evidence::MIN_QUOTE_LEN..=80).contains(&q.len())
            && q.chars().any(char::is_alphabetic)
            && !not.iter().any(|n| n.contains(q) || q.contains(n))
            && yes.iter().all(|e| e.contains(q))
            && !no.iter().any(|e| e.contains(q))
    };
    // Pieces between line ends, tags and list separators.
    let found = first
        .response_body
        .split(['\n', '\r', '<', '>', ',', '{', '}'])
        .map(str::trim)
        .find(|q| fits(q))
        .map(str::to_string);
    found.or_else(|| {
        // Only the status differs.
        let line = first.response_head.lines().next()?.trim();
        fits(line).then(|| line.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blank() -> Exchange {
        serde_json::from_value(serde_json::json!({
            "id": "", "intent": null, "method": "GET", "url": "https://a.com/", "host": "a.com",
            "request_raw": "", "status": null, "response_head": "", "response_body": "",
            "body_truncated": false, "error": null, "elapsed_ms": 0,
            "at": "2027-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    #[test]
    fn telling_text_is_in_all_of_one_side_and_none_of_the_other() {
        let ex = |status: u16, body: &str| Exchange {
            status: Some(status),
            response_head: format!("HTTP/1.1 {status} X\n"),
            response_body: body.into(),
            ..blank()
        };
        let yes = ex(200, r#"{"name":"Green Lamp","sent":"1 AND 1=1"}"#);
        let no = ex(200, r#"{"sent":"1 AND 1=2"}"#);
        let q = telling_text(&[&yes], &[&no], &["1 AND 1=1"]);
        assert_eq!(q.as_deref(), Some(r#""name":"Green Lamp""#));
        assert_eq!(telling_text(&[&yes], &[&yes], &[]), None);
        let (ok, bad) = (ex(200, ""), ex(404, ""));
        assert_eq!(
            telling_text(&[&ok], &[&bad], &[]).as_deref(),
            Some("HTTP/1.1 200 X")
        );
    }
}
