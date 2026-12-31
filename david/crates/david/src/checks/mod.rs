//! Checks decided in code: a small, fixed set of requests whose answers are
//! compared here and not by the model. Every request passes the scope check,
//! pacing and recording of any other, so a result can be cited in a finding,
//! and the finding is still confirmed by sending its proof again.

pub mod graphql;
pub mod jwt;
pub mod sqli;
pub mod timing;

use std::sync::Arc;

use david_core::inputs::{self, Input, Place};
use david_core::{Exchange, NodeId, Replayable};

use crate::prove::deliver;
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
        if ex.visit.is_some() || ex.timing.is_some() || ex.received.is_some() {
            return Err(format!("{id} is not a plain request; name one of those"));
        }
        if ex.callback.is_some() {
            return Err(format!(
                "request {id} carried a callback address; name one without it"
            ));
        }
        let recipe = ex.replay.clone().ok_or_else(|| {
            format!("request {id} was not kept in a form to send again; make it with http_request")
        })?;
        Ok(Self {
            run,
            intent,
            ex,
            recipe,
        })
    }

    /// The input the check is about.
    pub fn input(&self, name: &str, place: Option<&str>) -> Result<Input, String> {
        let place = match place.map(str::trim).filter(|p| !p.is_empty()) {
            Some(p) => Some(
                Place::parse(p)
                    .ok_or("location must be query, form, json, path or header".to_string())?,
            ),
            None => None,
        };
        inputs::find(&self.ex.url, &self.recipe, name, place)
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
        crate::worker::leave_to_write(self.run, self.intent, &self.ex.host, what).await
    }

    /// Sends the request with other parts, as the same account unless
    /// `identity` says otherwise.
    pub async fn send(
        &self,
        url: &str,
        recipe: &Replayable,
        identity: Option<&str>,
    ) -> Result<Exchange, String> {
        let sender = self.run.sender(self.intent);
        let ex = deliver(&sender, self.ex.sent_method(), url, recipe, identity).await?;
        self.run
            .graph
            .lock()
            .expect("graph poisoned")
            .touch_asset(&ex.host, Some(self.intent));
        Ok(ex)
    }

    /// Sends the request with one input changed.
    pub async fn send_value(&self, input: &Input, value: &str) -> Result<Exchange, String> {
        let (url, recipe) = inputs::with_value(&self.ex.url, &self.recipe, input, value)?;
        self.send(&url, &recipe, self.ex.identity.as_deref()).await
    }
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

    #[test]
    fn telling_text_is_in_all_of_one_side_and_none_of_the_other() {
        let ex = |status: u16, body: &str| Exchange {
            status: Some(status),
            response_head: format!("HTTP/1.1 {status} X\n"),
            response_body: body.into(),
            ..Exchange::blank("GET", "https://a.com/", "a.com")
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
