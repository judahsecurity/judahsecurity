//! Sends the requests of a finding again, so code and not the model decides
//! whether the vulnerability is there. Every repeat goes through the same
//! scope check, pacing and recording as the first request, as the same test
//! account, and never comes from the read cache.

use std::time::{Duration, Instant};

use david_core::blind::{
    AnyPlan, CallbackPlan, Callbacks, FIRST_DELAY, Fill, SCHEDULE, Sample, Sent, Template,
    judge_delay,
};
use david_core::proof::Outcome;
use david_core::{Exchange, NodeId, Receipt, Replayable, TrafficLedger};

use crate::identities::{Identities, Identity, scrub};
use crate::net::{HttpCall, Net};
use crate::oast::Oast;

/// Notes on an exchange who sent it, takes over cookies the response set, and
/// removes the session from what is recorded.
pub fn settle_identity(all: &Identities, id: &Identity, ex: &mut Exchange) {
    id.absorb_set_cookie(&ex.response_head);
    ex.identity = Some(id.name.clone());
    let secrets = all.secrets();
    ex.request_raw = scrub(&ex.request_raw, &secrets);
    ex.response_head = scrub(&ex.response_head, &secrets);
    ex.response_body = scrub(&ex.response_body, &secrets);
}

/// The part of a request to keep for a repeat. `headers` are the ones the
/// model set, before the account's session was added. A request that carries a
/// session value (`secrets`) itself is not kept: the value must not be stored.
pub fn replayable(
    secrets: &[(String, String)],
    headers: &[(String, String)],
    body: Option<&str>,
) -> Option<Replayable> {
    let clean = |t: &str| !secrets.iter().any(|(s, _)| t.contains(s.as_str()));
    let ok = headers.iter().all(|(_, v)| clean(v)) && body.is_none_or(clean);
    ok.then(|| Replayable {
        headers: headers.to_vec(),
        body: body.map(str::to_string),
        template: None,
    })
}

/// What a check sends with, and where it notes what came back.
pub struct Checker<'a> {
    pub net: &'a Net,
    pub identities: &'a Identities,
    pub ledger: &'a TrafficLedger,
    pub intent: Option<NodeId>,
    pub oast: Option<&'a Oast>,
    pub callbacks: &'a Callbacks,
}

impl Checker<'_> {
    /// Sends one recorded request again, with `fill` in place of its marker if
    /// one is given. The repeat is recorded in the ledger.
    async fn repeat(&self, original: &Exchange, fill: Option<Fill>) -> Result<Exchange, String> {
        let recorded = original
            .replay
            .as_ref()
            .ok_or("the request was not recorded in a form that can be sent again")?;
        match (&recorded.template, fill) {
            (Some(t), Some(fill)) => {
                self.send(&original.method, original.identity.as_deref(), t.with(fill))
                    .await
            }
            _ => {
                let what = (original.url.clone(), recorded.clone());
                self.deliver(&original.method, original.identity.as_deref(), what)
                    .await
            }
        }
    }

    /// Sends a request with a marker and records it.
    pub async fn send(
        &self,
        method: &str,
        identity: Option<&str>,
        template: Template,
    ) -> Result<Exchange, String> {
        let (url, headers, body) = template.filled();
        let replay = Replayable {
            headers,
            body,
            template: Some(template),
        };
        self.deliver(method, identity, (url, replay)).await
    }

    async fn deliver(
        &self,
        method: &str,
        identity: Option<&str>,
        (url, replay): (String, Replayable),
    ) -> Result<Exchange, String> {
        let identity = self.identities.resolve_name(identity)?;
        let mut headers = replay.headers.clone();
        if let Some(id) = identity {
            id.apply(&mut headers);
        }
        let call = HttpCall {
            method: method.into(),
            url,
            headers,
            body: replay.body.clone(),
            redact: self.identities.secrets(),
        };
        let mut ex = self.net.send(&call, self.intent).await?;
        if let Some(id) = identity {
            settle_identity(self.identities, id, &mut ex);
        }
        ex.replay = Some(replay);
        ex.id = self.ledger.record(ex.clone());
        Ok(ex)
    }

    /// Carries out a plan. The caller has cleared any request that changes data.
    pub async fn check(&self, plan: &AnyPlan) -> Receipt {
        match plan {
            AnyPlan::Response(p) => {
                let mut repeats = Vec::new();
                for original in p.requests() {
                    repeats.push(self.repeat(original, None).await);
                }
                p.judge(&repeats)
            }
            AnyPlan::Callback(p) => self.check_callback(p).await,
            AnyPlan::Delay(p) => {
                let identity = p.proof.identity.as_deref();
                p.judge(&self.time(&p.proof.method, identity, &p.template).await)
            }
        }
    }

    /// Sends a request with the delays of the schedule. Stops at the first
    /// answer that decides nothing or shows no delay.
    pub async fn time(
        &self,
        method: &str,
        identity: Option<&str>,
        template: &Template,
    ) -> Vec<Sample> {
        let mut samples = Vec::new();
        for seconds in SCHEDULE {
            let repeat = self
                .send(method, identity, template.with(Fill::Delay(seconds)))
                .await;
            let failed = !repeat.as_ref().is_ok_and(|r| r.error.is_none());
            samples.push(Sample { seconds, repeat });
            // The first delay has no effect, or a harmful one: no more of them.
            let first_delay = seconds > 0 && samples.len() == FIRST_DELAY;
            if failed || (first_delay && judge_delay(&samples, None).0 != Outcome::Shown) {
                break;
            }
        }
        samples
    }

    /// Repeats a request in the plan with a host of its own.
    async fn with_new_host(
        &self,
        oast: &Oast,
        original: &Exchange,
    ) -> (Option<String>, Result<Exchange, String>) {
        let marked = original
            .replay
            .as_ref()
            .is_some_and(|r| r.template.is_some());
        if !marked {
            return (None, self.repeat(original, None).await);
        }
        let what = format!("a repeat of {}", original.id);
        let host = match oast.issue(self.callbacks, self.intent, &what).await {
            Ok(h) => h,
            Err(e) => return (None, Err(e)),
        };
        // The check reports what contacts these; they are not news.
        self.callbacks.expect(&host);
        let ex = self
            .repeat(original, Some(Fill::Callback(host.clone())))
            .await;
        (Some(host), ex)
    }

    async fn check_callback(&self, p: &CallbackPlan) -> Receipt {
        let Some(oast) = self.oast else {
            return Receipt::inconclusive(
                "checking a callback needs the callback server, which is not configured",
            );
        };
        let pace = oast.pace();
        let hits = |host: &Option<String>| match host {
            Some(h) => self.callbacks.hits(h),
            None => Vec::new(),
        };
        // The control goes first, so its host has been out for longer.
        let control_sent = Instant::now();
        let control = self.with_new_host(oast, &p.control).await;
        let mut sent = Vec::new();
        for original in &p.proofs {
            sent.push(self.with_new_host(oast, original).await);
        }
        let started = Instant::now();
        let wait = (Duration::from_millis(p.took_ms) * 3).clamp(pace.min_wait, pace.max_wait);
        let (shown, trouble) = loop {
            let trouble = oast.poll(self.callbacks).await.err();
            if sent.iter().any(|(host, _)| p.enough(&hits(host))) {
                break (true, trouble);
            }
            if started.elapsed() >= wait {
                break (false, trouble);
            }
            tokio::time::sleep(pace.poll).await;
        };
        // The harmless request must have had the time that the proof took.
        let mut reachable = Ok(());
        if shown {
            let enough = pace.control.max(started.elapsed() * 2);
            tokio::time::sleep(enough.saturating_sub(control_sent.elapsed())).await;
            if let Err(why) = oast.poll(self.callbacks).await {
                return Receipt::inconclusive(format!(
                    "whether the harmless request also causes a callback is unknown: {why}"
                ));
            }
        } else {
            reachable = match trouble {
                Some(why) => Err(why),
                None => oast.works(self.callbacks).await,
            };
        }
        let settle = |(host, repeat): (Option<String>, Result<Exchange, String>)| Sent {
            hits: hits(&host),
            repeat,
        };
        p.judge(
            settle(control),
            sent.into_iter().map(settle).collect(),
            started.elapsed().as_secs(),
            reachable,
        )
    }
}
