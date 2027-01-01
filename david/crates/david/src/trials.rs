//! Carries out controlled tests: `check_blind` and `confirm_race`. Code picks
//! the values and the order and judges the answers (`david_core::trial`); the
//! worker only says where they go. The result is kept under an id that a
//! finding can rest on, and a retest makes the same test again.

use std::sync::Arc;
use std::time::Duration;

use david_core::proof::Verdict;
use david_core::trial::{
    CONDITION, DELAY, FRESH, MAX_RACES, RACES_NEEDED, Race, Round, Spec, Template, Test, allowed,
    broken, conditions, delays, field, judge_conditions, judge_delays, judge_race,
};
use david_core::{Exchange, NodeId, Receipt, Trial};

use crate::net::HttpCall;
use crate::prove::{Sender, replayable, settle_identity};
use crate::race::{Protocol, RaceSpec};
use crate::renew::{Plain, send_as};
use crate::run::{Run, is_safe_method};
use crate::tools::{CheckBlindInput, ConfirmRaceInput, HeaderInput, PlainRequestInput};
use crate::worker::acquire_mutation_lease;

const SECOND: Duration = Duration::from_secs(1);

async fn send(s: &Sender<'_>, t: &Template, identity: Option<&str>) -> Result<Exchange, String> {
    let identity = s.identities.resolve_name(identity)?;
    let body = t.body.clone().map(String::into_bytes);
    let mut headers = t.headers.clone();
    let replay = replayable(s.identities, &headers, body.as_deref());
    if let Some(id) = &identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: t.method.to_ascii_uppercase(),
        url: t.url.clone(),
        headers,
        body,
        redact: s.identities.secrets(),
    };
    let mut ex = s.net.send(&call, s.intent).await?;
    ex.replay = replay;
    if let Some(id) = &identity {
        settle_identity(s.identities, id, &mut ex);
    }
    ex.id = s.ledger.record(ex.clone());
    Ok(ex)
}

/// Sends copies of a request at the same moment.
async fn burst(
    s: &Sender<'_>,
    t: &Template,
    identity: Option<&str>,
    race: &Race,
) -> Result<Vec<Exchange>, String> {
    let (url, host) = s.net.check_url(&t.url)?;
    let gov = s.net.governor();
    let _ticket = gov.acquire(&host).await?;
    let identity = s.identities.resolve_name(identity)?;
    let mut headers = t.headers.clone();
    if let Some(id) = &identity {
        id.apply(&mut headers);
    }
    let spec = RaceSpec {
        method: t.method.clone(),
        url,
        host: host.clone(),
        headers,
        body: t.body.clone().map(String::into_bytes),
        copies: race.copies,
        protocol: Protocol::parse(race.protocol.as_deref())?,
    };
    let out = crate::race::race(&spec, s.net.allow_internal(), s.intent).await?;
    gov.note_burst(&host, out.exchanges.len().saturating_sub(1) as u64);
    let secrets = s.identities.secrets();
    Ok(out
        .exchanges
        .into_iter()
        .map(|mut ex| {
            ex.request_raw = crate::identities::scrub(&ex.request_raw, &secrets);
            ex.response_head = crate::identities::scrub(&ex.response_head, &secrets);
            ex.response_body = crate::identities::scrub(&ex.response_body, &secrets);
            if let Some(id) = &identity {
                settle_identity(s.identities, id, &mut ex);
            }
            gov.record(&host, ex.status, None);
            ex.id = s.ledger.record(ex.clone());
            ex
        })
        .collect())
}

/// The request of one round, with something unused in it.
async fn set_up(s: &Sender<'_>, spec: &Spec, race: &Race, n: usize) -> Result<Template, String> {
    let identity = spec.identity.as_deref();
    let mut last = None;
    for p in &race.prepare {
        let ex = send(s, p, identity).await?;
        if ex.error.is_some() || ex.status.is_none_or(|c| c >= 400) {
            return Err(format!(
                "prepare request {} {} did not work (request {}, {})",
                p.method,
                p.url,
                ex.id,
                ex.status.map_or("no response".into(), |c| c.to_string())
            ));
        }
        last = Some(ex);
    }
    let value = match (&race.take, last) {
        (Some(name), Some(ex)) => Some(field(&ex.response_body, name).ok_or(format!(
            "the answer to prepare request {} has no JSON field {name:?}",
            ex.id
        ))?),
        _ => race.values.get(n).cloned(),
    };
    Ok(match value {
        Some(v) => spec.request.fill(FRESH, &v),
        None => spec.request.clone(),
    })
}

async fn run_race(s: &Sender<'_>, spec: &Spec, race: &Race) -> Receipt {
    let most = if race.values.is_empty() {
        MAX_RACES
    } else {
        (race.values.len() / 2).min(MAX_RACES)
    };
    let mut rounds = Vec::new();
    for n in 0..most * 2 {
        let together = n % 2 == 1;
        let answers = async {
            let request = set_up(s, spec, race, n).await?;
            let identity = spec.identity.as_deref();
            if together {
                return burst(s, &request, identity, race).await;
            }
            let mut all = Vec::new();
            for _ in 0..race.copies {
                all.push(send(s, &request, identity).await?);
            }
            Ok(all)
        }
        .await;
        match answers {
            Ok(answers) => rounds.push(Round { together, answers }),
            Err(why) => {
                let mut r = judge_race(&rounds, race);
                r.verdict = Verdict::Inconclusive;
                r.reason = format!("round {} could not be sent: {why}", n + 1);
                return r;
            }
        }
        // Rounds in turn that say nothing will not say more the next time.
        let Ok(limit) = allowed(&rounds, race) else {
            break;
        };
        if n >= 3 && together && broken(&rounds, race, limit) >= RACES_NEEDED {
            break;
        }
    }
    judge_race(&rounds, race)
}

/// Makes the test. The caller has cleared it if it changes data. `second` is
/// how long the target waits for one second asked of it.
pub async fn carry_out(s: &Sender<'_>, spec: &Spec, second: Duration) -> Receipt {
    let identity = spec.identity.as_deref();
    match &spec.test {
        Test::Condition(equals) => {
            let mut sent = Vec::new();
            for (holds, condition) in conditions(equals) {
                match send(s, &spec.request.fill(CONDITION, &condition), identity).await {
                    Ok(ex) => sent.push((holds, ex)),
                    Err(why) => return Receipt::inconclusive(why),
                }
            }
            judge_conditions(&sent)
        }
        Test::Delay => {
            let mut sent = Vec::new();
            for seconds in delays() {
                let request = spec.request.fill(DELAY, &seconds.to_string());
                match send(s, &request, identity).await {
                    Ok(ex) => sent.push((seconds, ex)),
                    Err(why) => return Receipt::inconclusive(why),
                }
            }
            judge_delays(&sent, second.as_millis() as u64)
        }
        Test::Race(race) => run_race(s, spec, race).await,
    }
}

/// Makes the test of a finding again, for a retest.
pub async fn again(s: &Sender<'_>, trial: &Trial) -> Receipt {
    if let Test::Race(r) = &trial.spec.test
        && !r.values.is_empty()
    {
        return Receipt::inconclusive(
            "the unused values this race was confirmed with are spent, so it was not sent again",
        );
    }
    carry_out(s, &trial.spec, SECOND).await
}

pub fn changes_data(spec: &Spec) -> bool {
    spec.templates().iter().any(|t| !is_safe_method(&t.method))
}

fn pairs(headers: Vec<HeaderInput>) -> Vec<(String, String)> {
    headers.into_iter().map(|h| (h.name, h.value)).collect()
}

/// Checks, clears and makes a test, and keeps its result.
async fn make(
    run: &Arc<Run>,
    intent: NodeId,
    spec: Spec,
    second: Duration,
) -> Result<String, String> {
    spec.check()?;
    let secrets = run.identities.configured_secrets();
    let mut hosts = Vec::new();
    for t in spec.templates() {
        let (_, host) = run.net.check_url(&t.url)?;
        let text = serde_json::to_string(t).unwrap_or_default();
        // The request is saved with the finding, and a session must not be.
        if secrets.iter().any(|(s, _)| text.contains(s.as_str())) {
            return Err("name the account with as_identity instead of typing its session".into());
        }
        if !is_safe_method(&t.method) && !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    run.identities.resolve_name(spec.identity.as_deref())?;
    for host in &hosts {
        acquire_mutation_lease(run, intent, host).await?;
    }
    if changes_data(&spec) {
        let what = match &spec.test {
            Test::Race(r) => format!(
                "up to {} rounds of {} requests, in turn and at the same moment, with {} \
                 prepare request(s) before each,",
                MAX_RACES * 2,
                r.copies,
                r.prepare.len()
            ),
            Test::Condition(_) => "15 requests with made-up conditions".into(),
            Test::Delay => "9 requests that ask for a delay of up to 6 s".into(),
        };
        run.approver
            .approve(format!(
                "worker n{intent}: {what} to {} {}",
                spec.request.method.to_ascii_uppercase(),
                spec.request.url
            ))
            .await?;
    }
    // One request first, so that a session that has ended is renewed.
    let harmless = match &spec.test {
        Test::Condition(equals) => Some(spec.request.fill(CONDITION, &format!("7-4{equals}3"))),
        Test::Delay => Some(spec.request.fill(DELAY, "0")),
        Test::Race(_) => None,
    };
    if let Some(t) = harmless {
        let plain = Plain {
            method: t.method,
            url: t.url,
            headers: t.headers,
            body: t.body.map(String::into_bytes),
            callback: None,
        };
        let identity = run.identities.resolve_name(spec.identity.as_deref())?;
        send_as(run, intent, &plain, identity.as_ref()).await?;
    }
    let receipt = carry_out(&run.sender(intent), &spec, second).await;
    if let Ok((_, host)) = run.net.check_url(&spec.request.url) {
        let mut g = run.graph.lock().expect("graph poisoned");
        g.touch_asset(&host, Some(intent));
    }

    let (verdict, reason) = (receipt.verdict, receipt.reason.clone());
    let details: String = receipt
        .checks
        .iter()
        .filter_map(|c| Some(format!("- {}: {}\n", c.repeat.as_ref()?, c.note)))
        .collect();
    let mut trials = run.trials.lock().expect("trials poisoned");
    let id = format!("m{}", trials.len() + 1);
    trials.push(Trial {
        id: id.clone(),
        spec,
        receipt,
    });
    drop(trials);
    let (head, next) = match verdict {
        Verdict::Reproduced => (
            "SHOWN",
            format!(
                "To report it, call record_finding with measurement_id {id}; no quotes needed."
            ),
        ),
        Verdict::Fixed => (
            "NOT SHOWN",
            "This payload does nothing here. That rules out this payload, not the parameter: \
             another quote, bracket, comment or database may be needed."
                .into(),
        ),
        Verdict::Inconclusive => (
            "CANNOT TELL",
            "This is neither a finding nor a dead end yet.".into(),
        ),
    };
    // The reason can hold text of the target.
    Ok(format!(
        "{id}: {head}\n{}\n{next}",
        run.boundary.wrap(&id, &format!("{reason}\n{details}"))
    ))
}

pub async fn check_blind(
    run: &Arc<Run>,
    intent: NodeId,
    i: CheckBlindInput,
) -> Result<String, String> {
    check_blind_with(run, intent, i, SECOND).await
}

pub async fn check_blind_with(
    run: &Arc<Run>,
    intent: NodeId,
    i: CheckBlindInput,
    second: Duration,
) -> Result<String, String> {
    let request = Template {
        method: i.method,
        url: i.url,
        headers: pairs(i.headers),
        body: i.body,
    };
    let test = match (request.has(CONDITION), request.has(DELAY)) {
        (true, false) => Test::Condition(i.equals.unwrap_or_else(|| "=".into())),
        (false, true) => Test::Delay,
        (true, true) => return Err(format!("use {CONDITION} or {DELAY}, not both")),
        (false, false) => {
            return Err(format!(
                "nothing was sent: put {CONDITION} or {DELAY} in the payload"
            ));
        }
    };
    let spec = Spec {
        request,
        identity: i.as_identity,
        test,
    };
    make(run, intent, spec, second).await
}

pub async fn confirm_race(
    run: &Arc<Run>,
    intent: NodeId,
    i: ConfirmRaceInput,
) -> Result<String, String> {
    Protocol::parse(i.protocol.as_deref())?;
    let plain = |p: PlainRequestInput| Template {
        method: p.method,
        url: p.url,
        headers: pairs(p.headers),
        body: p.body,
    };
    let spec = Spec {
        request: Template {
            method: i.method,
            url: i.url,
            headers: pairs(i.headers),
            body: i.body,
        },
        identity: i.as_identity,
        test: Test::Race(Race {
            copies: i.copies,
            protocol: i.protocol,
            success: i.success,
            prepare: i.prepare.into_iter().map(plain).collect(),
            take: i.take,
            values: i.values,
        }),
    };
    make(run, intent, spec, SECOND).await
}
