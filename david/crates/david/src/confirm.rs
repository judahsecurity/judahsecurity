//! `confirm_race`: sends the rounds of a race test and keeps what it needs to
//! be made again. What the answers mean is `david_core::race`.

use std::sync::Arc;
use std::time::Duration;

use david_core::proof::Outcome;
use david_core::race::{MAX_RACES, RACES_NEEDED, Race, Raced, Readback, Round, Step, field};
use david_core::{Exchange, NodeId};

use crate::net::Net;
use crate::prove::{Sender, replayable, send_filled};
use crate::race::{RaceSpec, burst};
use crate::run::{Run, is_safe_method, race_changes_data};
use crate::tools::{ConfirmRaceInput, HeaderInput, HttpVersion};

impl HttpVersion {
    fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::One => "1.1",
            Self::Two => "2",
        }
    }

    fn named(name: &str) -> Self {
        match name {
            "1.1" => Self::One,
            "2" => Self::Two,
            _ => Self::Auto,
        }
    }
}

/// Between two looks at what is read back, which may lag behind.
const LOOK: Duration = Duration::from_millis(200);
const LOOKS: usize = 10;

/// Hosts that the test may change data on, each in scope.
pub fn written_hosts(net: &Net, race: &Race) -> Result<Vec<String>, String> {
    let mut hosts = Vec::new();
    for s in race.steps().filter(|s| !is_safe_method(&s.method)) {
        let (_, host) = net.check_url(&s.template.fill("1")?.0)?;
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    Ok(hosts)
}

/// Sends what comes before a round, and gives the value it is raced with.
async fn prepare(
    s: &Sender<'_>,
    race: &Race,
    identity: Option<&str>,
    n: usize,
) -> Result<String, String> {
    let mut last = None;
    for p in &race.prepare {
        let ex = send_filled(s, &p.method, identity, p.template.fill("")?, |_| {}).await?;
        if ex.error.is_some() || ex.status.is_none_or(|c| c >= 400) {
            return Err(format!(
                "prepare request {} {} did not work (request {}, {})",
                p.method,
                p.template.url,
                ex.id,
                crate::checks::status(&ex)
            ));
        }
        last = Some(ex);
    }
    let (Some(name), Some(ex)) = (&race.take, last) else {
        return Ok(race.values.get(n).cloned().unwrap_or_default());
    };
    let value = field(&ex.response_body, name).ok_or(format!(
        "the answer to prepare request {} has no JSON field {name:?}",
        ex.id
    ))?;
    // The target chose it. In a path these would name another address.
    if value.chars().all(|c| c == '.') {
        return Err(format!("the field {name:?} of {} is {value:?}", ex.id));
    }
    Ok(value)
}

/// Reads the number that says what took effect, until it stands still.
async fn read_back(
    s: &Sender<'_>,
    r: &Readback,
    identity: Option<&str>,
    value: &str,
) -> Result<f64, String> {
    let mut last: Option<f64> = None;
    for _ in 0..LOOKS {
        let ex = send_filled(s, "GET", identity, r.template.fill(value)?, |_| {}).await?;
        let ok = ex.error.is_none() && ex.status.is_some_and(|c| c < 300);
        let now = r.number(&ex.response_body).filter(|_| ok).ok_or(format!(
            "request {} to read back was answered {} without {}",
            ex.id,
            crate::checks::status(&ex),
            r.what()
        ))?;
        if last == Some(now) {
            return Ok(now);
        }
        last = Some(now);
        tokio::time::sleep(LOOK).await;
    }
    Err(format!("{} keeps changing by itself", r.what()))
}

/// Makes one round: what comes before it, the copies, and what they did.
async fn round(
    s: &Sender<'_>,
    race: &Race,
    identity: Option<&str>,
    n: usize,
    mark: &Raced,
) -> Result<Round, String> {
    let value = prepare(s, race, identity, n).await?;
    let look = async || match &race.readback {
        Some(r) => read_back(s, r, identity, &value).await.map(Some),
        None => Ok(None),
    };
    let before = look().await?;
    let answers = copies(s, race, identity, &value, mark).await?;
    let after = look().await?;
    Ok(Round {
        together: mark.together,
        answers,
        moved: before.zip(after).map(|(b, a)| a - b),
    })
}

/// Sends the copies of one round, in turn or together.
async fn copies(
    s: &Sender<'_>,
    race: &Race,
    identity: Option<&str>,
    value: &str,
    mark: &Raced,
) -> Result<Vec<Exchange>, String> {
    let (method, filled) = (&race.request.method, race.request.template.fill(value)?);
    if mark.together {
        let (url, headers, body) = filled;
        let (url, host) = s.net.check_url(&url)?;
        let spec = RaceSpec {
            method: method.clone(),
            url,
            host,
            headers,
            body,
            copies: race.copies,
            http: HttpVersion::named(&race.http),
        };
        return Ok(burst(s, &spec, identity, Some(mark)).await?.exchanges);
    }
    let mut all = Vec::new();
    for _ in 0..race.copies {
        let keep = |ex: &mut Exchange| ex.race = Some(Box::new(mark.clone()));
        all.push(send_filled(s, method, identity, filled.clone(), keep).await?);
    }
    Ok(all)
}

/// Makes the test, and says why it ended early if a round could not be sent.
/// The caller has cleared it if it changes data.
pub async fn rounds(
    s: &Sender<'_>,
    race: &Race,
    most: usize,
    identity: Option<&str>,
) -> (Vec<Round>, Option<String>) {
    rounds_with_proof(s, race, race, most, identity).await
}

/// The same; `proof` is the test that a finding citing these requests makes.
async fn rounds_with_proof(
    s: &Sender<'_>,
    race: &Race,
    proof: &Race,
    most: usize,
    identity: Option<&str>,
) -> (Vec<Round>, Option<String>) {
    let mut done = Vec::new();
    for n in 0..race.races(most) * 2 {
        let mark = Raced {
            race: proof.clone(),
            together: n % 2 == 1,
        };
        match round(s, race, identity, n, &mark).await {
            Ok(r) => done.push(r),
            Err(why) => return (done, Some(why)),
        }
        // Rounds in turn that say nothing will not say more the next time.
        let Ok(limit) = race.limit(&done) else { break };
        if mark.together && race.broken(&done, limit) >= RACES_NEEDED {
            break;
        }
    }
    (done, None)
}

fn step(method: String, url: String, headers: Vec<HeaderInput>, body: Option<String>) -> Step {
    Step {
        method: method.trim().to_ascii_uppercase(),
        template: david_core::probe::Template {
            url,
            headers: headers.into_iter().map(|h| (h.name, h.value)).collect(),
            body,
            through: None,
        },
    }
}

pub async fn confirm_race(
    run: &Arc<Run>,
    intent: NodeId,
    i: ConfirmRaceInput,
) -> Result<String, String> {
    let race = Race {
        request: step(i.method, i.url, i.headers, i.body),
        copies: i.copies,
        http: i.http.name().into(),
        success: i.success,
        prepare: i
            .prepare
            .into_iter()
            .map(|p| step(p.method, p.url, p.headers, p.body))
            .collect(),
        take: i.take,
        values: i.values,
        readback: i.readback.map(|r| Readback {
            template: step("GET".into(), r.url, r.headers, None).template,
            field: r.field,
            text: r.text,
        }),
    };
    race.check()?;
    let (race, proof) = race.split()?;

    // The test is saved with its requests, and a session must not be.
    let secrets = run.identities.configured_secrets();
    let read = race.readback.iter().map(|r| &r.template);
    for t in race.steps().map(|s| &s.template).chain(read) {
        let (_, host) = run.net.check_url(&t.fill("1")?.0)?;
        if run.net.check_url(&t.fill("2")?.0)?.1 != host {
            return Err("{{value}} cannot be in the host name".into());
        }
        if replayable(&secrets, &t.headers, t.body.as_deref().map(str::as_bytes)).is_none()
            || crate::identities::scrub(&t.url, &secrets) != t.url
        {
            return Err("the request contains a test account's session; use as_identity".into());
        }
    }
    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    if race_changes_data(&race) {
        for host in written_hosts(&run.net, &race)? {
            crate::worker::acquire_mutation_lease(run, intent, &host).await?;
        }
        let what = format!(
            "worker n{intent}: race {} {}: {}",
            race.request.method,
            race.request.template.url,
            race.size(MAX_RACES)
        );
        // No `Write`: a list of permitted writes cannot vet requests this tool varies.
        run.approver.approve(what, None).await?;
    }

    let name = identity.as_ref().map(|id| id.name.as_str());
    let (rounds, stopped) =
        rounds_with_proof(&run.sender(intent), &race, &proof, MAX_RACES, name).await;
    {
        let mut g = run.graph.lock().expect("graph poisoned");
        for ex in rounds.iter().filter_map(|r| r.answers.first()) {
            g.touch_asset(&ex.host, Some(intent));
        }
    }

    let (outcome, why) = race.judge(&rounds, stopped);
    let lines: String = rounds
        .iter()
        .map(|r| format!("- {}\n", race.told(r)))
        .collect();
    // The reason can hold text of the target.
    let shown = run
        .boundary
        .wrap("confirm_race", &format!("{why}\n{lines}"));
    let cite = |together: bool| {
        rounds
            .iter()
            .filter(|r| r.together == together)
            .flat_map(|r| &r.answers)
            .find(|e| race.took_effect(e))
            .map_or("", |e| e.id.as_str())
    };
    Ok(match outcome {
        Outcome::Shown => format!(
            "SHOWN\n{shown}\n{}To record it, use vuln_type race, cite \
             request_ids [{:?}], leave quotes empty and give control_request_id {:?}; the test \
             is then run again.",
            match race.readback {
                Some(_) => "",
                None =>
                    "Only the answers were counted, and a server may answer copies alike and \
                     count them once. If anything shows what changed (a balance, a list), test \
                     again with readback before you record it. ",
            },
            cite(true),
            cite(false)
        ),
        _ => format!("CANNOT TELL\n{shown}\nThis is neither a finding nor a dead end yet."),
    })
}
