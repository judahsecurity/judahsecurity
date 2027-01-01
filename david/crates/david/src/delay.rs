//! Worker tool for blind injection that shows only in the time to answer.

use std::sync::Arc;

use david_core::NodeId;
use david_core::delay::{SCHEDULE, SECONDS, Timed, judge_delay};
use david_core::proof::Outcome;

use crate::prove::replayable;
use crate::run::{Run, is_safe_method};
use crate::tools::TestDelayInput;

pub async fn test_delay(
    run: &Arc<Run>,
    intent: NodeId,
    i: TestDelayInput,
) -> Result<String, String> {
    let headers: Vec<(String, String)> = i.headers.into_iter().map(|h| (h.name, h.value)).collect();
    let timed = Timed {
        url: i.url,
        headers,
        body: i.body,
        seconds: 0,
    };
    if !timed.marked() {
        return Err(format!(
            "put {SECONDS} where the payload has its number of seconds, such as SLEEP({SECONDS})"
        ));
    }
    if timed.is_a_plain_value() {
        return Err(format!(
            "{SECONDS} is the whole value of a parameter here. A target that then waits does what \
             it was asked; put it inside an injected payload"
        ));
    }
    let texts = [&timed.url].into_iter().chain(&timed.body);
    let headers = timed.headers.iter().map(|(_, v)| v);
    if texts
        .chain(headers)
        .any(|t| david_core::callback::wanted(t))
    {
        return Err("a callback address cannot be tested here; use http_request for it".into());
    }
    let (url, sent_headers, body) = timed.filled();
    let (_, host) = run.net.check_url(&url)?;
    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    let secrets = run.identities.configured_secrets();
    if replayable(&secrets, &sent_headers, body.as_deref().map(str::as_bytes)).is_none()
        || crate::identities::scrub(&url, &secrets) != url
    {
        return Err("the request contains a test account's session; use as_identity".into());
    }
    if !is_safe_method(&i.method) {
        crate::worker::acquire_mutation_lease(run, intent, &host).await?;
        // No `Write`: a list of permitted writes cannot vet requests this tool varies.
        run.approver
            .approve(
                format!(
                    "worker n{intent}: up to {} x {} {url} with a delay",
                    SCHEDULE.len(),
                    i.method.to_ascii_uppercase(),
                ),
                None,
            )
            .await?;
    }
    let name = identity.as_ref().map(|id| id.name.as_str());
    let samples = crate::prove::time(&run.sender(intent), &i.method, name, &timed).await;
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&host, Some(intent));

    let (outcome, why) = judge_delay(&samples, None);
    let ids = |zero: bool| -> Vec<&str> {
        samples
            .iter()
            .filter(|s| (s.seconds == 0) == zero)
            .filter_map(|s| Some(s.repeat.as_ref().ok()?.id.as_str()))
            .collect()
    };
    let mut out = String::new();
    for s in &samples {
        out.push_str(&match &s.repeat {
            Ok(r) => format!(
                "{}: {} s asked, {} after {:.2} s\n",
                r.id,
                s.seconds,
                r.status.map_or("no response".into(), |c| c.to_string()),
                r.elapsed_ms as f64 / 1000.0
            ),
            Err(e) => format!("{} s asked: not sent: {e}\n", s.seconds),
        });
    }
    out.push_str(&match outcome {
        Outcome::Shown => format!(
            "FOLLOWS: {why}.\nTo record it, cite request_ids [{:?}], leave quotes empty and give \
             control_request_id {:?}; the test is then run again.",
            ids(false).last().copied().unwrap_or_default(),
            ids(true)[0],
        ),
        Outcome::Absent => format!("NO DELAY: {why}. This payload did not run."),
        Outcome::Unclear => format!("UNCLEAR: {why}."),
    });
    Ok(out)
}
