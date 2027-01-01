//! `sweep_endpoints`: one GET to every known read endpoint nobody has tried.
//! It costs one model turn for the whole site, so the planner can choose what
//! to test by what answers rather than by name.

use std::sync::Arc;
use std::time::Duration;

use david_core::NodeId;
use url::Url;

use crate::endpoints::{Endpoint, HOLE, Swept};
use crate::identities::ANONYMOUS;
use crate::net::HttpCall;
use crate::prove::{replayable, settle_identity};
use crate::run::Run;
use crate::tools::SweepEndpointsInput;

const REQUESTS_MAX: usize = 120;
const IDENTITIES_MAX: usize = 3;
const TIME_MAX: Duration = Duration::from_secs(90);
const PREVIEW: usize = 80;

/// Words in a path that suggest a GET which changes something. Such a request
/// is left to a worker that means it.
const ACTS: &[&str] = &[
    "activate",
    "approve",
    "cancel",
    "change",
    "clear",
    "confirm",
    "create",
    "deactivate",
    "delete",
    "destroy",
    "disable",
    "enable",
    "eras",
    "logoff",
    "logout",
    "purge",
    "reboot",
    "remove",
    "reset",
    "restart",
    "revoke",
    "run",
    "save",
    "send",
    "shutdown",
    "signoff",
    "signout",
    "start",
    "stop",
    "subscribe",
    "update",
    "upgrade",
];

pub fn may_sweep(path: &str) -> bool {
    !may_act(path)
}

fn may_act(path: &str) -> bool {
    let p: String = path
        .chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .collect::<String>()
        .to_ascii_lowercase();
    ACTS.iter().any(|w| p.contains(w))
}

pub async fn sweep(
    run: &Arc<Run>,
    intent: NodeId,
    i: SweepEndpointsInput,
) -> Result<String, String> {
    let mut names: Vec<String> = Vec::new();
    for n in &i.identities {
        let n = n.trim().to_ascii_lowercase();
        if !names.contains(&n) {
            names.push(n);
        }
    }
    if names.is_empty() {
        names.push(ANONYMOUS.into());
    }
    if names.len() > IDENTITIES_MAX {
        return Err(format!("at most {IDENTITIES_MAX} identities per sweep"));
    }
    // Checked before anything is sent.
    for n in &names {
        run.identities.resolve_name(Some(n))?;
    }

    let want = i.filter.unwrap_or_default().trim().to_ascii_lowercase();
    let sent = crate::mapper::requested(run);
    let (todo, left_out) = {
        let map = run.endpoints.lock().expect("endpoints poisoned");
        let mut todo: Vec<(Endpoint, Vec<String>)> = Vec::new();
        let mut left_out = Vec::new();
        for (e, used) in map.with_use(&sent) {
            let reads = e.method.as_deref().is_none_or(|m| m == "GET");
            if used || !reads || !e.path.to_ascii_lowercase().contains(&want) {
                continue;
            }
            if may_act(&e.path) {
                left_out.push(e.path.clone());
                continue;
            }
            let done = map.sweep_of(e);
            let open: Vec<String> = names
                .iter()
                .filter(|n| !done.is_some_and(|d| d.contains_key(*n)))
                .cloned()
                .collect();
            if !open.is_empty() {
                todo.push((e.clone(), open));
            }
        }
        (todo, left_out)
    };

    let started = tokio::time::Instant::now();
    let mut lines = Vec::new();
    let mut requests = 0;
    let mut swept = 0;
    for (e, who) in &todo {
        if requests + who.len() > REQUESTS_MAX
            || started.elapsed() > TIME_MAX
            || run.control.stopping()
        {
            break;
        }
        let mut cells = Vec::new();
        for name in who {
            requests += 1;
            cells.push(match get(run, intent, e, name).await {
                Ok(cell) => cell,
                Err(why) => format!("{name}: {why}"),
            });
        }
        swept += 1;
        lines.push(format!("GET {} | {}", e.path, cells.join(" | ")));
    }

    let mut s = format!("swept {swept} endpoint(s) with {requests} request(s)");
    let rest = todo.len() - swept;
    if rest > 0 {
        s.push_str(&format!("; {rest} are left, call again to go on"));
    }
    if !lines.is_empty() {
        s.push_str(
            ". An answer that does not depend on the path, such as the start page, means the \
             endpoint does not exist. A sweep shows where to look; it tests nothing.\n",
        );
        s.push_str(&run.boundary.wrap("sweep", &lines.join("\n")));
    }
    if !left_out.is_empty() {
        s.push_str(&format!(
            "\nNot requested, as a GET may change something there:\n{}",
            run.boundary.wrap("sweep", &left_out.join("\n"))
        ));
    }
    Ok(s)
}

/// Requests one endpoint as one identity and describes the answer in a line.
async fn get(run: &Run, intent: NodeId, e: &Endpoint, name: &str) -> Result<String, String> {
    let url = format!("{}{}", e.origin, e.path.replace(HOLE, "1"));
    Url::parse(&url).map_err(|_| "not a URL".to_string())?;
    let identity = run.identities.resolve_name(Some(name))?;
    let mut headers = Vec::new();
    let replay = replayable(&run.identities, &headers, None);
    if let Some(id) = &identity {
        id.apply(&mut headers);
    }
    let call = HttpCall {
        method: "GET".into(),
        url,
        headers,
        body: None,
        redact: run.identities.secrets(),
    };
    let mut ex = run.net.send(&call, Some(intent)).await?;
    ex.replay = replay;
    if let Some(id) = &identity {
        settle_identity(&run.identities, id, &mut ex);
    }
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    let content_type = ex
        .response_head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.split(';').next().unwrap_or_default().trim().to_string())
        .unwrap_or_default();
    let start: String = ex
        .response_body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(PREVIEW)
        .collect();
    let (status, size, error) = (ex.status, ex.response_body.len(), ex.error.clone());
    let id = run.ledger.record(ex);
    let Some(status) = status else {
        return Err(format!("{id} failed: {}", error.unwrap_or_default()));
    };
    run.endpoints
        .lock()
        .expect("endpoints poisoned")
        .note_sweep(
            e,
            name,
            Swept {
                request: id.clone(),
                status,
            },
        );
    Ok(format!(
        "{name}: {status} {content_type} {size} bytes ({id}) {start}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_that_may_change_something() {
        for p in [
            "/logout",
            "/rest/user/change-password",
            "/rest/saveLoginIp",
            "/api/orders/{id}/cancel",
            "/sign-out",
            "/erasure",
        ] {
            assert!(may_act(p), "{p}");
        }
        for p in ["/api/orders/{id}", "/rest/user/whoami", "/api/Cards"] {
            assert!(!may_act(p), "{p}");
        }
    }
}
