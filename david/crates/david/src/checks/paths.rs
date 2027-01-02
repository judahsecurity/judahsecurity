//! Paths that nothing on the site names, from a built-in list. Read-only.

use std::sync::Arc;

use david_core::{NodeId, Replayable};

use super::deliver;
use crate::run::Run;
use crate::tools::DiscoverPathsInput;

/// The built-in content-discovery list.
const COMMON_PATHS: &str = include_str!("../../wordlists/common-paths.txt");
/// Where the endpoint map says these came from.
const SOURCE: &str = "a list of common paths";
/// Paths requested in all, including the worker's extras.
const DISCOVER_MAX: usize = 200;

pub async fn discover(
    run: &Arc<Run>,
    intent: NodeId,
    i: DiscoverPathsInput,
) -> Result<String, String> {
    let (mut base, host) = run.net.check_url(&i.base_url)?;
    base.set_query(None);
    base.set_fragment(None);
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    let name = i.as_identity.as_deref();

    // Calibrate: a path that should not exist shows how the site answers a
    // miss, so a catch-all that returns 200 to everything is not read as hits.
    let probe_miss = format!("david-{:x}-notreal", rand::random::<u64>());
    let plain = Replayable::new(Vec::new(), None);
    let miss_url = base.join(&probe_miss).map_err(|e| e.to_string())?;
    let miss = deliver(run, intent, "GET", miss_url.as_str(), &plain, name).await?;
    let baseline_status = miss.status;

    let mut candidates: Vec<String> = COMMON_PATHS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect();
    for extra in &i.extra {
        let e = extra.trim().trim_start_matches('/');
        if !e.is_empty() && e.len() < 128 {
            candidates.push(e.to_string());
        }
    }
    // Such as /logout, which would end the account's session.
    candidates.retain(|c| !crate::sweep::may_act(c));
    candidates.truncate(DISCOVER_MAX);

    // Statuses that mean the path is there, even if guarded.
    let found_status = |s: u16| {
        matches!(
            s,
            200 | 201 | 202 | 204 | 206 | 301 | 302 | 307 | 308 | 401 | 403 | 405 | 500
        )
    };
    let mut hits: Vec<crate::endpoints::Found> = Vec::new();
    let mut lines = Vec::new();
    let mut requested = 1usize;
    let mut stopped = None;
    for path in &candidates {
        let Ok(url) = base.join(path) else {
            continue;
        };
        if url.host_str().map(|h| h.to_ascii_lowercase()).as_deref() != Some(host.as_str()) {
            continue;
        }
        let p = match deliver(run, intent, "GET", url.as_str(), &plain, name).await {
            Ok(p) => p,
            Err(e) => {
                stopped = Some(e);
                break;
            }
        };
        requested += 1;
        let Some(status) = p.status else { continue };
        // A hit differs from the calibration miss: a different status, or the
        // same 200 with clearly different content (not the same catch-all page).
        let differs = Some(status) != baseline_status
            || (status == 200
                && baseline_status == Some(200)
                && crate::identities::similarity(&p.response_body, &miss.response_body) < 0.9);
        if found_status(status) && differs {
            let shown: String = p
                .response_body
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let found = url.path();
            lines.push(format!(
                "{found}: {status} ({}) {}",
                p.id,
                shown.chars().take(80).collect::<String>()
            ));
            hits.push(crate::endpoints::Found {
                method: Some("GET".into()),
                url: found.to_string(),
                params: Default::default(),
            });
        }
    }

    let added = !hits.is_empty();
    if added {
        run.endpoints.lock().expect("endpoints poisoned").add_from(
            &base,
            hits,
            |h| run.scope.allows(h),
            SOURCE,
        );
    }
    let mut out = format!(
        "Tried {requested} path(s) under {base} (the miss calibration answered {}). {} look real:\n",
        baseline_status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "no response".into()),
        lines.len()
    );
    if let Some(why) = stopped {
        out.push_str(&format!(
            "NOT COMPLETE, {} path(s) were not tried: {why}\n",
            candidates.len() + 1 - requested
        ));
    }
    if lines.is_empty() {
        out.push_str("none beyond what the calibration already returns.\n");
    } else {
        out.push_str(&run.boundary.wrap("discovered paths", &lines.join("\n")));
        out.push_str(
            "\nThese are now in the endpoint map. Test each as its nature suggests; an exposed \
             source file, backup or secret is itself a finding once reproduced with a control.\n",
        );
    }
    Ok(out)
}
