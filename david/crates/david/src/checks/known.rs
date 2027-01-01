//! Known-issue scans: nuclei over the sandbox image's own templates. A match is
//! where to look, never a finding.

use std::sync::Arc;

use david_core::NodeId;
use serde_json::Value;

use crate::run::Run;
use crate::tools::ScanKnownIssuesInput;
use crate::worker::slice_bytes;

/// nuclei tags: lowercase letters, digits, hyphen and underscore, joined by
/// commas. Anything else is refused so the tag list cannot carry shell syntax.
///
/// The default is the small set for exposed settings files, which finishes at
/// any pace. `exposure` and `misconfig` hold hundreds of templates each.
fn clean_tags(tags: &[String]) -> Result<String, String> {
    if tags.is_empty() {
        return Ok("config".into());
    }
    let mut out = Vec::new();
    for t in tags {
        let t = t.trim().to_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        if !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("tag {t:?} has characters that are not allowed"));
        }
        // The word people write, and the tag the templates carry.
        if t == "misconfiguration" {
            out.push("misconfig".into());
        }
        out.push(t);
    }
    if out.is_empty() {
        return Err("no usable tags".into());
    }
    Ok(out.join(","))
}

pub async fn scan(
    run: &Arc<Run>,
    intent: NodeId,
    i: ScanKnownIssuesInput,
) -> Result<String, String> {
    let sandbox = run
        .sandbox
        .as_ref()
        .ok_or("the sandbox is not configured for this run")?;
    let (url, host) = run.net.check_url(&i.url)?;
    if url.as_str().contains('\'') {
        return Err("the URL may not contain a single quote".into());
    }
    let tags = clean_tags(&i.tags)?;
    let timeout = i.timeout_sec.unwrap_or(300.0).clamp(30.0, 300.0);
    // Offline templates only, and the dangerous template groups excluded. The
    // relay holds the scan to scope, read-only requests and the run's pace;
    // nuclei keeps to the same pace, or its requests would time out in the
    // relay's queue. `-nmhe`: otherwise nuclei drops a slow host silently.
    let limits = *run.net.governor().limits();
    let (rate, parallel) = ((limits.rate as u32).max(1), limits.max_in_flight.max(1));
    let command = format!(
        "nuclei -duc -ud /opt/nuclei-templates -t http/ -ni -u '{}' -tags {tags} \
         -severity low,medium,high,critical -etags {excluded} \
         -pt http -jsonl -or -ot -nc -nh -nmhe -retries 0 -timeout 15 -c {parallel} -bs 1 \
         -rl {rate} \
         -proxy \"$HTTPS_PROXY\"",
        url.as_str(),
        excluded = crate::sandbox::NUCLEI_EXCLUDED_TAGS.join(","),
    );
    run.net.governor().wait_until_clear(&host).await?;
    let workspace = format!("dv-{}-{intent}", run.sandbox_nonce);
    let pacing = limits.for_relay();
    let rules = run.scope.sandbox_rules();
    let job = crate::sandbox::Job {
        work: crate::sandbox::Work::Scanner {
            command: &command,
            pacing: &pacing,
        },
        rules: &rules,
        allow_writes: false,
        timeout_secs: timeout,
        workspace: &workspace,
    };
    let res = sandbox.run(&job).await?;

    let recorded = crate::worker::record_sandbox(run, intent, &res);

    // Each JSONL line nuclei printed is one template match.
    let mut matches = Vec::new();
    for line in res
        .stdout
        .lines()
        .filter(|l| l.trim_start().starts_with('{'))
    {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let id = v["template-id"].as_str().unwrap_or("?");
        let name = v["info"]["name"].as_str().unwrap_or(id);
        let sev = v["info"]["severity"].as_str().unwrap_or("unknown");
        let at = v["matched-at"]
            .as_str()
            .or(v["host"].as_str())
            .unwrap_or("");
        matches.push(format!("- [{sev}] {name} ({id}) at {at}"));
    }

    let cut = cut_short(&res);
    let mut out = format!(
        "nuclei with tags {tags}: {}. {} template match(es); {} request(s) recorded.\n",
        match &cut {
            Some(why) => format!("NOT COMPLETE, {why}"),
            None => "ran to the end".into(),
        },
        matches.len(),
        recorded.len(),
    );
    if cut.is_some() {
        out.push_str(
            "Part of the templates never ran, so what was not reported is not ruled out. Scan \
             again with fewer or narrower tags, and do not record a dead end from this.\n",
        );
    } else if matches.is_empty() {
        out.push_str(
            "No template matched. That is not proof of safety; it only means these known-issue \
             templates found nothing.\n",
        );
    }
    if !matches.is_empty() {
        out.push_str(
            "Each match is a lead, not a finding. Reproduce it with http_request, read the \
             response, judge the real impact on this target, then record_finding citing your own \
             reproduction and a control:\n",
        );
        out.push_str(&run.boundary.wrap("nuclei matches", &matches.join("\n")));
        out.push('\n');
    }
    if let Some(e) = res.error.as_deref().filter(|e| !e.is_empty()) {
        out.push_str(&format!("sandbox error: {e}\n"));
    }
    let said: Vec<&str> = res
        .stderr
        .lines()
        .filter(|l| (l.contains("[ERR]") || l.contains("[FTL]")) && !l.contains("nuclei-ignore"))
        .collect();
    if !said.is_empty() {
        let said = said.join("\n");
        out.push_str(
            &run.boundary
                .wrap("nuclei errors", slice_bytes(&said, 0, 600)),
        );
        out.push('\n');
    }
    Ok(out)
}

/// Why a scan ended before all its templates ran, if it did.
fn cut_short(res: &crate::sandbox::RelayResult) -> Option<String> {
    // Requests the relay held back: each one is a template that saw nothing.
    let held = |what: &str| {
        res.egress
            .iter()
            .any(|e| e["reason"].as_str().is_some_and(|r| r.contains(what)))
    };
    let cap = crate::sandbox::MAX_SCANNER_REQUESTS;
    if res.requests_sent.is_some_and(|n| n >= u64::from(cap))
        || held("budget exhausted")
        || held("ceiling reached")
    {
        return Some(format!("it reached the limit of {cap} requests"));
    }
    if held("pacing wait exceeded") {
        return Some("the host is slow or told us to back off, so requests were dropped".into());
    }
    if res.timed_out {
        return Some("the time ran out".into());
    }
    match res.exit_code {
        Some(0) => None,
        Some(c) => Some(format!("nuclei failed with exit code {c}")),
        None => Some("nuclei did not finish".into()),
    }
}
