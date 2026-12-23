//! Retests the findings of a saved run: the same requests as the proof, judged
//! by the same code, with no model involved.
//!
//! The run's scope, internal-address setting and write policy still apply.
//! What a retest sends is kept apart from the run's own traffic log, in
//! `retest-<n>.json`, so an interrupted run can still be resumed.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use david_core::proof::Verdict;
use david_core::{Finding, NodeId, Receipt, Scope, TrafficLedger, Verification};
use david_judah::JudahClient;
use serde_json::json;

use crate::approval::Approver;
use crate::checkpoint::Held;
use crate::engine::receipt_line;
use crate::events::Events;
use crate::identities::Identities;
use crate::net::Net;
use crate::reach::Reach;
use crate::sandbox::SandboxClient;

/// Receipts kept per finding.
const MAX_RETESTS: usize = 20;

pub struct Request {
    pub dir: PathBuf,
    /// Such as `n4`; empty means every finding.
    pub findings: Vec<String>,
    pub by: String,
    pub identities: Identities,
    /// For findings proved in a browser, and accounts that log in with one.
    pub sandbox: Option<SandboxClient>,
    pub proxy: Option<crate::net::TrafficProxy>,
    pub judah: JudahClient,
    /// Shared with the service, so that the page can answer.
    pub approver: Option<Arc<Approver>>,
    pub events: Events,
}

fn node_id(text: &str) -> Result<NodeId> {
    let t = text.trim();
    t.strip_prefix('n')
        .unwrap_or(t)
        .parse()
        .with_context(|| format!("{text:?} is not a finding id such as n4"))
}

/// Applies a retest to a finding. A finding that was never confirmed becomes
/// confirmed when a retest reproduces it; no result takes a confirmation away.
fn apply(f: &mut Finding, r: &Receipt) {
    if r.verdict == Verdict::Reproduced && f.verification != Verification::Verified {
        f.verification = Verification::Verified;
        f.proof = Some(r.clone());
    }
    f.retests.push(r.clone());
    let extra = f.retests.len().saturating_sub(MAX_RETESTS);
    f.retests.drain(..extra);
}

/// The results as text for the page.
pub fn answer(done: &[(Finding, Receipt)]) -> String {
    let mut s = format!("**Retest of {} finding(s)**\n", done.len());
    for (f, r) in done {
        s.push_str(&format!("\n- {}: {}", f.title, receipt_line(r)));
    }
    s
}

pub async fn retest(req: Request) -> Result<Vec<(Finding, Receipt)>> {
    let by = req.by.trim().to_string();
    if by.is_empty() {
        bail!("a retest must record who asked for it");
    }
    let mut held = Held::open(&req.dir)?;
    let wanted = req
        .findings
        .iter()
        .map(|f| node_id(f))
        .collect::<Result<Vec<_>>>()?;
    for n in &wanted {
        if !held.state.findings.iter().any(|f| f.node == *n) {
            bail!("the run has no finding n{n}");
        }
    }
    let p = held.state.params.clone();
    let scope = Arc::new(Scope::new(&p.scope, &p.exclude)?);
    let net = Net::new(
        scope.clone(),
        p.allow_internal,
        p.noise.limits(),
        req.proxy.as_ref(),
    )?;
    let approver = req
        .approver
        .unwrap_or_else(|| Arc::new(Approver::new(p.writes, Events::none(), Vec::new())));
    let number = (1..)
        .find(|n| !req.dir.join(format!("retest-{n}.json")).exists())
        .expect("some number is free");
    let recorded = TrafficLedger::from_exchanges(held.exchanges.clone());
    let sent = TrafficLedger::prefixed(&format!("t{number}"));

    let nonce = format!("{:016x}", rand::random::<u64>());
    let cx = Reach {
        net: &net,
        scope: &scope,
        sandbox: req.sandbox.as_ref(),
        identities: &req.identities,
        writes: p.writes,
        nonce: &nonce,
    };
    crate::login::start(&cx).await;

    let mut done: Vec<(Finding, Receipt)> = Vec::new();
    for i in 0..held.state.findings.len() {
        let f = &held.state.findings[i];
        if !wanted.is_empty() && !wanted.contains(&f.node) {
            continue;
        }
        let mut receipt = check(f, &recorded, &sent, &cx, &approver).await;
        receipt.by = Some(by.clone());
        tracing::info!(finding = f.node, "retest: {}", receipt_line(&receipt));
        let line = format!("Retest of \"{}\": {}", f.title, receipt_line(&receipt));
        req.events.thinking("testing", &line);
        apply(&mut held.state.findings[i], &receipt);
        done.push((held.state.findings[i].clone(), receipt));
    }

    let results: Vec<_> = done
        .iter()
        .map(|(f, r)| json!({ "finding": f.node, "title": f.title, "receipt": r }))
        .collect();
    let record = json!({ "by": by, "results": results, "exchanges": sent.all() });
    held.write(
        &format!("retest-{number}.json"),
        &serde_json::to_vec_pretty(&record)?,
    )?;
    held.save()?;
    let mut findings = held.state.findings.clone();
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    held.write("findings.json", &serde_json::to_vec_pretty(&findings)?)?;

    let report = req.dir.join("report.md");
    if report.exists() {
        let mut md = std::fs::read_to_string(&report)?;
        md.push_str(&format!(
            "\n## Retest {number}\n\n{}, by {by}\n\n",
            chrono::Utc::now().to_rfc3339()
        ));
        for (f, r) in &done {
            md.push_str(&format!("- n{} {}: {}\n", f.node, f.title, receipt_line(r)));
        }
        held.write("report.md", md.as_bytes())?;
    }

    let reported: Vec<Finding> = done.iter().map(|(f, _)| f.clone()).collect();
    let traffic = |id: &str| recorded.get(id);
    if req.events.is_live() {
        let nodes = reported.iter().map(|f| f.node).collect();
        let unified = reported
            .iter()
            .map(|f| david_judah::to_unified(f, &p.target, &traffic, &p.id));
        req.events.findings(nodes, unified.collect());
    }
    req.judah
        .submit(&reported, &p.target, traffic, &p.id)
        .await
        .with_context(|| {
            format!("the results are saved in retest-{number}.json, but Judah did not get them")
        })?;
    Ok(done)
}

async fn check(
    f: &Finding,
    recorded: &TrafficLedger,
    sent: &TrafficLedger,
    cx: &Reach<'_>,
    approver: &Approver,
) -> Receipt {
    let plan = match crate::prove::plan(
        recorded,
        &f.request_ids,
        &f.quotes,
        f.control_id.as_deref(),
        &f.vuln_type,
    ) {
        Ok(p) => p,
        Err(why) => return Receipt::inconclusive(why),
    };
    // Without every account the answer is known to be unclear, so nothing is sent.
    for ex in plan.requests() {
        if let Err(e) = cx.identities.resolve_name(ex.identity.as_deref()) {
            return Receipt::inconclusive(format!("request {} needs its test account: {e}", ex.id));
        }
    }
    for ex in plan.requests().filter(|e| crate::browser::changes_state(e)) {
        let what = format!("retest of n{}: {} {}", f.node, ex.method, ex.url);
        if let Err(e) = approver.approve(what).await {
            return Receipt::inconclusive(format!("request {} was not sent: {e}", ex.id));
        }
    }
    crate::prove::check(cx, sent, f.intent, &plan).await
}
