//! Retests the findings of a saved run: the same requests as the proof, judged
//! by the same code, with no model involved.
//!
//! The run's scope, internal-address setting and write policy still apply.
//! What a retest sends is kept apart from the run's own traffic log, in
//! `retest-<n>.json`, so an interrupted run can still be resumed.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use david_core::delay::AnyPlan;
use david_core::proof::Verdict;
use david_core::{Finding, NodeId, Receipt, Scope, TrafficLedger, Verification};
use david_judah::JudahClient;
use serde_json::json;

use crate::checkpoint::Held;
use crate::engine::receipt_line;
use crate::identities::Identities;
use crate::net::Net;
use crate::run::{Approver, approve_repeat, changes_data};

/// Receipts kept per finding.
const MAX_RETESTS: usize = 20;

pub struct Request {
    pub dir: PathBuf,
    /// Such as `n4`; empty means every finding.
    pub findings: Vec<String>,
    pub by: String,
    /// Unused values for a race whose own are spent.
    pub race_values: Vec<String>,
    pub identities: Identities,
    pub judah: JudahClient,
    /// To open pages in a browser again.
    pub sandbox: Option<crate::sandbox::SandboxClient>,
    /// For findings shown by a callback.
    pub callbacks: Option<Arc<crate::callbacks::CallbackServer>>,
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

pub async fn retest(req: Request) -> Result<Vec<(Finding, Receipt)>> {
    let by = req.by.trim().to_string();
    if by.is_empty() {
        bail!("a retest must record who asked for it");
    }
    if !req.race_values.is_empty() && req.findings.len() != 1 {
        bail!("values for a race are used up, so name the one finding they are for");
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
    req.identities.restore(held.state.saved_identities.clone());
    req.identities.restore_sign_ins(held.state.sign_ins.clone());
    let callbacks =
        crate::callbacks::Callbacks::new(req.callbacks.as_ref(), &scope, &TrafficLedger::new());
    let net = Net::new(scope, p.allow_internal, p.noise.limits())?;
    let approver = p.approver()?;
    let number = (1..)
        .find(|n| !req.dir.join(format!("retest-{n}.json")).exists())
        .expect("some number is free");
    let recorded = TrafficLedger::from_exchanges(held.exchanges.clone());
    let sent = TrafficLedger::prefixed(&format!("t{number}"));

    crate::logins::at_start(&crate::prove::Sender {
        net: &net,
        identities: &req.identities,
        ledger: &sent,
        sandbox: req.sandbox.as_ref(),
        callbacks: None,
        intent: None,
    })
    .await;

    let mut done: Vec<(Finding, Receipt)> = Vec::new();
    for i in 0..held.state.findings.len() {
        let f = &held.state.findings[i];
        if !wanted.is_empty() && !wanted.contains(&f.node) {
            continue;
        }
        let mut receipt = {
            let sender = crate::prove::Sender {
                net: &net,
                identities: &req.identities,
                ledger: &sent,
                sandbox: req.sandbox.as_ref(),
                callbacks: callbacks.as_ref(),
                intent: f.intent,
            };
            check(f, &recorded, &sender, &approver, &req.race_values).await
        };
        receipt.by = Some(by.clone());
        tracing::info!(finding = f.node, "retest: {}", receipt_line(&receipt));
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
    sender: &crate::prove::Sender<'_>,
    approver: &Approver,
    race_values: &[String],
) -> Receipt {
    let mut plan = match AnyPlan::new(
        recorded,
        &f.request_ids,
        &f.quotes,
        f.control_id.as_deref(),
        &f.vuln_type,
    ) {
        Ok(p) => p,
        Err(why) => return Receipt::inconclusive(why),
    };
    let mut size = String::new();
    if let AnyPlan::Race(p) = &mut plan {
        let confirmed = f.verification == Verification::Verified;
        if let Err(why) = p.for_retest(race_values, confirmed) {
            return Receipt::inconclusive(why);
        }
        size = format!(", {}", p.race.size(p.most));
    } else if !race_values.is_empty() {
        return Receipt::inconclusive(
            "this is no race that confirm_race showed, so it takes no values",
        );
    }
    // Without every account the answer is known to be unclear, so nothing is sent.
    for ex in plan.requests() {
        if let Err(e) = sender.identities.resolve_name(ex.identity.as_deref()) {
            return Receipt::inconclusive(format!("request {} needs its test account: {e}", ex.id));
        }
    }
    for ex in plan.requests().into_iter().filter(|e| changes_data(e)) {
        let what = format!(
            "retest of n{}: {} {}{size}",
            f.node,
            ex.sent_method(),
            ex.url
        );
        if let Err(e) = approve_repeat(approver, ex, what).await {
            return Receipt::inconclusive(format!("request {} was not sent: {e}", ex.id));
        }
    }
    crate::prove::check(sender, &plan).await
}
