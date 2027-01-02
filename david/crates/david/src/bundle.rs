//! A finding as files somebody else can check: what it is, the requests that
//! show it, and a script that sends them again and decides by the same rule as
//! David. Sessions and passwords are left out; whoever runs it supplies them.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use david_core::{Exchange, Finding, Plan, TrafficLedger, Verification};
use serde_json::{Value, json};

use crate::har::{Cleaned, REMOVED};

const SCRIPT: &str = include_str!("repro.py");

#[derive(clap::Args)]
pub struct BundleArgs {
    /// Directory of the run.
    dir: PathBuf,
    /// Finding to write, such as n4. Repeat it for several; without it, every
    /// confirmed one.
    #[arg(long = "finding")]
    findings: Vec<String>,
    /// Directory to write to; each finding gets one of its own in it.
    #[arg(long, short)]
    out: PathBuf,
}

/// A name for an environment variable.
fn variable(parts: &[&str]) -> String {
    let name: String = parts
        .join("_")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("DAVID_{name}")
}

struct Step<'a> {
    ex: &'a Exchange,
    role: &'static str,
    quotes: &'a [String],
}

/// Why a request cannot be sent by a script of its own.
fn beyond(ex: &Exchange) -> Option<&'static str> {
    if ex.test.is_some() {
        return Some("it was shown by a test of several requests, which only David repeats");
    }
    if ex.visit.is_some() {
        return Some("it was shown in a browser");
    }
    if ex.received.is_some() {
        return Some("it was shown by a callback, which needs David's callback server");
    }
    if ex.replay.is_none() {
        return Some("a request was not recorded in a form that can be sent again");
    }
    None
}

fn step(s: &Step<'_>, clean: &Cleaned, needs: &mut Vec<Value>) -> Result<Value, String> {
    if let Some(why) = beyond(s.ex) {
        return Err(why.into());
    }
    let r = clean
        .request(&s.ex.id)
        .ok_or("a request has no recorded answer")?;
    let who = s.ex.identity.as_deref().unwrap_or("request");
    let mut need = |name: String, what: String| {
        if !needs.iter().any(|n| n["name"] == name.as_str()) {
            needs.push(json!({"name": name, "what": what}));
        }
        name
    };
    let mut headers = Vec::new();
    for (k, v) in &r.headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "accept-encoding"
                | "te"
        ) {
            continue;
        }
        if v.contains(REMOVED) {
            // One account's session is one variable, wherever it is sent.
            let owner = match &s.ex.identity {
                Some(w) => w.clone(),
                None => s.ex.id.clone(),
            };
            let var = need(
                variable(&[&owner, k]),
                format!("the whole value of the {k} header, recorded as {v:?}, of {who}"),
            );
            headers.push(json!([k, {"env": var}]));
        } else {
            headers.push(json!([k, v]));
        }
    }
    let quotes: Vec<String> = s.quotes.iter().map(|q| clean.text(q)).collect();
    if quotes.iter().any(|q| q.contains(REMOVED)) {
        return Err("what shows it is itself a session or token, which is left out here".into());
    }
    // In a URL the brackets are encoded.
    let encoded = "%5Bremoved%5D";
    let mut hidden = |place: &str| {
        need(
            variable(&[&s.ex.id, place, "secret"]),
            format!(
                "what stood in the {place} of request {} where it says {REMOVED}",
                s.ex.id
            ),
        )
    };
    let url_secret = (r.url.contains(encoded) || r.url.contains(REMOVED)).then(|| hidden("url"));
    let in_body = r
        .body
        .as_ref()
        .is_some_and(|b| b.windows(REMOVED.len()).any(|w| w == REMOVED.as_bytes()));
    let body_secret = in_body.then(|| hidden("body"));
    Ok(json!({
        "id": s.ex.id, "role": s.role, "method": s.ex.sent_method(), "url": r.url,
        "headers": headers, "body_base64": r.body.as_ref().map(|b| STANDARD.encode(b)),
        "url_secret": url_secret, "body_secret": body_secret,
        "account": s.ex.identity, "status": s.ex.status, "quotes": quotes,
        "changes_data": !crate::run::is_safe_method(s.ex.sent_method()),
    }))
}

fn document(f: &Finding, ledger: &TrafficLedger, clean: &Cleaned) -> Value {
    let mut needs = Vec::new();
    let plan = Plan::for_class(
        ledger,
        &f.request_ids,
        &f.quotes,
        f.control_id.as_deref(),
        &f.vuln_type,
    );
    let (steps, two, why) = match plan {
        Err(e) => (Vec::new(), false, Some(e)),
        Ok(p) => {
            let all = std::iter::once(Step {
                ex: &p.control,
                role: "control",
                quotes: &[],
            })
            .chain(p.proofs.iter().map(|x| Step {
                ex: &x.original,
                role: "proof",
                quotes: &x.quotes,
            }));
            match all
                .map(|s| step(&s, clean, &mut needs))
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(v) => (v, p.two_identities, None),
                Err(e) => (Vec::new(), p.two_identities, Some(e)),
            }
        }
    };
    if why.is_some() {
        needs.clear();
    }
    json!({
        "format": "david-proof/1", "finding": format!("n{}", f.node),
        "title": clean.text(&f.title), "severity": f.severity, "class": f.vuln_type,
        "host": f.host, "confirmed": f.verification == Verification::Verified,
        "receipt": f.proof.as_ref().map(|r| clean.text(&crate::engine::receipt_line(r))),
        "executable": why.is_none(), "why_not": why,
        "two_accounts": two, "needs": needs, "steps": steps,
    })
}

fn page(f: &Finding, doc: &Value, clean: &Cleaned) -> String {
    let mut s = format!(
        "# {}\n\n- Severity: {}\n- Type: {}{}\n- Host: {}\n",
        clean.text(&f.title),
        f.severity.as_str(),
        f.vuln_type,
        f.cwe_id
            .as_deref()
            .map(|c| format!(" ({c})"))
            .unwrap_or_default(),
        f.host
    );
    s.push_str(&match &f.verification {
        Verification::Verified => "- Confirmed: David sent the proof and a control again\n".into(),
        Verification::Unverified(why) => format!("- NOT confirmed: {}\n", clean.text(why)),
    });
    if let Some(r) = doc["receipt"].as_str() {
        s.push_str(&format!("- Last check: {r}\n"));
    }
    s.push_str(&format!(
        "\n{}\n\n## Reproduction\n\n{}\n",
        clean.text(&f.description),
        clean.text(&f.reproduction)
    ));
    if let Some(r) = &f.remediation {
        s.push_str(&format!("\n## Remediation\n\n{}\n", clean.text(r)));
    }
    s.push_str("\n## Checking it\n\n");
    if let Some(why) = doc["why_not"].as_str() {
        s.push_str(&format!(
            "No script can check this one: {why}. `david retest` can, in the run's directory.\n"
        ));
        return s;
    }
    s.push_str(
        "`python3 repro.py` sends the control and the proof (Python 3, nothing to install) and \
         ends with 0 if it still happens, 1 if it does not, and 2 if that cannot be told. \
         `--base-url` checks another copy of the application. Only run it where you may.\n",
    );
    let needs = doc["needs"].as_array().into_iter().flatten();
    for n in needs {
        s.push_str(&format!(
            "\n- Set `{}`: {}",
            n["name"].as_str().unwrap_or_default(),
            n["what"].as_str().unwrap_or_default()
        ));
    }
    s.push('\n');
    let writes = doc["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|x| x["changes_data"] == true);
    if writes {
        s.push_str("\nIt changes data, so the script wants `--allow-writes`.\n");
    }
    s
}

fn write(dir: &Path, name: &str, text: &str) -> Result<()> {
    crate::checkpoint::replace(&dir.join(name), text.as_bytes())
}

pub fn bundle(a: &BundleArgs) -> Result<()> {
    let state = crate::checkpoint::peek(&a.dir)?
        .with_context(|| format!("there is no saved run in {}", a.dir.display()))?;
    let wanted: Vec<usize> = a
        .findings
        .iter()
        .map(|f| crate::retest::node_id(f))
        .collect::<Result<_>>()?;
    for n in &wanted {
        if !state.findings.iter().any(|f| f.node == *n) {
            bail!("the run has no finding n{n}");
        }
    }
    let traffic = crate::checkpoint::traffic(&a.dir)?;
    let clean = Cleaned::new(&traffic);
    let ledger = TrafficLedger::from_exchanges(traffic);
    let mut written = 0;
    for f in &state.findings {
        let chosen = if wanted.is_empty() {
            f.verification == Verification::Verified
        } else {
            wanted.contains(&f.node)
        };
        if !chosen {
            continue;
        }
        let dir = a.out.join(format!("n{}", f.node));
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let doc = document(f, &ledger, &clean);
        write(&dir, "finding.md", &page(f, &doc, &clean))?;
        write(&dir, "proof.json", &serde_json::to_string_pretty(&doc)?)?;
        let script = dir.join("repro.py");
        if doc["executable"] == true {
            // Encoded, so nothing the target sent can be read as code.
            let data = STANDARD.encode(doc.to_string());
            write(&dir, "repro.py", &SCRIPT.replace("@DATA@", &data))?;
        } else if script.exists() {
            // Left by an earlier bundle, when it could be checked.
            std::fs::remove_file(&script)?;
        }
        println!(
            "n{} {}: {}",
            f.node,
            clean.text(&f.title),
            match doc["why_not"].as_str() {
                None => "with repro.py".to_string(),
                Some(why) => format!("without a script, {why}"),
            }
        );
        written += 1;
    }
    println!(
        "{written} finding(s) written to {}, without sessions and passwords David knows by name; \
         read them before you hand them on.",
        a.out.display()
    );
    Ok(())
}
