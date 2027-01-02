//! One record of the public CVE list. Nothing but the CVE id leaves David, and
//! a record says nothing about whether the target is affected.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::Value;

use crate::run::Run;

/// The CVE program's own repository.
pub const SOURCE: &str = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves";
const SIZE_MAX: usize = 2 * 1024 * 1024;
const KEEP: Duration = Duration::from_secs(15 * 60);

static ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^CVE-((?:19|20)\d{2})-(\d{4,7})$").expect("valid pattern"));
static SEEN: LazyLock<Mutex<HashMap<String, (Instant, String)>>> = LazyLock::new(Mutex::default);

async fn fetch(url: &str) -> Result<Option<Vec<u8>>, String> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("cve-lookup")
        .build()
        .map_err(|e| e.to_string())?;
    let mut resp = http.get(url).send().await.map_err(|e| {
        format!(
            "the CVE list cannot be reached from here ({}): go on without it",
            e.without_url()
        )
    })?;
    if resp.status() == 404 {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(format!("the CVE list answered {}", resp.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(c) = resp
        .chunk()
        .await
        .map_err(|e| e.without_url().to_string())?
    {
        if body.len() + c.len() > SIZE_MAX {
            return Err("the record is too large".into());
        }
        body.extend_from_slice(&c);
    }
    Ok(Some(body))
}

fn texts<'a>(v: &'a Value, key: &str) -> Vec<&'a str> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x[key].as_str())
        .collect()
}

fn short(s: &str, max: usize) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() <= max {
        return s;
    }
    format!("{}...", s.chars().take(max).collect::<String>())
}

fn summary(doc: &Value) -> String {
    let cna = &doc["containers"]["cna"];
    let mut all = vec![cna];
    all.extend(doc["containers"]["adp"].as_array().into_iter().flatten());
    let mut s = format!(
        "State: {}, published {}\n",
        doc["cveMetadata"]["state"].as_str().unwrap_or("unknown"),
        doc["cveMetadata"]["datePublished"].as_str().unwrap_or("?")
    );
    if let Some(t) = cna["title"].as_str() {
        s.push_str(&format!("Title: {}\n", short(t, 300)));
    }
    for d in texts(&cna["descriptions"], "value").iter().take(1) {
        s.push_str(&format!("Description: {}\n", short(d, 2_000)));
    }
    for a in cna["affected"].as_array().into_iter().flatten().take(12) {
        let versions: Vec<String> = a["versions"]
            .as_array()
            .into_iter()
            .flatten()
            .take(12)
            .map(|v| {
                let mut t = format!(
                    "{} {}",
                    v["status"].as_str().unwrap_or("?"),
                    v["version"].as_str().unwrap_or("?")
                );
                for (k, w) in [
                    ("lessThan", "up to, not including"),
                    ("lessThanOrEqual", "up to"),
                ] {
                    if let Some(x) = v[k].as_str() {
                        t.push_str(&format!(" {w} {x}"));
                    }
                }
                short(&t, 120)
            })
            .collect();
        s.push_str(&format!(
            "Affected: {} {}: {}\n",
            short(a["vendor"].as_str().unwrap_or("?"), 80),
            short(a["product"].as_str().unwrap_or("?"), 80),
            versions.join("; ")
        ));
    }
    for c in &all {
        for m in c["metrics"].as_array().into_iter().flatten() {
            for k in ["cvssV4_0", "cvssV3_1", "cvssV3_0"] {
                if let Some(v) = m[k]["vectorString"].as_str() {
                    s.push_str(&format!("CVSS: {} {}\n", m[k]["baseScore"], short(v, 200)));
                }
            }
            let other = &m["other"];
            if other["type"] == "kev" {
                s.push_str(&format!(
                    "Known to be exploited, listed by CISA on {}\n",
                    other["content"]["dateAdded"].as_str().unwrap_or("?")
                ));
            }
            for o in other["content"]["options"].as_array().into_iter().flatten() {
                if let Some(e) = o["Exploitation"].as_str() {
                    s.push_str(&format!(
                        "Exploitation, as CISA sees it: {}\n",
                        short(e, 40)
                    ));
                }
            }
        }
    }
    let list = |mut v: Vec<String>, max: usize| {
        let mut seen = std::collections::HashSet::new();
        v.retain(|x| seen.insert(x.clone()));
        v.truncate(max);
        v
    };
    let weak: Vec<String> = all
        .iter()
        .flat_map(|c| c["problemTypes"].as_array().into_iter().flatten())
        .flat_map(|p| texts(&p["descriptions"], "cweId"))
        .map(|x| short(x, 20))
        .collect();
    if !weak.is_empty() {
        s.push_str(&format!("Weakness: {}\n", list(weak, 6).join(", ")));
    }
    let refs: Vec<String> = all
        .iter()
        .flat_map(|c| texts(&c["references"], "url"))
        .map(|u| short(u, 200))
        .collect();
    if !refs.is_empty() {
        s.push_str(&format!("References:\n{}\n", list(refs, 10).join("\n")));
    }
    s
}

/// The `cve_lookup` tool.
pub async fn lookup(run: &Run, id: &str) -> Result<String, String> {
    let source = run
        .cfg
        .cve_source
        .as_deref()
        .ok_or("CVE lookups are turned off for this run")?;
    let id = id.trim().to_ascii_uppercase();
    let c = ID
        .captures(&id)
        .ok_or("give one CVE id, such as CVE-2021-41773")?;
    let number = &c[2];
    let url = format!(
        "{source}/{}/{}xxx/{id}.json",
        &c[1],
        &number[..number.len() - 3]
    );
    let kept = SEEN.lock().expect("records poisoned").get(&url).cloned();
    let text = match kept {
        Some((at, t)) if at.elapsed() < KEEP => t,
        _ => {
            let Some(body) = fetch(&url).await? else {
                return Ok(format!("{id} is not in the public CVE list"));
            };
            let doc: Value = serde_json::from_slice(&body)
                .map_err(|e| format!("the record cannot be read: {e}"))?;
            let t = summary(&doc);
            let mut seen = SEEN.lock().expect("records poisoned");
            seen.retain(|_, (at, _)| at.elapsed() < KEEP);
            if seen.len() < 500 {
                seen.insert(url, (Instant::now(), t.clone()));
            }
            t
        }
    };
    Ok(format!(
        "{}\nA version that matches is a lead: show on the target that it is affected.",
        run.boundary.wrap(&format!("CVE list, {id}"), &text)
    ))
}
