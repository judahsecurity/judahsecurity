//! Looks up one published vulnerability by its CVE number in the National
//! Vulnerability Database (NVD).
//!
//! The number is all that leaves David: no host, address, product or version
//! of the target. The record says which versions are affected, how bad it is,
//! and whether it is known to be exploited. It says nothing about the target,
//! so it is a reason to test and never evidence.
//!
//! "No such record" and "could not ask" are told apart, and entries left out
//! for length are counted, so that a gap here is not read as an answer.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use regex::Regex;
use serde_json::Value;
use tokio::sync::Mutex;
use tokio::time::Instant;

const NVD: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

/// NVD answers five requests in thirty seconds without a key.
const WINDOW: Duration = Duration::from_secs(31);
const PER_WINDOW: usize = 5;
const TIMEOUT: Duration = Duration::from_secs(30);
const BODY_MAX: usize = 8 * 1024 * 1024;
/// Records kept in memory.
const KEPT: usize = 500;

const DESCRIPTION_MAX: usize = 1500;
const AFFECTED_MAX: usize = 12;
const VERSIONS_MAX: usize = 20;
const NAMES_MAX: usize = 1500;
const REFERENCES_MAX: usize = 10;

static NUMBER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^CVE-\d{4}-\d{4,12}$").expect("valid"));

#[derive(Default)]
struct State {
    asked: VecDeque<Instant>,
    records: HashMap<String, Option<String>>,
}

/// The lookup, shared by every run of the process: the limit is per address.
pub struct Cves {
    /// Where to ask; `None` when the operator turned it off.
    at: Option<(String, reqwest::Client)>,
    state: Mutex<State>,
}

impl Cves {
    fn new(at: Option<&str>) -> Self {
        let client = || {
            reqwest::Client::builder()
                .timeout(TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .user_agent(concat!("david/", env!("CARGO_PKG_VERSION")))
                .build()
                .expect("http client")
        };
        Self {
            at: at.map(|u| (u.to_string(), client())),
            state: Mutex::default(),
        }
    }

    /// Set up by `DAVID_CVE_URL`: empty for NVD itself, the address of a
    /// mirror with the same API, or `off`.
    pub fn shared() -> Arc<Self> {
        static ONE: LazyLock<Arc<Cves>> = LazyLock::new(|| {
            let set = std::env::var("DAVID_CVE_URL").unwrap_or_default();
            Arc::new(match set.trim() {
                "" => Cves::new(Some(NVD)),
                s if s.eq_ignore_ascii_case("off") => Cves::new(None),
                s => Cves::new(Some(s)),
            })
        });
        ONE.clone()
    }

    #[cfg(test)]
    pub fn at(url: Option<&str>) -> Arc<Self> {
        Arc::new(Self::new(url))
    }

    /// The record as text for the model, which still has to be wrapped as
    /// untrusted: others wrote it.
    pub async fn look_up(&self, id: &str) -> Result<String, String> {
        let id = id.trim().to_ascii_uppercase();
        if !NUMBER.is_match(&id) {
            return Err(
                "give one CVE number, such as CVE-2021-41773, and nothing else: products, \
                 versions and hosts cannot be looked up"
                    .into(),
            );
        }
        let Some((url, http)) = &self.at else {
            return Err("CVE lookup is turned off for this installation".into());
        };
        // Held while asking, so that two workers do not ask for the same.
        let mut state = self.state.lock().await;
        let found = match state.records.get(&id) {
            Some(r) => r.clone(),
            None => {
                let now = Instant::now();
                state.asked.retain(|t| now - *t < WINDOW);
                if state.asked.len() >= PER_WINDOW {
                    tokio::time::sleep_until(state.asked[0] + WINDOW).await;
                    state.asked.pop_front();
                }
                state.asked.push_back(Instant::now());
                let found = ask(http, url, &id).await.map_err(|e| {
                    format!(
                        "{id} could not be looked up ({e}). This says nothing about whether it \
                         exists or applies"
                    )
                })?;
                if state.records.len() >= KEPT {
                    state.records.clear();
                }
                state.records.insert(id.clone(), found.clone());
                found
            }
        };
        found.ok_or(format!(
            "NVD has no record of {id}: check the number. It may also be reserved or too new"
        ))
    }
}

async fn ask(http: &reqwest::Client, url: &str, id: &str) -> Result<Option<String>, String> {
    let url = url::Url::parse_with_params(url, [("cveId", id)])
        .map_err(|_| "DAVID_CVE_URL is not a URL")?;
    let sent = http.get(url).send().await;
    let mut resp = sent.map_err(|e| e.without_url().to_string())?;
    match resp.status().as_u16() {
        200 => {}
        403 | 429 => return Err("NVD refuses more requests for now; try again later".into()),
        s => return Err(format!("NVD answered {s}")),
    }
    let mut body = Vec::new();
    while let Some(part) = resp
        .chunk()
        .await
        .map_err(|e| e.without_url().to_string())?
    {
        if body.len() + part.len() > BODY_MAX {
            return Err("the record is too large".into());
        }
        body.extend_from_slice(&part);
    }
    let all: Value = serde_json::from_slice(&body).map_err(|_| "the answer is not JSON")?;
    let list = all["vulnerabilities"]
        .as_array()
        .ok_or("the answer has an unknown form")?;
    if list.is_empty() {
        return Ok(None);
    }
    let same = |v: &&Value| v["cve"]["id"].as_str() == Some(id);
    let record = list
        .iter()
        .find(same)
        .ok_or("the answer is about another")?;
    Ok(Some(describe(&record["cve"])))
}

// ---------- the record as text ----------

fn items<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v[key].as_array().into_iter().flatten()
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default().trim()
}

/// Text on one line, cut at a character.
fn line(s: &str, max: usize) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    match s.char_indices().nth(max) {
        Some((at, _)) => format!("{}… (cut)", &s[..at]),
        None => s,
    }
}

fn describe(c: &Value) -> String {
    let mut out = vec![format!(
        "{}, published {}, NVD status: {}",
        text(c, "id"),
        text(c, "published").split('T').next().unwrap_or_default(),
        text(c, "vulnStatus"),
    )];
    if text(c, "vulnStatus").eq_ignore_ascii_case("rejected") {
        out.push("REJECTED: this is not a vulnerability. Do not test or report it.".into());
    }
    if items(c, "cveTags")
        .flat_map(|t| items(t, "tags"))
        .any(|t| t == "disputed")
    {
        out.push("DISPUTED: somebody involved says that this is no vulnerability.".into());
    }
    let description = items(c, "descriptions").find(|d| d["lang"] == "en");
    if let Some(d) = description {
        out.push(line(text(d, "value"), DESCRIPTION_MAX));
    }
    let mut kinds: Vec<&str> = items(c, "weaknesses")
        .flat_map(|w| items(w, "description"))
        .map(|d| text(d, "value"))
        .filter(|v| v.starts_with("CWE-"))
        .collect();
    kinds.sort_unstable();
    kinds.dedup();
    if !kinds.is_empty() {
        out.push(format!("Kind: {}", kinds.join(", ")));
    }
    out.extend(severity(&c["metrics"]));
    out.push(exploited(c));
    out.extend(affected(c));
    out.extend(references(c));
    out.join("\n")
}

/// The newest score there is, NVD's own before others.
fn severity(metrics: &Value) -> Option<String> {
    let scores = [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ];
    let all = scores.iter().find_map(|k| {
        let all: Vec<&Value> = items(metrics, k).collect();
        (!all.is_empty()).then_some(all)
    })?;
    let first = all.iter().find(|m| m["type"] == "Primary");
    let m = first.or(all.first())?;
    let data = &m["cvssData"];
    let word = match text(data, "baseSeverity") {
        "" => text(m, "baseSeverity"),
        w => w,
    };
    Some(format!(
        "CVSS {}: {} {word} ({})",
        text(data, "version"),
        data["baseScore"],
        line(text(data, "vectorString"), 200),
    ))
}

fn exploited(c: &Value) -> String {
    let since = text(c, "cisaExploitAdd");
    if !since.is_empty() {
        return format!("Exploited in the wild: YES, in CISA's catalog since {since}");
    }
    let seen = items(&c["metrics"], "ssvcV203")
        .flat_map(|m| items(&m["ssvcData"], "options"))
        .find_map(|o| o["exploitation"].as_str().or(o["Exploitation"].as_str()));
    let seen = match seen {
        Some(s) => format!("; CISA's assessment of exploitation: {}", line(s, 40)),
        None => String::new(),
    };
    format!("Exploited in the wild: not in CISA's catalog{seen}")
}

/// A product and some of its affected versions.
type Product = (String, String);

/// One line per product, first those the description is about: a library's
/// record lists hundreds of products that contain it.
fn affected(c: &Value) -> Vec<String> {
    let (mut all, mut by) = (by_nvd(c), "by NVD");
    if all.is_empty() {
        all = by_vendor(c);
        by = "by whoever reported it; NVD has not analysed it";
    }
    let mut products: Vec<(String, Vec<String>)> = Vec::new();
    for (name, versions) in all {
        match products.iter_mut().find(|(n, _)| *n == name) {
            Some((_, v)) if v.contains(&versions) => {}
            Some((_, v)) => v.push(versions),
            None => products.push((name, vec![versions])),
        }
    }
    if products.is_empty() {
        return vec!["Affected versions: NOT GIVEN in the record".into()];
    }
    let about: String = items(c, "descriptions")
        .map(|d| text(d, "value").to_lowercase() + " ")
        .collect();
    products.sort_by_key(|(name, _)| {
        // The vendor comes first in the name and says little: it may have many.
        let words = name.split([' ', '_']).skip(1).filter(|w| w.len() > 2);
        let (mut all, mut found) = (0, 0);
        for w in words {
            all += 1;
            found += usize::from(about.contains(&w.to_lowercase()));
        }
        all == 0 || found < all
    });
    let mut out = vec![format!("Affected versions, {by}:")];
    let rest = products.split_off(products.len().min(AFFECTED_MAX));
    for (name, mut versions) in products {
        let more = versions.len().saturating_sub(VERSIONS_MAX);
        versions.truncate(VERSIONS_MAX);
        if more > 0 {
            versions.push(format!("and {more} more that are NOT shown"));
        }
        out.push(format!("- {name}: {}", versions.join("; ")));
    }
    if !rest.is_empty() {
        let names: Vec<&str> = rest.iter().map(|(n, _)| n.as_str()).collect();
        out.push(format!(
            "- and {} more products, versions NOT shown: {}",
            rest.len(),
            line(&names.join(", "), NAMES_MAX)
        ));
    }
    out
}

/// The parts of a CPE name. A colon may be escaped in it.
fn parts(cpe: &str) -> Vec<String> {
    let (mut out, mut part, mut escaped) = (Vec::new(), String::new(), false);
    for c in cpe.chars() {
        match c {
            '\\' if !escaped => escaped = true,
            ':' if !escaped => out.push(std::mem::take(&mut part)),
            _ => {
                part.push(c);
                escaped = false;
            }
        }
    }
    out.push(part);
    out
}

/// One product of a configuration with its versions.
fn product(m: &Value) -> Option<Product> {
    let p = parts(m["criteria"].as_str()?);
    let (vendor, name, version) = (p.get(3)?, p.get(4)?, p.get(5)?);
    let bounds: Vec<String> = [
        ("versionStartIncluding", "from"),
        ("versionStartExcluding", "after"),
        ("versionEndExcluding", "before"),
        ("versionEndIncluding", "up to and including"),
    ]
    .iter()
    .filter_map(|(k, word)| Some(format!("{word} {}", m[*k].as_str()?)))
    .collect();
    let versions = match version.as_str() {
        "*" | "-" if !bounds.is_empty() => bounds.join(", "),
        "*" => "all versions".into(),
        "-" => "version not stated".into(),
        v => match p.get(6).map(String::as_str) {
            None | Some("*" | "-") => format!("version {v}"),
            Some(update) => format!("version {v} {update}"),
        },
    };
    // Such as node.js, or an edition of a plugin.
    let on = match p.get(10).map(String::as_str) {
        None | Some("*" | "-") => String::new(),
        Some(s) => format!(" for {s}"),
    };
    Some((
        line(&format!("{vendor} {name}{on}"), 120),
        line(&versions, 120),
    ))
}

fn by_nvd(c: &Value) -> Vec<Product> {
    let mut out = Vec::new();
    for conf in items(c, "configurations") {
        let matches = || items(conf, "nodes").flat_map(|n| items(n, "cpeMatch"));
        let only: Vec<String> = match conf["operator"] == "AND" {
            true => matches()
                .filter(|m| m["vulnerable"] == false)
                .filter_map(product)
                .map(|(name, _)| name)
                .take(3)
                .collect(),
            false => Vec::new(),
        };
        let only = match only.is_empty() {
            true => String::new(),
            false => format!(" (only together with {})", only.join(" or ")),
        };
        out.extend(
            matches()
                .filter(|m| m["vulnerable"] == true)
                .filter_map(product)
                .map(|(name, versions)| (name, format!("{versions}{only}"))),
        );
    }
    out
}

fn by_vendor(c: &Value) -> Vec<Product> {
    let mut out = Vec::new();
    for a in items(c, "affected").flat_map(|a| items(a, "affectedData")) {
        let name = line(
            &format!("{} {}", text(a, "vendor"), text(a, "product")),
            120,
        );
        let before = out.len();
        for v in items(a, "versions").filter(|v| v["status"] == "affected") {
            let from = text(v, "version");
            let until = match (v["lessThan"].as_str(), v["lessThanOrEqual"].as_str()) {
                (Some(x), _) => Some(("before", x)),
                (_, Some(x)) => Some(("up to and including", x)),
                _ => None,
            };
            // Some write the end as the beginning too, or a word for "any".
            let open = matches!(from, "" | "0" | "*" | "unspecified" | "n/a");
            let mut said = match until {
                Some((word, x)) if open || from == x => format!("{word} {x}"),
                Some((word, x)) => format!("from {from}, {word} {x}"),
                None if open => "version not stated".into(),
                None => format!("version {from}"),
            };
            for ch in items(v, "changes") {
                said += &format!("; {} from {}", text(ch, "status"), text(ch, "at"));
            }
            out.push((name.clone(), line(&said, 200)));
        }
        if out.len() == before && a["defaultStatus"] == "affected" {
            out.push((
                name,
                "all versions, unless the description says more".into(),
            ));
        }
    }
    out
}

/// Exploits first, then what the vendor says, then the rest.
fn references(c: &Value) -> Vec<String> {
    let mut all: Vec<(usize, String, String)> = items(c, "references")
        .filter_map(|r| {
            let url = r["url"].as_str()?;
            // A cut address leads elsewhere.
            if url.len() > 300 || !url.starts_with("http") || url.contains(char::is_whitespace) {
                return None;
            }
            let tags: Vec<&str> = items(r, "tags").filter_map(Value::as_str).collect();
            let order = ["Exploit", "Vendor Advisory", "Patch"]
                .iter()
                .position(|t| tags.contains(t))
                .unwrap_or(3);
            let tags = match tags.is_empty() {
                true => String::new(),
                false => format!(" ({})", line(&tags.join(", "), 100)),
            };
            Some((order, url.to_string(), tags))
        })
        .collect();
    all.sort_by_key(|(order, ..)| *order);
    // Several people may have given the same address, with other tags.
    let mut seen = std::collections::HashSet::new();
    all.retain(|(_, url, _)| seen.insert(url.clone()));
    if all.is_empty() {
        return Vec::new();
    }
    let mut out = vec!["References (out of scope for your tools):".to_string()];
    let more = all.len().saturating_sub(REFERENCES_MAX);
    out.extend(
        all.into_iter()
            .take(REFERENCES_MAX)
            .map(|(_, url, tags)| format!("- {url}{tags}")),
    );
    if more > 0 {
        out.push(format!("- and {more} more"));
    }
    out
}

/// What the planner and the workers get.
pub async fn lookup_cve(run: &crate::run::Run, id: &str) -> Result<String, String> {
    let record = run.cves.look_up(id).await?;
    Ok(format!(
        "{}\nThis is about the product, not about the target. A version that fits is a reason to \
         test: a distribution may have fixed it without a new version number. Report it only \
         once you triggered it here.",
        run.boundary.wrap("the NVD record", &record)
    ))
}

#[cfg(test)]
#[path = "cve_tests.rs"]
mod tests;
