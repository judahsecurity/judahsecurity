//! Looks up published vulnerabilities of recognised products in the US
//! National Vulnerability Database (NVD).
//!
//! NVD is asked for all records of a product, and the version is compared
//! here. So nothing about the target leaves: not its name, and not which
//! version it runs. Answers are kept for a day and shared by all runs.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use david_core::ExplorationGraph;
use david_core::cve::{Cve, Product, Versions, is_cve_id, leading_version};
use david_core::follow::{FollowUp, taken};
use serde_json::Value;

use crate::run::Run;
use crate::tools::LookupCveInput;

pub const NVD: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEEP: Duration = Duration::from_secs(24 * 3600);
/// How long a failed lookup is not tried again.
const RETRY_AFTER: Duration = Duration::from_secs(600);
/// NVD's limit: this many requests in any 30 seconds, without and with a key.
const WINDOW: Duration = Duration::from_secs(30);
const PER_WINDOW: usize = 5;
const PER_WINDOW_KEY: usize = 50;
const TIMEOUT: Duration = Duration::from_secs(60);
const PAGE: usize = 2_000;
const MAX_PAGES: usize = 3;
const MAX_BYTES: usize = 64 * 1024 * 1024;
/// How long a planner round waits for lookups. Later ones show up in the next.
const ROUND_WAIT: Duration = Duration::from_secs(20);
const TOOL_WAIT: Duration = Duration::from_secs(120);

const PLANNER_PRODUCTS: usize = 15;
const PLANNER_CVES: usize = 5;
const TOOL_CVES: usize = 20;
const PREFIX: &str = "cve:";

#[derive(clap::Args, Clone)]
pub struct CveArgs {
    /// Where published vulnerabilities are looked up: an address that answers
    /// like NVD's API 2.0, or "off". Only product names are sent.
    #[arg(long, env = "DAVID_CVE_URL", default_value = NVD)]
    cve_url: String,
    /// Optional NVD API key, for a higher request limit.
    #[arg(long, env = "NVD_API_KEY", hide_env_values = true)]
    nvd_api_key: Option<String>,
}

impl CveArgs {
    pub fn source(self) -> Result<Option<Arc<CveSource>>> {
        let url = self.cve_url.trim();
        if url.eq_ignore_ascii_case("off") {
            return Ok(None);
        }
        let url = if url.is_empty() { NVD } else { url };
        let key = self.nvd_api_key.filter(|k| !k.trim().is_empty());
        Ok(Some(Arc::new(CveSource::new(url, key.as_deref())?)))
    }
}

/// What is asked for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Ask {
    /// All records of `vendor:product`.
    Cpe(String),
    /// Records that mention a name.
    Words(String),
    Id(String),
}

impl Ask {
    fn query(&self) -> (&'static str, String) {
        match self {
            Ask::Cpe(c) => ("virtualMatchString", format!("cpe:2.3:a:{c}")),
            Ask::Words(w) => ("keywordSearch", w.clone()),
            Ask::Id(i) => ("cveId", i.clone()),
        }
    }
}

type Answer = Result<Arc<Vec<Cve>>, String>;

pub struct CveSource {
    url: url::Url,
    http: reqwest::Client,
    limit: usize,
    kept: Mutex<HashMap<Ask, (Instant, Answer)>>,
    /// When the last requests were sent. Held while one is under way: NVD
    /// wants them one after another.
    sent: tokio::sync::Mutex<VecDeque<Instant>>,
}

impl CveSource {
    pub fn new(url: &str, key: Option<&str>) -> Result<Self> {
        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(k) = key {
            let mut v = reqwest::header::HeaderValue::from_str(k.trim())
                .context("the NVD API key is not valid")?;
            v.set_sensitive(true);
            headers.insert("apiKey", v);
        }
        Ok(Self {
            url: url::Url::parse(url).context("the address for CVE lookups is not valid")?,
            http: reqwest::Client::builder()
                .default_headers(headers)
                .user_agent("david")
                .timeout(TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            limit: if key.is_some() {
                PER_WINDOW_KEY
            } else {
                PER_WINDOW
            },
            kept: Mutex::default(),
            sent: tokio::sync::Mutex::default(),
        })
    }

    fn known(&self, ask: &Ask) -> Option<Answer> {
        let kept = self.kept.lock().expect("cve cache poisoned");
        let (at, answer) = kept.get(ask)?;
        let good_for = if answer.is_ok() { KEEP } else { RETRY_AFTER };
        (at.elapsed() < good_for).then(|| answer.clone())
    }

    async fn get(&self, ask: &Ask) -> Answer {
        if let Some(a) = self.known(ask) {
            return a;
        }
        let mut sent = self.sent.lock().await;
        // Somebody else may have asked while this waited.
        if let Some(a) = self.known(ask) {
            return a;
        }
        let answer = self
            .fetch(ask, &mut sent)
            .await
            .map(Arc::new)
            .map_err(|e| format!("{e:#}"));
        if let Err(why) = &answer {
            tracing::warn!("CVE lookup failed: {why}");
        }
        let mut kept = self.kept.lock().expect("cve cache poisoned");
        kept.insert(ask.clone(), (Instant::now(), answer.clone()));
        answer
    }

    async fn fetch(&self, ask: &Ask, sent: &mut VecDeque<Instant>) -> Result<Vec<Cve>> {
        let mut all = Vec::new();
        let (name, value) = ask.query();
        let mut page = 0;
        let mut waited = false;
        while page < MAX_PAGES {
            while sent.front().is_some_and(|t| t.elapsed() >= WINDOW) {
                sent.pop_front();
            }
            if sent.len() >= self.limit
                && let Some(first) = sent.pop_front()
            {
                tokio::time::sleep(WINDOW.saturating_sub(first.elapsed())).await;
            }
            sent.push_back(Instant::now());
            let mut url = self.url.clone();
            url.query_pairs_mut().append_pair(name, &value);
            if !matches!(ask, Ask::Id(_)) {
                url.query_pairs_mut()
                    .append_pair("resultsPerPage", &PAGE.to_string())
                    .append_pair("startIndex", &(page * PAGE).to_string());
            }
            let mut r = self
                .http
                .get(url)
                .send()
                .await
                .map_err(|e| anyhow::anyhow!("NVD did not answer: {}", e.without_url()))?;
            // NVD explains a refusal in a header; 404 is a name it rejects.
            match r.status().as_u16() {
                200 => {}
                404 => return Ok(all),
                // Others behind the same address may have used the limit up.
                429 if !waited => {
                    waited = true;
                    tokio::time::sleep(WINDOW).await;
                    continue;
                }
                s => bail!("NVD answered {s}"),
            }
            let mut body = Vec::new();
            while let Some(chunk) = r.chunk().await.context("reading NVD's answer")? {
                body.extend_from_slice(&chunk);
                if body.len() > MAX_BYTES {
                    bail!("NVD's answer is too large");
                }
            }
            let v: Value = serde_json::from_slice(&body).context("NVD's answer is not JSON")?;
            let entries = v["vulnerabilities"]
                .as_array()
                .context("NVD's answer has no list of vulnerabilities")?;
            all.extend(entries.iter().filter_map(Cve::read));
            let total = v["totalResults"].as_u64().unwrap_or(0) as usize;
            page += 1;
            if entries.is_empty() || page * PAGE >= total {
                break;
            }
        }
        Ok(all)
    }

    /// Records of a product: all that name one of its NVD names.
    async fn of_product(&self, cpes: &[&str]) -> Answer {
        let mut all: BTreeMap<String, Cve> = BTreeMap::new();
        for c in cpes {
            for cve in self.get(&Ask::Cpe(c.to_string())).await?.iter() {
                all.entry(cve.id.clone()).or_insert_with(|| cve.clone());
            }
        }
        Ok(Arc::new(all.into_values().collect()))
    }

    /// `of_product` from what is already here. `None` if something is missing.
    fn kept_of(&self, cpes: &[&str]) -> Option<Answer> {
        let mut all: BTreeMap<String, Cve> = BTreeMap::new();
        for c in cpes {
            match self.known(&Ask::Cpe(c.to_string()))? {
                Ok(list) => {
                    for cve in list.iter() {
                        all.entry(cve.id.clone()).or_insert_with(|| cve.clone());
                    }
                }
                Err(why) => return Some(Err(why)),
            }
        }
        Some(Ok(Arc::new(all.into_values().collect())))
    }
}

fn owned(cpes: &[&str]) -> Vec<String> {
    cpes.iter().map(|c| c.to_string()).collect()
}

/// The records that apply to a version, the ones to look at first in front.
fn matching(all: &[Cve], cpes: &[String], version: &str) -> Vec<Cve> {
    let mut hits: Vec<Cve> = all
        .iter()
        .filter(|c| c.applies(cpes, version).is_some())
        .cloned()
        .collect();
    hits.sort_by_key(|c| (c.rank(), std::cmp::Reverse(c.id.clone())));
    hits
}

/// A product seen on a host, with the CVEs of its version.
#[derive(Debug, Clone)]
pub struct Exposure {
    pub host: String,
    pub product: &'static Product,
    pub version: String,
    shown_by: String,
    distribution: bool,
    /// `None` while the lookup is under way.
    cves: Option<Result<Vec<Cve>, String>>,
}

impl Exposure {
    fn id(&self) -> String {
        let name: String = self.product.name.to_ascii_lowercase().replace(' ', "-");
        format!("{PREFIX}{}/{name}", self.host)
    }

    fn notable(&self) -> Vec<&Cve> {
        match &self.cves {
            Some(Ok(all)) => all.iter().filter(|c| c.notable()).collect(),
            _ => Vec::new(),
        }
    }
}

fn marks(c: &Cve) -> String {
    let mut m = vec![match c.score {
        Some(s) => format!("CVSS {s:.1}"),
        None => "no score yet".into(),
    }];
    if c.exploited {
        m.push("exploited in attacks".into());
    }
    if c.public_exploit {
        m.push("public exploit".into());
    }
    if c.only_stops() {
        m.push("only stops the service: do not test".into());
    } else if !c.vector.is_empty() && !c.over_network() {
        m.push("not over the network".into());
    }
    m.join(", ")
}

fn short(s: &str, max: usize) -> String {
    let cut: String = s.chars().take(max).collect();
    if cut.len() < s.len() {
        format!("{cut}...")
    } else {
        cut
    }
}

/// Reads the products from the traffic and, in a pentest, the inventory, and
/// looks up what is new. Waits a little for the answers.
pub async fn refresh(run: &Run) {
    let Some(source) = &run.cves else {
        return;
    };
    let mut versions = Versions::default();
    run.ledger.each(|e| versions.add(e));
    let mut found: BTreeMap<(String, &str, String), Exposure> = BTreeMap::new();
    let mut add = |host: &str, product: &'static Product, version: &str, by: String, distro| {
        let key = (host.to_string(), product.name, version.to_string());
        found.entry(key).or_insert_with(|| Exposure {
            host: host.into(),
            product,
            version: version.into(),
            shown_by: by,
            distribution: distro,
            cves: None,
        });
    };
    for s in versions.finish() {
        let by = format!("{} [{}]", s.shown_by, s.request);
        add(&s.host, s.product, &s.version, by, s.distribution);
    }
    for (host, name, version) in run.inventory.iter().flat_map(|i| i.versions()) {
        let version = leading_version(version).unwrap_or("");
        if let Some(p) = Product::named(name).filter(|p| p.precise(version)) {
            add(host, p, version, "Judah's inventory".into(), false);
        }
    }
    let mut all: Vec<Exposure> = found.into_values().collect();

    let mut missing: Vec<&'static Product> = Vec::new();
    for e in &all {
        if !missing.contains(&e.product) && source.kept_of(e.product.cpes).is_none() {
            missing.push(e.product);
        }
    }
    if !missing.is_empty() {
        run.control
            .events
            .thinking("planning", "Looking up published vulnerabilities (NVD)");
        let source = source.clone();
        // It goes on after the wait, so the next round has the rest.
        let lookups = tokio::spawn(async move {
            for p in missing {
                let _ = source.of_product(p.cpes).await;
            }
        });
        let _ = tokio::time::timeout(ROUND_WAIT, lookups).await;
    }
    for e in &mut all {
        e.cves = source
            .kept_of(e.product.cpes)
            .map(|a| a.map(|list| matching(&list, &owned(e.product.cpes), &e.version)));
    }
    let weight = |e: &Exposure| {
        let n = e.notable();
        (n.iter().any(|c| c.exploited), n.len())
    };
    all.sort_by_key(|e| std::cmp::Reverse(weight(e)));
    *run.exposures.lock().expect("exposures poisoned") = all;
}

/// The planner's block.
pub fn for_planner(run: &Run) -> Option<String> {
    let all = run.exposures.lock().expect("exposures poisoned");
    let mut lines = Vec::new();
    let mut clear = Vec::new();
    let mut open = Vec::new();
    let mut distribution = false;
    for e in all.iter() {
        let what = format!("{} {} on {}", e.product.name, e.version, e.host);
        match &e.cves {
            None => open.push(format!("{what} (still being looked up)")),
            Some(Err(why)) => open.push(format!("{what} ({why})")),
            Some(Ok(cves)) if cves.is_empty() => clear.push(what),
            Some(Ok(cves)) => {
                distribution |= e.distribution;
                if lines.len() >= PLANNER_PRODUCTS {
                    continue;
                }
                let first: Vec<String> = cves
                    .iter()
                    .take(PLANNER_CVES)
                    .map(|c| format!("{} ({})", c.id, marks(c)))
                    .collect();
                let more = match cves.len() - first.len() {
                    0 => String::new(),
                    n => format!(" and {n} more"),
                };
                lines.push(format!(
                    "- {what}, shown by {}: {}{more}",
                    e.shown_by,
                    first.join("; ")
                ));
            }
        }
    }
    let mut parts = Vec::new();
    if !lines.is_empty() {
        let mut s = format!(
            "PUBLISHED VULNERABILITIES (CVEs) of versions seen, by comparing version numbers. A \
             match is a lead: the affected feature may not be in use{}. lookup_cve gives workers \
             the details:\n{}",
            if distribution {
                ", and a Linux distribution fixes bugs without raising the version"
            } else {
                ""
            },
            lines.join("\n")
        );
        if all.len() - open.len() - clear.len() > lines.len() {
            s.push_str("\nMore products are left out.");
        }
        parts.push(s);
    }
    if !clear.is_empty() {
        parts.push(format!(
            "No CVE in NVD matches these versions: {}.",
            clear.join(", ")
        ));
    }
    if !open.is_empty() {
        parts.push(format!(
            "CVEs not checked, which does not mean there are none: {}.",
            open.join(", ")
        ));
    }
    (!parts.is_empty()).then(|| parts.join("\n"))
}

/// One piece of work for each product with a CVE worth testing. Browser
/// libraries are left out: their CVEs depend on how a page uses them, so they
/// are shown but do not hold up a conclusion.
pub fn follow_ups(run: &Run, g: &ExplorationGraph) -> Vec<FollowUp> {
    let all = run.exposures.lock().expect("exposures poisoned");
    let mut out: Vec<FollowUp> = Vec::new();
    for e in all.iter() {
        let notable = e.notable();
        let id = e.id();
        if e.product.script || notable.is_empty() || taken(g, &id) || out.iter().any(|f| f.id == id)
        {
            continue;
        }
        let first: Vec<&str> = notable.iter().take(5).map(|c| c.id.as_str()).collect();
        out.push(FollowUp {
            id,
            text: format!(
                "{} {} on {} matches {} CVE(s) worth testing, such as {}. Find out which of them \
                 can be reached here",
                e.product.name,
                e.version,
                e.host,
                notable.len(),
                first.join(", ")
            ),
        });
    }
    out
}

/// The CVEs an intent takes on, for its worker.
pub fn brief(run: &Run, follow_up: &str) -> Option<String> {
    follow_up.strip_prefix(PREFIX)?;
    let all = run.exposures.lock().expect("exposures poisoned");
    let mut lines = Vec::new();
    let mut about = String::new();
    for e in all.iter().filter(|e| e.id() == follow_up) {
        about = format!("{} on {}", e.product.name, e.host);
        lines.push(format!("{} (shown by {}):", e.version, e.shown_by));
        lines.extend(
            e.notable()
                .into_iter()
                .take(10)
                .map(|c| format!("- {} ({}): {}", c.id, marks(c), short(&c.description, 400))),
        );
    }
    (!lines.is_empty()).then(|| {
        format!(
            "This intent checks published vulnerabilities of {about}. For each, first find out \
             whether what it needs (a module, setting, page or account) is there. Then show it with \
             the most harmless request that can: never one that stops the service, changes data or \
             leaves something behind. Record a dead end for those that do not apply:\n{}",
            run.boundary.wrap("NVD", &lines.join("\n"))
        )
    })
}

/// Whether a name could tell NVD who the target is.
fn names_target(run: &Run, name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if run.scope.allows(&name) || name.contains(&run.target) {
        return true;
    }
    // `acme` of `shop.acme.com`
    let labels: Vec<&str> = run.target.split('.').collect();
    labels
        .len()
        .checked_sub(2)
        .map(|i| labels[i])
        .is_some_and(|l| l.len() >= 4 && !l.bytes().all(|b| b.is_ascii_digit()) && name.contains(l))
}

fn full(c: &Cve) -> String {
    let versions: Vec<String> = c
        .affected
        .iter()
        .take(25)
        .map(|a| {
            let with = if a.with.is_empty() {
                String::new()
            } else {
                let with: Vec<&str> = a.with.iter().map(String::as_str).collect();
                format!(" (with {})", with.join(" or "))
            };
            format!("{} {}{with}", a.cpe, a.versions())
        })
        .collect();
    let or_none = |s: String| if s.is_empty() { "not given".into() } else { s };
    format!(
        "{} ({})\n{}\nVector: {}\nWeakness: {}\nAffected: {}\nReferences:\n{}",
        c.id,
        marks(c),
        c.description,
        or_none(c.vector.clone()),
        or_none(c.cwes.iter().cloned().collect::<Vec<_>>().join(", ")),
        or_none(versions.join("; ")),
        or_none(c.references.join("\n")),
    )
}

/// The `lookup_cve` tool.
pub async fn lookup(run: &Run, i: LookupCveInput) -> Result<String, String> {
    let source = run.cves.clone().ok_or("CVE lookup is turned off")?;
    let given = |s: Option<String>| s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let ask = |a: Ask| {
        let source = source.clone();
        async move {
            tokio::time::timeout(TOOL_WAIT, source.get(&a))
                .await
                .map_err(|_| "NVD takes too long; try again later".to_string())?
        }
    };
    if let Some(id) = given(i.cve_id) {
        let id = id.to_ascii_uppercase();
        if !is_cve_id(&id) {
            return Err(format!("{id:?} is not a CVE id, such as CVE-2021-41773"));
        }
        let found = ask(Ask::Id(id.clone())).await?;
        let c = found
            .iter()
            .find(|c| c.id == id)
            .ok_or(format!("NVD has no record of {id}"))?;
        return Ok(run.boundary.wrap("NVD", &full(c)));
    }
    let name = given(i.product).ok_or("give a product, or a cve_id")?;
    let version = given(i.version);
    if version
        .as_deref()
        .is_some_and(|v| !v.starts_with(|c: char| c.is_ascii_digit()) || v.len() > 40)
    {
        return Err("version must start with a digit, such as 2.4.49".into());
    }
    let (all, cpes) = if let Some(p) = Product::named(&name) {
        let list = tokio::time::timeout(TOOL_WAIT, source.of_product(p.cpes))
            .await
            .map_err(|_| "NVD takes too long; try again later")??;
        (list, owned(p.cpes))
    } else {
        let fine = |c: char| c.is_ascii_alphanumeric() || " ._+-".contains(c);
        if !(2..=60).contains(&name.len()) || !name.chars().all(fine) {
            return Err("product must be a plain product name, such as Apache httpd".into());
        }
        if names_target(run, &name) {
            return Err(
                "that name contains the target's own. The lookup goes to a public service, so give \
                 only the name of a published product"
                    .into(),
            );
        }
        let list = ask(Ask::Words(name.clone())).await?;
        let plain = |s: &str| -> String {
            s.chars()
                .filter(char::is_ascii_alphanumeric)
                .map(|c| c.to_ascii_lowercase())
                .collect()
        };
        let want = plain(&name);
        let mut cpes: Vec<String> = list
            .iter()
            .flat_map(|c| &c.affected)
            .map(|a| a.cpe.clone())
            .filter(|c| {
                let (vendor, product) = c.split_once(':').unwrap_or_default();
                plain(product) == want || plain(&format!("{vendor}{product}")) == want
            })
            .collect();
        cpes.sort();
        cpes.dedup();
        (list, cpes)
    };
    let mut hits = match &version {
        Some(v) => matching(&all, &cpes, v),
        None => {
            let about = |c: &&Cve| c.affected.iter().any(|a| cpes.contains(&a.cpe));
            let mut h: Vec<Cve> = all.iter().filter(about).cloned().collect();
            h.sort_by_key(|c| (c.rank(), std::cmp::Reverse(c.id.clone())));
            h
        }
    };
    if let Some(f) = given(i.find).map(|f| f.to_ascii_lowercase()) {
        hits.retain(|c| {
            format!("{} {}", c.id, c.description)
                .to_ascii_lowercase()
                .contains(&f)
        });
    }
    let what = match &version {
        Some(v) => format!("{name} {v}"),
        None => format!("{name}, any version"),
    };
    if cpes.is_empty() {
        return Ok(format!(
            "NVD lists no product named {name:?}. Try the name its maker uses. This does not mean \
             that it has no vulnerabilities."
        ));
    }
    if hits.is_empty() {
        return Ok(format!(
            "Nothing in NVD matches {what}. Very new CVEs may not name their versions yet."
        ));
    }
    let lines: Vec<String> = hits
        .iter()
        .take(TOOL_CVES)
        .map(|c| {
            let hit = match &version {
                Some(v) => c.applies(&cpes, v),
                None => c.affected.iter().find(|a| cpes.contains(&a.cpe)),
            };
            let affects = hit.map_or(String::new(), |a| {
                let with: Vec<&str> = a.with.iter().map(String::as_str).collect();
                let with = if with.is_empty() {
                    String::new()
                } else {
                    format!(", only with {}", with.join(" or "))
                };
                format!("; affects {}{with}", a.versions())
            });
            format!(
                "{} ({}{affects}): {}",
                c.id,
                marks(c),
                short(&c.description, 260)
            )
        })
        .collect();
    let more = match hits.len() - lines.len() {
        0 => String::new(),
        n => format!("\n{n} more; narrow them with find."),
    };
    Ok(format!(
        "{} CVE(s) for {what}, the ones to look at first in front. They match by version only: \
         check that the affected feature is there. Give one as cve_id for its details.\n{}{more}",
        hits.len(),
        run.boundary.wrap("NVD", &lines.join("\n"))
    ))
}
