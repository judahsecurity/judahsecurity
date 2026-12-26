//! `fingerprint_api`: what the recorded traffic says about an API. Reading it
//! is `david_core::fingerprint`; this part picks the host and writes it up.

use std::collections::{BTreeMap, BTreeSet};

use david_core::fingerprint::{Collector, Endpoint, Service, Trust};

use crate::run::Run;
use crate::tools::FingerprintApiInput;

const RESULT_MAX: usize = 12_000;

struct Page {
    out: String,
    find: Option<String>,
}

impl Page {
    fn section(&mut self, title: &str, mut lines: Vec<String>, max: usize) {
        if let Some(f) = &self.find {
            lines.retain(|l| l.to_ascii_lowercase().contains(f));
        }
        if lines.is_empty() {
            return;
        }
        let max = if self.find.is_some() { 150 } else { max };
        self.out.push_str(&format!("{title} ({}):\n", lines.len()));
        let mut shown = 0;
        for l in lines.iter().take(max) {
            if self.out.len() + l.len() > RESULT_MAX {
                break;
            }
            self.out.push_str(&format!("  {l}\n"));
            shown += 1;
        }
        if shown < lines.len() {
            let more = lines.len() - shown;
            self.out.push_str(&format!(
                "  ... {more} more; repeat the call with find to see them\n"
            ));
        }
    }
}

fn some(set: &BTreeSet<String>, max: usize) -> String {
    let mut s = set.iter().take(max).cloned().collect::<Vec<_>>().join(", ");
    if set.len() > max {
        s.push_str(&format!(" and {} more", set.len() - max));
    }
    s
}

pub fn fingerprint_api(run: &Run, i: FingerprintApiInput) -> Result<String, String> {
    let mut c = Collector::default();
    run.ledger.each(|e| c.add(e));
    let all = c.finish();
    if all.is_empty() {
        return Err("no answers are recorded yet; send some requests or open the app first".into());
    }
    let asked = i
        .host
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty());
    let find = i
        .find
        .map(|f| f.trim().to_ascii_lowercase())
        .filter(|f| !f.is_empty());
    let mut chosen: Vec<_> = all
        .iter()
        .filter(|(name, _)| match &asked {
            None => true,
            Some(h) => *name == h || name.rsplit_once(':').is_some_and(|(n, _)| n == h),
        })
        .collect();
    if chosen.is_empty() {
        let hosts: Vec<&str> = all.keys().take(30).map(String::as_str).collect();
        return Err(format!(
            "nothing is recorded for that host; recorded: {}",
            hosts.join(", ")
        ));
    }
    let mut page = Page {
        out: String::new(),
        find,
    };
    if chosen.len() > 1 && page.find.is_none() {
        chosen.sort_by_key(|(_, s)| std::cmp::Reverse(s.requests));
        let lines = chosen.iter().map(|(name, s)| overview(name, s)).collect();
        page.section("Hosts", lines, 60);
    } else {
        for (name, s) in &chosen {
            detail(run, &mut page, name, s, chosen.len() > 1);
        }
    }
    if page.out.is_empty() {
        page.out.push_str("nothing matches\n");
    }
    let head = if chosen.len() > 1 {
        "Read from recorded traffic; nothing was sent. Name one host for its detail."
    } else {
        "Read from recorded traffic; nothing was sent. [r1] names the request that shows it. A \
         server can claim anything, so confirm what a test depends on."
    };
    Ok(format!(
        "{head}\n{}",
        run.boundary.wrap("fingerprint_api", page.out.trim_end())
    ))
}

fn overview(name: &str, s: &Service) -> String {
    let mut products: Vec<_> = s
        .products
        .iter()
        .filter(|p| p.1.trust > Trust::Hint)
        .collect();
    products.sort_by_key(|p| std::cmp::Reverse(p.1.trust));
    let mut parts = vec![
        format!("{} requests", s.requests),
        format!("{} endpoints", s.endpoints.len()),
    ];
    let names: Vec<&str> = products.iter().take(6).map(|p| p.0.as_str()).collect();
    if !names.is_empty() {
        parts.push(names.join(", "));
    }
    let styles: Vec<&str> = s.styles.keys().take(3).map(String::as_str).collect();
    if !styles.is_empty() {
        parts.push(styles.join(", "));
    }
    format!("{name}: {}", parts.join("; "))
}

fn detail(run: &Run, page: &mut Page, name: &str, s: &Service, several: bool) {
    let on = |title: &str| {
        if several {
            format!("{name}: {title}")
        } else {
            title.to_string()
        }
    };
    let pairs = |m: &BTreeMap<String, String>| -> Vec<String> {
        m.iter().map(|(k, id)| format!("{k}  [{id}]")).collect()
    };

    let mut products: Vec<_> = s.products.iter().collect();
    products.sort_by_key(|p| std::cmp::Reverse(p.1.trust));
    let lines = products
        .into_iter()
        .map(|(product, sign)| {
            let trust = match sign.trust {
                Trust::Named => "named",
                Trust::Typical => "typical",
                Trust::Hint => "hint only",
            };
            {
                // Behind one host, a product can belong to some paths only.
                let place = if sign.at.len() <= 3 && s.prefixes.len() > sign.at.len() + 2 {
                    format!(", seen under {}", some(&sign.at, 3))
                } else {
                    String::new()
                };
                format!(
                    "{product} ({trust}: {}{place})  [{}]",
                    sign.shown_by, sign.request
                )
            }
        })
        .collect();
    page.section(&on("Built with"), lines, 40);
    page.section(&on("API style"), pairs(&s.styles), 15);
    page.section(&on("Versions"), pairs(&s.versions), 15);
    page.section(&on("Sign-in and tokens"), pairs(&s.auth), 15);
    let lines = s
        .backends()
        .into_iter()
        .map(|(own, at, id)| format!("{}: {own}  [{id}]", some(at, 8)))
        .collect();
    page.section(
        &on("Paths that answer with different headers, so maybe different backends"),
        lines,
        10,
    );
    let lines = s
        .errors
        .iter()
        .map(|(keys, (id, at))| format!("{keys} from {}  [{id}]", some(at, 6)))
        .collect();
    page.section(&on("JSON error shapes"), lines, 12);
    page.section(&on("CORS"), pairs(&s.cors), 8);
    page.section(&on("Rate limits"), pairs(&s.limits), 8);
    for spec in &s.specs {
        let left = s.untried(spec);
        let title = if spec.cut {
            format!(
                "API description at {}, too large for the record to hold in full; fetch it with \
                 run_command to list its operations  [{}]",
                spec.path, spec.request
            )
        } else {
            format!(
                "API description at {}: {} {} with {} operations  [{}]",
                spec.path,
                spec.title,
                spec.version,
                spec.operations.len(),
                spec.request
            )
        };
        if page.find.is_none() {
            page.out.push_str(&format!("{title}\n"));
        }
        page.section("  declared there but not requested yet", left, 40);
    }
    // One answer for many paths is usually a rule in front, not endpoints.
    let answers = |e: &Endpoint| -> String {
        let one = |(who, codes): (&String, &BTreeSet<u16>)| {
            let codes: Vec<String> = codes.iter().map(u16::to_string).collect();
            format!("{who} {}", codes.join("/"))
        };
        e.answers.iter().map(one).collect::<Vec<_>>().join(", ")
    };
    let refused = |e: &Endpoint| e.answers.values().flatten().all(|c| *c >= 400);
    let mut same: BTreeMap<(&str, String), Vec<&str>> = BTreeMap::new();
    for ((method, path), e) in s.endpoints.iter().filter(|(_, e)| refused(e)) {
        same.entry((method, answers(e))).or_default().push(path);
    }
    same.retain(|_, paths| paths.len() > 8);
    let mut lines: Vec<String> = s
        .endpoints
        .iter()
        .filter(|((m, _), e)| {
            page.find.is_some() || !refused(e) || !same.contains_key(&(m.as_str(), answers(e)))
        })
        .map(|((method, path), e)| {
            let params = if e.params.is_empty() {
                String::new()
            } else {
                format!("  params: {}", some(&e.params, 10))
            };
            let kinds = if e.kinds.is_empty() {
                String::new()
            } else {
                format!("  {}", some(&e.kinds, 2))
            };
            format!(
                "{method} {path}  {}{kinds}{params}  [{}]",
                answers(e),
                e.request
            )
        })
        .collect();
    if page.find.is_none() {
        lines.extend(same.iter().map(|((method, answer), paths)| {
            format!(
                "{method} on {} paths, all {answer}: {} ...",
                paths.len(),
                paths[..4].join(", ")
            )
        }));
    }
    page.section(&on("Endpoints seen (404s left out)"), lines, 60);
    page.section(&on("Not known yet"), s.gaps(!run.identities.is_empty()), 8);
}
