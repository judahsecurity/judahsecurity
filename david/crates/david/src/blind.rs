//! Blind diffs: does a payload change the response beyond its natural noise?
//!
//! For blind injection (boolean or time based) there is nothing to quote:
//! the evidence is that one payload answers differently from another. A
//! worker gives one request with a `{{p}}` placeholder, a baseline payload
//! and up to six variants. David sends the baseline several times to measure
//! how much the page varies by itself (timestamps, tokens, ads), sends each
//! variant, and decides in code which variants differ beyond that noise, in
//! status, content or time, and whether they do so in every repeat. Every
//! request is recorded, so the differing responses can be cited.

use crate::identities::similarity;

/// How far below the baseline's own similarity a variant must fall.
const CONTENT_MARGIN: f64 = 0.03;
/// Least extra time (ms) that counts as slow, and how many times the
/// baseline's own spread it must exceed.
const SLOW_MIN_MS: u64 = 1_500;
const SLOW_SPREAD: u64 = 3;

#[derive(Debug, Clone)]
pub struct Sample {
    pub request_id: String,
    pub status: Option<u16>,
    pub body: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub label: String,
    /// STATUS, DIFFERS, SLOW, or SAME.
    pub signals: Vec<String>,
    /// The variant's samples differ the same way every time.
    pub consistent: bool,
    pub detail: String,
}

/// The baseline's own variation.
#[derive(Debug, Clone, PartialEq)]
pub struct Noise {
    /// Lowest similarity between two baseline responses (1.0: identical).
    pub similarity: f64,
    pub min_ms: u64,
    pub max_ms: u64,
}

pub fn noise(baseline: &[Sample]) -> Noise {
    let mut sim: f64 = 1.0;
    for (i, a) in baseline.iter().enumerate() {
        for b in &baseline[i + 1..] {
            sim = sim.min(similarity(&a.body, &b.body));
        }
    }
    Noise {
        similarity: sim,
        min_ms: baseline.iter().map(|s| s.elapsed_ms).min().unwrap_or(0),
        max_ms: baseline.iter().map(|s| s.elapsed_ms).max().unwrap_or(0),
    }
}

/// How each variant compares with the baseline.
pub fn analyze(baseline: &[Sample], variants: &[(String, Vec<Sample>)]) -> (Noise, Vec<Verdict>) {
    let n = noise(baseline);
    let base_status: Vec<Option<u16>> = baseline.iter().map(|s| s.status).collect();
    let slow_at = n.max_ms + SLOW_MIN_MS.max(SLOW_SPREAD * (n.max_ms - n.min_ms));
    let threshold = (n.similarity - CONTENT_MARGIN).min(0.98);
    let mut out = Vec::new();
    for (label, samples) in variants {
        let mut kinds: Vec<Vec<&str>> = Vec::new();
        let mut sims = Vec::new();
        for s in samples {
            let mut k = Vec::new();
            if !base_status.contains(&s.status) {
                k.push("STATUS");
            }
            let sim = baseline
                .iter()
                .map(|b| similarity(&b.body, &s.body))
                .fold(0.0_f64, f64::max);
            sims.push(sim);
            if sim < threshold {
                k.push("DIFFERS");
            }
            if s.elapsed_ms >= slow_at {
                k.push("SLOW");
            }
            kinds.push(k);
        }
        let all: Vec<&str> = ["STATUS", "DIFFERS", "SLOW"]
            .into_iter()
            .filter(|k| kinds.iter().any(|ks| ks.contains(k)))
            .collect();
        let consistent = ["STATUS", "DIFFERS", "SLOW"]
            .iter()
            .filter(|k| all.contains(k))
            .all(|k| kinds.iter().all(|ks| ks.contains(k)));
        let statuses: Vec<String> = samples
            .iter()
            .map(|s| {
                s.status
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| "none".into())
            })
            .collect();
        let detail = format!(
            "status {}, similarity to baseline {}, {} ms, length {} ({})",
            statuses.join("/"),
            sims.iter()
                .map(|x| format!("{x:.2}"))
                .collect::<Vec<_>>()
                .join("/"),
            samples
                .iter()
                .map(|s| s.elapsed_ms.to_string())
                .collect::<Vec<_>>()
                .join("/"),
            samples
                .iter()
                .map(|s| s.body.len().to_string())
                .collect::<Vec<_>>()
                .join("/"),
            samples
                .iter()
                .map(|s| s.request_id.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push(Verdict {
            label: label.clone(),
            signals: if all.is_empty() {
                vec!["SAME".into()]
            } else {
                all.iter().map(|s| s.to_string()).collect()
            },
            consistent,
            detail,
        });
    }
    (n, out)
}

/// The text the worker reads.
pub fn report(base: &[Sample], noise: &Noise, verdicts: &[Verdict]) -> String {
    let mut s = format!(
        "baseline: {} send(s) ({}), similarity between them {:.2}, {}-{} ms\n",
        base.len(),
        base.iter()
            .map(|b| b.request_id.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        noise.similarity,
        noise.min_ms,
        noise.max_ms
    );
    for v in verdicts {
        let what = if v.signals == ["SAME"] {
            "SAME as baseline".to_string()
        } else if v.consistent {
            format!("{} in every send", v.signals.join(" + "))
        } else {
            format!("{} in some sends only (unstable)", v.signals.join(" + "))
        };
        s.push_str(&format!("- {}: {what}; {}\n", v.label, v.detail));
    }
    s.push_str(
        "A difference that holds in every send, between payloads that differ only in a condition \
         (1=1 vs 1=2, sleep(0) vs sleep(5)), is evidence; cite those request ids.\n",
    );
    s
}

/// Puts the payload in place of `{{p}}`.
pub fn fill(template: &str, payload: &str) -> String {
    template.replace("{{p}}", payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(id: &str, status: u16, body: &str, ms: u64) -> Sample {
        Sample {
            request_id: id.into(),
            status: Some(status),
            body: body.into(),
            elapsed_ms: ms,
        }
    }

    const ITEM: &str = "Blue mug, ceramic, holds 350 ml, dishwasher safe, ships tomorrow";
    const EMPTY: &str = "No products match your search, try another word";

    #[test]
    fn boolean_blind_shows_as_a_consistent_content_difference() {
        let base = [s("r1", 200, ITEM, 40), s("r2", 200, ITEM, 55)];
        let (n, v) = analyze(
            &base,
            &[
                (
                    "true".into(),
                    vec![s("r3", 200, ITEM, 50), s("r4", 200, ITEM, 45)],
                ),
                (
                    "false".into(),
                    vec![s("r5", 200, EMPTY, 48), s("r6", 200, EMPTY, 52)],
                ),
            ],
        );
        assert_eq!(n.similarity, 1.0);
        assert_eq!(v[0].signals, ["SAME"]);
        assert_eq!(v[1].signals, ["DIFFERS"]);
        assert!(v[1].consistent);
        assert!(v[1].detail.contains("r5, r6"));
    }

    #[test]
    fn noisy_pages_need_a_bigger_difference() {
        // The baseline itself varies (a timestamp and a token per load).
        let a = "Blue mug ceramic 350 ml generated 10:01:02 token a81f";
        let b = "Blue mug ceramic 350 ml generated 10:01:09 token c2d7";
        let base = [s("r1", 200, a, 40), s("r2", 200, b, 40)];
        let n = noise(&base);
        assert!(n.similarity < 1.0);
        let c = "Blue mug ceramic 350 ml generated 10:01:15 token 99aa";
        let (_, v) = analyze(&base, &[("same page".into(), vec![s("r3", 200, c, 40)])]);
        assert_eq!(v[0].signals, ["SAME"], "within the page's own noise");
    }

    #[test]
    fn time_based_needs_every_send_slow() {
        let base = [s("r1", 200, ITEM, 100), s("r2", 200, ITEM, 160)];
        let (_, v) = analyze(
            &base,
            &[
                (
                    "sleep(5)".into(),
                    vec![s("r3", 200, ITEM, 5_120), s("r4", 200, ITEM, 5_090)],
                ),
                (
                    "flaky".into(),
                    vec![s("r5", 200, ITEM, 4_000), s("r6", 200, ITEM, 150)],
                ),
            ],
        );
        assert_eq!(v[0].signals, ["SLOW"]);
        assert!(v[0].consistent);
        assert_eq!(v[1].signals, ["SLOW"]);
        assert!(!v[1].consistent, "one slow send is not evidence");
        let text = report(&base, &noise(&base), &v);
        assert!(text.contains("sleep(5): SLOW in every send"));
        assert!(text.contains("flaky: SLOW in some sends only (unstable)"));
    }

    #[test]
    fn status_changes_count() {
        let base = [s("r1", 200, ITEM, 40), s("r2", 200, ITEM, 40)];
        let (_, v) = analyze(&base, &[("quote".into(), vec![s("r3", 500, ITEM, 40)])]);
        assert_eq!(v[0].signals, ["STATUS"]);
        assert_eq!(fill("/item?id={{p}}&x={{p}}", "1'"), "/item?id=1'&x=1'");
    }
}
