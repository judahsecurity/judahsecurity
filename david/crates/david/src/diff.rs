//! `compare_recorded`: what answers that are already recorded say together,
//! decided by code and without sending anything.
//!
//! A true condition against a false one, a delay against normal times, and
//! where a marker came back in a page. Other tools send such requests too, but
//! a worker often has them already, from a command or a batch.

use david_core::Exchange;

use crate::leads::parameters;
use crate::probe::{Answer, filtered};
use crate::run::Run;
use crate::tools::CompareRecordedInput;

const IDS_MAX: usize = 30;
/// Less than this is not told from a slow moment.
const DELAY_MIN_MS: u64 = 1_000;

fn load(run: &Run, ids: &[String], what: &str) -> Result<Vec<Exchange>, String> {
    if ids.len() > IDS_MAX {
        return Err(format!("{what}: at most {IDS_MAX} requests"));
    }
    let mut out: Vec<Exchange> = Vec::new();
    for id in ids.iter().map(|i| i.trim()) {
        let ex = run
            .ledger
            .get(id)
            .ok_or_else(|| format!("{what}: request {id} does not exist"))?;
        if ex.visit.is_some() || ex.received.is_some() || ex.test.is_some() {
            return Err(format!("{what}: {id} is not a plain request"));
        }
        if ex.status.is_none() {
            return Err(format!("{what}: {id} got no answer"));
        }
        if out.iter().any(|e| e.id == ex.id) {
            return Err(format!("{what}: {id} is given twice"));
        }
        out.push(ex);
    }
    Ok(out)
}

/// The answer with the request's own values left out, so a page that only
/// repeats its input reads as unchanged.
fn answer(ex: &Exchange) -> Answer {
    let sent = parameters(ex);
    let stands: Vec<String> = sent.iter().map(|(n, _)| format!("z{n}")).collect();
    let pairs: Vec<(&str, &str)> = sent
        .iter()
        .zip(&stands)
        .map(|((_, v), s)| (v.as_str(), s.as_str()))
        .collect();
    Answer::of(ex, &pairs)
}

fn ids(all: &[Exchange]) -> String {
    all.iter()
        .map(|e| e.id.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn boolean(base: &[Exchange], yes: &[Exchange], no: &[Exchange]) -> String {
    if base.len() < 2 || no.is_empty() {
        return "condition: not compared (needs 2 baseline_ids, probe_ids with a true condition \
                and false_ids with a false one)"
            .into();
    }
    if let Some(e) = [base, yes, no]
        .into_iter()
        .flatten()
        .find(|e| e.body_truncated)
    {
        return format!("condition: not compared, {} was not kept whole", e.id);
    }
    let normal: Vec<Answer> = base.iter().map(answer).collect();
    if !normal.iter().all(|a| a.alike(&normal[0])) {
        return "condition: cannot tell, the baseline answers differ among themselves".into();
    }
    let like = |all: &[Exchange]| -> Vec<bool> {
        all.iter().map(|e| answer(e).alike(&normal[0])).collect()
    };
    let (t, f) = (like(yes), like(no));
    let (all, none) = (
        |v: &[bool]| v.iter().all(|b| *b),
        |v: &[bool]| !v.iter().any(|b| *b),
    );
    if (all(&t) && none(&f)) || (none(&t) && all(&f)) {
        let odd = if all(&t) { no } else { yes };
        if odd.iter().any(|e| filtered(e.status)) {
            return format!(
                "condition: cannot tell, {} looks refused by a filter, which reads the payload \
                 and not its result",
                ids(odd)
            );
        }
        let few = if yes.len() < 2 || no.len() < 2 {
            " One request a side can be chance: send another pair with other numbers."
        } else {
            ""
        };
        return format!(
            "condition: DECIDES the answer. True conditions ({}) all read {} the baseline, false \
             ones ({}) all {}.{few} verify_sqli can prove it.",
            ids(yes),
            if all(&t) { "like" } else { "unlike" },
            ids(no),
            if all(&t) { "unlike it" } else { "like it" },
        );
    }
    format!(
        "condition: no effect shown. Like the baseline: {} of {} true and {} of {} false ones",
        t.iter().filter(|b| **b).count(),
        t.len(),
        f.iter().filter(|b| **b).count(),
        f.len()
    )
}

fn timing(base: &[Exchange], probes: &[Exchange]) -> String {
    let ms = |all: &[Exchange]| all.iter().map(|e| e.elapsed_ms).collect::<Vec<_>>();
    let (b, p) = (ms(base), ms(probes));
    if b.len() < 2 || p.len() < 2 {
        return "delay: not compared (needs 2 baseline_ids and 2 probe_ids)".into();
    }
    // Times measured in different places do not compare.
    let imported = |all: &[Exchange]| all.iter().filter(|e| e.imported.is_some()).count();
    if ![0, b.len() + p.len()].contains(&(imported(base) + imported(probes))) {
        return "delay: not compared, some were imported and timed elsewhere".into();
    }
    let (low, high) = (b.iter().min().unwrap_or(&0), b.iter().max().unwrap_or(&0));
    let first = p.iter().min().unwrap_or(&0);
    let needed = high + DELAY_MIN_MS.max(2 * (high - low));
    let times = format!("baseline {low} to {high} ms, probes {p:?} ms");
    if *first >= needed {
        format!(
            "delay: every probe was late ({times}). verify_timing tells a delay from a slow page"
        )
    } else {
        format!("delay: none shown ({times})")
    }
}

// ---------- where a marker came back ----------

/// Where in an HTML page a position is.
fn place_in_html(page: &str, at: usize) -> &'static str {
    let b = page.as_bytes();
    let find = |from: usize, what: &str| {
        b[from..]
            .windows(what.len())
            .position(|w| w.eq_ignore_ascii_case(what.as_bytes()))
            .map(|p| from + p)
    };
    let mut i = 0;
    while i < at {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        if b[i..].starts_with(b"<!--") {
            let end = find(i + 4, "-->").unwrap_or(b.len());
            if at < end {
                return "html_comment";
            }
            i = end + 3;
            continue;
        }
        if !b
            .get(i + 1)
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'/')
        {
            i += 1;
            continue;
        }
        let name: String = b[i + 1..]
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase() as char)
            .collect();
        let (mut quote, mut after_equals) = (None, false);
        let mut j = i + 1 + name.len();
        loop {
            if j >= at {
                return match quote {
                    Some(b'"') => "html_attr_double",
                    Some(_) => "html_attr_single",
                    None => "html_tag_unquoted",
                };
            }
            match (quote, b[j]) {
                (Some(q), c) if c == q => quote = None,
                (Some(_), _) => {}
                (None, c @ (b'"' | b'\'')) if after_equals => quote = Some(c),
                (None, b'>') => break,
                _ => {}
            }
            after_equals = b[j] == b'=' || (after_equals && b[j].is_ascii_whitespace());
            j += 1;
        }
        i = j + 1;
        // Nothing in these is read as markup until they end.
        if matches!(name.as_str(), "script" | "style" | "textarea" | "title") {
            let end = find(i, &format!("</{name}")).unwrap_or(b.len());
            if at < end {
                return match name.as_str() {
                    "script" => "script_block",
                    "style" => "style_block",
                    _ => "html_text_only",
                };
            }
            i = end;
        }
    }
    "html_text"
}

/// What an attacker needs unescaped to get out of a place.
fn way_out(place: &str) -> &'static [char] {
    match place {
        "html_text" => &['<'],
        "html_attr_double" => &['"'],
        "html_attr_single" => &['\''],
        "html_tag_unquoted" => &[' ', '>'],
        "script_block" => &['\'', '"', '`', '<'],
        "html_comment" => &['>'],
        "style_block" | "html_text_only" => &['<'],
        _ => &[],
    }
}

/// The characters after the marker's plain start that came back as sent.
fn survived(rest: &str, meta: &str) -> String {
    let mut out = String::new();
    let mut rest = rest;
    for c in meta.chars() {
        if let Some(r) = rest.strip_prefix(c) {
            out.push(c);
            rest = r;
            continue;
        }
        // Skip the escaped form of this one, whatever it is, or nothing if it
        // was removed.
        let code = c as u32;
        let named = match c {
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&quot;",
            '\'' => "&apos;",
            '&' => "&amp;",
            _ => "\0",
        };
        let forms = [
            named.to_string(),
            format!("&#{code};"),
            format!("&#0{code};"),
            format!("&#x{code:x};"),
            format!("&#x{code:X};"),
            format!("\\u{code:04x}"),
            format!("\\u{code:04X}"),
            format!("\\x{code:02x}"),
            format!("\\{c}"),
            format!("%{code:02X}"),
            format!("%{code:02x}"),
        ];
        if let Some(r) = forms.iter().find_map(|f| rest.strip_prefix(f.as_str())) {
            rest = r;
        }
    }
    out
}

const PLACES_MAX: usize = 20;

fn reflections(ex: &Exchange, canary: &str) -> Vec<String> {
    let plain: String = canary
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect();
    let meta = &canary[plain.len()..];
    let kind = ex
        .response_head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();
    let line = |place: &str, rest: &str| {
        let raw = survived(rest, meta);
        let out = way_out(place);
        let note = if out.iter().any(|c| raw.contains(*c)) {
            ", enough to BREAK OUT"
        } else if !out.is_empty() && !out.iter().any(|c| meta.contains(*c)) {
            ", but the marker did not test what breaks out of it"
        } else {
            ""
        };
        let came = match (meta.is_empty(), raw.is_empty()) {
            (true, _) => "as sent".to_string(),
            (_, true) => "no special character as sent".into(),
            _ => format!("{raw} as sent"),
        };
        format!("{} {place}: {came}{note}", ex.id)
    };
    let mut out = Vec::new();
    for l in ex.response_head.lines().skip(1) {
        if let Some(p) = l.find(&plain) {
            let name = l.split(':').next().unwrap_or_default();
            out.push(format!(
                "{} ({name})",
                line("response_header", &l[p + plain.len()..])
            ));
        }
    }
    let body = &ex.response_body;
    for (p, _) in body.match_indices(&plain).take(PLACES_MAX) {
        let place = if kind.contains("json") {
            "json"
        } else if kind.contains("javascript") {
            "script_block"
        } else if kind.contains("html") {
            place_in_html(body, p)
        } else {
            "plain_text"
        };
        out.push(line(place, &body[p + plain.len()..]));
    }
    out
}

pub fn compare(run: &Run, i: CompareRecordedInput) -> Result<String, String> {
    let base = load(run, &i.baseline_ids, "baseline_ids")?;
    let probes = load(run, &i.probe_ids, "probe_ids")?;
    let no = load(run, &i.false_ids, "false_ids")?;
    if probes.is_empty() {
        return Err("give probe_ids".into());
    }
    let canary = i.canary.as_deref().map(str::trim).filter(|c| !c.is_empty());
    if let Some(c) = canary
        && c.chars().take_while(char::is_ascii_alphanumeric).count() < 5
    {
        return Err(
            "canary must start with at least 5 letters or digits, such as david7'\"<>".into(),
        );
    }
    let mut lines = vec![boolean(&base, &probes, &no), timing(&base, &probes)];
    if let Some(c) = canary {
        let mut places: Vec<String> = probes.iter().flat_map(|e| reflections(e, c)).collect();
        let more = places.len().saturating_sub(40);
        places.truncate(40);
        let places = if places.is_empty() {
            "the marker came back nowhere".to_string()
        } else {
            places.join("\n")
        };
        lines.push(format!(
            "marker:\n{}{}",
            run.boundary.wrap("reflections", &places),
            if more > 0 {
                format!("\n{more} more")
            } else {
                String::new()
            }
        ));
    }
    Ok(format!(
        "Read from recorded answers; nothing was sent. Leads, not findings.\n{}",
        lines.join("\n")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_place_in_a_page_is_named() {
        for (page, want) in [
            ("<p>a > b</p>MARK", "html_text"),
            ("<a title='x' href=\"/q?MARK\">", "html_attr_double"),
            ("<a title=\"it's\" href='MARK'>", "html_attr_single"),
            ("<a href=MARK>", "html_tag_unquoted"),
            ("<script>if (a<b) x='MARK'</script>", "script_block"),
            ("<script>1</script><b>MARK", "html_text"),
            ("<!-- <p> MARK -->", "html_comment"),
            ("<TITLE>MARK</title>", "html_text_only"),
            ("é 1 < 2 <b class=\"x\">MARK", "html_text"),
        ] {
            assert_eq!(
                place_in_html(page, page.find("MARK").unwrap()),
                want,
                "{page}"
            );
        }
    }

    #[test]
    fn what_came_back_unescaped_is_told() {
        let meta = "'\"<>";
        assert_eq!(survived("'\"<> and", meta), meta);
        assert_eq!(survived("&#39;\"&lt;>", meta), "\">");
        assert_eq!(survived("\\'\\\"<>", meta), "<>");
        assert_eq!(survived("<>", meta), "<>");
        assert_eq!(survived("", meta), "");
    }
}
