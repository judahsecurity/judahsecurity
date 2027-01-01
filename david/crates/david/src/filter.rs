//! `probe_filter`: a filter in front of the application refuses a payload.
//! Which part does it refuse, and does it read requests as the application
//! does? A weakness that only a filter hides is still there, and a filter that
//! can be walked around is worth reporting with it.

use std::collections::BTreeSet;
use std::sync::Arc;

use david_core::{Exchange, NodeId};

use crate::probe::{Base, Place, clear, code, encoded, filtered, fire};
use crate::run::Run;
use crate::tools::ProbeFilterInput;

const PARTS_MAX: usize = 8;
/// Filters often read only the start of a body.
const PADDING: usize = 16 * 1024;

fn blocked(ex: &Exchange, normal: &Exchange) -> bool {
    ex.status != normal.status
        && (ex.status.is_none() || filtered(ex.status) || ex.status == Some(501))
        || {
            let low = ex.response_body.to_ascii_lowercase();
            let said = [
                "request blocked",
                "access denied",
                "attention required",
                "web application firewall",
                "the requested url was rejected",
            ];
            said.iter().any(|s| low.contains(s))
                && !normal
                    .response_body
                    .to_ascii_lowercase()
                    .contains("access denied")
        }
}

/// Words and signs of a payload, each once.
fn parts(payload: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut word = String::new();
    for c in payload.chars().chain([' ']) {
        if c.is_alphanumeric() || c == '_' {
            word.push(c);
            continue;
        }
        for p in [std::mem::take(&mut word), c.to_string()] {
            if !p.trim().is_empty() && !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

fn mixed_case(s: &str) -> String {
    s.chars()
        .enumerate()
        .map(|(k, c)| {
            if k % 2 == 0 {
                c.to_ascii_lowercase()
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect()
}

/// The payload in other spellings, and what has to be true for each to work.
fn spellings(payload: &str, place: Place) -> Vec<(&'static str, String)> {
    let mut v = vec![("mixed case", mixed_case(payload))];
    if payload.contains(' ') {
        v.push(("line breaks for spaces", payload.replace(' ', "\n")));
        v.push(("tabs for spaces", payload.replace(' ', "\t")));
        v.push(("SQL comments for spaces", payload.replace(' ', "/**/")));
    }
    v.push((
        "encoded twice (works if the application decodes again)",
        encoded(payload),
    ));
    let wide: String = payload
        .chars()
        .map(|c| match c {
            '<' | '>' | '\'' | '"' | '(' | ')' => char::from_u32(c as u32 + 0xFEE0).unwrap_or(c),
            c => c,
        })
        .collect();
    if place != Place::Header {
        v.push((
            "wide signs (works if the application normalises them)",
            wide,
        ));
    } else {
        v.retain(|(n, _)| *n != "line breaks for spaces");
    }
    v.retain(|(_, s)| s != payload);
    v
}

/// The same request put together in a way the filter may read differently.
fn framings(base: &Base, place: Place, param: &str, payload: &str) -> Vec<(&'static str, Base)> {
    let mut v = Vec::new();
    let Ok(with) = base.with(place, param, payload) else {
        return v;
    };
    let text = with
        .body
        .as_ref()
        .and_then(|b| String::from_utf8(b.clone()).ok());
    match (place, text) {
        (Place::Query, _) => {
            let mut b = base.clone();
            b.url.query_pairs_mut().append_pair(param, payload);
            v.push(("sent twice, harmless value first", b));
            let mut b = with.clone();
            let q = b.url.query().unwrap_or_default().to_string();
            b.url
                .set_query(Some(&format!("pad={}&{q}", "a".repeat(6_000))));
            v.push(("after 6 KB of padding", b));
        }
        (Place::Form, Some(text)) => {
            let mut b = with.clone();
            b.body = Some(format!("pad={}&{text}", "a".repeat(PADDING)).into_bytes());
            v.push(("after 16 KB of padding", b));
            let mut b = with.clone();
            let was = base.body.clone().unwrap_or_default();
            b.body = Some(
                format!(
                    "{}&{param}={}",
                    String::from_utf8_lossy(&was),
                    encoded(payload)
                )
                .into_bytes(),
            );
            v.push(("sent twice, harmless value first", b));
        }
        (Place::Json, Some(text)) => {
            let plain = serde_json::to_string(payload).unwrap_or_default();
            let escaped: String = payload
                .encode_utf16()
                .map(|u| format!("\\u{u:04x}"))
                .collect();
            let mut b = with.clone();
            b.body = Some(text.replace(&plain, &format!("\"{escaped}\"")).into_bytes());
            v.push(("JSON escapes", b));
            if let Some(rest) = text.strip_prefix('{') {
                let mut b = with.clone();
                b.body = Some(format!("{{{}{rest}", " ".repeat(PADDING)).into_bytes());
                v.push(("after 16 KB of padding", b));
            }
            let mut b = with.clone();
            b.headers
                .retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
            b.headers.push(("Content-Type".into(), "text/plain".into()));
            v.push(("as text/plain", b));
        }
        _ => {}
    }
    v
}

pub async fn probe(run: &Arc<Run>, intent: NodeId, i: ProbeFilterInput) -> Result<String, String> {
    let base = Base::load(run, &i.request_id)?;
    let (place, _) = base.find(&i.param, i.place.as_deref())?;
    let direct = base.with(place, &i.param, &i.payload)?;
    clear(run, intent, &base, &format!("probe_filter of {}", i.param)).await?;
    let normal = fire(run, intent, &base).await?;
    if normal.status.is_none() || filtered(normal.status) {
        return Ok(format!(
            "nothing decided: the normal request gets {} ({})",
            code(normal.status),
            normal.id
        ));
    }
    let hit = fire(run, intent, &direct).await?;
    if !blocked(&hit, &normal) {
        return Ok(format!(
            "no filter: the payload gets {} ({}), as the application would answer. Normal: {} ({})",
            code(hit.status),
            hit.id,
            code(normal.status),
            normal.id
        ));
    }
    // Filters often block the sender for a while. Then every answer below
    // would be that block.
    let calm = async |rows: &[String]| -> Result<Option<String>, String> {
        let again = fire(run, intent, &base).await?;
        Ok(blocked(&again, &normal).then(|| {
            format!(
                "stopped: the normal request is refused now too ({} {}), so the filter blocks this \
                 sender. Leave this host alone for a while.\n{}",
                again.id,
                code(again.status),
                rows.join("\n")
            )
        }))
    };
    let mut rows = Vec::new();
    if let Some(stop) = calm(&rows).await? {
        return Ok(stop);
    }

    let mut bad = BTreeSet::new();
    let all = parts(&i.payload);
    for p in all.iter().take(PARTS_MAX) {
        let ex = fire(run, intent, &base.with(place, &i.param, p)?).await?;
        if blocked(&ex, &normal) {
            bad.insert(p.clone());
        }
    }
    rows.push(if bad.is_empty() {
        "refused parts: none alone; the filter looks at how they are combined".into()
    } else {
        format!(
            "refused parts: {}",
            bad.iter().cloned().collect::<Vec<_>>().join("  ")
        )
    });
    if let Some(stop) = calm(&rows).await? {
        return Ok(stop);
    }

    let mut tries: Vec<(&str, Base)> = spellings(&i.payload, place)
        .into_iter()
        .filter_map(|(n, v)| Some((n, base.with(place, &i.param, &v).ok()?)))
        .collect();
    tries.extend(framings(&base, place, &i.param, &i.payload));
    let mut through = 0;
    for (name, b) in tries {
        let ex = fire(run, intent, &b).await?;
        let pass = !blocked(&ex, &normal);
        through += usize::from(pass);
        rows.push(format!(
            "{name}: {} ({} {}){}",
            if pass { "PASSES the filter" } else { "refused" },
            ex.id,
            code(ex.status),
            if pass && ex.response_body.contains(&i.payload) {
                ", and the payload comes back as meant"
            } else {
                ""
            }
        ));
    }
    if let Some(stop) = calm(&rows).await? {
        return Ok(stop);
    }
    Ok(format!(
        "a filter refuses the payload ({} {}); normal answer {} {}. {through} way(s) pass it. That \
         is no finding yet: show that the application acts on the payload in that form.\n{}",
        hit.id,
        code(hit.status),
        normal.id,
        code(normal.status),
        run.boundary.wrap("filter", &rows.join("\n"))
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads_are_taken_apart() {
        assert_eq!(
            parts("' OR 1=1 OR"),
            ["'", "OR", "1", "="].map(String::from)
        );
        assert!(
            spellings("a b", Place::Header)
                .iter()
                .all(|(_, s)| !s.contains('\n'))
        );
    }
}
