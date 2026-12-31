//! Whether a value reaches an SQL query as part of it. An unbalanced quote
//! that brings a database error shows it, and so does a condition the database
//! must work out: a true one leaves the answer as it was, a false one changes
//! it. No payload reads or changes data, and none uses OR, which could make a
//! statement match every row.

use std::sync::Arc;

use david_core::inputs::db_error;
use david_core::{Exchange, NodeId};

use super::{Base, sent_lines, status, telling_text};
use crate::identities::similarity;
use crate::run::Run;
use crate::tools::CheckSqliInput;

const MOST: usize = 14;

/// Text put before and after a condition, by where the value sits in a query.
const CONTEXTS: &[(&str, &str, &str)] = &[
    ("a number", "", ""),
    ("a quoted string", "'", " AND '1'='1"),
    ("a search pattern", "%'", " AND '%'='"),
    ("a double-quoted string", "\"", " AND \"1\"=\"1"),
];

/// How a page answers. Many pages repeat what was sent, so the original value
/// is put back where the page repeats the changed one.
struct Page {
    status: Option<u16>,
    text: String,
}

fn page(ex: &Exchange, value: &str, original: &str) -> Page {
    let mut text = ex.response_body.clone();
    if value != original {
        // As it was sent, and as pages usually write it.
        let html = |quote: &'static str| {
            move |v: &str| {
                v.replace('&', "&amp;")
                    .replace('"', "&quot;")
                    .replace('\'', quote)
            }
        };
        let form =
            |v: &str| -> String { url::form_urlencoded::byte_serialize(v.as_bytes()).collect() };
        let writes: [&dyn Fn(&str) -> String; 8] = [
            &|v| v.to_string(),
            &html("'"),
            &html("&#39;"),
            &html("&#039;"),
            &html("&#x27;"),
            &|v| v.replace('\\', "\\\\").replace('"', "\\\""),
            &form,
            &|v| form(v).replace('+', "%20"),
        ];
        for write in writes {
            text = text.replace(&write(value), &write(original));
        }
    }
    Page {
        status: ex.status,
        text,
    }
}

/// `stable`: the unchanged request gave the very same page twice.
fn same(a: &Page, b: &Page, stable: bool) -> bool {
    a.status == b.status && (a.text == b.text || (!stable && similarity(&a.text, &b.text) >= 0.98))
}

fn differs(a: &Page, b: &Page, stable: bool) -> bool {
    a.status != b.status || (a.text != b.text && (stable || similarity(&a.text, &b.text) < 0.95))
}

fn blocked(e: &Exchange) -> bool {
    matches!(e.status, None | Some(403 | 406 | 429))
}

pub async fn check(run: &Arc<Run>, intent: NodeId, i: CheckSqliInput) -> Result<String, String> {
    let base = Base::new(run, intent, &i.request_id)?;
    let input = base.input(&i.parameter, i.location.as_deref())?;
    base.leave("check_sqli", MOST).await?;
    let v = input.value.clone();
    let mut sent: Vec<(String, Exchange)> = Vec::new();
    macro_rules! send {
        ($what:expr, $value:expr) => {{
            let e = base.send_value(&input, $value).await?;
            sent.push(($what.to_string(), e.clone()));
            e
        }};
    }
    let done = |verdict: &str, sent: &[(String, Exchange)]| {
        Ok(format!(
            "check_sqli on {} ({}) of {}: {verdict}\nRequests:\n{}",
            input.name,
            input.place.as_str(),
            base.ex.id,
            sent_lines(sent)
        ))
    };
    let cite = |how: &str, proof: &Exchange, control: &Exchange, quote: Option<&str>| {
        let quote = match quote {
            Some(q) => format!(
                "Quote exactly the text between the markers:\n{}",
                run.boundary.wrap(&base.ex.url, q)
            ),
            None => "No fixed text tells the two answers apart; find one with read_response".into(),
        };
        format!(
            "SHOWN, {how}.\nTo record it: vuln_type sqli, request_ids [\"{}\"], \
             control_request_id \"{}\". {quote}",
            proof.id, control.id
        )
    };

    let first = send!("the value as it was", &v);
    let second = send!("the same again", &v);
    if first.status.is_none() || second.status.is_none() {
        return done("INCONCLUSIVE: the unchanged request gets no answer", &sent);
    }
    if first.status != second.status {
        return done(
            "INCONCLUSIVE: the unchanged request is answered differently each time",
            &sent,
        );
    }

    // An unbalanced quote.
    let mut filtered = 0;
    for q in ["'", "\""] {
        let broken = send!(format!("with {q} added"), &format!("{v}{q}"));
        filtered += usize::from(blocked(&broken));
        let Some(err) = db_error(&broken.response_body).map(str::to_string) else {
            continue;
        };
        if first.contains(&err) || second.contains(&err) {
            continue;
        }
        // Balanced again, the error goes away in a string. In a number it
        // stays, and the unchanged request is the comparison.
        let balanced = send!(format!("with {q}{q} added"), &format!("{v}{q}{q}"));
        let control = if db_error(&balanced.response_body).is_none() && balanced.status.is_some() {
            &balanced
        } else {
            &second
        };
        let how = "an unbalanced quote brings a database error that the control does not have";
        return done(&cite(how, &broken, control, Some(&err)), &sent);
    }

    // Conditions.
    let stable = first.response_body == second.response_body;
    let (one, two) = (page(&first, &v, &v), page(&second, &v, &v));
    if !same(&one, &two, stable) {
        return done(
            "INCONCLUSIVE: no database error is shown, and the page changes by itself too much to \
             compare conditions. check_timing does not depend on the page",
            &sent,
        );
    }
    for (what, close, open) in CONTEXTS {
        let value = |a: u32, b: u32| {
            if close.is_empty() {
                format!("{v} AND {a}={b}")
            } else {
                // The condition stands before the part that takes up the
                // query's own closing quote.
                format!("{v}{close} AND {a}={b}{open}")
            }
        };
        let (yes_v, no_v) = (value(7, 7), value(7, 8));
        let yes = send!(format!("{what}, true condition"), &yes_v);
        filtered += usize::from(blocked(&yes));
        if !same(&page(&yes, &yes_v, &v), &one, stable) {
            continue;
        }
        let no = send!(format!("{what}, false condition"), &no_v);
        if blocked(&no) || !differs(&page(&no, &no_v, &v), &one, stable) {
            continue;
        }
        let (yes2_v, no2_v) = (value(31, 31), value(31, 13));
        let yes2 = send!(format!("{what}, another true condition"), &yes2_v);
        let no2 = send!(format!("{what}, another false condition"), &no2_v);
        if !same(&page(&yes2, &yes2_v, &v), &one, stable)
            || !differs(&page(&no2, &no2_v, &v), &one, stable)
        {
            continue;
        }
        let quote = telling_text(
            &[&yes, &yes2, &first],
            &[&no, &no2],
            &[
                yes_v.as_str(),
                no_v.as_str(),
                yes2_v.as_str(),
                no2_v.as_str(),
            ],
        );
        let how = format!(
            "the target works out conditions in the value ({what}): true ones leave the answer as \
             it was, false ones change it, twice each"
        );
        return done(&cite(&how, &yes, &no, quote.as_deref()), &sent);
    }
    if filtered >= 3 {
        return done(
            &format!(
                "FILTERED: the payloads were refused ({}), so nothing was learned about the query",
                status(&sent[2].1)
            ),
            &sent,
        );
    }
    done(
        "NOT SHOWN: no database error, and conditions change nothing. An injection whose answer \
         never differs is still possible; check_timing finds that one. These requests can be \
         cited in record_dead_end for this parameter once timing is ruled out too",
        &sent,
    )
}
