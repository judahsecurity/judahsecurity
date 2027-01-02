//! `try_variants`: which ways of writing a request pass a filter and still
//! reach the application. The ways are `david_core::variant`.

use std::sync::Arc;

use david_core::probe::{Normal, Shape, unusable};
use david_core::variant::names;
use david_core::{Exchange, NodeId};

use crate::inject::{Ready, one_marker, status};
use crate::run::Run;
use crate::tools::TryVariantsInput;

const WORKS_MAX: usize = 4;

/// Whether an answer looks like a filter and not like the application.
fn is_refusal(ex: &Exchange, normal: &Exchange) -> bool {
    match ex.status {
        // Some filters cut the connection.
        None => ex.error.is_some(),
        Some(s) => {
            Some(s) != normal.status
                && matches!(
                    s,
                    400 | 403
                        | 404
                        | 405
                        | 406
                        | 409
                        | 412
                        | 418
                        | 419
                        | 422
                        | 451
                        | 493
                        | 501
                        | 999
                        | 300..=399
                )
        }
    }
}

pub async fn try_variants(
    run: &Arc<Run>,
    intent: NodeId,
    i: TryVariantsInput,
) -> Result<String, String> {
    one_marker(&i.url, &i.headers, i.body.as_deref())?;
    let mut r = Ready::new(
        run,
        intent,
        i.method,
        i.url,
        i.headers,
        i.body,
        i.as_identity.as_deref(),
        (
            &i.normal,
            50,
            &format!("written in other ways, with {:?}", i.refused),
        ),
        None,
    )
    .await?;
    let (first, second) = (
        r.send_value(&i.normal).await?,
        r.send_value(&i.normal).await?,
    );
    let shape = |ex: &Exchange, sent: &str| Shape::of(ex, sent, &i.normal);
    let base = Normal::new(vec![shape(&first, &i.normal), shape(&second, &i.normal)])?;
    let other = r.send_value(&i.other).await?;
    let as_other = shape(&other, &i.other);
    // The page tells the two values apart by what it shows, or by repeating them.
    let repeats = |ex: &Exchange| ex.contains(&i.other);
    let by_echo = repeats(&other) && !repeats(&first);
    let by_page = base.other(&as_other);
    if !by_echo && !by_page {
        return Err(format!(
            "normal [{}] and other [{}] get the same answer; without two values the application \
             tells apart, nothing shows whether it reads a variant",
            first.id, other.id
        ));
    }
    let blocked = r.send(r.template.fill(&i.refused)?).await?;
    if !is_refusal(&blocked, &first) {
        return Err(format!(
            "the refused value is answered {} [{}], which does not look like a filter; test it as \
             it is",
            status(&blocked),
            blocked.id
        ));
    }
    let as_blocked = shape(&blocked, &i.refused);
    let (mut lines, mut works, mut stopped, mut stood) = (Vec::new(), Vec::new(), 0, 0);
    let all = names(&r.template);
    for how in &all {
        r.template.through = Some(how.to_string());
        let Ok(filled) = r.template.fill(&i.refused) else {
            continue;
        };
        let ex = r.send(filled).await?;
        if matches!(ex.status, Some(429 | 502..=504)) {
            lines.push(format!("{} {how}: {}; stopped here", ex.id, status(&ex)));
            break;
        }
        let same = ex.status == blocked.status && shape(&ex, &i.refused).distance(&as_blocked) <= 6;
        if same || is_refusal(&ex, &first) || matches!(ex.status, Some(411 | 413..=415)) {
            stopped += 1;
            continue;
        }
        stood += 1;
        // Past the filter. Does the application read the value from it?
        let (n, o) = (r.template.fill(&i.normal)?, r.template.fill(&i.other)?);
        let (n, o) = (r.send(n).await?, r.send(o).await?);
        let read = unusable(&n).is_none()
            && unusable(&o).is_none()
            && base.same(&shape(&n, &i.normal))
            && o.status == other.status
            && shape(&o, &i.other).distance(&as_other) <= base.noise
            && (by_page || (repeats(&o) && !repeats(&n)));
        lines.push(match read {
            true => {
                works.push(*how);
                format!(
                    "{} WORKS: {how:?}: the refused value gets {}",
                    ex.id,
                    status(&ex)
                )
            }
            false => format!(
                "{} {how}: passes, but the application does not read the value from it [{}, {}]",
                ex.id, n.id, o.id
            ),
        });
        if works.len() == WORKS_MAX {
            break;
        }
    }
    let head = match works.first() {
        Some(how) => format!(
            "WORKS. The filter lets the value through and the application still reads it. Give \
             through: {how:?} to test_injection or try_values to go on. Passing the filter is no \
             finding by itself; it needs a weakness behind it."
        ),
        None if stood > 0 => "NO: some variants pass the filter, but the application does not \
                              read them."
            .into(),
        None => format!(
            "NO: all {stopped} variants were refused as well. The filter reads them too; look for \
             a value it does not know with try_values."
        ),
    };
    if lines.is_empty() {
        lines.push("no variant got through".into());
    }
    Ok(format!(
        "{head}\nnormal {} [{}], other [{}], refused {} [{}].\n{}",
        status(&first),
        first.id,
        other.id,
        status(&blocked),
        blocked.id,
        run.boundary.wrap("try_variants", &lines.join("\n"))
    ))
}
