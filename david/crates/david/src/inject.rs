//! Worker tools that send a bounded set of requests and compare the answers in
//! code: `test_injection`, `try_values` and `probe_body`.

use std::sync::Arc;

use david_core::probe::{
    self, Asked, CONTEXTS, Filled, Normal, Probe, ROUNDS, Runs, Shape, Template, VALUE,
    calculations, database_error, unusable,
};
use david_core::proof::Outcome;
use david_core::{Exchange, NodeId};
use serde_json::Value;

use crate::prove::{ask, ask_one, replayable, send_filled};
use crate::run::{Run, is_safe_method};
use crate::tools::{
    HeaderInput, InjectionKind, ProbeBodyInput, TestInjectionInput, TryValuesInput,
};

const VALUES_MAX: usize = 25;
const BODY_REQUESTS: usize = 40;
/// Requests of one kind of test at most.
const SQL_REQUESTS: usize = 4 + 2 * CONTEXTS.len() + 2 * ROUNDS.len();
const RUN_REQUESTS: usize = 10;

/// A request that has been cleared to be sent, with different values in it.
pub struct Ready<'a> {
    run: &'a Arc<Run>,
    intent: NodeId,
    method: String,
    identity: Option<String>,
    pub template: Template,
}

impl<'a> Ready<'a> {
    /// Checks everything before the first request is sent.
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        run: &'a Arc<Run>,
        intent: NodeId,
        method: String,
        url: String,
        headers: Vec<HeaderInput>,
        body: Option<String>,
        as_identity: Option<&str>,
        (sample, count, what): (&str, usize, &str),
        through: Option<String>,
    ) -> Result<Self, String> {
        let headers = headers.into_iter().map(|h| (h.name, h.value)).collect();
        let template = Template {
            url,
            headers,
            body,
            through,
        };
        let (url, headers, body) = template.fill(sample)?;
        let (_, host) = run.net.check_url(&url)?;
        let texts = [&template.url].into_iter().chain(&template.body);
        let values = template.headers.iter().map(|(_, v)| v);
        if texts.chain(values).any(|t| david_core::callback::wanted(t)) {
            return Err("a callback address cannot be tested here; use http_request for it".into());
        }
        let identity = run.identities.resolve_name(as_identity)?;
        let secrets = run.identities.configured_secrets();
        if replayable(&secrets, &headers, body.as_deref()).is_none()
            || crate::identities::scrub(&url, &secrets) != url
        {
            return Err("the request contains a test account's session; use as_identity".into());
        }
        if !is_safe_method(&method) {
            crate::worker::acquire_mutation_lease(run, intent, &host).await?;
            // No `Write`: a list of permitted writes cannot vet requests this tool varies.
            run.approver
                .approve(
                    format!(
                        "worker n{intent}: up to {count} x {} {url} {what}",
                        method.to_ascii_uppercase(),
                    ),
                    None,
                )
                .await?;
        }
        run.graph
            .lock()
            .expect("graph poisoned")
            .touch_asset(&host, Some(intent));
        Ok(Self {
            run,
            intent,
            method,
            identity: identity.map(|i| i.name.clone()),
            template,
        })
    }

    pub async fn send(&self, filled: Filled) -> Result<Exchange, String> {
        if self.run.control.stopping() {
            return Err("the run is stopping".into());
        }
        let sender = self.run.sender(self.intent);
        let identity = self.identity.as_deref();
        send_filled(&sender, &self.method, identity, filled, |_| {}).await
    }

    /// Sends a value and refuses answers that say nothing about it.
    pub async fn send_value(&self, value: &str) -> Result<Exchange, String> {
        let ex = self.send(self.template.fill(value)?).await?;
        match unusable(&ex) {
            Some(why) => Err(format!("{}: {why}", ex.id)),
            None => Ok(ex),
        }
    }
}

pub fn status(ex: &Exchange) -> String {
    ex.status.map_or("no response".into(), |s| s.to_string())
}

pub fn one_marker(url: &str, headers: &[HeaderInput], body: Option<&str>) -> Result<(), String> {
    let t = Template {
        url: url.into(),
        headers: headers
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect(),
        body: body.map(str::to_string),
        through: None,
    };
    match t.marks() {
        1 => Ok(()),
        n => Err(format!(
            "put {VALUE} in exactly one place of the request; it is in {n}"
        )),
    }
}

// ---------- test_injection ----------

pub async fn test_injection(
    run: &Arc<Run>,
    intent: NodeId,
    i: TestInjectionInput,
) -> Result<String, String> {
    one_marker(&i.url, &i.headers, i.body.as_deref())?;
    if i.normal.is_empty() {
        return Err("normal must be a value that works there".into());
    }
    let wants = |k| i.kinds.contains(&k);
    let sql = i.kinds.is_empty() || wants(InjectionKind::Sql);
    let runs: Vec<Runs> = [
        (InjectionKind::Template, Runs::Template),
        (InjectionKind::Command, Runs::Command),
    ]
    .into_iter()
    .filter(|(k, _)| wants(*k))
    .map(|(_, r)| r)
    .collect();
    let count = if sql { SQL_REQUESTS } else { 0 } + runs.len() * RUN_REQUESTS;
    let r = Ready::new(
        run,
        intent,
        i.method,
        i.url,
        i.headers,
        i.body,
        i.as_identity.as_deref(),
        (&i.normal, count, "with injected values"),
        i.through,
    )
    .await?;
    let mut out = String::new();
    if sql {
        let part = match test_sql(&r, &i.normal, CONTEXTS).await {
            Ok(s) => s,
            Err(why) => format!("SQL: UNCLEAR: {why}. No verdict."),
        };
        out.push_str(&part);
    }
    for kind in runs {
        let name = match kind {
            Runs::Template => "TEMPLATE",
            Runs::Command => "COMMAND",
        };
        let part = match test_runs(&r, kind, &i.normal).await {
            Ok(s) => s,
            Err(why) => format!("UNCLEAR: {why}. No verdict."),
        };
        out.push_str(&format!("\n{name}: {part}"));
    }
    Ok(out.trim_start().to_string())
}

/// Whether a value made the server fail that answers the normal one.
fn breaks(ex: &Exchange, normal: &Exchange) -> bool {
    let fails = |e: &Exchange| e.status.is_some_and(|s| s >= 500);
    fails(ex) && !fails(normal)
}

pub async fn test_sql(
    r: &Ready<'_>,
    normal: &str,
    contexts: &[(&str, &str)],
) -> Result<String, String> {
    let first = r.send_value(normal).await?;
    let closed = match first.status {
        Some(401) => !crate::coverage::signs_in(&first),
        s => matches!(s, Some(400 | 403 | 406)),
    };
    if closed {
        return Err(format!(
            "the normal value itself is refused ({}) [{}], so nothing reaches the application",
            status(&first),
            first.id
        ));
    }
    let second = r.send_value(normal).await?;
    let shapes = [&first, &second].map(|e| Shape::of(e, normal, normal));
    // Only a guide for which contexts to try; the full test compares again.
    let base = Normal::new(shapes.to_vec());
    let mut out = format!(
        "SQL, normal value {} ({}, {} words):\n",
        first.id,
        status(&first),
        shapes[0].len()
    );

    // Said only where nothing stronger is shown.
    let mut hint = String::new();
    let one = r.send_value(&format!("{normal}'")).await?;
    let two = r.send_value(&format!("{normal}''")).await?;
    if database_error(&first).is_none()
        && let Some((product, quote)) = database_error(&one)
    {
        let doubled = match database_error(&two) {
            Some(_) => "two quotes give one as well",
            None => "two quotes do not, so the quote ends a string in the statement",
        };
        out.push_str(&format!(
            "One quote gives a {product} error ({}); {doubled} ({}). If no condition below \
             works, cite {} with quote {quote:?} and control {}.\n",
            one.id, two.id, one.id, first.id
        ));
    } else if breaks(&one, &first) && !breaks(&two, &first) {
        // Without the database's name it may be chance, so once more.
        let again = r.send_value(&format!("{normal}'")).await?;
        let whole = r.send_value(&format!("{normal}''")).await?;
        if breaks(&again, &first) && !breaks(&whole, &first) {
            r.run
                .endpoints
                .lock()
                .expect("endpoints poisoned")
                .note_sign(&again.id);
            hint.push_str(&format!(
                "One quote gives a server error twice ({}, {}); two quotes do not ({}), so the \
                 quote most likely ends a string in a statement. No proof yet: show what the \
                 injection does. Where no condition below changes the answer, as in a login that \
                 finds nobody, try one that is true for every row.\n",
                one.id, again.id, whole.id
            ));
        }
    }

    let base = match base {
        Ok(b) => b,
        // An error of the database shows all the same.
        Err(why) => {
            out.push_str(&format!("{hint}UNCLEAR: {why}."));
            return Ok(out);
        }
    };
    let sender = r.run.sender(r.intent);
    let identity = r.identity.as_deref();
    let mut unclear = Vec::new();
    let mut refused = 0;
    for (context, _) in contexts {
        let probe = Probe {
            template: r.template.clone(),
            normal: normal.into(),
            context: (*context).into(),
            truth: None,
        };
        let shape = |a: &Asked| -> Result<Shape, String> {
            let ex = a.repeat.as_ref().map_err(Clone::clone)?;
            match unusable(ex) {
                Some(why) => Err(format!("{}: {why}", ex.id)),
                None => Ok(Shape::of(ex, &a.value, normal)),
            }
        };
        if r.run.control.stopping() {
            return Err("the run is stopping".into());
        }
        let yes = ask_one(&sender, &r.method, identity, &probe, Some(true)).await;
        if !base.same(&shape(&yes)?) {
            let code = yes.repeat.as_ref().ok().and_then(|e| e.status);
            let is_refusal = matches!(code, Some(401 | 403 | 406));
            refused += usize::from(is_refusal && code != first.status);
            continue;
        }
        let no = ask_one(&sender, &r.method, identity, &probe, Some(false)).await;
        if !base.other(&shape(&no)?) {
            continue;
        }
        let asked = ask(&sender, &r.method, identity, &probe).await;
        let (outcome, why) = probe::judge(&asked, normal);
        if outcome == Outcome::Shown {
            let of = |t: bool| {
                asked
                    .iter()
                    .filter(|a| a.truth == Some(t))
                    .find_map(|a| Some((a.repeat.as_ref().ok()?.id.as_str(), &a.value)))
            };
            let (Some((no, bad)), Some((yes, good))) = (of(false), of(true)) else {
                return Err("the requests were not recorded".into());
            };
            let mut map = r.run.endpoints.lock().expect("endpoints poisoned");
            map.note_sign(no);
            drop(map);
            out.push_str(&format!(
                "INJECTABLE, {context}: {why}.\nTrue: {good} [{yes}]\nFalse: {bad} [{no}]\n\
                 To record it, cite request_ids [{no:?}], leave quotes empty and give \
                 control_request_id {yes:?}; the test is then run again with new numbers."
            ));
            return Ok(out);
        }
        unclear.push(format!("{context}: {why}"));
        // Each full test costs seven requests.
        if unclear.len() == 2 {
            break;
        }
    }
    out.push_str(&hint);
    if unclear.is_empty() && refused > 0 {
        out.push_str(&format!(
            "UNCLEAR: {refused} of {} conditions were refused, so a filter may stand in front and \
             this is not a NO. try_variants looks for a way of writing the request that the filter \
             does not read; give it a refused value from above.",
            contexts.len()
        ));
    } else if unclear.is_empty() {
        out.push_str(
            "NO: no condition changed the answer. If the normal value finds nothing there, this \
             says little; use one that does. An injection that shows only in time needs \
             test_delay.",
        );
    } else {
        out.push_str(&format!("UNCLEAR: {}.", unclear.join("; ")));
    }
    Ok(out)
}

pub async fn test_runs(r: &Ready<'_>, kind: Runs, normal: &str) -> Result<String, String> {
    let control = r.send_value(normal).await?;
    let (values, product) = calculations(kind, normal, rand::random());
    let mut failed = Vec::new();
    for value in values {
        let filled = match r.template.fill(&value) {
            Ok(f) => f,
            // A line break does not fit in a header.
            Err(_) => continue,
        };
        let ex = r.send(filled).await?;
        if let Some(why) = unusable(&ex) {
            // A blocked payload says nothing about the next one, a limit does.
            if ex.status == Some(429) {
                return Err(format!("{}: {why}", ex.id));
            }
            failed.push(ex.id);
            continue;
        }
        if ex.contains(&product) && !control.contains(&product) {
            return Ok(format!(
                "RAN: {value:?} gave {product} [{}], which was not in the request.\nTo record it, \
                 cite request_ids [{:?}] with quote {product:?} and control_request_id {:?}.",
                ex.id, ex.id, control.id
            ));
        }
    }
    let mut s = String::from("NO: no calculation came back. One that runs unseen needs test_delay");
    if !failed.is_empty() {
        s.push_str(&format!(
            ". No usable answer to {}, so those are untested",
            failed.join(", ")
        ));
    }
    Ok(s + ".")
}

// ---------- try_values ----------

/// How a value stands in an answer.
fn echo(ex: &Exchange, value: &str) -> &'static str {
    let special = value.contains(['<', '>', '"', '\'', '&']);
    if value.len() < 3 {
        ""
    } else if ex.contains(value) {
        ", comes back as sent"
    } else if special {
        let html = value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let start = html.split(['"', '\'']).next().unwrap_or("");
        match html != value && start.len() >= 3 && ex.contains(start) {
            true => ", comes back escaped",
            false => "",
        }
    } else {
        ""
    }
}

pub async fn try_values(
    run: &Arc<Run>,
    intent: NodeId,
    i: TryValuesInput,
) -> Result<String, String> {
    one_marker(&i.url, &i.headers, i.body.as_deref())?;
    if i.values.is_empty() || i.values.len() > VALUES_MAX {
        return Err(format!("give 1 to {VALUES_MAX} values"));
    }
    if i.raw && i.through.is_some() {
        return Err("give raw or through, not both".into());
    }
    let r = Ready::new(
        run,
        intent,
        i.method,
        i.url,
        i.headers,
        i.body,
        i.as_identity.as_deref(),
        (
            &i.normal,
            i.values.len() + 2,
            &format!("with values such as {:?}", i.values[0]),
        ),
        i.through,
    )
    .await?;
    // The marker alone decides where a value goes, so each is checked itself.
    let fill = |v: &str| match i.raw {
        true => r.template.fill_raw(v),
        false => r.template.fill(v),
    };
    let first = r.send_value(&i.normal).await?;
    let second = r.send_value(&i.normal).await?;
    let base = Shape::of(&first, &i.normal, &i.normal);
    let noise = base.distance(&Shape::of(&second, &i.normal, &i.normal));
    let mut out = format!(
        "normal {}: {}, {} bytes, {} words, {} ms",
        first.id,
        status(&first),
        first.response_body.len(),
        base.len(),
        first.elapsed_ms
    );
    if noise > 0 {
        out.push_str(&format!(
            "; {noise} words differ between two normal answers, so as many mean nothing"
        ));
    }
    let mut lines = Vec::new();
    let secrets = run.identities.configured_secrets();
    for (n, v) in i.values.iter().enumerate() {
        let short: String = v.chars().take(80).collect();
        let result = match fill(v) {
            Ok((url, h, b)) => {
                if crate::identities::scrub(v, &secrets) != *v {
                    Err("not sent: it is a test account's session".into())
                } else {
                    r.send((url, h, b)).await
                }
            }
            Err(e) => Err(e),
        };
        let ex = match result {
            Ok(ex) => ex,
            Err(e) => {
                lines.push(format!("{short:?}: {e}"));
                continue;
            }
        };
        let shape = Shape::of(&ex, v, &i.normal);
        let d = base.distance(&shape);
        let differs = match (ex.status == first.status, d <= noise) {
            (true, true) => "same as normal".to_string(),
            _ => {
                let new = shape.new_words(&base, 6);
                let new = match new.is_empty() {
                    true => String::new(),
                    false => format!(", new: {}", new.join(" ")),
                };
                format!("{d} words differ{new}")
            }
        };
        let db = database_error(&ex)
            .map(|(p, _)| format!(", {p} error"))
            .unwrap_or_default();
        lines.push(format!(
            "{} {short:?}: {}, {} bytes, {} ms, {differs}{}{db}",
            ex.id,
            status(&ex),
            ex.response_body.len(),
            ex.elapsed_ms,
            echo(&ex, v),
        ));
        if ex.status == Some(429) {
            let left = i.values.len() - n - 1;
            lines.push(format!("stopped at a rate limit; {left} values not sent"));
            break;
        }
    }
    Ok(format!(
        "{out}\n{}",
        run.boundary.wrap("try_values", &lines.join("\n"))
    ))
}

// ---------- probe_body ----------

/// The changed bodies of a probe, with what was changed.
fn variants(
    body: &serde_json::Map<String, Value>,
    extra: &[(String, Value)],
) -> Vec<(String, Value)> {
    let with = |k: &str, v: Value| {
        let mut b = body.clone();
        b.insert(k.to_string(), v);
        Value::Object(b)
    };
    // The extra fields first: they are what was asked for by name.
    let mut out: Vec<(String, Value)> = extra
        .iter()
        .map(|(k, v)| (format!("{k} added as {v}"), with(k, v.clone())))
        .collect();
    for k in body.keys() {
        let mut b = body.clone();
        b.remove(k);
        out.push((format!("{k} left out"), Value::Object(b)));
    }
    for k in body.keys() {
        out.push((format!("{k} as null"), with(k, Value::Null)));
    }
    for (k, v) in body {
        let (name, other) = match v {
            Value::Object(_) | Value::Array(_) => ("text", Value::from("x")),
            _ => ("an object", serde_json::json!({ "x": 1 })),
        };
        out.push((format!("{k} as {name}"), with(k, other)));
    }
    out
}

pub async fn probe_body(
    run: &Arc<Run>,
    intent: NodeId,
    i: ProbeBodyInput,
) -> Result<String, String> {
    let Ok(Value::Object(body)) = serde_json::from_str::<Value>(&i.body) else {
        return Err("body must be a JSON object that the endpoint accepts".into());
    };
    let mut extra = Vec::new();
    for e in &i.extra {
        let value = serde_json::from_str(&e.value).unwrap_or(Value::from(e.value.as_str()));
        if body.contains_key(&e.name) {
            return Err(format!("{} is in the body already", e.name));
        }
        extra.push((e.name.clone(), value));
    }
    let mut todo = variants(&body, &extra);
    let left_out = todo.len().saturating_sub(BODY_REQUESTS - 2);
    todo.truncate(BODY_REQUESTS - 2);
    let mut headers = i.headers;
    if !headers
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("content-type"))
    {
        headers.push(HeaderInput {
            name: "Content-Type".into(),
            value: "application/json".into(),
        });
    }
    let r = Ready::new(
        run,
        intent,
        i.method,
        i.url,
        headers,
        Some(i.body.clone()),
        i.as_identity.as_deref(),
        ("", todo.len() + 2, "with changed fields in the body"),
        None,
    )
    .await?;
    let send = |body: String| {
        let (url, headers) = (r.template.url.clone(), r.template.headers.clone());
        r.send((url, headers, Some(body.into_bytes())))
    };
    let first = send(i.body.clone()).await?;
    if let Some(why) = unusable(&first) {
        return Err(format!("{}: {why}", first.id));
    }
    if first.status.is_some_and(|s| s >= 400) {
        return Err(format!(
            "the body as given is answered {} [{}]; give one that works",
            status(&first),
            first.id
        ));
    }
    let second = send(i.body.clone()).await?;
    let base = Shape::of(&first, "", "");
    let noise = base.distance(&Shape::of(&second, "", ""));
    let mut lines = Vec::new();
    for (n, (what, changed)) in todo.iter().enumerate() {
        let ex = match send(changed.to_string()).await {
            Ok(ex) => ex,
            Err(e) => {
                lines.push(format!("{what}: {e}"));
                continue;
            }
        };
        let shape = Shape::of(&ex, "", "");
        let taken = ex.status.is_some_and(|s| s < 400);
        let new = shape.new_words(&base, 8).join(" ");
        let echoed = extra.get(n).is_some_and(|(k, _)| {
            let named = format!("{k:?}");
            ex.response_body.contains(&named) && !first.response_body.contains(&named)
        });
        let mut line = format!("{} {what}: {}", ex.id, status(&ex));
        if taken && (ex.status != first.status || base.distance(&shape) > noise) {
            line.push_str(", accepted, answer differs");
        } else if taken {
            line.push_str(", accepted, same answer");
        } else {
            line.push_str(", refused");
        }
        if echoed {
            line.push_str(", THE ANSWER NOW HAS THIS FIELD");
        }
        if !new.is_empty() {
            line.push_str(&format!(", new: {new}"));
        }
        lines.push(line);
        if ex.status == Some(429) {
            let left = todo.len() - n - 1;
            lines.push(format!("stopped at a rate limit; {left} changes not sent"));
            break;
        }
    }
    if left_out > 0 {
        lines.push(format!("{left_out} more changes were not tried"));
    }
    Ok(format!(
        "normal {}: {}. {}\n{}",
        first.id,
        status(&first),
        match noise {
            0 => "It answers the same way twice.".to_string(),
            n => format!("{n} words differ between two normal answers."),
        },
        run.boundary.wrap("probe_body", &lines.join("\n"))
    ))
}
