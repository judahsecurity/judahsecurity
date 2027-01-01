//! `probe_body`: what a JSON endpoint checks in its body, read from how it
//! answers when a field is missing, has another type, or is new.

use std::sync::Arc;

use david_core::{Exchange, NodeId};
use rand::RngExt as _;
use serde_json::{Map, Value, json};

use crate::probe::{Answer, Base, clear, code, db_error, filtered, fire, token};
use crate::run::Run;
use crate::tools::ProbeBodyInput;

const FIELDS_MAX: usize = 12;
const NAMES_MAX: usize = 12;
const REQUESTS_MAX: usize = 60;

const COMMON: &[&str] = &[
    "id", "role", "isAdmin", "is_admin", "admin", "user_id", "userId", "owner_id", "status",
    "verified", "price", "balance",
];

fn pointer(at: &str) -> String {
    if at.is_empty() {
        String::new()
    } else {
        format!("/{}", at.replace('.', "/"))
    }
}

/// A value of the same kind that no earlier request held.
fn fresh(v: &Value) -> Value {
    match v {
        Value::String(s) => match s.split_once('@') {
            Some((_, domain)) => format!("{}@{domain}", token()).into(),
            None => format!("{s}{}", token()).into(),
        },
        Value::Number(_) => rand::rng().random_range(1_000_000..9_000_000).into(),
        other => other.clone(),
    }
}

/// Values of other JSON types than `v`.
fn other_types(v: &Value) -> Vec<(&'static str, Value)> {
    let all = [
        ("string", json!("zq")),
        ("number", json!(7)),
        ("object", json!({"zq": 1})),
        ("array", json!(["zq"])),
        ("null", Value::Null),
    ];
    let mine = match v {
        Value::String(_) => "string",
        Value::Number(_) => "number",
        Value::Object(_) => "object",
        Value::Array(_) => "array",
        _ => "null",
    };
    all.into_iter().filter(|(t, _)| *t != mine).collect()
}

struct Prober<'a> {
    run: &'a Arc<Run>,
    intent: NodeId,
    base: Base,
    doc: Value,
    at: String,
    unique: Vec<String>,
    sent: usize,
    /// Values of the last request that no other held.
    made: Vec<String>,
}

impl Prober<'_> {
    /// Sends the body after `change` was made to the object under test.
    async fn ask(
        &mut self,
        change: impl FnOnce(&mut Map<String, Value>),
    ) -> Result<Exchange, String> {
        let mut doc = self.doc.clone();
        let o = doc
            .pointer_mut(&pointer(&self.at))
            .and_then(Value::as_object_mut)
            .expect("checked before");
        self.made.clear();
        for u in &self.unique {
            if let Some(v) = o.get_mut(u) {
                *v = fresh(v);
                self.made
                    .push(v.as_str().map_or(v.to_string(), str::to_string));
            }
        }
        change(o);
        let mut b = self.base.clone();
        b.body = Some(doc.to_string().into_bytes());
        self.sent += 1;
        fire(self.run, self.intent, &b).await
    }

    fn room(&self, n: usize) -> bool {
        self.sent + n < REQUESTS_MAX
    }
}

fn ok(ex: &Exchange) -> bool {
    matches!(ex.status, Some(200..=399))
}

fn refused(ex: &Exchange) -> bool {
    matches!(ex.status, Some(400..=499)) && !filtered(ex.status)
}

pub async fn probe(run: &Arc<Run>, intent: NodeId, i: ProbeBodyInput) -> Result<String, String> {
    let base = Base::load(run, &i.request_id)?;
    let doc = base.json().ok_or("the request has no JSON body")?;
    let at = i.object.unwrap_or_default();
    let object = doc
        .pointer(&pointer(&at))
        .and_then(Value::as_object)
        .ok_or("there is no object there in the body")?
        .clone();
    let names: Vec<String> = if i.names.is_empty() {
        COMMON.iter().map(|s| s.to_string()).collect()
    } else {
        i.names
    };
    if names.len() > NAMES_MAX {
        return Err(format!("at most {NAMES_MAX} names"));
    }
    clear(run, intent, &base, "probe_body, up to 60 requests").await?;
    let mut p = Prober {
        run,
        intent,
        base,
        doc,
        at,
        unique: i.unique,
        sent: 0,
        made: Vec::new(),
    };
    let first = p.ask(|_| {}).await?;
    let second = p.ask(|_| {}).await?;
    if !ok(&first) {
        return Ok(format!(
            "nothing decided: the request itself is refused now ({} {})",
            first.id,
            code(first.status)
        ));
    }
    if !ok(&second) {
        return Ok(format!(
            "nothing decided: sent a second time, the request is refused ({} {}). If a field must \
             be new each time, name it in unique",
            second.id,
            code(second.status)
        ));
    }

    let mut rows = Vec::new();
    let mut left = Vec::new();
    for (k, (name, value)) in object.iter().enumerate() {
        if k >= FIELDS_MAX || !p.room(7) {
            left.push(name.clone());
            continue;
        }
        let gone = p.ask(|o| drop(o.remove(name))).await?;
        let need = match &gone {
            e if refused(e) => "REQUIRED",
            e if ok(e) => "not required",
            e if filtered(e.status) => "filtered",
            _ => "unclear",
        };
        let mut row = format!("{name}: {need} ({} {})", gone.id, code(gone.status));
        let (mut taken, mut broke) = (Vec::new(), Vec::new());
        for (t, v) in other_types(value) {
            let ex = p.ask(|o| drop(o.insert(name.clone(), v))).await?;
            if ok(&ex) {
                taken.push(format!("{t} {}", ex.id));
            } else if matches!(ex.status, Some(500..)) {
                let e = db_error(&ex.response_body).map(|e| format!(": {e}"));
                broke.push(format!("{t} {}{}", ex.id, e.unwrap_or_default()));
            }
        }
        if taken.is_empty() && broke.is_empty() {
            row.push_str("; its type is checked");
        }
        if !taken.is_empty() {
            row.push_str(&format!("; also takes {}", taken.join(", ")));
        }
        if !broke.is_empty() {
            row.push_str(&format!("; SERVER ERROR for {}", broke.join(", ")));
        }
        rows.push(row);
    }

    let mut known = Vec::new();
    for name in names.iter().filter(|n| !object.contains_key(*n)) {
        if !p.room(5) {
            left.push(name.clone());
            continue;
        }
        // A value of the kind the name suggests, and the same under a name
        // that nobody knows.
        let value = |t: &str| -> Value {
            let low = name.to_ascii_lowercase();
            if low.starts_with("is") || low.contains("admin") || low == "verified" {
                true.into()
            } else if low.ends_with("id") || low == "price" || low == "balance" {
                rand::rng().random_range(1_000_000..9_000_000).into()
            } else {
                t.into()
            }
        };
        let look = |ex: &Exchange, names: &[&str], v: &Value, made: &[String]| {
            let text = v.as_str().map_or(v.to_string(), str::to_string);
            let text = if v.is_boolean() { String::new() } else { text };
            let mut sent = vec![(text.as_str(), "zvalue")];
            sent.extend(made.iter().map(|m| (m.as_str(), "zmade")));
            Answer::of(ex, &sent).without(names)
        };
        let mut same = 0;
        let mut ids = Vec::new();
        let mut status = None;
        for _ in 0..2 {
            let (odd, v1, v2) = (format!("x{}", token()), value(&token()), value(&token()));
            let a = p.ask(|o| drop(o.insert(name.clone(), v1.clone()))).await?;
            let left = look(&a, &[name, &odd], &v1, &p.made);
            let c = p.ask(|o| drop(o.insert(odd.clone(), v2.clone()))).await?;
            let right = look(&c, &[name, &odd], &v2, &p.made);
            same += usize::from(left.alike(&right));
            ids.push(format!("{} against {}", a.id, c.id));
            status = a.status;
            if same > 0 {
                break; // Once alike, it is not known apart.
            }
        }
        if same == 0 {
            known.push(format!(
                "{name}: RECOGNIZED, answered unlike an unknown name ({}), {}",
                code(status),
                ids.join(", ")
            ));
        }
    }
    let end = p.ask(|_| {}).await?;

    let mut s = format!("{} requests. ", p.sent);
    if end.status != first.status {
        s.push_str(&format!(
            "Careful: the unchanged request got {} at the end ({}), so the rows may mislead. ",
            code(end.status),
            end.id
        ));
    }
    s.push_str("Leads, not findings.\n");
    if known.is_empty() {
        rows.push(
            "No added name was answered unlike an unknown one. The target may still store it: read \
             the object back."
                .into(),
        );
    }
    rows.extend(known);
    s.push_str(&run.boundary.wrap("body", &rows.join("\n")));
    if !left.is_empty() {
        s.push_str(&format!("\nNot checked: {}", left.join(", ")));
    }
    Ok(s)
}
