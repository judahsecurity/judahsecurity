//! What a GraphQL endpoint tells and allows: its schema, hints about field
//! names, several operations in one request, and queries that another site can
//! send. Only queries are sent, never a mutation.

use std::sync::Arc;

use david_core::{Exchange, NodeId, Replayable};
use serde_json::{Value, json};

use super::{sent_lines, status};
use crate::run::Run;
use crate::tools::CheckGraphqlInput;

const MOST: usize = 6;
const OPERATIONS_SHOWN: usize = 80;
const SCHEMA: &str = "query{__schema{queryType{...o}mutationType{...o}}}fragment o on __Type{name \
    fields{name args{name type{...t}}type{...t}}}fragment t on __Type{name kind ofType{name kind \
    ofType{name kind}}}";

/// `[Order!]` and the like, without the wrapping.
fn type_name(t: &Value) -> String {
    let mut t = t;
    loop {
        if let Some(n) = t["name"].as_str() {
            return n.into();
        }
        if t["ofType"].is_null() {
            return "?".into();
        }
        t = &t["ofType"];
    }
}

fn operations(schema: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for (kind, key) in [("mutation", "mutationType"), ("query", "queryType")] {
        for f in schema[key]["fields"].as_array().into_iter().flatten() {
            let args: Vec<String> = f["args"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|a| {
                    format!(
                        "{}: {}",
                        a["name"].as_str().unwrap_or("?"),
                        type_name(&a["type"])
                    )
                })
                .collect();
            out.push(format!(
                "{kind} {}({}): {}",
                f["name"].as_str().unwrap_or("?"),
                args.join(", "),
                type_name(&f["type"])
            ));
        }
    }
    out
}

fn body(ex: &Exchange) -> Value {
    serde_json::from_str(&ex.response_body).unwrap_or(Value::Null)
}

fn answers_typename(v: &Value) -> bool {
    v["data"]["__typename"].is_string()
}

pub async fn check(run: &Arc<Run>, intent: NodeId, i: CheckGraphqlInput) -> Result<String, String> {
    let (mut url, host) = run.net.check_url(&i.url)?;
    url.set_query(None);
    url.set_fragment(None);
    let who = run
        .identities
        .resolve_name(i.as_identity.as_deref())?
        .map(|w| w.name.clone());
    let what = format!("worker n{intent}: check_graphql, up to {MOST} x POST {url} (queries only)");
    // A query only reads, but it is a POST, and the policy goes by method.
    let post = crate::worker::leave_to_write(run, intent, &host, what)
        .await
        .is_ok();

    let sender = run.sender(intent);
    let mut sent: Vec<(String, Exchange)> = Vec::new();
    macro_rules! send {
        ($what:expr, $method:expr, $url:expr, $ctype:expr, $body:expr) => {{
            let text: Option<String> = $body;
            let mut headers = vec![("Accept".to_string(), "application/json".to_string())];
            if text.is_some() {
                headers.push(("Content-Type".into(), $ctype.into()));
            }
            let recipe = Replayable::new(headers, text.as_deref().map(str::as_bytes));
            let e = crate::prove::deliver(&sender, $method, $url, &recipe, who.as_deref()).await?;
            run.graph
                .lock()
                .expect("graph poisoned")
                .touch_asset(&e.host, Some(intent));
            sent.push(($what.to_string(), e.clone()));
            e
        }};
    }
    let by_get = |q: &str| {
        let mut u = url.clone();
        u.query_pairs_mut().append_pair("query", q);
        u.to_string()
    };
    const JSON: &str = "application/json";
    macro_rules! ask {
        ($what:expr, $q:expr) => {
            if post {
                send!($what, "POST", url.as_str(), JSON, Some(json!({ "query": $q }).to_string()))
            } else {
                send!($what, "GET", &by_get($q), "", None)
            }
        };
    }

    let first = ask!("a query for the root type's name", "{__typename}");
    if !answers_typename(&body(&first)) {
        let hint = if post {
            ""
        } else {
            " Only GET was tried, as this run may not send POST; many servers take only POST."
        };
        return Ok(format!(
            "check_graphql on {url}: INCONCLUSIVE: this does not answer as a GraphQL endpoint ({}).{hint}\nRequests:\n{}",
            status(&first),
            sent_lines(&sent)
        ));
    }
    let mut found = Vec::new();
    let mut shown = String::new();
    let schema = ask!("introspection", SCHEMA);
    let ops = operations(&body(&schema)["data"]["__schema"]);
    if ops.is_empty() {
        found.push("Introspection is refused or gives nothing.".to_string());
        let typo = ask!("a misspelled field", "{__typenam}");
        if typo.response_body.contains("Did you mean") {
            found.push(format!(
                "Errors suggest real field names ({}), so the schema can be guessed name by name.",
                typo.id
            ));
        }
    } else {
        found.push(format!(
            "Introspection is open: {} operations. That is a finding of info or low severity by \
             itself (vuln_type graphql, request_ids [\"{}\"], control_request_id \"{}\", quotes \
             [\"\\\"__schema\\\"\"]). Its use is the list below: test operations that take an id or \
             change something with compare_identities.",
            ops.len(),
            schema.id,
            first.id
        ));
        let mut list = ops[..ops.len().min(OPERATIONS_SHOWN)].join("\n");
        if ops.len() > OPERATIONS_SHOWN {
            list.push_str(&format!("\n... {} more", ops.len() - OPERATIONS_SHOWN));
        }
        shown = format!("\nOperations:\n{}", run.boundary.wrap(url.as_str(), &list));
    }
    if post {
        let two = json!([{ "query": "{__typename}" }, { "query": "{__typename}" }]).to_string();
        let batch = send!(
            "two queries in one request",
            "POST",
            url.as_str(),
            JSON,
            Some(two)
        );
        if body(&batch)
            .as_array()
            .is_some_and(|a| a.len() == 2 && a.iter().all(answers_typename))
        {
            found.push(format!(
                "Several operations fit in one request ({}): a limit counted per request, such as \
                 on login attempts, may be passed that way.",
                batch.id
            ));
        }
        let form = "query=%7B__typename%7D".to_string();
        let ctype = "application/x-www-form-urlencoded";
        let form = send!("a query as a form", "POST", url.as_str(), ctype, Some(form));
        if answers_typename(&body(&form)) {
            found.push(format!(
                "Form posts are accepted ({}): if the session is a cookie without SameSite, another \
                 site can send mutations (CSRF).",
                form.id
            ));
        }
    }
    Ok(format!(
        "check_graphql on {url} as {}:\n{}{shown}\nRequests:\n{}",
        who.as_deref().unwrap_or("anonymous"),
        found
            .iter()
            .map(|f| format!("- {f}"))
            .collect::<Vec<_>>()
            .join("\n"),
        sent_lines(&sent)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operations_are_listed_with_types() {
        let s = json!({ "queryType": { "fields": [{
            "name": "order",
            "args": [{ "name": "id", "type": { "name": null, "kind": "NON_NULL", "ofType": { "name": "ID" } } }],
            "type": { "name": "Order" }
        }] }, "mutationType": null });
        assert_eq!(operations(&s), ["query order(id: ID): Order"]);
        assert!(operations(&Value::Null).is_empty());
    }
}
