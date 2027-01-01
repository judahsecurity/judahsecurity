//! `verify_graphql`: what a GraphQL endpoint tells about its schema, and which
//! limits it sets. Only queries are sent, never a mutation.

use std::sync::{Arc, LazyLock};

use david_core::{Exchange, NodeId};
use regex::Regex;
use serde_json::{Value, json};

use crate::probe::{Base, clear, fire};
use crate::run::{Run, WritePolicy};
use crate::tools::VerifyGraphqlInput;

const SCHEMA: &str = "{__schema{queryType{name}mutationType{name}subscriptionType{name}types{kind name \
    fields{name args{name type{...T}}type{...T}}}}}fragment T on __Type{kind name ofType{kind name \
    ofType{kind name ofType{kind name}}}}";
const SCHEMA_SHOWN: usize = 5_000;
const ALIASES: usize = 100;
const BATCH: usize = 10;
const DEPTH: usize = 30;

static SUGGESTS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)did you mean[^\n}]{0,160}").expect("valid pattern"));

/// `[User!]!` of a type as introspection writes it.
fn type_name(t: &Value) -> String {
    match t["kind"].as_str() {
        Some("NON_NULL") => format!("{}!", type_name(&t["ofType"])),
        Some("LIST") => format!("[{}]", type_name(&t["ofType"])),
        _ => t["name"].as_str().unwrap_or("?").to_string(),
    }
}

/// The fields of the query, mutation and subscription types, one per line.
fn operations(schema: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for root in ["queryType", "mutationType", "subscriptionType"] {
        let Some(name) = schema[root]["name"].as_str() else {
            continue;
        };
        let types = schema["types"].as_array().into_iter().flatten();
        for f in types
            .filter(|t| t["name"] == name)
            .flat_map(|t| t["fields"].as_array().into_iter().flatten())
        {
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
                "{} {}({}): {}",
                root.trim_end_matches("Type"),
                f["name"].as_str().unwrap_or("?"),
                args.join(", "),
                type_name(&f["type"])
            ));
        }
    }
    out
}

fn json_of(ex: &Exchange) -> Value {
    serde_json::from_str(&ex.response_body).unwrap_or_default()
}

fn code(ex: &Exchange) -> String {
    ex.status.map_or("no answer".into(), |s| s.to_string())
}

/// A query `depth` levels deep that the server validates and never resolves.
fn nested(depth: usize) -> String {
    format!(
        "{{__typename __schema @include(if:false){{types{}{{name}}{}}}}}",
        "{fields{type".repeat(depth),
        "}}".repeat(depth)
    )
}

pub async fn verify(
    run: &Arc<Run>,
    intent: NodeId,
    i: VerifyGraphqlInput,
) -> Result<String, String> {
    let (url, _) = run.net.check_url(&i.url)?;
    // A POST needs the write policy, whatever it carries.
    let post = run.approver.policy() != WritePolicy::Deny;
    let base = Base {
        method: if post { "POST" } else { "GET" }.into(),
        url,
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("Accept".into(), "application/json".into()),
        ],
        body: None,
        identity: run.identities.resolve_name(i.as_identity.as_deref())?,
    };
    clear(run, intent, &base, "verify_graphql (queries only)").await?;
    let send = async |body: Value| -> Result<Exchange, String> {
        let mut b = base.clone();
        if post {
            b.body = Some(body.to_string().into_bytes());
        } else {
            let q = body["query"].as_str().unwrap_or_default();
            b.url.query_pairs_mut().append_pair("query", q);
        }
        fire(run, intent, &b).await
    };
    let query = async |q: &str| send(json!({ "query": q })).await;

    let hello = query("{__typename}").await?;
    if !json_of(&hello)["data"]["__typename"].is_string() {
        return Ok(format!(
            "no GraphQL answer to {{__typename}}: {} -> {}{}",
            hello.id,
            code(&hello),
            if post {
                ""
            } else {
                ". It was sent as GET since writes are denied; many servers take only POST"
            }
        ));
    }
    let mut lines = vec![format!("GraphQL answers ({})", hello.id)];

    let ex = query(SCHEMA).await?;
    let doc = json_of(&ex);
    let schema = &doc["data"]["__schema"];
    let mut shown = String::new();
    if schema["types"].is_array() {
        let ops = operations(schema);
        lines.push(format!(
            "introspection: open ({}), {} types, {} operations",
            ex.id,
            schema["types"].as_array().map_or(0, Vec::len),
            ops.len()
        ));
        for (n, op) in ops.iter().enumerate() {
            if shown.len() + op.len() > SCHEMA_SHOWN {
                shown.push_str(&format!(
                    "{} more; read_response {} with find",
                    ops.len() - n,
                    ex.id
                ));
                break;
            }
            shown.push_str(op);
            shown.push('\n');
        }
    } else {
        let part = query("{__type(name:\"Query\"){name fields{name}}}").await?;
        lines.push(if json_of(&part)["data"]["__type"].is_object() {
            format!(
                "introspection: partial. __schema is refused ({}), __type answers ({})",
                ex.id, part.id
            )
        } else {
            format!("introspection: refused ({} {})", ex.id, code(&ex))
        });
    }

    // A name close to common ones, and one close to nothing as the control.
    let close = query("{usr userss nod me1 produts}").await?;
    let far = query("{zqkvxwjqpzk}").await?;
    lines.push(
        match (
            SUGGESTS.find(&close.response_body),
            SUGGESTS.is_match(&far.response_body),
        ) {
            (Some(m), false) => {
                shown.push_str(m.as_str());
                format!(
                    "suggestions: errors name fields that exist ({}), so the schema can be guessed",
                    close.id
                )
            }
            _ => format!("suggestions: none seen ({})", close.id),
        },
    );

    let aliases: String = (0..ALIASES).map(|n| format!("a{n}:__typename ")).collect();
    let ex = query(&format!("{{{aliases}}}")).await?;
    let got = json_of(&ex)["data"].as_object().map_or(0, |o| o.len());
    lines.push(format!(
        "aliases: {} ({})",
        if got == ALIASES {
            format!(
                "{ALIASES} in one query are answered, so a limit per request does not limit tries"
            )
        } else {
            "limited or refused".into()
        },
        ex.id
    ));
    if post {
        let many: Vec<Value> = (0..BATCH)
            .map(|_| json!({"query": "{__typename}"}))
            .collect();
        let ex = send(Value::Array(many)).await?;
        let got = json_of(&ex).as_array().map_or(0, Vec::len);
        lines.push(format!(
            "batches: {} ({})",
            if got == BATCH {
                format!("{BATCH} queries in one request are answered")
            } else {
                "not supported or limited".into()
            },
            ex.id
        ));
    }
    let ex = query(&nested(DEPTH)).await?;
    lines.push(format!(
        "nesting: {} ({})",
        if json_of(&ex)["data"].is_object() {
            format!("{DEPTH} levels pass validation")
        } else {
            "limited or refused".into()
        },
        ex.id
    ));
    let mut s = lines.join("\n");
    s.push_str(
        "\nAn open schema or a missing limit is an observation, not a vulnerability. Test the \
         operations: compare_identities on those that take an id, and mutations an ordinary \
         account should not reach.",
    );
    if !shown.is_empty() {
        s.push('\n');
        s.push_str(&run.boundary.wrap("GraphQL schema", &shown));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nesting_is_balanced() {
        let q = nested(2);
        assert_eq!(
            q,
            "{__typename __schema @include(if:false){types{fields{type{fields{type{name}}}}}}}"
        );
        assert_eq!(q.matches('{').count(), q.matches('}').count());
    }

    #[test]
    fn operations_with_arguments() {
        let s = json!({
            "queryType": {"name": "Query"}, "mutationType": null,
            "types": [{"name": "Query", "fields": [{
                "name": "user",
                "args": [{"name": "id", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "ID"}}}],
                "type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "User"}}
            }]}]
        });
        assert_eq!(operations(&s), ["query user(id: ID!): [User]"]);
    }
}
