//! Asks a GraphQL endpoint for its schema and lists what can be called, in a
//! form a worker can plan from: a full introspection answer is far too long.

use david_core::Exchange;
use serde_json::Value;

use crate::probes::Template;

const QUERY: &str = "query{__schema{queryType{name}mutationType{name}subscriptionType{name}\
    types{name kind fields(includeDeprecated:true){name args{name type{...T}}type{...T}}\
    inputFields{name type{...T}}}}}\
    fragment T on __Type{name kind ofType{name kind ofType{name kind ofType{name}}}}";

/// Operations and types listed.
const LINES_MAX: usize = 150;

/// The request for the schema, as GET or POST.
pub fn request(t: &Template, method: &str) -> Result<Template, String> {
    let mut out = t.clone();
    out.method = method.into();
    if method == "GET" {
        let mut url = url::Url::parse(&t.url).map_err(|e| format!("invalid URL: {e}"))?;
        url.query_pairs_mut().append_pair("query", QUERY);
        out.url = url.into();
        out.body = None;
        // Some servers refuse a GET that a form on another site could send.
        out.headers
            .push(("Apollo-Require-Preflight".into(), "true".into()));
    } else {
        out.body = Some(serde_json::json!({ "query": QUERY }).to_string());
        out.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
        out.headers
            .push(("Content-Type".into(), "application/json".into()));
    }
    Ok(out)
}

fn type_name(t: &Value) -> String {
    match (t["name"].as_str(), t["kind"].as_str()) {
        (Some(n), _) => n.to_string(),
        (None, Some("LIST")) => format!("[{}]", type_name(&t["ofType"])),
        (None, Some("NON_NULL")) => format!("{}!", type_name(&t["ofType"])),
        _ => "?".into(),
    }
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

/// What the schema offers, or `None` if the answer holds no schema.
pub fn describe(ex: &Exchange) -> Option<String> {
    let v: Value = serde_json::from_str(&ex.response_body).ok()?;
    let schema = v.pointer("/data/__schema")?;
    let types = list(&schema["types"]);
    let roots: Vec<(&str, &str)> = [
        ("query", "queryType"),
        ("mutation", "mutationType"),
        ("subscription", "subscriptionType"),
    ]
    .into_iter()
    .filter_map(|(kind, key)| Some((kind, schema[key]["name"].as_str()?)))
    .collect();
    let fields = |t: &Value, key: &str| {
        list(&t[key])
            .iter()
            .map(|f| {
                let of = |x: &Value| {
                    format!(
                        "{}: {}",
                        x["name"].as_str().unwrap_or("?"),
                        type_name(&x["type"])
                    )
                };
                let args: Vec<String> = list(&f["args"]).iter().map(of).collect();
                match args.is_empty() {
                    true => of(f),
                    false => format!(
                        "{}({}): {}",
                        f["name"].as_str().unwrap_or("?"),
                        args.join(", "),
                        type_name(&f["type"])
                    ),
                }
            })
            .collect::<Vec<_>>()
    };
    let mut lines = Vec::new();
    for (kind, name) in &roots {
        for t in types.iter().filter(|t| t["name"] == **name) {
            lines.extend(fields(t, "fields").iter().map(|f| format!("{kind} {f}")));
        }
    }
    for t in types {
        let name = t["name"].as_str().unwrap_or_default();
        if name.starts_with("__") || roots.iter().any(|(_, r)| *r == name) {
            continue;
        }
        let of = match t["kind"].as_str() {
            Some("OBJECT" | "INTERFACE") => fields(t, "fields"),
            Some("INPUT_OBJECT") => fields(t, "inputFields"),
            _ => continue,
        };
        lines.push(format!("type {name} {{ {} }}", of.join(", ")));
    }
    let more = lines.len().saturating_sub(LINES_MAX);
    lines.truncate(LINES_MAX);
    if more > 0 {
        lines.push(format!(
            "{more} more; read_response with find shows any of them"
        ));
    }
    Some(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_type_is_written_as_in_a_schema() {
        let t = serde_json::json!({ "kind": "NON_NULL", "name": null, "ofType":
            { "kind": "LIST", "name": null, "ofType": { "kind": "OBJECT", "name": "Order" } } });
        assert_eq!(type_name(&t), "[Order]!");
    }

    #[test]
    fn the_schema_is_asked_for_either_way() {
        let t = Template {
            method: String::new(),
            url: "http://a.example.com/graphql?x=1".into(),
            headers: vec![],
            body: None,
            identity: None,
        };
        let get = request(&t, "GET").unwrap();
        assert!(get.url.contains("x=1&query=query") && get.body.is_none());
        let post = request(&t, "POST").unwrap();
        assert!(post.body.unwrap().contains("__schema"));
    }
}
