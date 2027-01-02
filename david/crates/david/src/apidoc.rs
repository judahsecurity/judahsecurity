//! API descriptions: OpenAPI 3 and Swagger 2, as JSON or YAML, that the target
//! serves or the operator gives.
//!
//! A description says what its author wrote. It adds endpoints to the map and
//! remarks to the leads; it shows nothing about how the server behaves.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::endpoints::{Found, verb};
use crate::run::Run;

const FILE_MAX: u64 = 8 * 1024 * 1024;
const OPERATIONS_MAX: usize = 2_000;
/// How deep the fields of a body are followed.
const DEPTH_MAX: usize = 4;
const FIELDS_MAX: usize = 60;

static YAML: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^["']?(?:openapi|swagger)["']?\s*:"#).expect("valid pattern")
});

/// Reads a description. `None` if the text is something else.
pub fn parse(text: &str) -> Option<Value> {
    let t = text.trim_start_matches('\u{feff}').trim_start();
    let doc: Value = if t.starts_with('{') {
        if !t.contains("\"paths\"") {
            return None;
        }
        serde_json::from_str(t).ok()?
    } else if YAML.is_match(t) {
        serde_yaml_ng::from_str(t).ok()?
    } else {
        return None;
    };
    doc["paths"].is_object().then_some(doc)
}

/// Follows references within the document, not to other files.
fn resolve<'a>(doc: &'a Value, mut v: &'a Value) -> &'a Value {
    for _ in 0..8 {
        let Some(r) = v["$ref"].as_str().and_then(|r| r.strip_prefix('#')) else {
            break;
        };
        let Some(next) = doc.pointer(r) else { break };
        v = next;
    }
    v
}

/// Names of a body's fields. Only the top level can be sent on its own, so a
/// nested one is left to the document.
fn fields(doc: &Value, schema: &Value, depth: usize, out: &mut BTreeSet<String>) {
    if depth > DEPTH_MAX || out.len() >= FIELDS_MAX {
        return;
    }
    let s = resolve(doc, schema);
    out.extend(
        s["properties"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, _)| k.clone())
            .take(FIELDS_MAX),
    );
    for k in ["allOf", "oneOf", "anyOf"] {
        for part in s[k].as_array().into_iter().flatten().take(20) {
            fields(doc, part, depth + 1, out);
        }
    }
    if s["items"].is_object() {
        fields(doc, &s["items"], depth + 1, out);
    }
}

/// Where the paths start: a path, or a URL when the server is named in full.
fn base_of(doc: &Value) -> String {
    let server = &doc["servers"][0];
    let base = match server["url"].as_str() {
        Some(u) => {
            let mut u = u.to_string();
            for (k, v) in server["variables"].as_object().into_iter().flatten() {
                if let Some(d) = v["default"].as_str() {
                    u = u.replace(&format!("{{{k}}}"), d);
                }
            }
            u
        }
        None => {
            let path = doc["basePath"].as_str().unwrap_or("");
            match doc["host"].as_str() {
                Some(h) if !h.is_empty() => {
                    let https = doc["schemes"]
                        .as_array()
                        .is_none_or(|s| s.is_empty() || s.iter().any(|s| s == "https"));
                    format!("{}://{h}{path}", if https { "https" } else { "http" })
                }
                _ => path.to_string(),
            }
        }
    };
    let base = base.trim_end_matches('/');
    if base.is_empty() || base.starts_with('/') || base.starts_with("http") {
        base.to_string()
    } else {
        format!("/{}", base.trim_start_matches("./"))
    }
}

struct Operation {
    method: String,
    path: String,
    params: BTreeSet<String>,
    /// `None` when the document says nothing about authentication at all.
    open: Option<bool>,
    deprecated: bool,
}

fn operations(doc: &Value) -> Vec<Operation> {
    let has_schemes = [
        &doc["components"]["securitySchemes"],
        &doc["securityDefinitions"],
    ]
    .iter()
    .any(|s| s.as_object().is_some_and(|o| !o.is_empty()));
    // `security: []`, or one alternative without a requirement, needs none.
    let open = |s: &Value| {
        s.as_array().is_none_or(|a| {
            a.is_empty()
                || a.iter()
                    .any(|r| r.as_object().is_some_and(|o| o.is_empty()))
        })
    };
    let mut out = Vec::new();
    for (path, item) in doc["paths"].as_object().into_iter().flatten() {
        let item = resolve(doc, item);
        for (m, op) in item.as_object().into_iter().flatten() {
            let Some(method) = verb(m) else { continue };
            if out.len() >= OPERATIONS_MAX {
                return out;
            }
            let mut params = BTreeSet::new();
            for p in [&item["parameters"], &op["parameters"]]
                .into_iter()
                .filter_map(Value::as_array)
                .flatten()
            {
                let p = resolve(doc, p);
                // Swagger 2 gives a body as a parameter with a made-up name.
                if p["in"] == "body" {
                    fields(doc, &p["schema"], 0, &mut params);
                } else {
                    params.extend(p["name"].as_str().map(str::to_string));
                }
            }
            for c in resolve(doc, &op["requestBody"])["content"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
            {
                fields(doc, &c["schema"], 0, &mut params);
            }
            let security = if op["security"].is_array() {
                &op["security"]
            } else {
                &doc["security"]
            };
            out.push(Operation {
                method,
                path: path.clone(),
                params,
                open: has_schemes.then(|| open(security)),
                deprecated: op["deprecated"] == true,
            });
        }
    }
    out
}

pub fn endpoints(doc: &Value) -> Vec<Found> {
    under(doc, &base_of(doc))
}

fn under(doc: &Value, base: &str) -> Vec<Found> {
    operations(doc)
        .into_iter()
        .map(|o| Found {
            method: Some(o.method),
            url: format!("{base}{}", o.path),
            params: o.params,
        })
        .collect()
}

/// Text from a file somebody else wrote, as it may stand in a graph title:
/// one line, and nothing that reads as more than a name.
pub fn plain(s: &str, max: usize) -> String {
    let s: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || " ._/:-+(){},".contains(*c))
        .take(max)
        .collect();
    s.trim().to_string()
}

/// What the document says that is worth a test.
pub fn remarks(doc: &Value) -> Vec<String> {
    let ops = operations(doc);
    let list = |f: &dyn Fn(&Operation) -> bool| -> Vec<String> {
        ops.iter()
            .filter(|o| f(o))
            .map(|o| format!("{} {}", o.method, plain(&o.path, 100)))
            .collect()
    };
    let mut out = Vec::new();
    for (what, mut all) in [
        (
            "changes data and declares no authentication",
            list(&|o| o.open == Some(true) && o.method != "GET"),
        ),
        (
            "is marked as deprecated, so its checks may be old",
            list(&|o| o.deprecated),
        ),
    ] {
        let more = all.len().saturating_sub(15);
        all.truncate(15);
        for o in &all {
            out.push(format!("{o} {what}"));
        }
        if more > 0 {
            out.push(format!("{more} more operations: {what}"));
        }
    }
    out
}

/// `openapi.yaml`, or `https://app.example.com/api/v2=openapi.yaml`.
pub struct Given {
    doc: Value,
    base: Option<Url>,
    name: String,
}

pub fn read(arg: &str) -> Result<Given> {
    let (base, file) = match arg.split_once('=') {
        Some((b, f)) if b.starts_with("http://") || b.starts_with("https://") => {
            (Some(Url::parse(b).context("the address of the API")?), f)
        }
        _ => (None, arg),
    };
    let size = std::fs::metadata(file)
        .with_context(|| format!("reading {file}"))?
        .len();
    if size > FILE_MAX {
        bail!("{file} is larger than {} MB", FILE_MAX / 1024 / 1024);
    }
    let text = std::fs::read_to_string(file).with_context(|| format!("reading {file}"))?;
    let doc = parse(&text)
        .with_context(|| format!("{file} is no OpenAPI or Swagger description that can be read"))?;
    let name = Path::new(file)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(Given { doc, base, name })
}

/// Adds the operations to the endpoint map before the run starts. Returns
/// what was done, in one line.
pub fn import(run: &Run, g: &Given) -> Result<String> {
    let base = match &g.base {
        Some(b) => b.as_str().trim_end_matches('/').to_string(),
        None => base_of(&g.doc),
    };
    let target = Url::parse(&format!("https://{}/", run.target))?;
    let at = target.join(&format!("{base}/"))?;
    if run.net.check_url(at.as_str()).is_err() {
        bail!(
            "{} describes {at}, which is not in scope. If the API is elsewhere, say where: \
             --api-doc https://host/base={}",
            g.name,
            g.name
        );
    }
    let found = under(&g.doc, &base);
    let n = found.len();
    run.endpoints.lock().expect("endpoints poisoned").add_from(
        &target,
        &format!("the API description {}", plain(&g.name, 60)),
        found,
        |h| run.scope.allows(h),
    );
    let host = at.host_str().unwrap_or_default().to_string();
    let remarks = remarks(&g.doc);
    let mut detail = format!(
        "Its operations are in list_endpoints with their parameters. It says what its author \
         wrote, not what the server does. Base: {}",
        plain(at.as_str(), 200)
    );
    for r in &remarks {
        detail.push_str(&format!("\n- {r}"));
    }
    let mut graph = run.graph.lock().expect("graph poisoned");
    graph.discover_asset(&host);
    graph.add_fact(
        david_core::ExplorationGraph::GOAL,
        &format!(
            "The operator gave an API description of {n} operation(s); {} remark(s) in its detail",
            remarks.len()
        ),
        &detail,
        Some(host),
    );
    Ok(format!("{n} operation(s) at {at}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_and_old_swagger_are_read() {
        let yaml = "# ours\nopenapi: 3.0.1\nservers:\n- url: https://{env}.a.test/v2/\n  variables:\n    env: {default: api}\n\
            security: [{key: []}]\ncomponents:\n  securitySchemes: {key: {type: http}}\n  schemas:\n\
            \x20   Base: {properties: {id: {}}}\n    User: {allOf: [{$ref: '#/components/schemas/Base'}, {properties: {role: {}}}]}\n\
            paths:\n  /users/{uid}:\n    parameters: [{name: uid, in: path}]\n    put:\n      requestBody: {content: {application/json: {schema: {$ref: '#/components/schemas/User'}}}}\n\
            \x20     responses: {200: {description: ok}}\n  /signup:\n    post: {security: [], deprecated: true}\n";
        let doc = parse(yaml).unwrap();
        let e = endpoints(&doc);
        assert_eq!(e[0].url, "https://api.a.test/v2/users/{uid}");
        assert_eq!(
            e[0].params.iter().map(String::as_str).collect::<Vec<_>>(),
            ["id", "role", "uid"]
        );
        let r = remarks(&doc);
        assert_eq!(r.len(), 2, "{r:?}");
        assert!(r[0].starts_with("POST /signup changes data and declares no authentication"));

        let old = r##"{"swagger":"2.0","host":"a.test","basePath":"/api","schemes":["http"],
            "definitions":{"P":{"properties":{"pet":{}}}},
            "paths":{"/pets":{"post":{"parameters":[{"in":"body","name":"body",
                "schema":{"$ref":"#/definitions/P"}}]}}}}"##;
        let doc = parse(old).unwrap();
        let e = endpoints(&doc);
        assert_eq!(e[0].url, "http://a.test/api/pets");
        assert!(e[0].params.contains("pet") && !e[0].params.contains("body"));
        // Nothing is said about authentication, so nothing follows from it.
        assert!(remarks(&doc).is_empty());
        for no in ["openapi: [", "hello: 1", "{\"paths\": 1}", "<html>"] {
            assert!(parse(no).is_none(), "{no}");
        }
    }

    #[test]
    fn a_document_that_grows_or_loops_ends() {
        let mut bomb = String::from("openapi: 3.0.0\na0: &a0 [x, x]\n");
        for n in 1..40 {
            bomb.push_str(&format!("a{n}: &a{n} [*a{}, *a{}]\n", n - 1, n - 1));
        }
        bomb.push_str("paths: {}\n");
        assert!(parse(&bomb).is_none());
        let doc = parse(
            r##"{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"j":{"schema":
            {"$ref":"#/components/schemas/A"}}}}}}},"components":{"schemas":{"A":{"allOf":
            [{"$ref":"#/components/schemas/A"},{"$ref":"#/components/schemas/A"}]},
            "B":{"$ref":"#/components/schemas/B"}}}}"##,
        )
        .unwrap();
        assert_eq!(endpoints(&doc).len(), 1);
    }
}
