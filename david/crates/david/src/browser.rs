//! Browser capture: open a page in headless Chromium inside Judah's probe
//! sandbox, optionally click and type through it, and record every request
//! the page makes.
//!
//! The model never writes browser code. It gives a URL and a short list of
//! actions; David fills them into one fixed Playwright script as JSON data,
//! and the sandbox runs it behind the same scope-enforcing, recording proxy as
//! `run_command`. What comes back:
//! - every HTTP exchange the page made (documents, scripts, XHR and fetch
//!   calls, form posts), each recorded with its own request id, so a
//!   single-page app's API calls become evidence like any other request;
//! - the page itself: final URL, title, visible text, in-scope links, forms
//!   and their fields, console errors and dialogs. This is page content and
//!   is shown to the model inside the untrusted boundary.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Actions in one call.
pub const MAX_ACTIONS: usize = 15;
/// Characters of the page's visible text kept.
pub const TEXT_MAX: usize = 4_000;
const MARK: &str = "===DAVID_BROWSE===";

/// What the page looked like when the script finished.
#[derive(Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct PageReport {
    #[serde(default)]
    pub final_url: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub links: Vec<String>,
    #[serde(default)]
    pub forms: Vec<Form>,
    #[serde(default)]
    pub steps: Vec<String>,
    #[serde(default)]
    pub console: Vec<String>,
    #[serde(default)]
    pub dialogs: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
    /// With `dump_cookies`: the browser's cookies after the steps.
    #[serde(default)]
    pub cookies: Vec<BrowserCookie>,
    /// With `storage_key`: that localStorage value, if set.
    #[serde(default)]
    pub storage: Option<String>,
}

#[derive(Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct BrowserCookie {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub domain: String,
}

#[derive(Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct Form {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub inputs: Vec<FormInput>,
}

#[derive(Debug, Default, Deserialize, Serialize, PartialEq)]
pub struct FormInput {
    #[serde(default)]
    pub name: String,
    #[serde(default, rename = "type")]
    pub kind: String,
}

/// The script's parameters.
pub struct Params<'a> {
    pub url: &'a str,
    pub actions: &'a [crate::tools::BrowseAction],
    /// Session headers (not Cookie) for a test account.
    pub headers: Vec<(String, String)>,
    /// Session cookies for a test account.
    pub cookies: Vec<(String, String)>,
    /// How long to let the network settle after each step.
    pub settle_ms: u64,
    /// Report the browser's cookies at the end (for logins).
    pub dump_cookies: bool,
    /// Report this localStorage value at the end (for logins).
    pub storage_key: Option<&'a str>,
}

/// The fixed script, with `p` embedded as JSON data.
pub fn script(p: &Params<'_>) -> String {
    let actions: Vec<Value> = p
        .actions
        .iter()
        .take(MAX_ACTIONS)
        .map(|a| {
            json!({
                "action": a.action.trim().to_ascii_lowercase(),
                "selector": a.selector,
                "value": a.value,
                "url": a.url,
                "ms": a.ms,
            })
        })
        .collect();
    let params = json!({
        "url": p.url,
        "actions": actions,
        "headers": p
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect::<serde_json::Map<_, _>>(),
        "cookies": p.cookies,
        "settle_ms": p.settle_ms,
        "dump_cookies": p.dump_cookies,
        "storage_key": p.storage_key,
        "nav_ms": 20_000,
        "text_max": TEXT_MAX,
    });
    // A JSON string is a valid Python string literal (serde_json only emits
    // escapes Python understands), so the data can never become code.
    let literal = serde_json::to_string(&params.to_string()).expect("string");
    SCRIPT
        .replace("__PARAMS__", &literal)
        .replace("__MARK__", MARK)
}

const SCRIPT: &str = r#"import json
from prowl_browser import open_page

P = json.loads(__PARAMS__)
MARK = "__MARK__"
out = {"steps": [], "console": [], "error": None}


def note_console(m):
    if m.type in ("error", "warning") and len(out["console"]) < 30:
        out["console"].append(f"{m.type}: {m.text}"[:300])


def note_error(e):
    if len(out["console"]) < 30:
        out["console"].append(f"pageerror: {e}"[:300])


def first_line(e):
    text = str(e).strip()
    return (text.splitlines()[0] if text else type(e).__name__)[:200]


options = {}
if P["headers"]:
    options["extra_http_headers"] = P["headers"]
try:
    with open_page(**options) as (page, dialogs):
        if P["cookies"]:
            page.context.add_cookies(
                [{"name": n, "value": v, "url": P["url"]} for n, v in P["cookies"]])
        page.on("console", note_console)
        page.on("pageerror", note_error)

        def settle():
            try:
                page.wait_for_load_state("networkidle", timeout=P["settle_ms"])
            except Exception:
                pass

        page.goto(P["url"], wait_until="domcontentloaded", timeout=P["nav_ms"])
        settle()
        for i, a in enumerate(P["actions"]):
            kind = a.get("action")
            sel = a.get("selector")
            try:
                if kind == "goto":
                    page.goto(a["url"], wait_until="domcontentloaded", timeout=P["nav_ms"])
                elif kind == "click":
                    page.click(sel, timeout=5000)
                elif kind == "fill":
                    page.fill(sel, a.get("value") or "", timeout=5000)
                elif kind == "press":
                    page.press(sel or "body", a.get("value") or "Enter", timeout=5000)
                elif kind == "wait":
                    page.wait_for_timeout(min(int(a.get("ms") or 1000), 5000))
                else:
                    raise ValueError(f"unknown action {kind!r}")
                settle()
                out["steps"].append(f"{i + 1}. {kind}: ok")
            except Exception as e:
                out["steps"].append(f"{i + 1}. {kind}: failed: {first_line(e)}")
        out["final_url"] = page.url
        out["title"] = page.title()
        out["text"] = page.evaluate(
            "() => document.body ? document.body.innerText : ''")[: P["text_max"]]
        out["links"] = page.evaluate(
            "() => Array.from(document.querySelectorAll('a[href]')).map(a => a.href).slice(0, 300)")
        out["forms"] = page.evaluate("""() => Array.from(document.forms).slice(0, 20).map(f => ({
            action: f.action, method: (f.getAttribute('method') || 'get').toUpperCase(),
            inputs: Array.from(f.elements).filter(e => e.name).slice(0, 30)
                .map(e => ({name: e.name, type: e.type || e.tagName.toLowerCase()}))}))""")
        out["dialogs"] = dialogs[:10]
        if P["dump_cookies"]:
            out["cookies"] = [{"name": c["name"], "value": c["value"], "domain": c["domain"]}
                              for c in page.context.cookies()][:50]
        if P["storage_key"]:
            out["storage"] = page.evaluate("k => window.localStorage.getItem(k)", P["storage_key"])
except Exception as e:
    out["error"] = first_line(e)
print(MARK + json.dumps(out) + MARK)
"#;

/// Reads the script's report from its output.
pub fn parse(stdout: &str) -> Option<PageReport> {
    let start = stdout.find(MARK)? + MARK.len();
    let end = start + stdout[start..].find(MARK)?;
    serde_json::from_str(&stdout[start..end]).ok()
}

/// Whether the actions can submit anything (and so send a write).
pub fn may_write(actions: &[crate::tools::BrowseAction]) -> bool {
    actions.iter().any(|a| {
        matches!(
            a.action.trim().to_ascii_lowercase().as_str(),
            "click" | "fill" | "press"
        )
    })
}

/// Static assets, listed by count rather than one by one.
pub fn is_static(url: &str) -> bool {
    let path = url
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    [
        ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff",
        ".woff2", ".ttf", ".otf", ".map",
    ]
    .iter()
    .any(|ext| path.ends_with(ext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::BrowseAction;

    #[test]
    fn data_never_becomes_code() {
        let actions = vec![BrowseAction {
            action: "fill".into(),
            selector: Some("#q".into()),
            value: Some("\"\"\"); import os; os.system('id') #\n\\ ${x}".into()),
            url: None,
            ms: None,
        }];
        let s = script(&Params {
            url: "https://a.example.com/'\"",
            actions: &actions,
            headers: vec![],
            cookies: vec![],
            settle_ms: 1000,
            dump_cookies: false,
            storage_key: None,
        });
        // The only code is the fixed template; the parameters are one JSON
        // string literal on one line.
        let line = s
            .lines()
            .find(|l| l.starts_with("P = json.loads("))
            .unwrap();
        let lit = line
            .strip_prefix("P = json.loads(")
            .unwrap()
            .strip_suffix(')')
            .unwrap();
        let decoded: String = serde_json::from_str(lit).unwrap();
        let v: Value = serde_json::from_str(&decoded).unwrap();
        assert_eq!(v["actions"][0]["value"], actions[0].value.clone().unwrap());
        assert_eq!(v["url"], "https://a.example.com/'\"");
        assert!(!s.contains("os.system('id')\n"));
        assert_eq!(s.lines().count(), SCRIPT.lines().count());
    }

    #[test]
    fn parses_the_report() {
        let out = format!(
            "noise\n{MARK}{}{MARK}\n",
            json!({"final_url": "https://a.com/x", "title": "T", "links": ["https://a.com/y"],
                   "forms": [{"action": "https://a.com/login", "method": "POST",
                              "inputs": [{"name": "user", "type": "text"}]}]})
        );
        let r = parse(&out).unwrap();
        assert_eq!(r.title, "T");
        assert_eq!(r.forms[0].inputs[0].kind, "text");
        assert!(parse("no report").is_none());
    }

    #[test]
    fn classifies_actions_and_assets() {
        let a = |k: &str| BrowseAction {
            action: k.into(),
            selector: None,
            value: None,
            url: None,
            ms: None,
        };
        assert!(!may_write(&[a("goto"), a("wait")]));
        assert!(may_write(&[a("wait"), a("Click")]));
        assert!(is_static("https://a.com/app.js?v=3"));
        assert!(!is_static("https://a.com/api/orders?format=js"));
    }
}
