//! Browser steps for David's workers.
//!
//! A worker does not write a script: it sends a list of [`Step`]s. The
//! `david-browser` program runs them in headless Chromium inside Judah's
//! probe sandbox and prints a [`Report`]. David and the program share these
//! types, so what the model is offered is exactly what the program accepts.

mod browser;
mod cdp;
mod live;

pub use browser::run;
pub use live::{Ask, Frame, Input};

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const MAX_STEPS: usize = 40;
/// Bytes of text all steps of a job may carry.
pub const MAX_STEP_BYTES: usize = 60_000;
/// Bytes of one step's result.
pub const MAX_RESULT_BYTES: usize = 4_000;
/// Bytes of a whole report, below what the sandbox returns of a job's output.
pub const MAX_REPORT_BYTES: usize = 16_000;
/// Bytes of session changes a report may carry.
const MAX_SESSION_BYTES: usize = 9_000;
/// The sandbox cuts a job's output at 20,000 characters.
const MAX_OUTPUT_BYTES: usize = 19_500;
pub const MAX_WAIT_MS: u64 = 15_000;

/// One browser action. Selectors are CSS selectors and act on the first match.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// Go to an http or https URL and wait for it to load.
    Open { url: String },
    /// Click an element with a real mouse event. If that opens a tab, later steps act on it.
    Click { selector: String },
    /// Replace the value of an input, textarea or select, or tick a checkbox with "true" or "false".
    Fill { selector: String, text: String },
    /// Press one key where the focus is: Enter, Tab, Escape, or a single character.
    Press { key: String },
    /// Wait until an element exists, or for a number of milliseconds. Give one of them.
    Wait {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selector: Option<String>,
        /// Milliseconds, at most 15000. With a selector, how long to wait for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ms: Option<u64>,
    },
    /// Read the page as rendered: the visible text of an element, or of the whole page.
    Read {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selector: Option<String>,
        /// Return the element's current HTML instead of its text.
        #[serde(default)]
        html: bool,
    },
    /// List the page's links, buttons, fields and forms, with selectors for other steps.
    Elements,
    /// Evaluate a JavaScript expression in the page and return its value.
    Eval { expression: String },
}

impl Step {
    /// A short line that names the step, for reports and approvals.
    pub fn label(&self) -> String {
        let s = match self {
            Step::Open { url } => format!("open {url}"),
            Step::Click { selector } => format!("click {selector}"),
            Step::Fill { selector, text } => format!("fill {selector} with {text:?}"),
            Step::Press { key } => format!("press {key}"),
            Step::Wait {
                selector: Some(s), ..
            } => format!("wait for {s}"),
            Step::Wait { ms, .. } => format!("wait {} ms", ms.unwrap_or(0)),
            Step::Read { selector, html } => format!(
                "read {}{}",
                if *html { "html of " } else { "" },
                selector.as_deref().unwrap_or("the page")
            ),
            Step::Elements => "elements".into(),
            Step::Eval { expression } => format!("eval {expression}"),
        };
        clip(&s, 300)
    }
}

/// Why the steps will not be run, or nothing if they may be.
pub fn violations(steps: &[Step]) -> Vec<String> {
    let mut out = Vec::new();
    if steps.is_empty() {
        out.push("no steps were given".into());
    }
    if steps.len() > MAX_STEPS {
        out.push(format!("more than {MAX_STEPS} steps"));
    }
    let bytes = serde_json::to_string(steps).map_or(usize::MAX, |s| s.len());
    if bytes > MAX_STEP_BYTES {
        out.push(format!("the steps exceed {MAX_STEP_BYTES} bytes"));
    }
    for (n, step) in steps.iter().enumerate() {
        let problem = match step {
            // file:, data: and chrome: would leave the recorded, scoped path.
            Step::Open { url } => match url::Url::parse(url) {
                Ok(u) if matches!(u.scheme(), "http" | "https") => None,
                _ => Some("open needs an absolute http or https URL".to_string()),
            },
            Step::Press { key } if browser::key_event(key).is_none() => {
                Some(format!("unknown key {key:?}"))
            }
            Step::Wait {
                selector: None,
                ms: None,
            } => Some("wait needs a selector or ms".into()),
            Step::Wait { ms: Some(ms), .. } if *ms > MAX_WAIT_MS => {
                Some(format!("a wait is at most {MAX_WAIT_MS} ms"))
            }
            _ => None,
        };
        if let Some(p) = problem {
            out.push(format!("step {}: {p}", n + 1));
        }
    }
    out
}

/// The session of a test account, which the browser starts with. The model
/// never sees the values; David removes them from everything it is shown.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Session {
    /// Added to every request. A header the page set itself is kept when the
    /// account has `local_storage`, because then the app looks after its token.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Set for every host the browser contacts.
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
    /// Put in each site's localStorage before its scripts run.
    #[serde(default)]
    pub local_storage: BTreeMap<String, String>,
    /// The run signs the account in, so everything the site stored is reported.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signing_in: bool,
}

/// What a run did to its [`Session`], so that the account stays signed in.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionChanges {
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
    /// Cookies the site deleted, as when signing out.
    #[serde(default)]
    pub removed: Vec<String>,
    #[serde(default)]
    pub local_storage: BTreeMap<String, String>,
}

/// What the sandbox hands the program.
#[derive(Serialize, Deserialize)]
pub struct Job {
    pub steps: Vec<Step>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<Session>,
    /// Seconds before the sandbox kills the program.
    pub timeout_sec: f64,
    /// After the steps a person drives the browser: see [`Ask`].
    #[serde(default)]
    pub live: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StepResult {
    pub step: String,
    pub ok: bool,
    pub result: String,
}

/// An alert, confirm or prompt a page opened.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Dialog {
    pub kind: String,
    pub message: String,
    /// The page that opened it.
    pub url: String,
    /// The step that was running, counted from 1.
    pub step: usize,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub steps: Vec<StepResult>,
    /// Steps not run because an earlier one failed or time ran out.
    pub not_run: usize,
    /// HTTP status of the last page loaded.
    #[serde(default)]
    pub status: Option<u16>,
    pub url: String,
    pub title: String,
    /// The visible text of the page at the end, also after a failed step.
    #[serde(default)]
    pub text: String,
    /// Its links, buttons and fields, one per line.
    #[serde(default)]
    pub elements: String,
    pub dialogs: Vec<Dialog>,
    /// Script errors, console errors and refusals such as CSP.
    pub console: Vec<String>,
    /// Set when the browser itself failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// For David only: holds secrets, and [`Report::steps_text`] leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionChanges>,
    /// Why a live run ended other than by the person ending it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<String>,
}

impl Report {
    /// The report as JSON of at most [`MAX_REPORT_BYTES`], cutting the longest
    /// results first so that it always parses.
    pub fn to_json(&self) -> String {
        let mut r = self.clone();
        let len = |r: &Self| serde_json::to_string(&r.session).map_or(0, |s| s.len());
        if len(&r) > MAX_SESSION_BYTES {
            r.session = None;
            r.console
                .insert(0, "session changes too large to keep".into());
        }
        let max = MAX_REPORT_BYTES.min(MAX_OUTPUT_BYTES - len(&r));
        for limit in [MAX_RESULT_BYTES, 2_000, 1_000, 400, 150, 40] {
            for s in &mut r.steps {
                s.result = clip(&s.result, limit);
                s.step = clip(&s.step, limit);
            }
            for d in &mut r.dialogs {
                d.message = clip(&d.message, limit);
                d.url = clip(&d.url, limit);
            }
            for c in &mut r.console {
                *c = clip(c, limit);
            }
            r.url = clip(&r.url, limit);
            r.title = clip(&r.title, limit);
            r.text = clip(&r.text, limit);
            r.elements = clip(&r.elements, limit);
            let json = serde_json::to_string(&r).expect("a report serializes");
            if json.len() <= max {
                return json;
            }
        }
        r.console.clear();
        r.dialogs.truncate(5);
        serde_json::to_string(&r).expect("a report serializes")
    }

    /// What the steps did, as the worker reads it.
    pub fn steps_text(&self) -> String {
        let mut out = String::new();
        for (n, s) in self.steps.iter().enumerate() {
            let state = if s.ok { "ok" } else { "FAILED" };
            out.push_str(&format!("{}. {} -> {state}", n + 1, s.step));
            if !s.result.is_empty() {
                out.push_str(&format!(": {}", s.result));
            }
            out.push('\n');
        }
        if self.not_run > 0 {
            out.push_str(&format!("{} later step(s) were not run\n", self.not_run));
        }
        if let Some(e) = &self.error {
            out.push_str(&format!("browser error: {e}\n"));
        }
        out
    }
}

/// At most `max` bytes of `s`, cut between characters.
pub(crate) fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max.saturating_sub(5);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}[...]", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn step(v: serde_json::Value) -> Step {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn steps_parse_and_unknown_ones_do_not() {
        assert_eq!(
            step(json!({ "action": "open", "url": "https://a.com/" })),
            Step::Open {
                url: "https://a.com/".into()
            }
        );
        assert_eq!(step(json!({ "action": "elements" })), Step::Elements);
        for bad in [
            json!({ "action": "shell", "command": "id" }),
            json!({ "action": "click" }),
        ] {
            assert!(serde_json::from_value::<Step>(bad).is_err());
        }
    }

    #[test]
    fn bad_steps_are_refused() {
        let bad = |v| violations(&[step(v)]);
        assert!(bad(json!({ "action": "open", "url": "https://a.com/#x" })).is_empty());
        for url in [
            "file:///etc/passwd",
            "data:text/html,x",
            "/path",
            "chrome://version",
        ] {
            assert!(
                !bad(json!({ "action": "open", "url": url })).is_empty(),
                "{url}"
            );
        }
        assert!(!bad(json!({ "action": "press", "key": "F13" })).is_empty());
        assert!(!bad(json!({ "action": "wait" })).is_empty());
        assert!(!bad(json!({ "action": "wait", "ms": 60_000 })).is_empty());
        assert!(!violations(&[]).is_empty());
        assert!(!violations(&vec![Step::Elements; MAX_STEPS + 1]).is_empty());
        let long = "a".repeat(MAX_STEP_BYTES);
        assert!(!bad(json!({ "action": "eval", "expression": long })).is_empty());
    }

    #[test]
    fn a_long_report_is_cut_and_still_parses() {
        let long = "é\"".repeat(5_000);
        let r = Report {
            steps: vec![
                StepResult {
                    step: "read".into(),
                    ok: true,
                    result: long.clone(),
                };
                MAX_STEPS
            ],
            console: vec![long.clone(); 20],
            dialogs: vec![
                Dialog {
                    message: long,
                    ..Default::default()
                };
                20
            ],
            ..Default::default()
        };
        let json = r.to_json();
        assert!(json.len() <= MAX_REPORT_BYTES, "{}", json.len());
        let back: Report = serde_json::from_str(&json).unwrap();
        assert_eq!(back.steps.len(), MAX_STEPS);

        // Session changes are kept whole, or dropped with a note.
        let with = |n: usize| {
            let mut r = r.clone();
            r.session = Some(SessionChanges {
                cookies: [("sid".to_string(), "x".repeat(n))].into(),
                ..Default::default()
            });
            assert!(!r.steps_text().contains(&"x".repeat(20)));
            let json = r.to_json();
            assert!(json.len() <= MAX_OUTPUT_BYTES, "{}", json.len());
            serde_json::from_str::<Report>(&json).unwrap()
        };
        assert_eq!(with(8_000).session.unwrap().cookies["sid"].len(), 8_000);
        let dropped = with(12_000);
        assert!(dropped.session.is_none() && dropped.console[0].contains("too large"));
    }
}
