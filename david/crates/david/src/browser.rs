//! A headless browser for pages that need one: single-page applications,
//! logins, and scripts that run (or should not run) in the page.
//!
//! It runs in Judah's probe sandbox, like `run_command`: its only way out is
//! the relay, which holds it to the scope and the write policy and records
//! every request. Each call opens the page where the last one left it, with
//! its cookies and local storage; what the page held only in memory is gone.

use serde::Deserialize;
use serde_json::json;

use crate::tools::BrowserStep;

const SCRIPT: &str = include_str!("browser_job.py");
pub const MAX_STEPS: usize = 20;
pub const TIMEOUT_SECS: f64 = 110.0;

const ACTIONS: &[&str] = &[
    "goto", "click", "fill", "press", "select", "check", "hover", "text", "wait", "evaluate",
    "back",
];

#[derive(Debug, Deserialize)]
pub struct Page {
    /// (action, worked, result)
    pub steps: Vec<(String, bool, String)>,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub text_length: usize,
    /// (tag, type, selector, text, href)
    #[serde(default)]
    pub elements: Vec<(String, String, String, String, String)>,
    #[serde(default)]
    pub dialogs: Vec<String>,
    #[serde(default)]
    pub console: Vec<String>,
    pub error: Option<String>,
}

pub fn check_steps(steps: &[BrowserStep]) -> Result<(), String> {
    if steps.is_empty() || steps.len() > MAX_STEPS {
        return Err(format!("give 1 to {MAX_STEPS} steps"));
    }
    for s in steps {
        let has = |v: &Option<String>| v.as_deref().is_some_and(|v| !v.trim().is_empty());
        let missing = match s.action.as_str() {
            a if !ACTIONS.contains(&a) => {
                return Err(format!("unknown action {a:?}; use {}", ACTIONS.join(", ")));
            }
            "goto" if !has(&s.url) => "url",
            "evaluate" | "press" if !has(&s.value) => "value",
            "click" | "fill" | "select" | "check" | "hover" | "text" if !has(&s.selector) => {
                "selector"
            }
            _ => continue,
        };
        return Err(format!("step {} needs {missing}", s.action));
    }
    Ok(())
}

/// The job for the sandbox. `session` is a test account's headers, put on
/// every request; its cookies are set for `origin` and hidden from scripts,
/// so nothing the page runs can read them.
pub fn script(steps: &[BrowserStep], session: &[(String, String)], origin: &str) -> String {
    let mut headers = serde_json::Map::new();
    let mut cookies = Vec::new();
    for (k, v) in session {
        if k.eq_ignore_ascii_case("cookie") {
            for (name, value) in v.split("; ").filter_map(|c| c.split_once('=')) {
                cookies.push(json!({
                    "name": name, "value": value, "url": origin, "httpOnly": true
                }));
            }
        } else {
            headers.insert(k.clone(), json!(v));
        }
    }
    let job = json!({
        "steps": steps,
        "headers": headers,
        "cookies": cookies,
        "prompt_text": "david",
    });
    // JSON inside a JSON string is also a valid Python string literal.
    let literal = serde_json::Value::String(job.to_string()).to_string();
    SCRIPT.replacen("\"@JOB@\"", &literal, 1)
}

impl Page {
    pub fn parse(stdout: &str) -> Result<Self, String> {
        let line = stdout.lines().last().unwrap_or("");
        serde_json::from_str(line)
            .map_err(|e| format!("the browser's answer was not understood: {e}"))
    }

    /// What the model sees of the page.
    pub fn show(&self) -> String {
        let mut s = String::new();
        for (action, ok, result) in &self.steps {
            s.push_str(&format!(
                "{action}: {}{result}\n",
                if *ok {
                    ""
                } else {
                    "FAILED, later steps not run: "
                }
            ));
        }
        if let Some(e) = &self.error {
            s.push_str(&format!("the page could not be read: {e}\n"));
        }
        s.push_str(&format!("page: {} ({:?})\n", self.url, self.title));
        for (name, list) in [("dialogs", &self.dialogs), ("console", &self.console)] {
            if !list.is_empty() {
                s.push_str(&format!("{name}:\n- {}\n", list.join("\n- ")));
            }
        }
        if !self.elements.is_empty() {
            s.push_str("elements (selector, type, text, link):\n");
            for (tag, kind, sel, text, href) in &self.elements {
                let kind = if kind.is_empty() { tag } else { kind };
                s.push_str(&format!(
                    "- {sel} | {kind} | {} | {href}\n",
                    text.replace('\n', " ")
                ));
            }
        }
        s.push_str(&format!("text:\n{}", self.text));
        if self.text_length > self.text.chars().count() {
            s.push_str(&format!("\n[{} characters in all]", self.text_length));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(action: &str, selector: &str, value: &str, url: &str) -> BrowserStep {
        let some = |s: &str| (!s.is_empty()).then(|| s.to_string());
        BrowserStep {
            action: action.into(),
            selector: some(selector),
            value: some(value),
            url: some(url),
        }
    }

    #[test]
    fn steps_are_checked_and_sessions_kept_from_scripts() {
        assert!(check_steps(&[]).is_err());
        assert!(check_steps(&[step("dance", "", "", "")]).is_err());
        assert!(check_steps(&[step("click", "", "", "")]).is_err());
        assert!(check_steps(&[step("press", "", "Enter", "")]).is_ok());
        let s = script(
            &[step("fill", "#a", "\"); import os #", "")],
            &[
                ("Authorization".into(), "Bearer t".into()),
                ("Cookie".into(), "a=1; b=2=3".into()),
            ],
            "https://a.example.com",
        );
        let line = s.lines().find(|l| l.starts_with("JOB = ")).unwrap();
        let lit = line
            .strip_prefix("JOB = json.loads(")
            .unwrap()
            .strip_suffix(')')
            .unwrap();
        let job: String = serde_json::from_str(lit).unwrap();
        let job: serde_json::Value = serde_json::from_str(&job).unwrap();
        assert_eq!(job["headers"], json!({ "Authorization": "Bearer t" }));
        assert_eq!(job["cookies"][1]["value"], "2=3");
        assert_eq!(job["cookies"][0]["httpOnly"], true);
        assert_eq!(job["steps"][0]["value"], "\"); import os #");
    }

    /// Runs the job in a real browser. Needs Python's playwright and the
    /// sandbox's helper module: set DAVID_TEST_BROWSER_PYTHON to run it.
    #[tokio::test]
    async fn the_job_drives_a_real_browser() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok(python) = std::env::var("DAVID_TEST_BROWSER_PYTHON") else {
            return;
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut b = vec![0; 8192];
                    let n = s.read(&mut b).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&b[..n]).to_lowercase();
                    let seen = req.contains("cookie: ") && req.contains("sid=abc");
                    let auth = req.contains("x-auth: k");
                    let page = format!(
                        "<title>T</title><input name=q><button onclick=\"localStorage.n=(+localStorage.n||0)+1;\
                         document.querySelector('p').innerText='hi '+document.querySelector('input').value+localStorage.n;\
                         alert(document.cookie+'!')\">Go</button><p></p><i>cookie {seen} auth {auth}</i>"
                    );
                    let r = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{page}",
                        page.len()
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                });
            }
        });
        let dir = std::env::temp_dir().join(format!("david-browser-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let session = [
            ("X-Auth".to_string(), "k".to_string()),
            ("Cookie".into(), "sid=abc".into()),
        ];
        let run = async |steps: &[BrowserStep]| {
            let job = script(steps, &session, &base);
            let out = tokio::task::spawn_blocking({
                let (python, dir) = (python.clone(), dir.clone());
                move || {
                    std::process::Command::new(python)
                        .arg("-c")
                        .arg(job)
                        // The page is on this machine; no proxy is needed.
                        .env_remove("HTTPS_PROXY")
                        .env_remove("https_proxy")
                        .current_dir(dir)
                        .output()
                }
            })
            .await
            .unwrap()
            .unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            Page::parse(&text)
                .unwrap_or_else(|e| panic!("{e}: {text} {}", String::from_utf8_lossy(&out.stderr)))
        };
        let first = run(&[
            step("goto", "", "", &base),
            step("fill", "[name=q]", "bob", ""),
            step("click", "text=Go", "", ""),
        ])
        .await;
        assert!(first.steps.iter().all(|s| s.1), "{:?}", first.steps);
        assert!(first.text.contains("hi bob1") && first.text.contains("cookie true auth true"));
        assert_eq!(
            first.dialogs,
            ["alert: !"],
            "the session cookie is hidden from scripts"
        );
        assert!(first.elements.iter().any(|e| e.2 == "input[name=\"q\"]"));
        // The next call goes on at the same page, with its storage.
        let next = run(&[
            step("click", "text=Go", "", ""),
            step("click", "#none", "", ""),
        ])
        .await;
        assert!(next.text.contains("hi 2"), "{}", next.text);
        assert!(!next.steps.last().unwrap().1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
