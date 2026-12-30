//! Sandboxed command execution through Judah's probe sandbox.
//!
//! Commands (curl, sqlmap, ffuf, nmap -sT via proxychains4, python ...) run
//! in `probe-runner`, an unprivileged container on a network whose only way
//! out is `probe-egress`. David sends each job to the egress relay, which:
//! - holds the job to exact scope rules (`scope_rules`: exact hosts,
//!   subdomain rules without the apex, exclusions), so a command can reach
//!   no more than David's own requests can;
//! - enforces a method policy: with writes denied, only GET and HEAD leave
//!   the sandbox and the raw-TCP lane is closed;
//! - refuses private and internal addresses, checks the address it connects
//!   to, and records every HTTP exchange, HTTPS included.
//!
//! The recorded exchanges come back with the result and are added to the
//! traffic ledger, so a finding found with sqlmap is cited like any other.

use std::time::Duration;

use chrono::Utc;
use david_core::{Exchange, Replayable, SandboxRules};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};

pub const MAX_COMMAND_BYTES: usize = 8_000;
pub const MAX_TIMEOUT_SECS: f64 = 120.0;
/// Requests one job may send; the relay's own cap is 300.
pub const MAX_REQUESTS_PER_JOB: u32 = 300;

/// Flags and tools refused outright: destructive or noisy, never needed to
/// prove a finding. Mirrors the backend's list for Prowl.
const DENY: &[&str] = &[
    r"--os-(?:shell|pwn|cmd|smbrelay|bof)\b",
    r"--(?:sql-shell|sql-query|file-write|file-dest|reg-add|reg-del|priv-esc)\b",
    r"--dump-all\b",
    r"--risk[ =]?3\b",
    r"\bhydra\b|\bmedusa\b|\bpatator\b",
    r"--script[ =][^\s]*(?:brute|dos|exploit|intrusive|fuzzer|malware)",
    r"\bnuclei\b[^|;&]*\s--?(?:tags|itags|include-tags)[ =][^\s]*(?:brute|dos|intrusive|fuzz)",
];

/// Work that cannot leave the sandbox (no raw sockets), with what to use instead.
const UNSUPPORTED: &[(&str, &str)] = &[
    (
        r"\bnmap\b[^|;&]*\s-s[SUANFXWMYZO]\b",
        "nmap raw scan types are unavailable; use proxychains4 nmap -sT -Pn",
    ),
    (
        r"\bnmap\b[^|;&]*\s-O\b",
        "nmap OS detection needs raw sockets; use -sT -sV -Pn",
    ),
    (
        r"\b(?:masscan|zmap|hping3?)\b",
        "raw-packet scanners are unavailable; use proxychains4 nmap -sT -Pn",
    ),
];

/// Why a command will not be sent, or nothing if it may be.
pub fn command_violations(command: &str) -> Vec<String> {
    if command.trim().is_empty() {
        return vec!["command is empty".into()];
    }
    if command.len() > MAX_COMMAND_BYTES {
        return vec![format!("command exceeds {MAX_COMMAND_BYTES} bytes")];
    }
    let mut out = Vec::new();
    for pat in DENY {
        let re = Regex::new(&format!("(?i){pat}")).expect("valid pattern");
        if let Some(m) = re.find(command) {
            out.push(format!("blocked flag or tool: {}", m.as_str()));
        }
    }
    for (pat, hint) in UNSUPPORTED {
        if Regex::new(pat).expect("valid pattern").is_match(command) {
            out.push((*hint).to_string());
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct SandboxClient {
    url: String,
    token: String,
    http: reqwest::Client,
    /// Set once the relay has said it matches `scope_rules` exactly.
    exact_scope: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The container runs one browser at a time, so visits queue here.
    browser: std::sync::Arc<tokio::sync::Semaphore>,
}

/// What a job runs.
pub enum Work<'a> {
    Command(&'a str),
    /// David's own script, in the container's browser. `pacing` holds its
    /// requests to the run's limits.
    Browser {
        script: &'a str,
        pacing: Value,
    },
}

pub struct Job<'a> {
    pub work: Work<'a>,
    pub rules: &'a SandboxRules,
    pub allow_writes: bool,
    pub timeout_secs: f64,
    /// Persistent directory for one worker's commands; empty for a new one.
    pub workspace: &'a str,
}

#[derive(Debug, Default, Deserialize)]
pub struct RelayResult {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub exit_code: Option<i64>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub exchanges: Vec<Value>,
    #[serde(default)]
    pub exchanges_dropped: u64,
    #[serde(default)]
    pub requests_sent: Option<u64>,
    #[serde(default)]
    pub tcp: Value,
    #[serde(default)]
    pub timed_out: bool,
    /// One line per request, with why it was refused.
    #[serde(default)]
    pub egress: Vec<Value>,
}

impl SandboxClient {
    pub fn new(url: impl Into<String>, token: impl Into<String>) -> anyhow::Result<Self> {
        let token = token.into();
        if token.len() < 24 {
            anyhow::bail!("the sandbox relay token must be at least 24 characters");
        }
        Ok(Self {
            url: url.into().trim_end_matches('/').to_string(),
            token,
            // The relay is on the internal network: never through a proxy.
            http: reqwest::Client::builder().no_proxy().build()?,
            exact_scope: Default::default(),
            browser: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }

    /// Builds a client from `DAVID_SANDBOX_URL` and `DAVID_SANDBOX_TOKEN`.
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        Self::optional(
            std::env::var("DAVID_SANDBOX_URL").ok(),
            std::env::var("DAVID_SANDBOX_TOKEN").ok(),
        )
    }

    /// A client when both the URL and the token are set; `None`, with a
    /// warning, when either is missing, so a deployment without the probe
    /// sandbox still runs (without `run_command`). A token that is set but too
    /// short is an error.
    pub fn optional(url: Option<String>, token: Option<String>) -> anyhow::Result<Option<Self>> {
        let url = url.unwrap_or_default();
        let token = token.unwrap_or_default();
        match (url.trim().is_empty(), token.trim().is_empty()) {
            (true, _) => Ok(None),
            (false, true) => {
                tracing::warn!("the sandbox URL is set but its token is not: run_command is off");
                Ok(None)
            }
            (false, false) => Self::new(url.trim(), token.trim()).map(Some),
        }
    }

    /// Confirms the relay matches `scope_rules` exactly. An older relay
    /// ignores the field and matches every allowed host's subdomains, which
    /// is wider than David's scope, so no job is sent to one.
    async fn check_exact_scope(&self) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        if self.exact_scope.load(Ordering::Relaxed) {
            return Ok(());
        }
        let health: Value = self
            .http
            .get(format!("{}/healthz", self.url))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| format!("sandbox unreachable: {e}"))?
            .json()
            .await
            .map_err(|e| format!("sandbox health reply was not understood: {e}"))?;
        let supported = health["features"]
            .as_array()
            .is_some_and(|f| f.iter().any(|x| x == "scope_rules"));
        if !supported {
            return Err(
                "the sandbox relay does not support exact scope rules, so it could reach \
                        hosts outside this run's scope; run_command stays off until probe-egress \
                        is rebuilt from this repository"
                    .into(),
            );
        }
        self.exact_scope.store(true, Ordering::Relaxed);
        Ok(())
    }

    pub async fn run(&self, job: &Job<'_>) -> Result<RelayResult, String> {
        self.check_exact_scope().await?;
        let timeout = job.timeout_secs.clamp(3.0, MAX_TIMEOUT_SECS);
        let method_policy = if job.allow_writes {
            json!({ "allow_writes": true })
        } else {
            json!({ "allow_writes": false, "approved_post_paths": [], "approved_delete_paths": [] })
        };
        let mut body = json!({
            "allowed_hosts": job.rules.allowed_hosts(),
            "scope_rules": job.rules,
            "oob_suffixes": [],
            "method_policy": method_policy,
            "max_requests": MAX_REQUESTS_PER_JOB,
            "workspace": job.workspace,
            "timeout_sec": timeout,
        });
        let _turn = match &job.work {
            Work::Command(command) => {
                body["command"] = json!(command);
                None
            }
            Work::Browser { script, pacing } => {
                body["script"] = json!(script);
                body["browser"] = json!(true);
                body["egress_pacing"] = pacing.clone();
                self.browser.acquire().await.ok()
            }
        };
        let resp = self
            .http
            .post(format!("{}/run", self.url))
            .bearer_auth(&self.token)
            .json(&body)
            .timeout(Duration::from_secs_f64(timeout + 20.0))
            .send()
            .await
            .map_err(|e| format!("sandbox unreachable: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!(
                "sandbox refused the job ({status}): {}",
                text.chars().take(300).collect::<String>()
            ));
        }
        resp.json::<RelayResult>()
            .await
            .map_err(|e| format!("sandbox reply was not understood: {e}"))
    }
}

/// A browser that stays open for a person, in the sandbox.
pub struct Live {
    client: SandboxClient,
    id: String,
    /// When the person last looked at it.
    pub used: std::sync::Mutex<std::time::Instant>,
    /// Workers get the browser back when this is dropped.
    _turn: tokio::sync::OwnedSemaphorePermit,
}

impl Live {
    async fn post(&self, path: &str, body: &Value) -> Result<Value, String> {
        self.client
            .post_live(&format!("/live/{}{path}", self.id), body, 60)
            .await
    }

    pub async fn ask(&self, body: &Value) -> Result<Value, String> {
        self.post("", body).await
    }

    /// Closes it. With `save`, the answer holds the session.
    pub async fn end(&self, save: bool) -> Result<Value, String> {
        self.post("/end", &json!({ "do": "end", "save": save }))
            .await
    }
}

impl SandboxClient {
    async fn post_live(&self, path: &str, body: &Value, secs: u64) -> Result<Value, String> {
        let resp = self
            .http
            .post(format!("{}{path}", self.url))
            .bearer_auth(&self.token)
            .json(body)
            .timeout(Duration::from_secs(secs))
            .send()
            .await
            .map_err(|e| format!("sandbox unreachable: {e}"))?;
        let status = resp.status();
        let v: Value = resp
            .json()
            .await
            .map_err(|e| format!("sandbox reply was not understood: {e}"))?;
        if !status.is_success() {
            let why = v["error"].as_str().unwrap_or("no reason given");
            return Err(match status.as_u16() {
                404 => format!(
                    "{why} (the browser was closed, or the probe sandbox must be rebuilt from \
                     this repository)"
                ),
                _ => why.to_string(),
            });
        }
        Ok(v)
    }

    /// Opens a browser for a person. `rules` may be wider than the run's scope
    /// by sign-in and CAPTCHA hosts; nothing a worker starts gets them.
    pub async fn live(
        &self,
        script: &str,
        rules: &SandboxRules,
        time: Duration,
    ) -> Result<Live, String> {
        self.check_exact_scope().await?;
        // A visit takes up to 100 seconds; the person can try again.
        let turn = tokio::time::timeout(
            Duration::from_secs(30),
            self.browser.clone().acquire_owned(),
        )
        .await
        .map_err(|_| "a worker is using the browser; try again in a minute")?
        .map_err(|e| e.to_string())?;
        let body = json!({
            "script": script,
            "allowed_hosts": rules.allowed_hosts(),
            "scope_rules": rules,
            "method_policy": { "allow_writes": true },
            "timeout_sec": time.as_secs(),
        });
        let v = self.post_live("/live", &body, 90).await?;
        Ok(Live {
            client: self.clone(),
            id: v["id"]
                .as_str()
                .ok_or("the sandbox gave no id")?
                .to_string(),
            used: std::sync::Mutex::new(std::time::Instant::now()),
            _turn: turn,
        })
    }
}

fn header_lines(headers: &Value) -> String {
    headers
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| format!("{k}: {}\n", v.as_str().unwrap_or(&v.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// Converts one exchange recorded by the relay into a ledger exchange.
pub fn to_exchange(raw: &Value, intent: Option<usize>) -> Option<Exchange> {
    let req = raw.get("request")?;
    let resp = raw.get("response")?;
    let method = req.get("method")?.as_str()?.to_ascii_uppercase();
    let url_txt = req.get("url")?.as_str()?.to_string();
    let url = url::Url::parse(&url_txt).ok()?;
    let host = url
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let req_body = req.get("body").and_then(Value::as_str).unwrap_or("");
    let request_raw = format!(
        "{method} {path} HTTP/1.1\n{}\n{req_body}",
        header_lines(req.get("headers").unwrap_or(&Value::Null))
    );
    let status = resp
        .get("status")
        .and_then(Value::as_u64)
        .map(|s| s as u16)
        .filter(|s| *s > 0);
    let response_head = format!(
        "HTTP/1.1 {}\n{}",
        status.map(|s| s.to_string()).unwrap_or_default(),
        header_lines(resp.get("headers").unwrap_or(&Value::Null))
    );
    let body = if resp.get("binary").and_then(Value::as_bool).unwrap_or(false) {
        "[binary body not recorded]".to_string()
    } else {
        resp.get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let elapsed_ms = resp
        .get("elapsed_s")
        .and_then(Value::as_f64)
        .map(|s| (s * 1000.0) as u64)
        .unwrap_or(0);
    let replay = sandbox_replay(req, &url_txt, &url);
    Some(Exchange {
        id: String::new(),
        intent,
        method,
        url: url.to_string(),
        host,
        request_raw,
        status,
        response_head,
        response_body: body,
        body_truncated: resp
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        error: None,
        elapsed_ms,
        identity: None,
        replay,
        visit: None,
        probe: None,
        callback: None,
        received: None,
        at: Utc::now(),
    })
}

/// The tool's request in a form David can send itself, if it was recorded
/// whole. A URL that changes when it is parsed (such as one with `/../`) or a
/// Host header of the tool's own would not be the same request again.
fn sandbox_replay(req: &Value, sent: &str, url: &url::Url) -> Option<Replayable> {
    let flag = |k: &str| req.get(k).and_then(Value::as_bool).unwrap_or(false);
    let path = |u: &str| u.splitn(4, '/').nth(3).map(str::to_string);
    let dots = path(sent).is_some_and(|p| {
        let p = p.split(['?', '#']).next().unwrap_or_default();
        p.split('/').any(|s| {
            matches!(
                s.to_ascii_lowercase().replace("%2e", ".").as_str(),
                "." | ".."
            )
        })
    });
    if flag("truncated") || flag("binary") || dots {
        return None;
    }
    let mut headers = Vec::new();
    for (k, v) in req.get("headers").and_then(Value::as_object)? {
        let v = v.as_str()?;
        if k.eq_ignore_ascii_case("host") {
            let own = [Some(url.host_str()?.to_string()), authority(url)];
            if !own.iter().flatten().any(|h| h.eq_ignore_ascii_case(v)) {
                return None;
            }
            continue;
        }
        // Set anew for every connection.
        if !HOP_HEADERS.iter().any(|h| k.eq_ignore_ascii_case(h)) {
            headers.push((k.clone(), v.to_string()));
        }
    }
    let body = req.get("body").and_then(Value::as_str).unwrap_or("");
    Some(Replayable {
        raw_base64: None,
        headers,
        body: (!body.is_empty()).then(|| body.to_string()),
        body_base64: None,
    })
}

fn authority(url: &url::Url) -> Option<String> {
    Some(format!(
        "{}:{}",
        url.host_str()?,
        url.port_or_known_default()?
    ))
}

const HOP_HEADERS: &[&str] = &[
    "accept-encoding",
    "connection",
    "content-length",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_commands() {
        assert!(command_violations("sqlmap -u https://a.com/?id=1 --batch").is_empty());
        assert!(command_violations("proxychains4 nmap -sT -Pn a.com").is_empty());
        assert!(command_violations("ffuf -u https://a.com/FUZZ -w words.txt").is_empty());
        assert!(!command_violations("sqlmap -u x --os-shell").is_empty());
        assert!(!command_violations("sqlmap -u x --RISK=3").is_empty());
        assert!(!command_violations("hydra -l admin -P p.txt a.com http-post-form").is_empty());
        assert!(!command_violations("nmap --script=http-brute a.com").is_empty());
        assert!(command_violations("nmap -sS a.com")[0].contains("-sT"));
        assert!(command_violations("masscan -p1-65535 a.com")[0].contains("unavailable"));
        assert!(!command_violations("nuclei -u http://a.com -tags cve,dos").is_empty());
        assert!(command_violations("nuclei -u http://a.com -duc -ni -tags jenkins").is_empty());
        assert_eq!(command_violations("  "), vec!["command is empty"]);
        assert!(command_violations(&"a".repeat(MAX_COMMAND_BYTES + 1))[0].contains("exceeds"));
    }

    #[test]
    fn relay_exchange_becomes_evidence() {
        let raw = json!({
            "request": {"method": "get", "url": "https://App.example.com/item?id=1'",
                        "headers": {"User-Agent": "sqlmap"}, "body": "", "length": 0},
            "response": {"status": 500, "url": "https://app.example.com/item?id=1'",
                         "headers": {"Content-Type": "text/html"}, "elapsed_s": 0.25,
                         "body": "You have an error in your SQL syntax", "length": 36, "truncated": false}
        });
        let ex = to_exchange(&raw, Some(4)).unwrap();
        assert_eq!(ex.method, "GET");
        assert_eq!(ex.host, "app.example.com");
        assert_eq!(ex.status, Some(500));
        assert!(
            ex.request_raw
                .starts_with("GET /item?id=1%27 HTTP/1.1\nUser-Agent: sqlmap\n")
        );
        assert!(ex.response_head.contains("Content-Type: text/html"));
        assert_eq!(ex.response_body, "You have an error in your SQL syntax");
        assert_eq!(ex.elapsed_ms, 250);
        assert_eq!(ex.intent, Some(4));

        let binary = json!({"request": {"method": "GET", "url": "https://a.com/x.png", "headers": {}},
                            "response": {"status": 200, "headers": {}, "body": "", "binary": true}});
        assert_eq!(
            to_exchange(&binary, None).unwrap().response_body,
            "[binary body not recorded]"
        );
        assert!(to_exchange(&json!({"request": {}}), None).is_none());
    }

    #[test]
    fn only_requests_recorded_as_sent_can_be_repeated() {
        let replay = |url: &str, headers: Value, extra: Value| {
            let mut req =
                json!({ "method": "POST", "url": url, "headers": headers, "body": "a=1" });
            for (k, v) in extra.as_object().unwrap() {
                req[k] = v.clone();
            }
            to_exchange(
                &json!({ "request": req, "response": { "status": 200 } }),
                None,
            )
            .unwrap()
            .replay
        };
        let ok = "https://a.com/x?p=../../etc/passwd";
        let r = replay(
            ok,
            json!({ "Host": "a.com", "Content-Length": "3", "X-Test": "1" }),
            json!({}),
        )
        .unwrap();
        assert_eq!(r.headers, [("X-Test".to_string(), "1".to_string())]);
        assert_eq!(r.body.as_deref(), Some("a=1"));
        assert!(replay(ok, json!({ "Host": "a.com:443" }), json!({})).is_some());

        assert!(replay(ok, json!({ "Host": "evil.com" }), json!({})).is_none());
        assert!(replay(ok, json!({}), json!({ "truncated": true })).is_none());
        assert!(replay(ok, json!({}), json!({ "binary": true })).is_none());
        for u in ["https://a.com/a/../../etc/passwd", "https://a.com/%2E%2e/x"] {
            assert!(replay(u, json!({}), json!({})).is_none(), "{u}");
        }
    }

    #[test]
    fn short_tokens_are_refused() {
        assert!(SandboxClient::new("http://relay", "short").is_err());
    }

    #[test]
    fn missing_settings_turn_the_sandbox_off() {
        let some = |s: &str| Some(s.to_string());
        assert!(SandboxClient::optional(None, None).unwrap().is_none());
        assert!(
            SandboxClient::optional(some("http://relay"), some(""))
                .unwrap()
                .is_none()
        );
        assert!(
            SandboxClient::optional(some(""), some("x".repeat(30).as_str()))
                .unwrap()
                .is_none()
        );
        assert!(SandboxClient::optional(some("http://relay"), some("short")).is_err());
        assert!(
            SandboxClient::optional(some("http://relay"), Some("x".repeat(30)))
                .unwrap()
                .is_some()
        );
    }
}
