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
//!
//! A browser job is a list of steps that the `david-browser` program runs in
//! headless Chromium, in the same container and behind the same relay. The
//! runner has room for one at a time.

use std::time::Duration;

use chrono::Utc;
use david_browser::{Session, Step};
use david_core::{Exchange, Replayable, SandboxRules};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};

pub const MAX_COMMAND_BYTES: usize = 8_000;
pub const MAX_TIMEOUT_SECS: f64 = 120.0;
/// Requests one job may send; the relay's own cap is 300.
pub const MAX_REQUESTS_PER_JOB: u32 = 300;
/// A known-issue scan gets longer and may send more, within the relay's own
/// limits for scanners.
pub const MAX_SCANNER_TIMEOUT_SECS: f64 = 300.0;
pub const MAX_SCANNER_REQUESTS: u32 = 5_000;
/// The same for a browser that a person drives for minutes.
const LIVE_REQUESTS: u32 = 3_000;

/// Flags and tools refused outright: destructive or noisy, never needed to
/// prove a finding. Mirrors the backend's list for Prowl.
const DENY: &[&str] = &[
    r"--os-(?:shell|pwn|cmd|smbrelay|bof)\b",
    r"--(?:sql-shell|sql-query|file-write|file-dest|reg-add|reg-del|priv-esc)\b",
    r"--dump-all\b",
    r"--risk[ =]?3\b",
    r"\bhydra\b|\bmedusa\b|\bpatator\b",
    r"--script[ =][^\s]*(?:brute|dos|exploit|intrusive|fuzzer|malware)",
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

/// Templates nuclei must be told to leave out. Its own ignore list lives in a
/// config directory the sandbox does not have, so nothing is left out by default.
pub const NUCLEI_EXCLUDED_TAGS: &[&str] = &["dos", "fuzz", "bruteforce", "intrusive"];

fn nuclei_violations(command: &str) -> Vec<String> {
    let re = |p: &str| Regex::new(p).expect("valid pattern");
    let runs = re(r"(?:^|[\s;|&(/])nuclei\s+-").find_iter(command).count();
    if runs == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let excluding = re(r#"\s--?(?:etags|exclude-tags)[\s=]+["']?([\w,-]+)"#)
        .captures_iter(command)
        .filter(|c| {
            let given: Vec<&str> = c[1].split(',').collect();
            NUCLEI_EXCLUDED_TAGS.iter().all(|t| given.contains(t))
        })
        .count();
    if excluding < runs {
        out.push(format!(
            "every nuclei run needs -etags {}",
            NUCLEI_EXCLUDED_TAGS.join(",")
        ));
    }
    if let Some(m) = re(r"\s--?(?:itags|include-tags|it|include-templates)[\s=]").find(command) {
        out.push(format!(
            "{} brings back excluded nuclei templates",
            m.as_str().trim()
        ));
    }
    out
}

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
    out.extend(nuclei_violations(command));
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
    /// What the relay says it supports, once that includes `scope_rules`.
    features: std::sync::Arc<std::sync::OnceLock<Vec<String>>>,
    /// The runner takes one browser job at a time and fails the ones that wait
    /// too long, so this process's workers queue here.
    browser: std::sync::Arc<tokio::sync::Semaphore>,
    /// Workspace for visits, and so a user of their own: no command can read an
    /// account's session from it.
    pub visits: String,
}

/// What a job runs.
#[derive(Clone, Copy)]
pub enum Work<'a> {
    /// A shell command.
    Command(&'a str),
    /// A nuclei scan that David wrote. `pacing` holds it to the run's limits.
    Scanner { command: &'a str, pacing: &'a Value },
    /// Steps for headless Chromium. `pacing` holds its requests to the run's
    /// limits.
    Browser {
        steps: &'a [Step],
        /// The test account to browse as.
        session: Option<&'a Session>,
        pacing: &'a Value,
        /// A secret name, if a person drives it after the steps.
        live: Option<&'a str>,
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
    /// The relay's log of every request the job tried, refused ones included.
    #[serde(default)]
    pub egress: Vec<Value>,
}

impl RelayResult {
    /// Requests the relay refused because the job had used up its limit. The
    /// number sent does not show this: out-of-scope attempts use the limit too.
    pub fn refused_over_limit(&self) -> usize {
        self.egress
            .iter()
            .filter_map(|e| e["reason"].as_str())
            .filter(|r| {
                matches!(
                    *r,
                    "request budget exhausted" | "run request ceiling reached"
                )
            })
            .count()
    }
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
            features: Default::default(),
            browser: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            visits: format!("dv-{:016x}-browser", rand::random::<u64>()),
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
    async fn features(&self) -> Result<&[String], String> {
        if let Some(f) = self.features.get() {
            return Ok(f);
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
        let features: Vec<String> = health["features"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f.as_str().map(str::to_string))
            .collect();
        if !features.iter().any(|f| f == "scope_rules") {
            return Err(
                "the sandbox relay does not support exact scope rules, so it could reach \
                        hosts outside this run's scope; sandboxed tools stay off until \
                        probe-egress is rebuilt from this repository"
                    .into(),
            );
        }
        Ok(self.features.get_or_init(|| features))
    }

    /// Whether a person can drive the sandbox's browser.
    pub async fn can_be_driven(&self) -> Result<(), String> {
        match self.features().await?.iter().any(|f| f == "browser_live") {
            true => Ok(()),
            false => Err(
                "the sandbox cannot show its browser to a person yet; rebuild probe-egress and \
                 probe-runner from this repository"
                    .into(),
            ),
        }
    }

    /// Passes on what a person does and returns the page. `None` if no such
    /// browser runs: not yet, or no longer.
    pub async fn drive(
        &self,
        live: &str,
        ask: &david_browser::Ask,
    ) -> Result<Option<david_browser::Frame>, String> {
        let resp = self
            .http
            .post(format!("{}/live", self.url))
            .bearer_auth(&self.token)
            .json(&json!({ "live": live, "ask": ask }))
            .timeout(Duration::from_secs(40))
            .send()
            .await
            .map_err(|e| format!("sandbox unreachable: {e}"))?;
        match resp.status().as_u16() {
            404 => Ok(None),
            200 if ask.end => Ok(Some(Default::default())),
            200 => resp
                .json()
                .await
                .map(Some)
                .map_err(|e| format!("the sandbox's picture was not understood: {e}")),
            s => Err(format!("the sandbox did not pass this on ({s})")),
        }
    }

    pub async fn run(&self, job: &Job<'_>) -> Result<RelayResult, String> {
        let features = self.features().await?;
        if matches!(job.work, Work::Browser { .. })
            && !features.iter().any(|f| f == "browser_steps")
        {
            return Err(
                "the sandbox does not have David's browser yet; open_in_browser stays off \
                        until probe-egress and probe-runner are rebuilt from this repository"
                    .into(),
            );
        }
        if let Work::Browser {
            session: Some(_), ..
        } = job.work
            && !features.iter().any(|f| f == "browser_session")
        {
            return Err(
                "the sandbox cannot browse as a test account yet; leave out as_identity \
                        until probe-egress and probe-runner are rebuilt from this repository"
                    .into(),
            );
        }
        let _browser_slot = match job.work {
            Work::Browser { .. } => Some(
                self.browser
                    .acquire()
                    .await
                    .map_err(|_| "the sandbox is shutting down".to_string())?,
            ),
            Work::Command(_) | Work::Scanner { .. } => None,
        };
        let longest = match job.work {
            Work::Browser { live: Some(_), .. } => crate::takeover::SECONDS,
            Work::Scanner { .. } => MAX_SCANNER_TIMEOUT_SECS,
            _ => MAX_TIMEOUT_SECS,
        };
        let timeout = job.timeout_secs.clamp(3.0, longest);
        let method_policy = if job.allow_writes {
            json!({ "allow_writes": true, "allow_deletes": true })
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
        match job.work {
            Work::Command(c) => body["command"] = json!(c),
            Work::Scanner { command, pacing } => {
                body["command"] = json!(command);
                body["scanner"] = json!(true);
                body["egress_pacing"] = pacing.clone();
                body["max_requests"] = json!(MAX_SCANNER_REQUESTS);
            }
            Work::Browser {
                steps,
                session,
                pacing,
                live,
            } => {
                body["browser_steps"] = json!(steps);
                body["egress_pacing"] = pacing.clone();
                if let Some(s) = session {
                    body["browser_session"] = json!(s);
                }
                if let Some(live) = live {
                    body["browser_live"] = json!(live);
                    body["max_requests"] = json!(LIVE_REQUESTS);
                }
            }
        }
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
        callback: None,
        timed: None,
        probe: None,
        desync: None,
        race: None,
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
        headers,
        body: (!body.is_empty()).then(|| body.to_string()),
        body_base64: None,
        wire: None,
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
        assert_eq!(command_violations("  "), vec!["command is empty"]);
        assert!(command_violations(&"a".repeat(MAX_COMMAND_BYTES + 1))[0].contains("exceeds"));
    }

    #[test]
    fn nuclei_must_leave_out_harmful_templates() {
        let base = "nuclei -u https://a.com -t http/cves/2025/";
        assert!(command_violations(base)[0].contains("-etags dos,fuzz,bruteforce,intrusive"));
        assert!(!command_violations(&format!("{base} -etags dos,fuzz")).is_empty());
        let ok = format!("{base} -etags intrusive,dos,fuzz,bruteforce");
        assert!(command_violations(&ok).is_empty());
        assert!(
            command_violations(&format!(
                "{base} -exclude-tags='dos,fuzz,bruteforce,intrusive,x'"
            ))
            .is_empty()
        );
        // Each run needs it, and an include must not bring them back.
        assert!(!command_violations(&format!("{ok}; {base}")).is_empty());
        assert!(!command_violations(&format!("{ok} -itags dos")).is_empty());
        // Looking through the templates is not a run.
        assert!(command_violations("grep -rl CVE-2025-1 /opt/nuclei-templates/http").is_empty());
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
