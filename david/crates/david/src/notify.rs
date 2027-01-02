//! News of a run for people who are not watching it: a confirmed finding, a
//! question, the end.

use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use david_core::{Finding, Severity, Verification};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use crate::extend::secret;
use crate::run::Run;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    Finding,
    Question,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    /// An incoming webhook of Slack, or of something that takes the same.
    Slack,
    Telegram,
    /// JSON for a program of your own, signed if there is a secret.
    Webhook,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelConfig {
    kind: Kind,
    /// Values of url, token and secret may be env:NAME.
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    chat: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default = "everything")]
    on: Vec<What>,
    #[serde(default = "medium")]
    min_severity: Severity,
    /// Whether host, title and the text of a question go along.
    #[serde(default = "yes")]
    details: bool,
}

fn everything() -> Vec<What> {
    vec![What::Finding, What::Question, What::Done]
}
fn medium() -> Severity {
    Severity::Medium
}
fn yes() -> bool {
    true
}

struct Channel {
    c: ChannelConfig,
    url: String,
    secret: Option<String>,
}

#[derive(Default)]
pub struct Notifier {
    channels: Vec<Channel>,
    http: reqwest::Client,
    sending: Mutex<Vec<JoinHandle<()>>>,
}

fn clip(s: &str, max: usize) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

impl Notifier {
    pub fn new(configs: Vec<ChannelConfig>) -> Result<Self> {
        let mut channels = Vec::new();
        for c in configs {
            let url = match (&c.kind, &c.url, &c.token, &c.chat) {
                (Kind::Telegram, base, Some(t), Some(_)) => format!(
                    "{}/bot{}/sendMessage",
                    base.as_deref().unwrap_or("https://api.telegram.org"),
                    secret(t)?
                ),
                (Kind::Telegram, ..) => bail!("notify: telegram needs token and chat"),
                (_, Some(u), ..) => secret(u)?,
                _ => bail!("notify: {:?} needs url", c.kind),
            };
            let ok = url::Url::parse(&url).is_ok_and(|u| matches!(u.scheme(), "http" | "https"));
            if !ok {
                bail!("notify: the address for {:?} is not valid", c.kind);
            }
            let secret = c.secret.as_deref().map(secret).transpose()?;
            channels.push(Channel { url, secret, c });
        }
        Ok(Self {
            channels,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()
                .context("notify")?,
            sending: Mutex::default(),
        })
    }

    fn send(
        &self,
        what: What,
        severity: Option<Severity>,
        short: String,
        long: String,
        more: Value,
    ) {
        for ch in &self.channels {
            if !ch.c.on.contains(&what) || severity.is_some_and(|s| s < ch.c.min_severity) {
                continue;
            }
            let text = if ch.c.details { &long } else { &short };
            let body = match ch.c.kind {
                Kind::Slack => {
                    // So that a title cannot make a link or call somebody.
                    let t = text
                        .replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;");
                    json!({ "text": t })
                }
                Kind::Telegram => json!({"chat_id": ch.c.chat, "text": text,
                    "link_preview_options": {"is_disabled": true}}),
                Kind::Webhook if ch.c.details => {
                    let mut v = more.clone();
                    v["text"] = json!(text);
                    v
                }
                Kind::Webhook => json!({"event": more["event"], "run": more["run"], "text": text}),
            }
            .to_string();
            let mut req = self
                .http
                .post(&ch.url)
                .header("content-type", "application/json");
            if let Some(s) = &ch.secret {
                use aws_lc_rs::hmac;
                let tag = hmac::sign(
                    &hmac::Key::new(hmac::HMAC_SHA256, s.as_bytes()),
                    body.as_bytes(),
                );
                let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
                req = req.header("x-david-signature", format!("sha256={hex}"));
            }
            let (req, kind) = (req.body(body), ch.c.kind);
            let task = tokio::spawn(async move {
                let mut why = String::new();
                for attempt in 0..3u64 {
                    tokio::time::sleep(Duration::from_secs(attempt * 2)).await;
                    match req.try_clone().expect("a text body").send().await {
                        Ok(r) if r.status().is_success() => return,
                        Ok(r) => {
                            why = r.status().to_string();
                            if r.status().is_client_error() && r.status() != 429 {
                                break;
                            }
                        }
                        // The address may hold the key.
                        Err(e) => why = e.without_url().to_string(),
                    }
                }
                tracing::warn!("a message to {kind:?} was not delivered: {why}");
            });
            let mut all = self.sending.lock().expect("sending poisoned");
            all.retain(|t| !t.is_finished());
            all.push(task);
        }
    }

    /// Waits for messages on their way, but not for long.
    pub async fn flush(&self) {
        let all = std::mem::take(&mut *self.sending.lock().expect("sending poisoned"));
        let done = async {
            for t in all {
                let _ = t.await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(20), done).await;
    }
}

pub fn finding(run: &Run, f: &Finding) {
    let sev = f.severity.as_str().to_uppercase();
    run.extensions.notifier.send(
        What::Finding,
        Some(f.severity),
        format!("David run {}: a {sev} finding was confirmed", run.id),
        format!(
            "David run {}: [{sev}] {} on {}, confirmed",
            run.id,
            clip(&f.title, 200),
            f.host
        ),
        json!({"event": "finding", "run": run.id, "finding": format!("n{}", f.node),
            "severity": f.severity, "class": f.vuln_type, "host": f.host,
            "title": clip(&f.title, 200)}),
    );
}

pub fn question(run: &Run, id: usize, text: &str) {
    run.extensions.notifier.send(
        What::Question,
        None,
        format!("David run {} has a question (q{id})", run.id),
        format!("David run {} asks q{id}: {}", run.id, clip(text, 1_000)),
        json!({"event": "question", "run": run.id, "question": id}),
    );
}

pub async fn done(run: &Run, how: &str) {
    let mut by: std::collections::BTreeMap<Severity, usize> = Default::default();
    for f in run.findings.lock().expect("findings poisoned").iter() {
        if f.verification == Verification::Verified {
            *by.entry(f.severity).or_default() += 1;
        }
    }
    let list: Vec<String> = by
        .iter()
        .rev()
        .map(|(s, n)| format!("{n} {}", s.as_str()))
        .collect();
    let list = if list.is_empty() {
        "no confirmed findings".into()
    } else {
        format!("confirmed: {}", list.join(", "))
    };
    run.extensions.notifier.send(
        What::Done,
        None,
        format!("David run {} {how}; {list}", run.id),
        format!("David run {} on {} {how}; {list}", run.id, run.target),
        json!({"event": "done", "run": run.id, "target": run.target, "how": how}),
    );
    run.extensions.notifier.flush().await;
}
