//! HTTP to OpenAI and Ollama for `llm.rs`. The formats are `translate.rs`.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use anthropic::types::beta::messages::{BetaMessage, MessageCreateParams};
use anyhow::{Context, Result, anyhow};
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::translate;

pub const OPENAI_URL: &str = "https://api.openai.com/v1";
pub const OLLAMA_URL: &str = "http://127.0.0.1:11434";
/// Window asked of Ollama. Its own default can be as small as 4,096 tokens,
/// which David's instructions and tools alone would fill.
pub const OLLAMA_CONTEXT: usize = 64_000;
/// The least a worker can do something with.
const CONTEXT_MIN: usize = 24_000;
/// A model on a CPU can take long for one answer.
const ANSWER_WAIT: Duration = Duration::from_secs(1800);
const TRIES: usize = 3;
const RETRY_WAIT_MAX: Duration = Duration::from_secs(60);

/// Why a call failed, and whether another profile could do better.
#[derive(Debug)]
pub struct Failure {
    pub error: anyhow::Error,
    pub worthy: bool,
}

impl Failure {
    fn no(error: anyhow::Error) -> Self {
        Self {
            error,
            worthy: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    OpenAi,
    Ollama { context: usize },
}

pub struct Provider {
    kind: Kind,
    base: String,
    key: Option<String>,
    http: reqwest::Client,
    /// What `/api/show` said about a model.
    shown: Mutex<BTreeMap<String, Value>>,
}

fn worthy(status: StatusCode, body: &str) -> bool {
    matches!(status.as_u16(), 402 | 408 | 409 | 429 | 500..=599)
        // Used-up credit, and a key that ran out or was withdrawn.
        || body.contains("insufficient_quota")
        || body.contains("expired_secret_key")
}

/// The provider's own words about an error.
fn said(body: &str) -> String {
    let v: Value = serde_json::from_str(body).unwrap_or_default();
    let e = &v["error"];
    let text = e["message"].as_str().or(e.as_str()).unwrap_or(body);
    text.chars().take(400).collect()
}

impl Provider {
    pub fn new(kind: Kind, base: &str, key: Option<String>) -> Result<Self> {
        let mut base = base.trim().trim_end_matches('/').to_string();
        if let Kind::Ollama { context } = kind {
            // Judah's setting is the address of the OpenAI-compatible API.
            base = base.trim_end_matches("/v1").to_string();
            if context < CONTEXT_MIN {
                anyhow::bail!("context_tokens must be at least {CONTEXT_MIN}");
            }
        }
        url::Url::parse(&base).with_context(|| format!("{base:?} is not an address"))?;
        Ok(Self {
            kind,
            base,
            key,
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(ANSWER_WAIT)
                // A key goes to this address only.
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            shown: Mutex::default(),
        })
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value, Failure> {
        let url = format!("{}{path}", self.base);
        let mut wait = Duration::from_secs(2);
        for left in (0..TRIES).rev() {
            let mut req = self.http.post(&url).json(body);
            if let Some(k) = &self.key {
                req = req.bearer_auth(k);
            }
            let failure = match req.send().await {
                Err(e) => Failure {
                    worthy: true,
                    error: anyhow!(e).context(format!("no answer from {url}")),
                },
                Ok(r) => {
                    let status = r.status();
                    let after = r.headers().get("retry-after");
                    let after = after.and_then(|v| v.to_str().ok());
                    if let Some(d) = after.and_then(crate::governor::parse_retry_after) {
                        wait = d.min(RETRY_WAIT_MAX);
                    }
                    match r.text().await {
                        Ok(t) if status.is_success() => {
                            return serde_json::from_str(&t).map_err(|e| {
                                Failure::no(anyhow!("{url} did not answer with JSON: {e}"))
                            });
                        }
                        Ok(t) => Failure {
                            worthy: worthy(status, &t),
                            error: anyhow!("{url} answered {status}: {}", said(&t)),
                        },
                        Err(e) => Failure {
                            worthy: true,
                            error: anyhow!(e).context(format!("the answer of {url} broke off")),
                        },
                    }
                }
            };
            let again = failure.worthy
                && !failure.error.to_string().contains("quota")
                && !failure.error.to_string().contains("expired");
            if left == 0 || !again {
                return Err(failure);
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(RETRY_WAIT_MAX);
        }
        unreachable!("the last try returns")
    }

    async fn show(&self, model: &str) -> Result<Value, Failure> {
        let known = self
            .shown
            .lock()
            .expect("shown poisoned")
            .get(model)
            .cloned();
        if let Some(v) = known {
            return Ok(v);
        }
        let v = self.post("/api/show", &json!({ "model": model })).await?;
        let mut shown = self.shown.lock().expect("shown poisoned");
        shown.insert(model.to_string(), v.clone());
        Ok(v)
    }

    /// One turn of a conversation in Claude's shape, on this provider.
    pub async fn create(
        &self,
        profile: &str,
        model: &str,
        params: &MessageCreateParams,
    ) -> Result<BetaMessage, Failure> {
        let params = serde_json::to_value(params).map_err(|e| Failure::no(e.into()))?;
        let read = match self.kind {
            Kind::OpenAi => {
                let body = translate::to_openai(&params, profile, model);
                translate::from_openai(&self.post("/responses", &body).await?, profile)
            }
            Kind::Ollama { context } => {
                let show = self.show(model).await?;
                let effort = params["output_config"]["effort"].as_str();
                let (window, think) = translate::ollama_model(&show, effort);
                let context = context.min(window.unwrap_or(context));
                if context < CONTEXT_MIN {
                    return Err(Failure::no(anyhow!(
                        "{model} reads {context} tokens at most; David needs {CONTEXT_MIN}"
                    )));
                }
                let think = think.as_deref();
                let body = translate::to_ollama(&params, profile, model, context, think);
                let answer = self.post("/api/chat", &body).await?;
                translate::from_ollama(&answer, profile, model, || {
                    format!("call_{:016x}", rand::random::<u64>())
                })
            }
        };
        let reply = read.map_err(|(code, message)| Failure {
            worthy: matches!(code.as_str(), "rate_limit_exceeded" | "server_error"),
            error: anyhow!("{message}"),
        })?;
        serde_json::from_value(reply)
            .map_err(|e| Failure::no(anyhow!("{model}'s answer cannot be read: {e}")))
    }
}
