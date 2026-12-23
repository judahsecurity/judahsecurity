//! Calls to Claude, shared by the planner, the workers and the decision model.
//!
//! Uses the Messages API with a manual tool loop, because David needs its own
//! gate in front of every tool call (scope, approval, loop guard). Planner and
//! worker requests carry adaptive thinking, an explicit effort level, prompt
//! caching, and server-side refusal fallbacks.
//!
//! **Profiles.** A profile is one way to reach Claude: an API key (named by
//! the environment variable that holds it), optionally another base URL or
//! workspace, and optionally its own model. Worker conversations are spread
//! over healthy profiles in turn, so parallel workers do not share one rate
//! limit; the planner uses the first healthy profile. A rate limit, overload,
//! server error, timeout, connection failure, exhausted credit, or a key or
//! model the server does not accept trips the profile's breaker (1, then 5, then 30 minutes) and the same turn is retried
//! on the next healthy profile. Other errors, such as an invalid request, are
//! returned at once.
//!
//! **Other providers.** A profile can also be OpenAI, Ollama or a gateway
//! with OpenAI's interface (`openai.rs` translates). One marked as a fallback
//! takes no part in the rotation: it answers only while every other profile
//! is paused.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anthropic::types::beta::messages::{
    BetaCacheControl, BetaContentBlock, BetaEffortLevel, BetaFallbacksParam, BetaMessage,
    BetaMessageParam, BetaOutputConfig, BetaTextBlockParam, BetaThinkingConfigAdaptive, BetaTool,
    MessageCreateParams,
};
use anthropic::{ApiErrorKind, CallError, Client};
use anyhow::{Context, Result, bail};
use david_core::Budget;
use serde::Deserialize;

use crate::openai::OpenAi;
use crate::pricing::CostLedger;

pub const DEFAULT_MODEL: &str = "claude-opus-5-5";
pub const DEFAULT_DECISION_MODEL: &str = "claude-haiku-5-5";
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
const MAX_TOKENS: i64 = 16_000;
const BREAKER_STEPS: [Duration; 3] = [
    Duration::from_secs(60),
    Duration::from_secs(300),
    Duration::from_secs(1800),
];

pub fn effort_from_str(s: &str) -> Option<BetaEffortLevel> {
    Some(match s.to_ascii_lowercase().as_str() {
        "low" => BetaEffortLevel::Low,
        "medium" => BetaEffortLevel::Medium,
        "high" => BetaEffortLevel::High,
        "xhigh" => BetaEffortLevel::XHigh,
        "max" => BetaEffortLevel::Max,
        _ => return None,
    })
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    #[default]
    Anthropic,
    Openai,
    Ollama,
    /// Any other server with OpenAI's chat completions, at `base_url`.
    OpenaiCompatible,
}

/// One profile as written in the `--llm-config` file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    pub name: String,
    #[serde(default)]
    pub provider: Provider,
    /// Environment variable holding the API key. Keys never go in the file.
    /// Only a server that asks for none may leave it out.
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Overrides the run's model for this profile.
    #[serde(default)]
    pub model: Option<String>,
    /// Use this profile only while every other one is paused.
    #[serde(default)]
    pub fallback: bool,
    /// The model takes OpenAI's `reasoning_effort`.
    #[serde(default)]
    pub reasoning: bool,
}

impl ProfileConfig {
    fn build(self) -> Result<Profile> {
        let key = match &self.api_key_env {
            Some(env) => Some(
                std::env::var(env)
                    .ok()
                    .filter(|k| !k.trim().is_empty())
                    .with_context(|| format!("{env} is not set"))?,
            ),
            None => None,
        };
        let mut b = Client::builder().max_retries(1);
        if self.provider == Provider::Anthropic {
            b = b.api_key(key.context("api_key_env is missing")?);
            if let Some(url) = &self.base_url {
                b = b.base_url(url.clone());
            }
            if let Some(ws) = &self.workspace_id {
                b = b.default_header("anthropic-workspace-id", ws.clone());
            }
        } else {
            let model = self.model.as_deref().context("model is missing")?;
            let set = |env| std::env::var(env).ok().filter(|u| !u.trim().is_empty());
            let base = self.base_url.clone().or_else(|| match self.provider {
                Provider::Openai => Some("https://api.openai.com/v1".into()),
                Provider::Ollama => {
                    set("OLLAMA_BASE_URL").or(Some("http://127.0.0.1:11434/v1".into()))
                }
                _ => None,
            });
            let base = base.context("base_url is missing")?;
            let own = self.provider == Provider::Openai;
            if own && key.is_none() {
                bail!("api_key_env is missing");
            }
            let http = OpenAi::new(&base, key, model, own, self.reasoning);
            // The SDK wants a key; the transport puts in the real one.
            b = b.api_key("unused").http_client(http);
        }
        Ok(Profile {
            name: self.name,
            client: b.build().context("building the client")?,
            model: self.model,
            fallback: self.fallback,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    pub profiles: Vec<ProfileConfig>,
}

pub struct Profile {
    pub name: String,
    client: Client,
    model: Option<String>,
    fallback: bool,
}

impl Profile {
    pub fn new(name: impl Into<String>, client: Client, model: Option<String>) -> Self {
        Self {
            name: name.into(),
            client,
            model,
            fallback: false,
        }
    }
}

#[derive(Debug, Default)]
struct Breaker {
    open_until: Option<Instant>,
    trips: usize,
}

/// Which profile a conversation is on. Kept by the caller between turns.
#[derive(Debug, Clone, Copy, Default)]
pub struct Affinity(pub Option<usize>);

pub struct Llm {
    model: String,
    profiles: Vec<Profile>,
    breakers: Mutex<Vec<Breaker>>,
    cursor: AtomicUsize,
    pub costs: Mutex<CostLedger>,
}

fn failover_worthy(e: &CallError) -> bool {
    match e {
        CallError::Api(api) => matches!(
            api.kind(),
            ApiErrorKind::RateLimit
                | ApiErrorKind::Overloaded
                | ApiErrorKind::InternalServerError
                | ApiErrorKind::ServiceUnavailable
                | ApiErrorKind::GatewayTimeout
                | ApiErrorKind::RequestTimeout
                | ApiErrorKind::PaymentRequired
                // This profile's key or model, not the request.
                | ApiErrorKind::Authentication
                | ApiErrorKind::PermissionDenied
                | ApiErrorKind::NotFound
        ),
        CallError::Timeout(_) | CallError::Connection(_) => true,
        _ => false,
    }
}

impl Llm {
    pub fn new(model: impl Into<String>, profiles: Vec<Profile>) -> Result<Self> {
        if profiles.is_empty() {
            bail!("at least one model profile is required");
        }
        let breakers = profiles.iter().map(|_| Breaker::default()).collect();
        Ok(Self {
            model: model.into(),
            profiles,
            breakers: Mutex::new(breakers),
            cursor: AtomicUsize::new(0),
            costs: Mutex::new(CostLedger::default()),
        })
    }

    /// One profile from the standard environment (`ANTHROPIC_API_KEY`, or a
    /// stored `ant auth login` profile).
    pub fn from_env(model: impl Into<String>) -> Result<Self> {
        let client = anthropic::ClientBuilder::from_env()
            .max_retries(1)
            .build()?;
        Self::new(model, vec![Profile::new("default", client, None)])
    }

    /// Profiles from a JSON config file.
    pub fn from_config(model: impl Into<String>, path: &std::path::Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: LlmConfig =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        let mut profiles = Vec::new();
        for p in cfg.profiles {
            let name = p.name.clone();
            profiles.push(p.build().with_context(|| format!("profile {name}"))?);
        }
        Self::new(model, profiles)
    }

    /// Adds fallback profiles, given as "openai:MODEL,ollama:MODEL".
    pub fn with_fallbacks(self, list: &str) -> Result<Self> {
        let mut profiles = self.profiles;
        for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (provider, key) = match item.split_once(':').map(|(p, _)| p) {
                Some("openai") => (Provider::Openai, Some("OPENAI_API_KEY".to_string())),
                Some("ollama") => (Provider::Ollama, None),
                _ => bail!("fallback model {item:?}: expected openai:MODEL or ollama:MODEL"),
            };
            let model = item.split_once(':').map(|(_, m)| m.trim().to_string());
            let cfg = ProfileConfig {
                name: item.to_string(),
                provider,
                api_key_env: key,
                base_url: None,
                workspace_id: None,
                model: model.filter(|m| !m.is_empty()),
                fallback: true,
                reasoning: false,
            };
            profiles.push(
                cfg.build()
                    .with_context(|| format!("fallback model {item}"))?,
            );
        }
        Self::new(self.model, profiles)
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub fn profile_names(&self) -> Vec<&str> {
        self.profiles.iter().map(|p| p.name.as_str()).collect()
    }

    fn healthy(&self, i: usize, now: Instant) -> bool {
        let b = self.breakers.lock().expect("breakers poisoned");
        b[i].open_until.is_none_or(|t| t <= now)
    }

    /// The first healthy profile at or after `start`, wrapping around, with
    /// fallbacks last; if all are open, the one that reopens soonest.
    fn pick(&self, start: usize) -> usize {
        let n = self.profiles.len();
        let now = Instant::now();
        for fallback in [false, true] {
            if let Some(i) = (0..n)
                .map(|k| (start + k) % n)
                .find(|&i| self.profiles[i].fallback == fallback && self.healthy(i, now))
            {
                return i;
            }
        }
        let b = self.breakers.lock().expect("breakers poisoned");
        (0..n)
            .min_by_key(|&i| b[i].open_until.unwrap_or(now))
            .unwrap_or(0)
    }

    /// Profile for a new worker conversation: round-robin over healthy ones.
    pub fn next_worker_affinity(&self) -> Affinity {
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % self.profiles.len();
        Affinity(Some(self.pick(start)))
    }

    /// Profile for the planner: the first healthy one.
    pub fn planner_affinity(&self) -> Affinity {
        Affinity(Some(self.pick(0)))
    }

    fn trip(&self, i: usize) {
        let mut b = self.breakers.lock().expect("breakers poisoned");
        let step = BREAKER_STEPS[b[i].trips.min(BREAKER_STEPS.len() - 1)];
        b[i].trips += 1;
        b[i].open_until = Some(Instant::now() + step);
        tracing::warn!(profile = %self.profiles[i].name, "profile paused for {}s", step.as_secs());
    }

    fn reset(&self, i: usize) {
        let mut b = self.breakers.lock().expect("breakers poisoned");
        b[i] = Breaker::default();
    }

    /// Profiles whose breaker is open right now.
    pub fn paused_profiles(&self) -> Vec<String> {
        let now = Instant::now();
        (0..self.profiles.len())
            .filter(|&i| !self.healthy(i, now))
            .map(|i| self.profiles[i].name.clone())
            .collect()
    }

    /// Starts a planner or worker conversation.
    pub fn start(
        &self,
        system: &str,
        tools: Vec<BetaTool>,
        first_message: String,
        effort: BetaEffortLevel,
    ) -> MessageCreateParams {
        let mut params = MessageCreateParams::new(
            self.model.as_str(),
            [BetaMessageParam::user(first_message)],
            MAX_TOKENS,
        )
        .system(vec![BetaTextBlockParam::new(system)])
        .thinking(BetaThinkingConfigAdaptive::new())
        .output_config(BetaOutputConfig::new().effort(effort))
        .cache_control(BetaCacheControl::ephemeral())
        .add_beta(FALLBACK_BETA)
        .fallbacks(BetaFallbacksParam::Default);
        for t in tools {
            params = params.add_tool(t);
        }
        params
    }

    /// One request to profile `i` alone, for a check before a run.
    pub async fn ping(&self, i: usize, params: &MessageCreateParams) -> Result<BetaMessage> {
        let profile = &self.profiles[i];
        let mut p = params.clone();
        if let Some(m) = &profile.model {
            p.model = m.as_str().into();
        }
        Ok(profile.client.beta().messages().create(&p).await?)
    }

    /// Sends `params` on the conversation's profile, failing over to other
    /// profiles on errors that another profile could avoid. Records usage and
    /// charges the budget, scaled by `weight` (1.0 for the run's main model).
    pub async fn send(
        &self,
        params: &MessageCreateParams,
        budget: &Budget,
        affinity: &mut Affinity,
        weight: f64,
    ) -> Result<(BetaMessage, u64)> {
        let mut i = affinity.0.unwrap_or_else(|| self.pick(0));
        let mut last_err = None;
        for _ in 0..self.profiles.len() {
            let profile = &self.profiles[i];
            let res = match &profile.model {
                Some(m) => {
                    let mut p = params.clone();
                    p.model = m.as_str().into();
                    profile.client.beta().messages().create(&p).await
                }
                None => profile.client.beta().messages().create(params).await,
            };
            match res {
                Ok(reply) => {
                    self.reset(i);
                    affinity.0 = Some(i);
                    let tokens = self.account(&reply, budget, weight);
                    return Ok((reply, tokens));
                }
                Err(e) if failover_worthy(&e) && self.profiles.len() > 1 => {
                    tracing::warn!(profile = %profile.name, "model call failed, failing over: {e}");
                    self.trip(i);
                    last_err = Some(e);
                    i = self.pick((i + 1) % self.profiles.len());
                }
                Err(e) => {
                    if failover_worthy(&e) {
                        self.trip(i);
                    }
                    return Err(e.into());
                }
            }
        }
        Err(last_err
            .map(Into::into)
            .unwrap_or_else(|| anyhow::anyhow!("no profile answered")))
    }

    fn account(&self, reply: &BetaMessage, budget: &Budget, weight: f64) -> u64 {
        let u = &reply.usage;
        let input = u.input_tokens.max(0) as u64;
        let output = u.output_tokens.max(0) as u64;
        let read = u.cache_read_input_tokens.unwrap_or(0).max(0) as u64;
        let write = u.cache_creation_input_tokens.unwrap_or(0).max(0) as u64;
        let model = reply.model.to_string();
        self.costs
            .lock()
            .expect("costs poisoned")
            .add(&model, input, output, read, write);
        // Cost-weighted: cache reads cost a tenth of fresh input.
        let tokens = ((input + write + read / 10 + output) as f64 * weight).ceil() as u64;
        budget.charge(tokens);
        tokens
    }

    /// One planner or worker turn: `send`, then clean the reply so it can be
    /// sent back: drop empty text, and drop the thinking and tool calls of a
    /// model that refused before a fallback took over.
    pub async fn turn(
        &self,
        params: &MessageCreateParams,
        budget: &Budget,
        affinity: &mut Affinity,
    ) -> Result<(BetaMessage, u64)> {
        let (mut reply, tokens) = self.send(params, budget, affinity, 1.0).await?;
        if let Some(last_fallback) = reply.content.iter().rposition(|b| b.kind() == "fallback") {
            let mut i = 0;
            reply.content.retain(|b| {
                let keep = i >= last_fallback
                    || !matches!(
                        b,
                        BetaContentBlock::Thinking(_)
                            | BetaContentBlock::RedactedThinking(_)
                            | BetaContentBlock::ToolUse(_)
                    );
                i += 1;
                keep
            });
        }
        reply
            .content
            .retain(|b| !matches!(b, BetaContentBlock::Text(t) if t.text.is_empty()));
        Ok((reply, tokens))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(cfg: serde_json::Value) -> Result<Profile> {
        serde_json::from_value::<ProfileConfig>(cfg)?.build()
    }

    #[test]
    fn a_fallback_is_used_only_when_the_others_are_paused() {
        use serde_json::json;
        let ollama = json!({ "name": "o", "provider": "ollama", "model": "m" });
        let mut last = ollama.clone();
        last["fallback"] = json!(true);
        let all = vec![profile(last).unwrap(), profile(ollama).unwrap()];
        let llm = Llm::new("claude-opus-5-5", all).unwrap();
        for _ in 0..3 {
            assert_eq!(llm.next_worker_affinity().0, Some(1));
        }
        llm.trip(1);
        assert_eq!(llm.planner_affinity().0, Some(0));
        llm.reset(1);
        assert_eq!(
            llm.planner_affinity().0,
            Some(1),
            "back when it answers again"
        );

        let bad = |v| profile(v).err().unwrap().to_string();
        assert!(bad(json!({ "name": "x" })).contains("api_key_env"));
        assert!(bad(json!({ "name": "x", "provider": "openai" })).contains("model"));
        let v = json!({ "name": "x", "provider": "openai_compatible", "model": "m" });
        assert!(bad(v).contains("base_url"));
        assert!(llm.with_fallbacks("gpt-5").is_err());
    }
}
