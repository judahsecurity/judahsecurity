//! Calls to the model, shared by the planner, the workers and the decision model.
//!
//! Uses the Messages API with a manual tool loop, because David needs its own
//! gate in front of every tool call (scope, approval, loop guard). Planner and
//! worker requests carry adaptive thinking, an explicit effort level, prompt
//! caching, and server-side refusal fallbacks.
//!
//! **Profiles.** A profile is one way to reach a model: Claude, OpenAI or
//! Ollama, an API key (named by the environment variable that holds it),
//! optionally another base URL or workspace, and optionally its own models.
//! Conversations are kept in Claude's shape and translated for the others
//! (`provider.rs`, `translate.rs`). Worker conversations are spread
//! over healthy profiles in turn, so parallel workers do not share one rate
//! limit; the planner uses the first healthy profile. A rate limit, overload,
//! server error, timeout, connection failure or exhausted credit trips the
//! profile's breaker (1, then 5, then 30 minutes) and the same turn is retried
//! on the next healthy profile. Other errors, such as an invalid request, are
//! returned at once.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anthropic::types::beta::messages::{
    BetaCacheControl, BetaContentBlock, BetaContentBlockParam, BetaEffortLevel, BetaFallbacksParam,
    BetaMessage, BetaMessageContentParam, BetaMessageParam, BetaOutputConfig, BetaTextBlockParam,
    BetaThinkingConfigAdaptive, BetaTool, MessageCreateParams,
};
use anthropic::{ApiErrorKind, CallError, Client};
use anyhow::{Context, Result, bail};
use david_core::Budget;
use serde::Deserialize;

use crate::pricing::CostLedger;
use crate::provider::{Failure, Kind, OLLAMA_CONTEXT, OLLAMA_URL, OPENAI_URL, Provider};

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileKind {
    /// Claude, or a server that speaks its Messages format.
    #[default]
    Claude,
    /// OpenAI's Responses format.
    OpenAi,
    /// A model on an Ollama server.
    Ollama,
}

/// One profile as written in the `--llm-config` file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    pub name: String,
    /// Environment variable holding the API key. Keys never go in the file.
    /// An Ollama server of your own needs none.
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub kind: ProfileKind,
    #[serde(default)]
    pub base_url: Option<String>,
    /// Environment variable holding the base URL; `base_url` if it is not set.
    #[serde(default)]
    pub base_url_env: Option<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Overrides the run's model for this profile.
    #[serde(default)]
    pub model: Option<String>,
    /// Overrides the decision model for this profile.
    #[serde(default)]
    pub decision_model: Option<String>,
    /// Ollama only: the window to load the model with.
    #[serde(default)]
    pub context_tokens: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    pub profiles: Vec<ProfileConfig>,
}

enum Backend {
    Claude(Client),
    Other(Provider),
}

pub struct Profile {
    pub name: String,
    backend: Backend,
    model: Option<String>,
    decision_model: Option<String>,
}

impl Profile {
    pub fn new(name: impl Into<String>, client: Client, model: Option<String>) -> Self {
        Self {
            name: name.into(),
            backend: Backend::Claude(client),
            model,
            decision_model: None,
        }
    }

    #[cfg(test)]
    pub fn other(name: impl Into<String>, provider: Provider, model: Option<String>) -> Self {
        Self {
            name: name.into(),
            backend: Backend::Other(provider),
            model,
            decision_model: None,
        }
    }

    /// The model for a request that names `asked`, in a run on `main`.
    fn model_for<'a>(&'a self, asked: &'a str, main: &str) -> &'a str {
        let own = match (&self.decision_model, asked == main) {
            (Some(d), false) => Some(d),
            _ => self.model.as_ref(),
        };
        own.map_or(asked, String::as_str)
    }

    async fn create(
        &self,
        params: &MessageCreateParams,
        main: &str,
    ) -> Result<BetaMessage, Failure> {
        let asked = params.model.to_string();
        let model = self.model_for(&asked, main);
        match &self.backend {
            Backend::Other(p) => p.create(&self.name, model, params).await,
            Backend::Claude(client) => {
                let mut p = std::borrow::Cow::Borrowed(params);
                if model != asked {
                    p.to_mut().model = model.into();
                }
                if params.messages.iter().any(from_another_provider) {
                    for m in &mut p.to_mut().messages {
                        if let Some(b) = assistant_blocks(m) {
                            b.retain(|b| !is_foreign(b));
                        }
                    }
                }
                let reply = client.beta().messages().create(p.as_ref()).await;
                reply.map_err(|e| Failure {
                    worthy: failover_worthy(&e),
                    error: e.into(),
                })
            }
        }
    }
}

fn is_foreign(b: &BetaContentBlockParam) -> bool {
    matches!(b, BetaContentBlockParam::Thinking(t) if crate::translate::is_foreign(&t.signature))
}

fn assistant_blocks(m: &mut BetaMessageParam) -> Option<&mut Vec<BetaContentBlockParam>> {
    match m {
        BetaMessageParam::Assistant(a) => match &mut a.content {
            BetaMessageContentParam::Blocks(b) => Some(b),
            _ => None,
        },
        _ => None,
    }
}

/// Holds something only an OpenAI or Ollama profile can read.
fn from_another_provider(m: &BetaMessageParam) -> bool {
    match m {
        BetaMessageParam::Assistant(a) => match &a.content {
            BetaMessageContentParam::Blocks(b) => b.iter().any(is_foreign),
            _ => false,
        },
        _ => false,
    }
}

/// Builds the profile of the config file.
fn profile(p: ProfileConfig, main: &str) -> Result<Profile> {
    let set = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
    let key = match &p.api_key_env {
        Some(name) => Some(set(name).with_context(|| format!("{name} is not set"))?),
        None if p.kind == ProfileKind::Ollama => None,
        None => bail!("api_key_env is missing"),
    };
    let base_url = p.base_url_env.as_deref().and_then(set).or(p.base_url);
    if p.kind != ProfileKind::Ollama && p.context_tokens.is_some() {
        bail!("context_tokens is for Ollama only");
    }
    if p.kind != ProfileKind::Claude {
        if p.model.is_none() && main.starts_with("claude-") {
            bail!("{main} is a Claude model; give this profile a model, or set DAVID_MODEL");
        }
        if p.workspace_id.is_some() {
            bail!("workspace_id is for Claude only");
        }
    }
    let provider = |kind, default: &str| {
        let base = base_url.as_deref().unwrap_or(default);
        Provider::new(kind, base, key.clone()).map(Backend::Other)
    };
    let backend = match p.kind {
        ProfileKind::OpenAi => provider(Kind::OpenAi, OPENAI_URL)?,
        ProfileKind::Ollama => {
            let context = p.context_tokens.unwrap_or(OLLAMA_CONTEXT);
            provider(Kind::Ollama { context }, OLLAMA_URL)?
        }
        ProfileKind::Claude => {
            let mut b = Client::builder()
                .api_key(key.unwrap_or_default())
                .max_retries(1);
            if let Some(url) = &base_url {
                b = b.base_url(url.clone());
            }
            if let Some(ws) = &p.workspace_id {
                b = b.default_header("anthropic-workspace-id", ws.clone());
            }
            Backend::Claude(b.build().context("building the client")?)
        }
    };
    Ok(Profile {
        name: p.name,
        backend,
        model: p.model,
        decision_model: p.decision_model,
    })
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
        let model = model.into();
        for p in cfg.profiles {
            let name = p.name.clone();
            profiles.push(profile(p, &model).with_context(|| format!("profile {name}"))?);
        }
        Self::new(model, profiles)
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

    /// The first healthy profile at or after `start`, wrapping around; if all
    /// are open, the one that reopens soonest.
    fn pick(&self, start: usize) -> usize {
        let n = self.profiles.len();
        let now = Instant::now();
        if let Some(i) = (0..n)
            .map(|k| (start + k) % n)
            .find(|&i| self.healthy(i, now))
        {
            return i;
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
            let res = profile.create(params, &self.model).await;
            match res {
                Ok(reply) => {
                    self.reset(i);
                    affinity.0 = Some(i);
                    let tokens = self.account(&reply, budget, weight);
                    return Ok((reply, tokens));
                }
                Err(Failure {
                    error,
                    worthy: true,
                }) if self.profiles.len() > 1 => {
                    tracing::warn!(profile = %profile.name, "model call failed, failing over: {error:#}");
                    self.trip(i);
                    last_err = Some(error);
                    i = self.pick((i + 1) % self.profiles.len());
                }
                Err(e) => {
                    if e.worthy {
                        self.trip(i);
                    }
                    return Err(e.error);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no profile answered")))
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
