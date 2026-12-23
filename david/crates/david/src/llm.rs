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
//! server error, timeout, connection failure or exhausted credit trips the
//! profile's breaker (1, then 5, then 30 minutes) and the same turn is retried
//! on the next healthy profile. Other errors, such as an invalid request, are
//! returned at once.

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

/// One profile as written in the `--llm-config` file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    pub name: String,
    /// anthropic (default), openai, deepseek or ollama.
    #[serde(default)]
    pub provider: Option<String>,
    /// Environment variable holding the API key. Keys never go in the file.
    /// Not needed for ollama.
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// openai, deepseek, ollama: send the effort as reasoning_effort (only
    /// reasoning models accept it).
    #[serde(default)]
    pub reasoning: bool,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    /// Overrides the run's model for this profile.
    #[serde(default)]
    pub model: Option<String>,
    /// The model's context window in tokens, when it is smaller than David's
    /// defaults assume (local models): answers and context clearing are
    /// fitted to it. At least `MIN_CONTEXT_WINDOW`.
    #[serde(default)]
    pub context_window: Option<u32>,
}

/// Smallest context window David runs in: its system prompt and tools alone
/// take a good part of 16k tokens.
pub const MIN_CONTEXT_WINDOW: u32 = 16_000;

fn check_window(name: &str, w: Option<u32>) -> Result<Option<u32>> {
    match w {
        Some(w) if w < MIN_CONTEXT_WINDOW => bail!(
            "profile {name}: context_window {w} is below {MIN_CONTEXT_WINDOW} tokens, too small \
             for David's prompt and tools"
        ),
        w => Ok(w),
    }
}

/// `params` fitted to a context window of `window` tokens: the answer may
/// take at most a quarter, and context clearing starts by 60% of the rest and
/// clears at least a quarter of that, never later or less than asked.
pub fn fit_to_window(params: &MessageCreateParams, window: u32) -> MessageCreateParams {
    let window = i64::from(window);
    let reserve = (window / 4).min(MAX_TOKENS);
    let trigger = (window - reserve) * 6 / 10;
    let Ok(mut v) = serde_json::to_value(params) else {
        return params.clone();
    };
    if let Some(m) = v.get("max_tokens").and_then(serde_json::Value::as_i64) {
        v["max_tokens"] = m.min(reserve).into();
    }
    if let Some(edits) = v
        .pointer_mut("/context_management/edits")
        .and_then(serde_json::Value::as_array_mut)
    {
        for e in edits {
            if let Some(t) = e.pointer_mut("/trigger/value")
                && let Some(n) = t.as_i64()
            {
                *t = n.min(trigger).into();
            }
            if let Some(c) = e.pointer_mut("/clear_at_least/value")
                && let Some(n) = c.as_i64()
            {
                *c = n.min(trigger / 4).into();
            }
        }
    }
    serde_json::from_value(v).unwrap_or_else(|_| params.clone())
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
    /// Served by Anthropic (false: translated to another provider).
    claude: bool,
    /// See `ProfileConfig::context_window`.
    context_window: Option<u32>,
}

impl Profile {
    pub fn new(name: impl Into<String>, client: Client, model: Option<String>) -> Self {
        Self {
            name: name.into(),
            client,
            model,
            claude: true,
            context_window: None,
        }
    }

    pub fn with_context_window(mut self, w: Option<u32>) -> Self {
        self.context_window = w;
        self
    }

    /// A profile whose requests go to OpenAI, DeepSeek or Ollama.
    pub fn translated(name: impl Into<String>, client: Client, model: Option<String>) -> Self {
        Self {
            claude: false,
            ..Self::new(name, client, model)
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

    /// One profile from the environment. `DAVID_PROVIDER` picks the
    /// provider: anthropic (default: `ANTHROPIC_API_KEY`, or a stored
    /// `ant auth login` profile), openai (`OPENAI_API_KEY`), deepseek
    /// (`DEEPSEEK_API_KEY`) or ollama (no key); `DAVID_PROVIDER_URL` overrides
    /// its base URL and `DAVID_REASONING=1` sends the effort to reasoning models.
    pub fn from_env(model: impl Into<String>) -> Result<Self> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        let provider = var("DAVID_PROVIDER").unwrap_or_else(|| "anthropic".into());
        if provider.eq_ignore_ascii_case("anthropic") {
            let client = anthropic::ClientBuilder::from_env()
                .max_retries(1)
                .build()?;
            return Self::new(model, vec![Profile::new("default", client, None)]);
        }
        let flavor = crate::openai::Flavor::parse(&provider).with_context(|| {
            format!("DAVID_PROVIDER {provider:?} must be anthropic, openai, deepseek or ollama")
        })?;
        let key = match flavor {
            crate::openai::Flavor::OpenAi => var("OPENAI_API_KEY"),
            crate::openai::Flavor::DeepSeek => var("DEEPSEEK_API_KEY"),
            crate::openai::Flavor::Ollama => var("OLLAMA_API_KEY"),
        };
        let reasoning = var("DAVID_REASONING").is_some_and(|v| v == "1" || v == "true");
        let window = var("DAVID_CONTEXT_WINDOW")
            .map(|v| {
                v.trim().parse::<u32>().with_context(|| {
                    format!("DAVID_CONTEXT_WINDOW {v:?} is not a number of tokens")
                })
            })
            .transpose()?;
        let window = check_window(flavor.name(), window)?;
        let transport =
            crate::openai::ChatTransport::new(flavor, var("DAVID_PROVIDER_URL"), key, reasoning)?;
        Self::new(
            model,
            vec![
                Profile::translated(flavor.name(), crate::openai::client(transport)?, None)
                    .with_context_window(window),
            ],
        )
    }

    /// Profiles from a JSON config file.
    pub fn from_config(model: impl Into<String>, path: &std::path::Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: LlmConfig =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        let mut profiles = Vec::new();
        for p in cfg.profiles {
            let key = match &p.api_key_env {
                Some(env) => Some(
                    std::env::var(env)
                        .ok()
                        .filter(|k| !k.trim().is_empty())
                        .with_context(|| format!("profile {}: {env} is not set", p.name))?,
                ),
                None => None,
            };
            let provider = p.provider.as_deref().unwrap_or("anthropic");
            if !provider.eq_ignore_ascii_case("anthropic") {
                let flavor = crate::openai::Flavor::parse(provider).with_context(|| {
                    format!(
                        "profile {}: provider {provider:?} must be anthropic, openai, deepseek or ollama",
                        p.name
                    )
                })?;
                if p.workspace_id.is_some() {
                    bail!("profile {}: workspace_id is for anthropic profiles", p.name);
                }
                let transport =
                    crate::openai::ChatTransport::new(flavor, p.base_url.clone(), key, p.reasoning)
                        .with_context(|| format!("profile {}", p.name))?;
                let window = check_window(&p.name, p.context_window)?;
                profiles.push(
                    Profile::translated(p.name, crate::openai::client(transport)?, p.model)
                        .with_context_window(window),
                );
                continue;
            }
            let key = key.with_context(|| {
                format!("profile {}: an anthropic profile needs api_key_env", p.name)
            })?;
            let mut b = Client::builder().api_key(key).max_retries(1);
            if let Some(url) = &p.base_url {
                b = b.base_url(url.clone());
            }
            if let Some(ws) = &p.workspace_id {
                b = b.default_header("anthropic-workspace-id", ws.clone());
            }
            let client = b
                .build()
                .with_context(|| format!("profile {}: building the client", p.name))?;
            let window = check_window(&p.name, p.context_window)?;
            profiles.push(Profile::new(p.name, client, p.model).with_context_window(window));
        }
        Self::new(model, profiles)
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    /// Whether any profile can serve a Claude model.
    pub fn serves_claude(&self) -> bool {
        self.profiles.iter().any(|p| p.claude)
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
        // A breakpoint after the system prompt (and the tools before it), so
        // every conversation with the same prefix reads it from the cache;
        // the automatic one below caches each conversation as it grows.
        .system(vec![
            BetaTextBlockParam::new(system).cache_control(BetaCacheControl::ephemeral()),
        ])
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
            let mut fitted = profile.context_window.map(|w| fit_to_window(params, w));
            if let Some(m) = &profile.model {
                let p = fitted.get_or_insert_with(|| params.clone());
                p.model = m.as_str().into();
            }
            let res = profile
                .client
                .beta()
                .messages()
                .create(fitted.as_ref().unwrap_or(params))
                .await;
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
mod window_tests {
    use super::*;
    use anthropic::types::beta::messages::{
        BetaClearToolUses20250919Edit, BetaClearToolUses20250919EditTrigger,
        BetaContextManagementConfig, BetaInputTokensClearAtLeast,
    };

    fn worker_like() -> MessageCreateParams {
        MessageCreateParams::new("m", [BetaMessageParam::user("hi")], MAX_TOKENS)
            .context_management(
                BetaContextManagementConfig::new().add_edit(
                    BetaClearToolUses20250919Edit::new()
                        .trigger(BetaClearToolUses20250919EditTrigger::input_tokens(60_000))
                        .clear_at_least(BetaInputTokensClearAtLeast::new(15_000)),
                ),
            )
    }

    #[test]
    fn requests_are_fitted_to_a_small_window_only() {
        let v = serde_json::to_value(fit_to_window(&worker_like(), 32_000)).unwrap();
        assert_eq!(v["max_tokens"], 8_000);
        let edit = &v["context_management"]["edits"][0];
        assert_eq!(edit["trigger"]["value"], 14_400);
        assert_eq!(edit["clear_at_least"]["value"], 3_600);
        assert_eq!(v["messages"][0]["content"], "hi", "the rest is unchanged");

        // A large window changes nothing: David's defaults fit it already.
        let big = serde_json::to_value(fit_to_window(&worker_like(), 200_000)).unwrap();
        assert_eq!(big, serde_json::to_value(worker_like()).unwrap());
        // A request without context clearing only gets its answer capped.
        let plain = MessageCreateParams::new("m", [BetaMessageParam::user("x")], MAX_TOKENS);
        let p = serde_json::to_value(fit_to_window(&plain, 20_000)).unwrap();
        assert_eq!(p["max_tokens"], 5_000);
        assert!(p.get("context_management").is_none());
    }

    #[test]
    fn a_window_too_small_for_david_is_refused() {
        let dir = std::env::temp_dir().join(format!("david-llm-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = |w: u32| {
            let p = dir.join(format!("w{w}.json"));
            std::fs::write(
                &p,
                serde_json::json!({ "profiles": [{ "name": "local", "provider": "ollama",
                    "model": "qwen3.8:27b", "context_window": w }] })
                .to_string(),
            )
            .unwrap();
            p
        };
        let e = Llm::from_config("qwen3.8:27b", &cfg(8_000)).err().unwrap();
        assert!(e.to_string().contains("below 16000 tokens"), "{e}");
        assert!(Llm::from_config("qwen3.8:27b", &cfg(32_000)).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }
}
