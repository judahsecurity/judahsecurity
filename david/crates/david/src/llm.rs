//! Calls to Claude, shared by the planner and the workers.
//!
//! Uses the Messages API with a manual tool loop, because David needs its own
//! gate in front of every tool call (scope, approval, loop guard). Requests
//! carry adaptive thinking, an explicit effort level, prompt caching, and
//! server-side refusal fallbacks.

use anthropic::Client;
use anthropic::types::beta::messages::{
    BetaCacheControl, BetaContentBlock, BetaEffortLevel, BetaFallbacksParam, BetaMessage,
    BetaMessageParam, BetaOutputConfig, BetaTextBlockParam, BetaThinkingConfigAdaptive, BetaTool,
    MessageCreateParams,
};
use anyhow::Result;
use david_core::Budget;

pub const DEFAULT_MODEL: &str = "claude-opus-5-5";
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
const MAX_TOKENS: i64 = 16_000;

#[derive(Clone)]
pub struct Llm {
    client: Client,
    model: String,
}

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

impl Llm {
    pub fn from_env(model: impl Into<String>) -> Result<Self> {
        Ok(Self {
            client: Client::from_env()?,
            model: model.into(),
        })
    }

    #[cfg(test)]
    pub fn from_client(client: Client, model: impl Into<String>) -> Self {
        Self {
            client,
            model: model.into(),
        }
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    /// Starts a conversation. The system prompt and tool list never change
    /// within one conversation, so they cache.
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

    /// Sends one turn, charges the budget, and cleans the reply so it can be
    /// sent back: drops empty text, and drops the thinking and tool calls of
    /// a model that refused before a fallback took over.
    pub async fn turn(
        &self,
        params: &MessageCreateParams,
        budget: &Budget,
    ) -> Result<(BetaMessage, u64)> {
        let mut reply = self.client.beta().messages().create(params).await?;
        let u = &reply.usage;
        // Cost-weighted: cache reads cost a tenth of fresh input.
        let tokens = u.input_tokens.max(0) as u64
            + u.cache_creation_input_tokens.unwrap_or(0).max(0) as u64
            + u.cache_read_input_tokens.unwrap_or(0).max(0) as u64 / 10
            + u.output_tokens.max(0) as u64;
        budget.charge(tokens);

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
