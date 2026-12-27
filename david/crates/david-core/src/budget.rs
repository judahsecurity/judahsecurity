//! Token and turn budgets shared by the planner and every worker.
//!
//! The whole run has one budget. Each worker also gets a per-intent cap. When
//! the run's remaining budget falls into the wrap-up reserve, no new worker is
//! started and the planner is asked to conclude.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BudgetLimits {
    /// Input + output tokens for the whole run.
    pub run_tokens: u64,
    /// Model turns for the whole run.
    pub run_turns: u64,
    /// Tokens one worker may spend on one intent.
    pub intent_tokens: u64,
    /// Turns one worker may take on one intent.
    pub intent_turns: u64,
    /// Part of the run budget held back for the planner's final judgement.
    pub reserve_tokens: u64,
    /// Requests and connections the whole run may send to targets, sandboxed
    /// tools included. 0 means no limit, as in runs saved before there was one.
    #[serde(default)]
    pub run_requests: u64,
}

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            run_tokens: 3_000_000,
            run_turns: 400,
            intent_tokens: 400_000,
            intent_turns: 40,
            reserve_tokens: 150_000,
            run_requests: 2_000,
        }
    }
}

#[derive(Debug)]
pub struct Budget {
    limits: BudgetLimits,
    tokens: AtomicU64,
    turns: AtomicU64,
}

impl Budget {
    pub fn new(limits: BudgetLimits) -> Self {
        Self {
            limits,
            tokens: AtomicU64::new(0),
            turns: AtomicU64::new(0),
        }
    }

    /// A budget that has already been partly spent, for a resumed run.
    pub fn restored(limits: BudgetLimits, tokens: u64, turns: u64) -> Self {
        Self {
            limits,
            tokens: AtomicU64::new(tokens),
            turns: AtomicU64::new(turns),
        }
    }

    pub fn limits(&self) -> BudgetLimits {
        self.limits
    }

    /// Records one model turn that used `tokens`.
    pub fn charge(&self, tokens: u64) {
        self.tokens.fetch_add(tokens, Ordering::Relaxed);
        self.turns.fetch_add(1, Ordering::Relaxed);
    }

    pub fn tokens_used(&self) -> u64 {
        self.tokens.load(Ordering::Relaxed)
    }

    pub fn turns_used(&self) -> u64 {
        self.turns.load(Ordering::Relaxed)
    }

    /// No turn of any kind may start.
    pub fn exhausted(&self) -> bool {
        self.tokens_used() >= self.limits.run_tokens || self.turns_used() >= self.limits.run_turns
    }

    /// Only the reserve is left: start no worker, let the planner conclude.
    pub fn in_reserve(&self) -> bool {
        self.exhausted()
            || self.tokens_used() + self.limits.reserve_tokens >= self.limits.run_tokens
    }

    /// A new worker may start only if the budget outside the reserve covers one intent.
    pub fn can_start_worker(&self) -> bool {
        !self.in_reserve()
            && self.tokens_used() + self.limits.reserve_tokens + self.limits.intent_tokens / 4
                <= self.limits.run_tokens
    }

    pub fn summary(&self) -> String {
        format!(
            "{} / {} tokens, {} / {} turns",
            self.tokens_used(),
            self.limits.run_tokens,
            self.turns_used(),
            self.limits.run_turns
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserve_blocks_workers_before_exhaustion() {
        let b = Budget::new(BudgetLimits {
            run_tokens: 1000,
            run_turns: 100,
            intent_tokens: 400,
            intent_turns: 10,
            reserve_tokens: 200,
            run_requests: 0,
        });
        assert!(b.can_start_worker());
        b.charge(750);
        assert!(!b.can_start_worker());
        assert!(!b.in_reserve());
        b.charge(100);
        assert!(b.in_reserve());
        assert!(!b.exhausted());
        b.charge(200);
        assert!(b.exhausted());
    }
}
