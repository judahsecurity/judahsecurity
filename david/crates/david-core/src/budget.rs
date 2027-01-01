//! Token and turn budgets shared by the planner and every worker.
//!
//! The whole run has one budget. Each worker also gets a per-intent cap. When
//! the run's remaining budget falls into the wrap-up reserve, no new worker is
//! started, running workers stop, and the planner is asked to conclude.
//!
//! Tokens are what a run costs, so they are the limit meant to end it. The
//! turn limit is a backstop against a run of many tiny turns.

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
    /// Turns held back for the same purpose: enough for a planner round that
    /// is under way and the last one.
    #[serde(default = "default_reserve_turns")]
    pub reserve_turns: u64,
}

fn default_reserve_turns() -> u64 {
    BudgetLimits::default().reserve_turns
}

/// Turns before a limit at which a worker is told to wrap up.
pub const WRAP_UP_TURNS: u64 = 5;

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            run_tokens: 3_000_000,
            run_turns: 1_000,
            intent_tokens: 400_000,
            intent_turns: 40,
            reserve_tokens: 150_000,
            reserve_turns: 12,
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

    /// The turn reserve, kept small next to a small turn limit.
    fn reserve_turns(&self) -> u64 {
        self.limits.reserve_turns.min(self.limits.run_turns / 10)
    }

    /// Only the reserve is left: no worker goes on, the planner concludes.
    pub fn in_reserve(&self) -> bool {
        self.exhausted()
            || self.tokens_used() + self.limits.reserve_tokens >= self.limits.run_tokens
            || self.turns_used() + self.reserve_turns() >= self.limits.run_turns
    }

    /// The reserve is near enough that `workers` running workers should record
    /// what they have now.
    pub fn nearly_in_reserve(&self, workers: u64) -> bool {
        let turns = WRAP_UP_TURNS * workers.max(1);
        let tokens = self.limits.intent_tokens / 8 * workers.max(1);
        self.in_reserve()
            || self.tokens_used() + self.limits.reserve_tokens + tokens >= self.limits.run_tokens
            || self.turns_used() + self.reserve_turns() + turns >= self.limits.run_turns
    }

    /// A new worker may start only if the budget outside the reserve covers one intent.
    pub fn can_start_worker(&self) -> bool {
        !self.in_reserve()
            && self.tokens_used() + self.limits.reserve_tokens + self.limits.intent_tokens / 4
                <= self.limits.run_tokens
            && self.turns_used() + self.reserve_turns() + self.limits.intent_turns / 4
                <= self.limits.run_turns
    }

    /// Three quarters of the run are used: time to finish what was started.
    pub fn late(&self) -> bool {
        self.tokens_used() >= self.limits.run_tokens / 4 * 3
            || self.turns_used() >= self.limits.run_turns / 4 * 3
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
            reserve_turns: 0,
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

    #[test]
    fn turns_have_a_reserve_too() {
        let limits = BudgetLimits {
            run_turns: 200,
            ..BudgetLimits::default()
        };
        let at = |turns| Budget::restored(limits, 0, turns);
        assert!(at(178).can_start_worker());
        assert!(!at(179).can_start_worker());
        assert!(!at(177).nearly_in_reserve(2));
        assert!(at(178).nearly_in_reserve(2));
        assert!(!at(187).in_reserve());
        assert!(at(188).in_reserve() && !at(188).exhausted());
        // A very small limit is not all reserve.
        let tiny = BudgetLimits {
            run_turns: 10,
            ..limits
        };
        assert!(!Budget::new(tiny).in_reserve());
    }

    #[test]
    fn limits_saved_before_the_turn_reserve_still_load() {
        let old = r#"{"run_tokens":1,"run_turns":2,"intent_tokens":3,"intent_turns":4,"reserve_tokens":5}"#;
        let l: BudgetLimits = serde_json::from_str(old).unwrap();
        assert_eq!(l.reserve_turns, BudgetLimits::default().reserve_turns);
    }
}
