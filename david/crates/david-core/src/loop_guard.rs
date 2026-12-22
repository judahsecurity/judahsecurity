//! Stops a worker from repeating a call that keeps failing, or polling the
//! same request over and over.
//!
//! The guard keys each call by tool name and its input. The same failing call
//! is refused after `max_same_failures`; the same call, failing or not, after
//! `max_same_calls`; and a run of `max_consecutive_errors` failures of any kind
//! ends the worker so the planner can pick another direction.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Refuse this call and tell the model why.
    Refuse(String),
    /// Stop the worker.
    Stop(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoopGuard {
    max_same_failures: u32,
    max_same_calls: u32,
    max_consecutive_errors: u32,
    failures: HashMap<String, u32>,
    calls: HashMap<String, u32>,
    consecutive_errors: u32,
}

impl Default for LoopGuard {
    fn default() -> Self {
        Self::new(2, 4, 6)
    }
}

fn key(tool: &str, input: &serde_json::Value) -> String {
    // serde_json's map is ordered, so equal inputs serialize equally.
    format!("{tool}\u{0}{input}")
}

impl LoopGuard {
    pub fn new(max_same_failures: u32, max_same_calls: u32, max_consecutive_errors: u32) -> Self {
        Self {
            max_same_failures,
            max_same_calls,
            max_consecutive_errors,
            failures: HashMap::new(),
            calls: HashMap::new(),
            consecutive_errors: 0,
        }
    }

    /// Call before running a tool.
    pub fn check(&mut self, tool: &str, input: &serde_json::Value) -> Verdict {
        if self.consecutive_errors >= self.max_consecutive_errors {
            return Verdict::Stop(format!(
                "{} tool calls in a row failed; stopping this intent",
                self.consecutive_errors
            ));
        }
        let k = key(tool, input);
        if self.failures.get(&k).copied().unwrap_or(0) >= self.max_same_failures {
            return Verdict::Refuse(format!(
                "this exact {tool} call already failed {} times; change the input or try another approach",
                self.max_same_failures
            ));
        }
        let n = self.calls.entry(k).or_default();
        if *n >= self.max_same_calls {
            return Verdict::Refuse(format!(
                "this exact {tool} call was already made {n} times; its result will not change"
            ));
        }
        *n += 1;
        Verdict::Allow
    }

    /// Call after the tool ran.
    pub fn record(&mut self, tool: &str, input: &serde_json::Value, ok: bool) {
        if ok {
            self.consecutive_errors = 0;
        } else {
            self.consecutive_errors += 1;
            *self.failures.entry(key(tool, input)).or_default() += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn refuses_repeated_failure() {
        let mut g = LoopGuard::new(2, 10, 10);
        let i = json!({"url": "https://x"});
        for _ in 0..2 {
            assert_eq!(g.check("http", &i), Verdict::Allow);
            g.record("http", &i, false);
        }
        assert!(matches!(g.check("http", &i), Verdict::Refuse(_)));
        assert_eq!(
            g.check("http", &json!({"url": "https://y"})),
            Verdict::Allow
        );
    }

    #[test]
    fn refuses_polling() {
        let mut g = LoopGuard::new(5, 3, 10);
        let i = json!({"url": "https://x"});
        for _ in 0..3 {
            assert_eq!(g.check("http", &i), Verdict::Allow);
            g.record("http", &i, true);
        }
        assert!(matches!(g.check("http", &i), Verdict::Refuse(_)));
    }

    #[test]
    fn stops_after_error_streak() {
        let mut g = LoopGuard::new(5, 10, 3);
        for n in 0..3 {
            let i = json!({ "n": n });
            assert_eq!(g.check("t", &i), Verdict::Allow);
            g.record("t", &i, false);
        }
        assert!(matches!(g.check("t", &json!({})), Verdict::Stop(_)));
    }
}
