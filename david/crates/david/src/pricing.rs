//! Token usage and cost per model.
//!
//! Prices are the providers' own list prices per million tokens, as of
//! the model table this was written from (late 2026). They are for reporting
//! and budget weighting only; the bill is the source of truth. A model not in
//! the table is counted in tokens with no dollar figure.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Price {
    pub input: f64,
    pub output: f64,
    pub cache_read: f64,
    pub cache_write: f64,
}

const fn p(input: f64, output: f64, cache_read: f64) -> Price {
    Price {
        input,
        output,
        cache_read,
        cache_write: input * 1.25,
    }
}

/// Local models cost nothing per token.
const FREE: Price = deepseek(0.0, 0.0, 0.0);

const fn deepseek(input: f64, output: f64, cache_read: f64) -> Price {
    Price {
        input,
        output,
        cache_read,
        cache_write: input,
    }
}

/// $ per million tokens. Longest prefix wins, so `claude-opus-5-5` is not
/// priced as `claude-opus-5`.
const TABLE: &[(&str, Price)] = &[
    ("claude-fable-5-2", p(8.0, 40.0, 0.20)),
    ("claude-mythos-5-2", p(8.0, 40.0, 0.20)),
    ("claude-fable-5-1", p(10.0, 50.0, 1.0)),
    ("claude-fable-5", p(10.0, 50.0, 1.0)),
    ("claude-opus-5-5", p(4.0, 20.0, 0.20)),
    ("claude-opus-5", p(5.0, 25.0, 0.50)),
    ("claude-opus-4-8", p(5.0, 25.0, 0.50)),
    ("claude-sonnet-5-5", p(2.0, 10.0, 0.10)),
    ("claude-sonnet-5", p(2.0, 10.0, 0.20)),
    ("claude-haiku-5-5", p(0.10, 0.50, 0.01)),
    ("claude-haiku-4-5", p(1.0, 5.0, 0.10)),
    // DeepSeek, peak rates (December 2026). Off-peak hours cost half, so this
    // overstates a run made then. Cache writes are not billed separately.
    ("deepseek-v4-pro", deepseek(1.32, 3.96, 0.044)),
    ("deepseek-flash", deepseek(0.30, 1.20, 0.006)),
    // OpenAI, standard rates (December 2026). A request of more than 272,000
    // tokens costs more; David's stay far below that.
    ("gpt-6.3-astra", p(8.0, 40.0, 0.40)),
    ("gpt-6.2-astra", p(8.0, 40.0, 0.40)),
    ("gpt-6-astra", p(10.0, 50.0, 1.0)),
    ("gpt-6.2-sol", p(2.0, 10.0, 0.10)),
    ("gpt-6.1-sol", p(2.0, 10.0, 0.10)),
    ("gpt-6-sol", p(2.0, 10.0, 0.20)),
    ("gpt-6.1-terra", p(1.0, 5.0, 0.05)),
    ("gpt-6-luna", p(0.10, 0.50, 0.01)),
    ("gpt-6-cyber", p(20.0, 100.0, 2.0)),
    ("gpt-5.6-sol", p(5.0, 30.0, 0.50)),
    ("gpt-5.6-terra", p(2.0, 12.0, 0.20)),
    ("gpt-5.6-luna", p(0.20, 1.20, 0.02)),
    ("gpt-5.6-cyber", p(12.5, 75.0, 1.25)),
    ("ollama/", FREE),
];

pub fn price(model: &str) -> Option<Price> {
    TABLE
        .iter()
        .filter(|(prefix, _)| model.starts_with(prefix))
        .max_by_key(|(prefix, _)| prefix.len())
        .map(|(_, price)| *price)
}

/// How much one token of `model` costs relative to one of `main`, by input
/// price. Used to charge cheap side calls to the run's token budget fairly.
pub fn weight(model: &str, main: &str) -> f64 {
    match (price(model), price(main)) {
        (Some(a), Some(b)) if b.input > 0.0 => a.input / b.input,
        _ => 1.0,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Usage {
    pub calls: u64,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    /// `None` when the model's price is unknown.
    pub usd: Option<f64>,
}

impl Usage {
    pub fn add(&mut self, model: &str, input: u64, output: u64, cache_read: u64, cache_write: u64) {
        self.calls += 1;
        self.input += input;
        self.output += output;
        self.cache_read += cache_read;
        self.cache_write += cache_write;
        let m = 1_000_000.0;
        self.usd = price(model).map(|pr| {
            self.input as f64 * pr.input / m
                + self.output as f64 * pr.output / m
                + self.cache_read as f64 * pr.cache_read / m
                + self.cache_write as f64 * pr.cache_write / m
        });
    }
}

/// Usage per model for one run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CostLedger {
    pub by_model: BTreeMap<String, Usage>,
}

impl CostLedger {
    pub fn add(&mut self, model: &str, input: u64, output: u64, cache_read: u64, cache_write: u64) {
        self.by_model.entry(model.to_string()).or_default().add(
            model,
            input,
            output,
            cache_read,
            cache_write,
        );
    }

    /// Total dollars, or `None` if any model's price is unknown.
    pub fn total_usd(&self) -> Option<f64> {
        self.by_model.values().map(|u| u.usd).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_wins() {
        assert_eq!(price("claude-opus-5-5").unwrap().input, 4.0);
        assert_eq!(price("claude-opus-5").unwrap().input, 5.0);
        assert_eq!(price("claude-haiku-5-5").unwrap().output, 0.50);
        assert_eq!(price("deepseek-v4-pro").unwrap().output, 3.96);
        assert!(price("gpt-whatever").is_none());
    }

    #[test]
    fn costs_add_up() {
        let mut c = CostLedger::default();
        c.add("claude-opus-5-5", 1_000_000, 100_000, 2_000_000, 0);
        c.add("claude-haiku-5-5", 1_000_000, 0, 0, 0);
        let opus = c.by_model["claude-opus-5-5"].usd.unwrap();
        assert!((opus - (4.0 + 2.0 + 0.4)).abs() < 1e-9, "{opus}");
        assert!((c.total_usd().unwrap() - 6.5).abs() < 1e-9);
        c.add("mystery", 1, 1, 0, 0);
        assert_eq!(c.total_usd(), None);
    }

    #[test]
    fn side_calls_are_weighted() {
        assert!((weight("claude-haiku-5-5", "claude-opus-5-5") - 0.025).abs() < 1e-9);
        assert_eq!(weight("claude-opus-5-5", "claude-opus-5-5"), 1.0);
        assert_eq!(weight("unknown", "claude-opus-5-5"), 1.0);
    }
}
