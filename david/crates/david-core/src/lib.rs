//! Engine-independent building blocks for David, Judah's autonomous pentest agent.
//!
//! Nothing in this crate talks to a model or to the network. It holds the rules
//! the agent must obey (scope, budgets, loop guards), the state it builds up
//! (the exploration graph and the traffic ledger), and the checks that decide
//! whether a finding is backed by evidence.

pub mod app_checks;
pub mod audit;
pub mod boundary;
pub mod budget;
pub mod coverage;
pub mod dedup;
pub mod evidence;
pub mod finding;
pub mod graph;
pub mod loop_guard;
pub mod proof;
pub mod scope;
pub mod signals;

pub use app_checks::{AppCheck, AppChecks, CheckResult};
pub use boundary::Boundary;
pub use budget::{Budget, BudgetLimits};
pub use dedup::{DeadEnd, DeadEnds, MutationLeases, Target};
pub use evidence::{Exchange, Replayable, TrafficLedger};
pub use finding::{Confidence, Finding, Severity, Verification};
pub use graph::{ExplorationGraph, IntentStatus, NodeId, NodeKind, OverviewLimits};
pub use loop_guard::{LoopGuard, Verdict};
pub use proof::{Plan, Receipt};
pub use scope::{SandboxRules, Scope};
pub use signals::{Signal, SignalBook};
