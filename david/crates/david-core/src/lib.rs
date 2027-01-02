//! Engine-independent building blocks for David, Judah's autonomous pentest agent.
//!
//! Nothing in this crate talks to a model or to the network. It holds the rules
//! the agent must obey (scope, budgets, loop guards), the state it builds up
//! (the exploration graph and the traffic ledger), and the checks that decide
//! whether a finding is backed by evidence.

pub mod boundary;
pub mod budget;
pub mod callback;
pub mod claims;
pub mod coverage;
pub mod cve;
pub mod dedup;
pub mod delay;
pub mod desync;
pub mod evidence;
pub mod finding;
pub mod fingerprint;
pub mod follow;
pub mod graph;
pub mod honeypot;
pub mod ignored;
pub mod js;
pub mod login_form;
pub mod loop_guard;
pub mod objectives;
pub mod probe;
pub mod proof;
pub mod race;
pub mod rawhttp;
pub mod repair;
pub mod scope;
mod shown;
pub mod signals;
pub mod variant;
pub mod writes;

pub use boundary::Boundary;
pub use budget::{Budget, BudgetLimits};
pub use coverage::{Cause, Coverage, Outcome};
pub use dedup::{DeadEnd, DeadEnds, Lease, MutationLeases, Target};
pub use evidence::{Exchange, Replayable, TrafficLedger, VISIT, Visit};
pub use finding::{Confidence, Finding, Severity, Verification};
pub use graph::{ExplorationGraph, IntentStatus, NodeId, NodeKind, OverviewLimits};
pub use loop_guard::{LoopGuard, Verdict};
pub use proof::{Plan, Receipt};
pub use scope::{SandboxRules, Scope};
pub use writes::PermittedWrites;
