//! Reads an application's source, without running, building or fetching any of it.
//!
//! What comes out names places to read and requests to try. Nothing here is a
//! finding, and nothing follows from what is missing in an answer.

mod access;
mod calls;
mod changes;
mod flows;
mod lower;
mod model;
mod routes;
mod tree;

pub use access::{Matrix, Outlier, Rule, matrix};
pub use calls::{Edge, Found, Neighbour, Symbol, Targets};
pub use changes::{Changes, changes};
pub use flows::{Ask, Flow, Flows, Risky, flows, risky};
pub use lower::language;
pub use model::{Fid, Lang, short};
pub use routes::{Guard, GuardKind, Route, names_a_check};
pub use tree::{Base, Index, Limits};
