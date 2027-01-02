//! What kind of run it is, and ready-made goals.

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Work towards the goal, where it is promising first.
    #[default]
    Standard,
    /// Examine every endpoint for what applies to it before concluding.
    Coverage,
    /// A target of your own that nobody else uses, such as a CTF box: straight
    /// for the goal, and workers may change the same host at once.
    Lab,
}

impl Mode {
    pub fn for_planner(self) -> &'static str {
        match self {
            Mode::Standard => "",
            Mode::Coverage => {
                "This is a coverage run: what counts is that every endpoint is examined for what \
applies to it, and that the report can say so. Work through the open pairs of endpoint and \
weakness listed each round, several related ones in one intent, and have workers settle them with \
record_coverage, record_dead_end or record_finding.\n\n"
            }
            Mode::Lab => {
                "This is a lab: an isolated target that exists to be solved and that nobody else \
uses. Go straight for the goal, follow the shortest chain that leads there, and leave everything \
else. Coverage does not matter. Scope, write policy and evidence rules stay as they are.\n\n"
            }
        }
    }

    pub fn for_worker(self) -> &'static str {
        match self {
            Mode::Standard => "",
            Mode::Coverage => {
                "This is a coverage run. Before you finish, settle each pair of endpoint and \
weakness your intent names with record_coverage, record_dead_end or record_finding.\n\n"
            }
            Mode::Lab => {
                "This is a lab: an isolated target that nobody else uses. Go for the goal and \
skip what does not lead there. Other workers may change the same host at any time. A flag or \
secret that is the goal goes into a fact, word for word, with the request that showed it.\n\n"
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Template {
    /// Surface, login, access control, injection and configuration.
    Web,
    /// Authentication, objects, fields and limits of an API.
    Api,
    /// Login, sessions, password reset and second factor.
    Auth,
    /// How tokens are signed and checked.
    Jwt,
    /// What is reachable, without attacking it.
    Recon,
    /// Schema, authorization of resolvers, and cost of queries.
    Graphql,
    /// Order of steps, prices and quantities, and races.
    Logic,
}

impl Template {
    pub fn goal(self, target: &str) -> String {
        let what = match self {
            Template::Web => "Establish a security baseline of the web application",
            Template::Api => "Review the security of the API",
            Template::Auth => "Review login, sessions and account recovery",
            Template::Jwt => "Review how tokens are issued and checked",
            Template::Recon => {
                "Map what is reachable, with ordinary read requests only and no exploitation,"
            }
            Template::Graphql => "Review the GraphQL interface",
            Template::Logic => "Find ways to misuse the application's own rules",
        };
        format!("{what} on {target} and the rest of the scope.")
    }

    pub fn objectives(self) -> &'static [&'static str] {
        match self {
            Template::Web => &[
                "Can somebody without an account reach pages or data meant for users?",
                "Can one user read or change what belongs to another?",
                "Does any input reach a database, a command, a template or a file path unchecked?",
                "Can script be made to run in another visitor's browser?",
                "Do files, error pages or settings give away secrets or internals?",
            ],
            Template::Api => &[
                "Does every operation check who is asking?",
                "Can one account use the ids of another account's objects?",
                "Can a request set fields that its sender should not control?",
                "Are costly or guessable operations limited?",
                "Do errors and answers give away more than the caller needs?",
            ],
            Template::Auth => &[
                "Can the login be passed without the right password?",
                "Does a session end at logout, at expiry and after a password change?",
                "Can password reset be used to take over somebody else's account?",
                "Can the second factor be skipped, guessed or replayed?",
            ],
            Template::Jwt => &[
                "Is a token with a changed or missing signature refused?",
                "Is the signing algorithm fixed by the server?",
                "Are expiry, issuer and audience checked?",
                "Is a key weak, public or chosen by the token itself?",
            ],
            Template::Recon => &[
                "Which hosts, services and applications answer in the scope?",
                "Which endpoints exist, and which of them need no login?",
                "Is anything reachable that looks forgotten, such as test systems or backups?",
            ],
            Template::Graphql => &[
                "Who can read the schema?",
                "Does every query and mutation check access to what it returns?",
                "Are depth, aliases and batches limited?",
            ],
            Template::Logic => &[
                "Can steps of a process be skipped, repeated or done out of order?",
                "Can prices, quantities or discounts be set to values that were not meant?",
                "Does doing something many times at once get more than doing it once?",
            ],
        }
    }
}
