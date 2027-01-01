//! Request smuggling, shown by who waits for whom.
//!
//! Two servers in a row disagree about where a request ends if the one behind
//! waits for bytes that the one in front has not passed on. Each test is a pair
//! of requests that differ in one detail. The probe leaves a server behind
//! waiting, if the two disagree. The control ends for both readings, so it is
//! answered at once. Nothing is smuggled: no second request is ever hidden in
//! the first. This module sends nothing.

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::evidence::Exchange;
use crate::proof::{Check, Outcome, Receipt, Role, Verdict, code};

/// How long a probe is waited for.
pub const WAIT_MS: u64 = 7_000;
/// An answer after this long counts as waiting, one before `FAST_MS` as not.
pub const SLOW_MS: u64 = 5_000;
pub const FAST_MS: u64 = 2_000;
/// A test in full: `true` is the probe.
pub const ROUNDS: [bool; 6] = [false, true, false, true, false, true];

/// Kept with a request of a smuggling test, so that it can be sent again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Desync {
    /// Name of the way the two servers are made to disagree.
    pub variant: String,
    /// Headers that were added to the request.
    pub headers: Vec<(String, String)>,
    /// Whether this is the probe and not the control.
    pub probe: bool,
}

#[derive(Debug, Clone)]
pub struct Timed {
    pub probe: bool,
    pub repeat: Result<Exchange, String>,
}

pub fn is_slow(ex: &Exchange) -> bool {
    ex.elapsed_ms >= SLOW_MS
}

pub fn judge(all: &[Timed]) -> (Outcome, String) {
    let mut times = [Vec::new(), Vec::new()];
    for t in all {
        let ex = match &t.repeat {
            Ok(ex) => ex,
            Err(e) => return (Outcome::Unclear, e.clone()),
        };
        if matches!(ex.status, Some(429 | 503)) {
            return (
                Outcome::Unclear,
                format!("the server answered {}", code(ex.status)),
            );
        }
        if !t.probe && (ex.status.is_none() || ex.elapsed_ms >= FAST_MS) {
            return (
                Outcome::Unclear,
                "the control was not answered at once, so waiting says nothing".into(),
            );
        }
        times[usize::from(t.probe)].push(ex.elapsed_ms);
    }
    let [control, probe] = &times;
    if control.is_empty() || probe.is_empty() {
        return (Outcome::Unclear, "too few requests were sent".into());
    }
    let list = |t: &[u64]| {
        let t: Vec<String> = t
            .iter()
            .map(|ms| format!("{:.1} s", *ms as f64 / 1000.0))
            .collect();
        t.join(", ")
    };
    let shown = format!("probe: {}; control: {}", list(probe), list(control));
    if probe.iter().all(|t| *t < FAST_MS) {
        return (Outcome::Absent, format!("nothing waited ({shown})"));
    }
    if probe.iter().any(|t| *t < SLOW_MS) {
        return (
            Outcome::Unclear,
            format!("only some probes were left waiting ({shown})"),
        );
    }
    if probe.len() < 3 || control.len() < 3 {
        return (Outcome::Unclear, format!("too few requests ({shown})"));
    }
    (
        Outcome::Shown,
        format!("every probe was left waiting and every control answered at once ({shown})"),
    )
}

/// The check of a finding: the whole test once more.
#[derive(Debug, Clone)]
pub struct DesyncPlan {
    pub proof: Exchange,
    pub control: Exchange,
    pub desync: Desync,
}

impl DesyncPlan {
    pub fn new(cited: &[Exchange], control: Option<Exchange>) -> Result<Self, String> {
        let proof = cited
            .iter()
            .find(|e| e.desync.as_ref().is_some_and(|d| d.probe))
            .ok_or("cite the probe of test_smuggling, not only its control")?
            .clone();
        let desync = *proof.desync.clone().expect("it is a probe");
        let control =
            control.ok_or("no control request cited: give the one that test_smuggling names")?;
        let wanted = Desync {
            probe: false,
            ..desync.clone()
        };
        if control.desync.as_deref() != Some(&wanted) || control.url != proof.url {
            return Err(format!(
                "control request {} is not the control of this probe; cite the one that \
                 test_smuggling names",
                control.id
            ));
        }
        Ok(Self {
            proof,
            control,
            desync,
        })
    }

    pub fn judge(&self, all: &[Timed]) -> Receipt {
        let (mut outcome, mut why) = judge(all);
        let now = all.iter().find(|t| !t.probe);
        let now = now.and_then(|t| t.repeat.as_ref().ok()).map(|e| e.status);
        if outcome == Outcome::Absent && now != Some(self.control.status) {
            outcome = Outcome::Unclear;
            why =
                "the control is answered differently from when this was found, so a block cannot \
                   be ruled out"
                    .into();
        }
        let checks = all
            .iter()
            .map(|t| {
                let (role, original) = match t.probe {
                    true => (Role::Proof, &self.proof),
                    false => (Role::Control, &self.control),
                };
                let repeat = t.repeat.as_ref().ok();
                Check {
                    role,
                    request: original.id.clone(),
                    repeat: repeat.map(|r| r.id.clone()),
                    identity: None,
                    status: repeat.and_then(|r| r.status),
                    outcome: match (outcome, role) {
                        (Outcome::Shown, Role::Control) => Outcome::Absent,
                        (o, _) => o,
                    },
                    note: match &t.repeat {
                        Ok(r) => format!("{:.1} s", r.elapsed_ms as f64 / 1000.0),
                        Err(e) => e.clone(),
                    },
                }
            })
            .collect();
        Receipt {
            verdict: match outcome {
                Outcome::Shown => Verdict::Reproduced,
                Outcome::Absent => Verdict::Fixed,
                Outcome::Unclear => Verdict::Inconclusive,
            },
            reason: format!("{}: {why}", self.desync.variant),
            checks,
            by: None,
            at: Utc::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timed(probe: bool, status: Option<u16>, elapsed_ms: u64) -> Timed {
        let ex = serde_json::from_value(serde_json::json!({
            "id": "r1", "intent": null, "method": "POST", "url": "https://a.example.com/",
            "host": "a.example.com", "request_raw": "", "status": status, "response_head": "",
            "response_body": "", "body_truncated": false, "error": null,
            "elapsed_ms": elapsed_ms, "identity": null, "at": "2026-01-01T00:00:00Z"
        }));
        Timed {
            probe,
            repeat: Ok(ex.unwrap()),
        }
    }

    fn all(probe: [(Option<u16>, u64); 3], control: (Option<u16>, u64)) -> Outcome {
        let mut v = Vec::new();
        for (status, ms) in probe {
            v.push(timed(false, control.0, control.1));
            v.push(timed(true, status, ms));
        }
        judge(&v).0
    }

    #[test]
    fn only_a_probe_that_always_waits_next_to_a_quick_control_counts() {
        let waits = (None, WAIT_MS);
        let quick = (Some(400), 20);
        assert_eq!(all([waits; 3], quick), Outcome::Shown);
        assert_eq!(all([(Some(504), 6_000); 3], quick), Outcome::Shown);
        assert_eq!(all([quick; 3], quick), Outcome::Absent);
        // Closed without an answer, but at once.
        assert_eq!(all([(None, 10); 3], quick), Outcome::Absent);
        assert_eq!(all([waits, quick, waits], quick), Outcome::Unclear);
        assert_eq!(all([waits; 3], waits), Outcome::Unclear, "always slow");
        assert_eq!(all([waits; 3], (Some(429), 20)), Outcome::Unclear);
        assert_eq!(all([(Some(200), 3_000); 3], quick), Outcome::Unclear);
        let once = [timed(false, Some(200), 9), timed(true, None, WAIT_MS)];
        assert_eq!(judge(&once).0, Outcome::Unclear, "once is not enough");
        let once = [timed(false, Some(200), 9), timed(true, Some(400), 9)];
        assert_eq!(judge(&once).0, Outcome::Absent);
    }
}
