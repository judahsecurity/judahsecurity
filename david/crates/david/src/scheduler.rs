//! When the planner runs, and when the run is over.
//!
//! The planner never blocks workers. It runs as its own task, and workers
//! claim queued intents whenever a slot is free, including while a planner
//! round is in progress. Events that should make the planner look again (a
//! worker finishing) are coalesced: the first event sets a wake-up a short
//! debounce later, and further events inside that window ride along. An event
//! that arrives while a round is running schedules exactly one follow-up round.
//!
//! This type holds only the decisions, with no I/O and no clock of its own,
//! so every rule is unit-tested directly.

use std::time::{Duration, Instant};

/// Consecutive failed planner rounds after which planning stops for the run.
pub const MAX_PLANNER_FAILURES: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Idle {
    /// Something is still running or about to run: keep waiting.
    Wait,
    /// Nothing can make progress without the planner: wake it now.
    WakePlanner,
    /// The run is over.
    Finish,
}

#[derive(Debug)]
pub struct Scheduler {
    debounce: Duration,
    max_rounds: u32,
    rounds: u32,
    planner_running: bool,
    wake_at: Option<Instant>,
    concluded: bool,
    failures: u32,
}

impl Scheduler {
    /// The first round is due immediately.
    pub fn new(debounce: Duration, max_rounds: u32, now: Instant) -> Self {
        Self {
            debounce,
            max_rounds,
            rounds: 0,
            planner_running: false,
            wake_at: Some(now),
            concluded: false,
            failures: 0,
        }
    }

    /// Picks up a run that was interrupted after `rounds` planner rounds. The
    /// planner looks at the graph at once, unless it had already concluded.
    pub fn resumed(
        debounce: Duration,
        max_rounds: u32,
        now: Instant,
        rounds: u32,
        concluded: bool,
    ) -> Self {
        Self {
            rounds,
            concluded,
            wake_at: (!concluded && rounds < max_rounds).then_some(now),
            ..Self::new(debounce, max_rounds, now)
        }
    }

    /// Rounds to carry over if the run is resumed: a round still in progress
    /// and the latest failed ones run again.
    pub fn rounds_to_keep(&self) -> u32 {
        self.rounds
            .saturating_sub(self.failures + u32::from(self.planner_running))
    }

    /// True when planning stopped because the model kept failing.
    pub fn gave_up(&self) -> bool {
        self.failures >= MAX_PLANNER_FAILURES
    }

    pub fn rounds(&self) -> u32 {
        self.rounds
    }

    /// True once the planner called prove_goal, or planning gave up.
    pub fn concluded(&self) -> bool {
        self.concluded
    }

    fn can_plan(&self) -> bool {
        !self.concluded && self.rounds < self.max_rounds
    }

    /// Something happened that the planner should see. Coalesces with any
    /// wake-up already pending; never pushes one later.
    pub fn on_event(&mut self, now: Instant) {
        if self.can_plan() && self.wake_at.is_none() {
            self.wake_at = Some(now + self.debounce);
        }
    }

    /// When the loop should next wake to start a round, if one is pending
    /// and none is running.
    pub fn next_wake(&self) -> Option<Instant> {
        if self.planner_running {
            None
        } else {
            self.wake_at
        }
    }

    pub fn should_start_planner(&self, now: Instant, budget_allows: bool) -> bool {
        budget_allows
            && !self.planner_running
            && self.can_plan()
            && self.wake_at.is_some_and(|w| w <= now)
    }

    /// Call when a round is spawned. Returns the round number.
    pub fn planner_started(&mut self) -> u32 {
        self.planner_running = true;
        self.wake_at = None;
        self.rounds += 1;
        self.rounds
    }

    /// Call when a round ends. `ok` is false when the round errored.
    pub fn planner_finished(&mut self, ok: bool, proved: bool) {
        self.planner_running = false;
        if proved {
            self.concluded = true;
            self.wake_at = None;
            return;
        }
        if ok {
            self.failures = 0;
        } else {
            self.failures += 1;
            if self.failures >= MAX_PLANNER_FAILURES {
                tracing::error!(
                    "{} planner rounds failed in a row; no more planning",
                    self.failures
                );
                self.concluded = true;
                self.wake_at = None;
            }
        }
    }

    /// Whether workers may still claim queued intents. After the planner
    /// concludes, running workers finish but no new ones start.
    pub fn may_claim(&self) -> bool {
        !self.concluded || self.failures >= MAX_PLANNER_FAILURES
    }

    /// Decides what to do when the loop has nothing else to react to.
    /// `queued` counts intents waiting; `can_start` is whether a worker
    /// could start one now (budget and claiming allowed).
    pub fn idle(&self, workers_running: usize, queued: usize, can_start: bool) -> Idle {
        if workers_running > 0 || self.planner_running {
            return Idle::Wait;
        }
        if queued > 0 && can_start {
            return Idle::Wait;
        }
        if self.wake_at.is_some() && self.can_plan() {
            return Idle::Wait;
        }
        if queued > 0 && self.can_plan() {
            // Work is queued but no worker can take it (budget reserve):
            // give the planner one round to conclude.
            return Idle::WakePlanner;
        }
        // The planner saw every event and queued nothing new.
        Idle::Finish
    }

    /// Drops a pending wake-up, when the budget allows no more rounds.
    pub fn cancel_wake(&mut self) {
        self.wake_at = None;
    }

    /// Forces a wake-up now (used with `Idle::WakePlanner`).
    pub fn wake_now(&mut self, now: Instant) {
        if self.can_plan() {
            self.wake_at = Some(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: Duration = Duration::from_millis(100);

    #[test]
    fn first_round_is_immediate() {
        let t0 = Instant::now();
        let s = Scheduler::new(D, 10, t0);
        assert!(s.should_start_planner(t0, true));
        assert!(!s.should_start_planner(t0, false));
    }

    #[test]
    fn events_are_debounced_and_coalesced() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(D, 10, t0);
        s.planner_started();
        s.planner_finished(true, false);
        assert_eq!(s.next_wake(), None);

        s.on_event(t0);
        s.on_event(t0 + Duration::from_millis(50));
        // The second event did not push the wake-up later.
        assert_eq!(s.next_wake(), Some(t0 + D));
        assert!(!s.should_start_planner(t0 + Duration::from_millis(99), true));
        assert!(s.should_start_planner(t0 + D, true));
    }

    #[test]
    fn event_during_round_schedules_one_follow_up() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(D, 10, t0);
        assert_eq!(s.planner_started(), 1);
        s.on_event(t0);
        s.on_event(t0);
        // While running, the follow-up is not due yet and the loop does not wake for it.
        assert_eq!(s.next_wake(), None);
        assert!(!s.should_start_planner(t0 + D, true));
        s.planner_finished(true, false);
        assert!(s.should_start_planner(t0 + D, true));
        assert_eq!(s.planner_started(), 2);
        s.planner_finished(true, false);
        assert_eq!(s.next_wake(), None, "only one follow-up round");
    }

    #[test]
    fn workers_keep_running_while_planner_thinks() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(D, 10, t0);
        s.planner_started();
        assert!(s.may_claim());
        assert_eq!(s.idle(0, 1, true), Idle::Wait);
        assert_eq!(s.idle(2, 0, true), Idle::Wait);
    }

    #[test]
    fn finishes_when_planner_has_nothing_new() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(D, 10, t0);
        s.planner_started();
        s.planner_finished(true, false);
        assert_eq!(s.idle(0, 0, true), Idle::Finish);
    }

    #[test]
    fn waits_for_pending_round_before_finishing() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(D, 10, t0);
        s.planner_started();
        s.planner_finished(true, false);
        s.on_event(t0);
        assert_eq!(s.idle(0, 0, true), Idle::Wait);
    }

    #[test]
    fn budget_reserve_wakes_planner_to_conclude() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(D, 10, t0);
        s.planner_started();
        s.planner_finished(true, false);
        assert_eq!(s.idle(0, 3, false), Idle::WakePlanner);
        s.wake_now(t0);
        assert!(s.should_start_planner(t0, true));
    }

    #[test]
    fn prove_goal_stops_planning_and_claiming() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(D, 10, t0);
        s.planner_started();
        s.planner_finished(true, true);
        assert!(s.concluded());
        assert!(!s.may_claim());
        s.on_event(t0);
        assert_eq!(s.next_wake(), None);
        assert_eq!(s.idle(1, 0, true), Idle::Wait, "running workers finish");
        assert_eq!(s.idle(0, 2, false), Idle::Finish);
    }

    #[test]
    fn round_cap() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(Duration::ZERO, 2, t0);
        for _ in 0..2 {
            assert!(s.should_start_planner(t0, true));
            s.planner_started();
            s.planner_finished(true, false);
            s.on_event(t0);
        }
        assert!(!s.should_start_planner(t0, true));
        assert_eq!(s.idle(0, 0, true), Idle::Finish);
        // Queued intents still run without the planner.
        assert_eq!(s.idle(0, 1, true), Idle::Wait);
    }

    #[test]
    fn repeated_failures_stop_planning_but_not_workers() {
        let t0 = Instant::now();
        let mut s = Scheduler::new(Duration::ZERO, 10, t0);
        for _ in 0..MAX_PLANNER_FAILURES {
            s.planner_started();
            s.planner_finished(false, false);
            s.on_event(t0);
        }
        assert!(s.concluded());
        assert!(!s.should_start_planner(t0, true));
        assert!(s.may_claim(), "queued intents still run");
        assert_eq!(s.idle(0, 1, true), Idle::Wait);
    }
}
