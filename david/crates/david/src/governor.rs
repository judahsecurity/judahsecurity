//! Per-host traffic governor: how hard David leans on each target host.
//!
//! Every request to a host passes through four controls:
//! - a token bucket (`rate` requests per second, bursts up to `burst`);
//! - a cap on requests in flight at once (`max_in_flight`);
//! - random jitter before each send, so traffic is not perfectly periodic;
//! - backoff: a 429 or 503 pauses the host for its `Retry-After` or, without
//!   one, an exponential backoff that resets on the next success. A pause
//!   longer than `max_wait` is not waited out: the request is refused so the
//!   worker can move on.
//!
//! Workers share one governor, so the limits hold for the whole run, not per
//! worker. That includes sandboxed tools: their requests leave from the relay,
//! which paces each job on its own, so one tool runs at a time (`begin_tool`)
//! and takes a share of every host's rate and in-flight slots while it does.
//!
//! The governor also counts everything sent against the run's request limit.
//! The last few requests are kept for checking findings, so a run that reaches
//! its limit can still confirm what it found.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum NoiseProfile {
    /// About one request a second per host, one at a time.
    Quiet,
    /// The default: a few requests a second, a few in flight.
    Balanced,
    /// For lab targets and hosts that are known to cope.
    Aggressive,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Sustained requests per second per host.
    pub rate: f64,
    /// Requests that may go back to back after a quiet spell.
    pub burst: f64,
    pub max_in_flight: usize,
    pub jitter: Duration,
    /// First backoff after a 429/503 without Retry-After; doubles each time.
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    /// Longest pause a request waits out before it is refused.
    pub max_wait: Duration,
}

impl NoiseProfile {
    pub fn limits(self) -> Limits {
        match self {
            NoiseProfile::Quiet => Limits {
                rate: 1.0,
                burst: 2.0,
                max_in_flight: 1,
                jitter: Duration::from_millis(400),
                backoff_base: Duration::from_secs(5),
                backoff_max: Duration::from_secs(120),
                max_wait: Duration::from_secs(60),
            },
            NoiseProfile::Balanced => Limits {
                rate: 5.0,
                burst: 10.0,
                max_in_flight: 4,
                jitter: Duration::from_millis(100),
                backoff_base: Duration::from_secs(2),
                backoff_max: Duration::from_secs(60),
                max_wait: Duration::from_secs(45),
            },
            NoiseProfile::Aggressive => Limits {
                rate: 25.0,
                burst: 50.0,
                max_in_flight: 12,
                jitter: Duration::ZERO,
                backoff_base: Duration::from_secs(1),
                backoff_max: Duration::from_secs(30),
                max_wait: Duration::from_secs(30),
            },
        }
    }
}

#[derive(Debug)]
struct HostState {
    tokens: f64,
    refilled: Instant,
    /// No request may start before this.
    paused_until: Option<Instant>,
    /// Consecutive 429/503 responses.
    strikes: u32,
    in_flight: Arc<Semaphore>,
    /// Slots held back from a host first seen while a tool runs.
    withheld: usize,
    sent: u64,
    throttled: u64,
}

/// A request's right to go out. Holding it counts as one in flight.
pub struct Ticket {
    _permit: OwnedSemaphorePermit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostStats {
    pub sent: u64,
    pub throttled: u64,
    pub paused: bool,
}

/// Most requests kept back for checking findings.
const PROOF_RESERVE_MAX: u64 = 50;

/// What a request is for: checking a finding may use the reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Test,
    Proof,
}

#[derive(Default)]
struct State {
    hosts: HashMap<String, HostState>,
    /// Requests sent or promised to a running tool, on all hosts.
    used: u64,
    tool_running: bool,
}

pub struct Governor {
    limits: Limits,
    /// Requests the run may send; 0 means no limit.
    cap: u64,
    state: Mutex<State>,
    tool: tokio::sync::Mutex<()>,
}

/// The right to run one sandboxed tool. Dropping it without `finish` leaves
/// all of `max_requests` counted, since what was sent is then unknown.
pub struct ToolSlot<'a> {
    gov: &'a Governor,
    /// Requests the tool may send.
    pub max_requests: u64,
    permits: Vec<OwnedSemaphorePermit>,
    _one_at_a_time: tokio::sync::MutexGuard<'a, ()>,
}

impl ToolSlot<'_> {
    /// Settles the count with what the tool really sent.
    pub fn finish(self, sent: u64) {
        let unused = self.max_requests.saturating_sub(sent);
        let mut st = self.gov.state.lock().expect("governor poisoned");
        st.used = st.used.saturating_sub(unused);
    }

    /// The pacing the relay applies to this job (`egress_pacing`).
    pub fn pacing(&self) -> serde_json::Value {
        let l = &self.gov.limits;
        serde_json::json!({
            "per_host": true,
            "rate_per_second": if self.gov.tool_is_exclusive() { l.rate } else { l.rate / 2.0 },
            "burst": 1,
            "max_concurrent": self.gov.tool_share(),
            "backoff_base_seconds": l.backoff_base.as_secs_f64(),
            "backoff_cap_seconds": l.backoff_max.as_secs_f64(),
            "max_wait_seconds": l.max_wait.as_secs_f64(),
            "cooldowns": self.gov.cooldowns(),
        })
    }
}

impl Drop for ToolSlot<'_> {
    fn drop(&mut self) {
        let mut st = self.gov.state.lock().expect("governor poisoned");
        self.gov.refill_all(&mut st);
        st.tool_running = false;
        for h in st.hosts.values_mut() {
            h.in_flight.add_permits(std::mem::take(&mut h.withheld));
            if self.gov.tool_is_exclusive() {
                // The tool had the host's whole rate; nothing was saved up.
                h.tokens = 0.0;
            }
        }
        self.permits.clear();
    }
}

impl Governor {
    /// `cap` is the run's request limit; 0 means none.
    pub fn new(limits: Limits, cap: u64) -> Self {
        Self {
            limits,
            cap,
            state: Mutex::new(State::default()),
            tool: tokio::sync::Mutex::new(()),
        }
    }

    fn slots(&self) -> usize {
        self.limits.max_in_flight.max(1)
    }

    /// In-flight slots per host a running tool takes.
    fn tool_share(&self) -> usize {
        (self.slots() / 2).max(1)
    }

    /// Whether a tool leaves no slot for David's own requests.
    fn tool_is_exclusive(&self) -> bool {
        self.tool_share() == self.slots()
    }

    /// Requests that may still be sent for `purpose`.
    fn left(&self, st: &State, purpose: Purpose) -> u64 {
        if self.cap == 0 {
            return u64::MAX;
        }
        let reserve = match purpose {
            Purpose::Test => (self.cap / 10).min(PROOF_RESERVE_MAX),
            Purpose::Proof => 0,
        };
        (self.cap - reserve).saturating_sub(st.used)
    }

    fn cap_reached(&self) -> String {
        format!(
            "the run's request limit ({}) is reached: nothing more may be sent to a target except \
             to check findings. Record what your requests already show and finish the intent",
            self.cap
        )
    }

    /// True when no more testing requests may be sent in this run.
    pub fn spent(&self) -> bool {
        self.left(
            &self.state.lock().expect("governor poisoned"),
            Purpose::Test,
        ) == 0
    }

    /// Requests sent so far, those promised to a running tool included.
    pub fn used(&self) -> u64 {
        self.state.lock().expect("governor poisoned").used
    }

    pub fn summary(&self) -> String {
        match self.cap {
            0 => format!("{} requests", self.used()),
            cap => format!("{} / {cap} requests", self.used()),
        }
    }

    fn refill(&self, h: &mut HostState, tool_running: bool, now: Instant) {
        let rate = if tool_running {
            self.limits.rate / 2.0
        } else {
            self.limits.rate
        };
        let elapsed = now.saturating_duration_since(h.refilled).as_secs_f64();
        h.tokens = (h.tokens + elapsed * rate).min(self.limits.burst);
        h.refilled = now;
    }

    fn refill_all(&self, st: &mut State) {
        let now = Instant::now();
        let running = st.tool_running;
        for h in st.hosts.values_mut() {
            self.refill(h, running, now);
        }
    }

    fn host<'s>(&self, st: &'s mut State, host: &str) -> &'s mut HostState {
        let withheld = if st.tool_running {
            self.tool_share()
        } else {
            0
        };
        st.hosts
            .entry(host.to_string())
            .or_insert_with(|| HostState {
                tokens: self.limits.burst,
                refilled: Instant::now(),
                paused_until: None,
                strikes: 0,
                in_flight: Arc::new(Semaphore::new(self.slots() - withheld)),
                withheld,
                sent: 0,
                throttled: 0,
            })
    }

    fn with_host<T>(&self, host: &str, f: impl FnOnce(&mut HostState) -> T) -> T {
        let mut st = self.state.lock().expect("governor poisoned");
        f(self.host(&mut st, host))
    }

    /// Hosts in backoff and the seconds left of it.
    fn cooldowns(&self) -> HashMap<String, f64> {
        let st = self.state.lock().expect("governor poisoned");
        let now = Instant::now();
        st.hosts
            .iter()
            .filter_map(|(h, s)| {
                let until = s.paused_until.filter(|u| *u > now)?;
                Some((h.clone(), (until - now).as_secs_f64()))
            })
            .collect()
    }

    /// Waits for the run's tool slot and for any backoff of `host`, then sets
    /// aside up to `want` requests. While the slot is held, the tool has a
    /// share of every host's limits and David's own requests have the rest; a
    /// profile that allows one request at a time leaves them none.
    pub async fn begin_tool(&self, host: &str, want: u64) -> Result<ToolSlot<'_>, String> {
        let one = self.tool.lock().await;
        self.wait_until_clear(host).await?;
        let (mut slot, hosts) = {
            let mut st = self.state.lock().expect("governor poisoned");
            let max_requests = want.min(self.left(&st, Purpose::Test));
            if max_requests == 0 {
                return Err(self.cap_reached());
            }
            self.refill_all(&mut st);
            st.used += max_requests;
            st.tool_running = true;
            let hosts: Vec<_> = st.hosts.values().map(|h| h.in_flight.clone()).collect();
            let slot = ToolSlot {
                gov: self,
                max_requests,
                permits: Vec::new(),
                _one_at_a_time: one,
            };
            (slot, hosts)
        };
        for sem in hosts {
            let p = sem.acquire_many_owned(self.tool_share() as u32).await;
            slot.permits.push(p.expect("semaphore never closed"));
        }
        Ok(slot)
    }

    /// Waits until a request to `host` may go out. Returns `Err` when the host
    /// is paused for longer than `max_wait`, or the run's limit is reached.
    pub async fn acquire(&self, host: &str, purpose: Purpose) -> Result<Ticket, String> {
        self.acquire_burst(host, 1, purpose).await
    }

    /// Like `acquire`, for `count` requests that go out together (a race).
    /// They are paced as one and counted in full.
    pub async fn acquire_burst(
        &self,
        host: &str,
        count: u64,
        purpose: Purpose,
    ) -> Result<Ticket, String> {
        let started = Instant::now();
        // In-flight cap first, so waiting requests do not hoard tokens.
        let sem = self.with_host(host, |st| st.in_flight.clone());
        let permit = sem.acquire_owned().await.expect("semaphore never closed");

        loop {
            let now = Instant::now();
            let wait = {
                let mut state = self.state.lock().expect("governor poisoned");
                if self.left(&state, purpose) < count {
                    return Err(self.cap_reached());
                }
                let running = state.tool_running;
                let st = self.host(&mut state, host);
                st.paused_until = st.paused_until.filter(|u| *u > now);
                self.refill(st, running, now);
                if let Some(until) = st.paused_until {
                    Some(until - now)
                } else if st.tokens >= 1.0 {
                    st.tokens -= 1.0;
                    st.sent += count;
                    state.used += count;
                    None
                } else {
                    let missing = 1.0 - st.tokens;
                    let rate = self.limits.rate / if running { 2.0 } else { 1.0 };
                    Some(Duration::from_secs_f64(missing / rate))
                }
            };
            match wait {
                None => break,
                Some(w) => {
                    if started.elapsed() + w > self.limits.max_wait {
                        return Err(format!(
                            "{host} is throttling David (it answered 429 or 503); not retrying \
                             for another {}s. Work on something else and come back later",
                            w.as_secs().max(1)
                        ));
                    }
                    tokio::time::sleep(w).await;
                }
            }
        }

        if !self.limits.jitter.is_zero() {
            let ms = self.limits.jitter.as_millis() as u64;
            let j = rand_below(ms + 1);
            tokio::time::sleep(Duration::from_millis(j)).await;
        }
        Ok(Ticket { _permit: permit })
    }

    /// Records the outcome of a request. `status` is `None` for a network
    /// failure; `retry_after` is the parsed `Retry-After` header, if any.
    pub fn record(&self, host: &str, status: Option<u16>, retry_after: Option<Duration>) {
        let limits = self.limits;
        self.with_host(host, |st| match status {
            Some(429 | 503) => {
                st.strikes += 1;
                st.throttled += 1;
                let backoff = limits
                    .backoff_base
                    .saturating_mul(1 << (st.strikes - 1).min(16))
                    .min(limits.backoff_max);
                let pause = retry_after
                    .unwrap_or(backoff)
                    .min(limits.backoff_max.max(backoff));
                let until = Instant::now() + pause;
                st.paused_until = Some(st.paused_until.map_or(until, |u| u.max(until)));
                st.tokens = 0.0;
            }
            Some(_) => st.strikes = 0,
            None => {}
        });
    }

    /// Waits until `host` is not paused by a 429/503 backoff, without using
    /// a request slot. Refuses a pause past `max_wait`.
    async fn wait_until_clear(&self, host: &str) -> Result<(), String> {
        loop {
            let now = Instant::now();
            let wait = self.with_host(host, |st| {
                st.paused_until.filter(|u| *u > now).map(|u| u - now)
            });
            match wait {
                None => return Ok(()),
                Some(w) if w > self.limits.max_wait => {
                    return Err(format!(
                        "{host} is throttling David (it answered 429 or 503); not retrying for \
                         another {}s. Work on something else and come back later",
                        w.as_secs().max(1)
                    ));
                }
                Some(w) => tokio::time::sleep(w).await,
            }
        }
    }

    /// Adds a request a tool sent to `host`'s statistics. The run's count has
    /// it already, from the tool's slot.
    pub fn note_tool_request(&self, host: &str) {
        self.with_host(host, |st| st.sent += 1);
    }

    /// Carries over the run's saved count, which includes requests that were
    /// never recorded, such as a port scan's. Call after `restore`.
    pub fn restore_used(&self, saved: u64) {
        let mut st = self.state.lock().expect("governor poisoned");
        st.used = st.used.max(saved);
    }

    /// Carries over what an earlier part of the run already sent to `host`.
    /// Backoff is not carried over: a throttling host says so again.
    pub fn restore(&self, host: &str, status: Option<u16>) {
        self.state.lock().expect("governor poisoned").used += 1;
        self.with_host(host, |st| {
            st.sent += 1;
            if matches!(status, Some(429 | 503)) {
                st.throttled += 1;
            }
        });
    }

    /// Statistics for every host contacted, sorted by host.
    pub fn all_stats(&self) -> Vec<(String, HostStats)> {
        let st = self.state.lock().expect("governor poisoned");
        let now = Instant::now();
        let mut v: Vec<_> = st
            .hosts
            .iter()
            .map(|(h, st)| {
                (
                    h.clone(),
                    HostStats {
                        sent: st.sent,
                        throttled: st.throttled,
                        paused: st.paused_until.is_some_and(|u| u > now),
                    },
                )
            })
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    #[cfg(test)]
    pub fn stats(&self, host: &str) -> HostStats {
        self.with_host(host, |st| HostStats {
            sent: st.sent,
            throttled: st.throttled,
            paused: st.paused_until.is_some_and(|u| u > Instant::now()),
        })
    }
}

/// `Retry-After` in seconds or as an HTTP date.
pub fn parse_retry_after(value: &str) -> Option<Duration> {
    let v = value.trim();
    if let Ok(secs) = v.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    let when = chrono::DateTime::parse_from_rfc2822(v).ok()?;
    let delta = when.with_timezone(&chrono::Utc) - chrono::Utc::now();
    Some(delta.to_std().unwrap_or(Duration::ZERO))
}

fn rand_below(n: u64) -> u64 {
    if n <= 1 {
        return 0;
    }
    // Jitter needs no quality: spread from the clock is enough.
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    t % n
}

/// Limits that never slow a test down.
#[cfg(test)]
pub fn tests_limits() -> Limits {
    Limits {
        rate: 10_000.0,
        burst: 10_000.0,
        max_in_flight: 64,
        jitter: Duration::ZERO,
        backoff_base: Duration::from_millis(10),
        backoff_max: Duration::from_secs(5),
        max_wait: Duration::from_secs(5),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(rate: f64, burst: f64, in_flight: usize) -> Limits {
        Limits {
            rate,
            burst,
            max_in_flight: in_flight,
            jitter: Duration::ZERO,
            backoff_base: Duration::from_secs(2),
            backoff_max: Duration::from_secs(60),
            max_wait: Duration::from_secs(30),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn token_bucket_paces_after_burst() {
        let g = Governor::new(limits(2.0, 3.0, 10), 0);
        let t0 = Instant::now();
        for _ in 0..3 {
            g.acquire("a", Purpose::Test).await.unwrap();
        }
        assert_eq!(t0.elapsed(), Duration::ZERO, "burst goes at once");
        for _ in 0..4 {
            g.acquire("a", Purpose::Test).await.unwrap();
        }
        // Four more at 2/s take 2s.
        let e = t0.elapsed();
        assert!(
            e >= Duration::from_millis(1990) && e <= Duration::from_millis(2010),
            "{e:?}"
        );
        // Another host has its own bucket.
        let t1 = Instant::now();
        g.acquire("b", Purpose::Test).await.unwrap();
        assert_eq!(t1.elapsed(), Duration::ZERO);
        assert_eq!(g.stats("a").sent, 7);
    }

    #[tokio::test(start_paused = true)]
    async fn in_flight_cap() {
        let g = Arc::new(Governor::new(limits(1000.0, 1000.0, 2), 0));
        let a = g.acquire("h", Purpose::Test).await.unwrap();
        let _b = g.acquire("h", Purpose::Test).await.unwrap();
        let g2 = g.clone();
        let third =
            tokio::spawn(
                async move { g2.acquire("h", Purpose::Test).await.map(|_| Instant::now()) },
            );
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!third.is_finished(), "third waits while two are in flight");
        let released = Instant::now();
        drop(a);
        let started = third.await.unwrap().unwrap();
        assert_eq!(started, released);
    }

    #[tokio::test(start_paused = true)]
    async fn retry_after_pauses_the_host() {
        let g = Governor::new(limits(100.0, 100.0, 10), 0);
        g.acquire("h", Purpose::Test).await.unwrap();
        g.record("h", Some(429), Some(Duration::from_secs(7)));
        assert!(g.stats("h").paused);
        let t0 = Instant::now();
        g.acquire("h", Purpose::Test).await.unwrap();
        assert!(t0.elapsed() >= Duration::from_secs(7));
        assert_eq!(g.stats("h").throttled, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn exponential_backoff_then_reset() {
        let g = Governor::new(limits(100.0, 100.0, 10), 0);
        g.record("h", Some(503), None);
        let t0 = Instant::now();
        g.acquire("h", Purpose::Test).await.unwrap();
        assert!(t0.elapsed() >= Duration::from_secs(2));

        g.record("h", Some(503), None);
        let t1 = Instant::now();
        g.acquire("h", Purpose::Test).await.unwrap();
        assert!(t1.elapsed() >= Duration::from_secs(4), "doubles");

        g.record("h", Some(200), None);
        g.record("h", Some(503), None);
        let t2 = Instant::now();
        g.acquire("h", Purpose::Test).await.unwrap();
        let e = t2.elapsed();
        assert!(
            e >= Duration::from_secs(2) && e < Duration::from_secs(3),
            "reset: {e:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn long_pause_is_refused_not_waited() {
        let g = Governor::new(limits(100.0, 100.0, 10), 0);
        g.record("h", Some(429), Some(Duration::from_secs(50)));
        let t0 = Instant::now();
        let err = g.acquire("h", Purpose::Test).await.err().unwrap();
        assert!(err.contains("is throttling David"));
        assert_eq!(t0.elapsed(), Duration::ZERO, "refused at once");
        // Other hosts are unaffected.
        g.acquire("other", Purpose::Test).await.unwrap();
    }

    #[test]
    fn retry_after_formats() {
        assert_eq!(parse_retry_after("12"), Some(Duration::from_secs(12)));
        assert_eq!(parse_retry_after(" 0 "), Some(Duration::ZERO));
        assert_eq!(
            parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(Duration::ZERO),
            "a date in the past means now"
        );
        assert_eq!(parse_retry_after("soon"), None);
    }

    #[test]
    fn profiles_are_ordered() {
        let (q, b, a) = (
            NoiseProfile::Quiet.limits(),
            NoiseProfile::Balanced.limits(),
            NoiseProfile::Aggressive.limits(),
        );
        assert!(q.rate < b.rate && b.rate < a.rate);
        assert!(q.max_in_flight < b.max_in_flight && b.max_in_flight < a.max_in_flight);
    }

    #[tokio::test(start_paused = true)]
    async fn wait_until_clear_does_not_count_a_request() {
        let g = Governor::new(limits(100.0, 100.0, 10), 0);
        g.wait_until_clear("h").await.unwrap();
        assert_eq!(g.stats("h").sent, 0);
        g.record("h", Some(429), Some(Duration::from_secs(3)));
        let t0 = Instant::now();
        g.wait_until_clear("h").await.unwrap();
        assert!(t0.elapsed() >= Duration::from_secs(3));
        g.record("h", Some(429), Some(Duration::from_secs(50)));
        assert!(g.wait_until_clear("h").await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn request_limit_keeps_a_reserve_for_proofs() {
        let g = Governor::new(limits(1000.0, 1000.0, 10), 20);
        for _ in 0..15 {
            g.acquire("a", Purpose::Test).await.unwrap();
        }
        // The limit covers all hosts, and a race counts every copy.
        assert!(g.acquire_burst("b", 4, Purpose::Test).await.is_err());
        g.acquire_burst("b", 3, Purpose::Test).await.unwrap();
        assert!(g.spent());
        let err = g.acquire("c", Purpose::Test).await.err().unwrap();
        assert!(err.contains("request limit (20)"), "{err}");
        assert!(g.begin_tool("a", 300).await.is_err());
        for _ in 0..2 {
            g.acquire("a", Purpose::Proof).await.unwrap();
        }
        assert!(g.acquire("a", Purpose::Proof).await.is_err());
        assert_eq!(g.summary(), "20 / 20 requests");
    }

    #[tokio::test(start_paused = true)]
    async fn tools_are_counted_against_the_limit() {
        let g = Governor::new(limits(1000.0, 1000.0, 4), 100);
        let slot = g.begin_tool("h", 300).await.unwrap();
        assert_eq!(slot.max_requests, 90, "no more than the run has left");
        assert!(g.acquire("h", Purpose::Test).await.is_err(), "promised");
        slot.finish(40);
        assert_eq!(g.used(), 40);
        // How much an abandoned tool sent is unknown, so all of it counts.
        drop(g.begin_tool("h", 30).await.unwrap());
        assert_eq!(g.used(), 70);
        g.restore_used(60);
        assert_eq!(g.used(), 70);
        g.restore_used(80);
        assert_eq!(g.used(), 80);
    }

    #[tokio::test(start_paused = true)]
    async fn a_tool_shares_the_hosts_limits() {
        let g = Governor::new(limits(4.0, 1.0, 4), 0);
        g.acquire("h", Purpose::Test).await.unwrap();
        let slot = g.begin_tool("h", 300).await.unwrap();
        let p = slot.pacing();
        assert_eq!(p["rate_per_second"], 2.0);
        assert_eq!(p["max_concurrent"], 2);
        assert_eq!(p["per_host"], true);
        // David's own requests get the other half, also on a new host.
        let t0 = Instant::now();
        g.acquire("h", Purpose::Test).await.unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(490));
        let _a = g.acquire("new", Purpose::Test).await.unwrap();
        let _b = g.acquire("new", Purpose::Test).await.unwrap();
        let wait = Duration::from_secs(5);
        let third = tokio::time::timeout(wait, g.acquire("new", Purpose::Test)).await;
        assert!(third.is_err(), "two of four slots are the tool's");
        // One tool at a time.
        let second = tokio::time::timeout(wait, g.begin_tool("h", 1)).await;
        assert!(second.is_err());
        slot.finish(0);
        g.acquire("new", Purpose::Test).await.unwrap();
        g.begin_tool("h", 1).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn quiet_runs_a_tool_or_david_never_both() {
        let g = Governor::new(NoiseProfile::Quiet.limits(), 0);
        g.record("other", Some(429), Some(Duration::from_secs(9)));
        let slot = g.begin_tool("h", 300).await.unwrap();
        assert_eq!(slot.pacing()["rate_per_second"], 1.0);
        assert_eq!(slot.pacing()["max_concurrent"], 1);
        assert!(slot.pacing()["cooldowns"]["other"].as_f64().unwrap() > 8.0);
        let wait = Duration::from_secs(30);
        let own = tokio::time::timeout(wait, g.acquire("h", Purpose::Test)).await;
        assert!(own.is_err());
        drop(slot);
        let t0 = Instant::now();
        g.acquire("h", Purpose::Test).await.unwrap();
        assert!(
            t0.elapsed() >= Duration::from_millis(990),
            "no saved-up burst"
        );
    }
}
