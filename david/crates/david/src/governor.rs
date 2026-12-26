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
//! worker.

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

/// Requests in a row with no response before a host is paused.
pub const UNREACHABLE_AFTER: u32 = 3;
const UNREACHABLE_PAUSE: Duration = Duration::from_secs(120);
const UNREACHABLE_PAUSE_MAX: Duration = Duration::from_secs(900);

#[derive(Debug)]
struct HostState {
    tokens: f64,
    refilled: Instant,
    /// No request may start before this.
    paused_until: Option<Instant>,
    /// Consecutive 429/503 responses.
    strikes: u32,
    /// Consecutive requests that got no response at all.
    no_response: u32,
    /// Set while the host is paused for not answering.
    unreachable: bool,
    in_flight: Arc<Semaphore>,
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

pub struct Governor {
    limits: Limits,
    hosts: Mutex<HashMap<String, HostState>>,
}

impl Governor {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            hosts: Mutex::new(HashMap::new()),
        }
    }

    fn with_host<T>(&self, host: &str, f: impl FnOnce(&mut HostState) -> T) -> T {
        let mut map = self.hosts.lock().expect("governor poisoned");
        let st = map.entry(host.to_string()).or_insert_with(|| HostState {
            tokens: self.limits.burst,
            refilled: Instant::now(),
            paused_until: None,
            strikes: 0,
            no_response: 0,
            unreachable: false,
            in_flight: Arc::new(Semaphore::new(self.limits.max_in_flight.max(1))),
            sent: 0,
            throttled: 0,
        });
        f(st)
    }

    /// Waits until a request to `host` may go out. Returns `Err` when the host
    /// is paused for longer than `max_wait`.
    pub async fn acquire(&self, host: &str) -> Result<Ticket, String> {
        let started = Instant::now();
        // In-flight cap first, so waiting requests do not hoard tokens.
        let sem = self.with_host(host, |st| st.in_flight.clone());
        let permit = sem.acquire_owned().await.expect("semaphore never closed");

        loop {
            let now = Instant::now();
            let wait = self.with_host(host, |st| {
                if let Some(until) = st.paused_until {
                    if until > now {
                        return Some((until - now, st.unreachable));
                    }
                    st.paused_until = None;
                }
                let elapsed = now.saturating_duration_since(st.refilled).as_secs_f64();
                st.tokens = (st.tokens + elapsed * self.limits.rate).min(self.limits.burst);
                st.refilled = now;
                if st.tokens >= 1.0 {
                    st.tokens -= 1.0;
                    st.sent += 1;
                    None
                } else {
                    let missing = 1.0 - st.tokens;
                    Some((Duration::from_secs_f64(missing / self.limits.rate), false))
                }
            });
            match wait {
                None => break,
                Some((w, unreachable)) => {
                    if unreachable && started.elapsed() + w > self.limits.max_wait {
                        return Err(format!(
                            "{host} stopped answering ({UNREACHABLE_AFTER} requests in a row got no \
                             response); David leaves it alone for another {}s. Work on another \
                             host or direction",
                            w.as_secs().max(1)
                        ));
                    }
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
            Some(_) => {
                st.strikes = 0;
                st.no_response = 0;
                st.unreachable = false;
            }
            // A host that stops answering is left alone for a while, for
            // every worker, instead of each of them finding out again.
            None => {
                st.no_response += 1;
                if st.no_response >= UNREACHABLE_AFTER {
                    let pause = UNREACHABLE_PAUSE
                        .saturating_mul(1 << (st.no_response - UNREACHABLE_AFTER).min(4))
                        .min(UNREACHABLE_PAUSE_MAX);
                    st.paused_until = Some(Instant::now() + pause);
                    st.unreachable = true;
                }
            }
        });
    }

    /// Waits until `host` is not paused by a 429/503 backoff, without using
    /// a request slot (for work whose requests are counted as they are
    /// recorded, such as a sandboxed tool run). Refuses a pause past `max_wait`.
    /// Requests a second per host as a whole number, for a tool that paces itself.
    pub fn whole_rate(&self) -> u32 {
        (self.limits.rate as u32).max(1)
    }

    pub async fn wait_until_clear(&self, host: &str) -> Result<(), String> {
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

    /// Counts `extra` requests sent under one ticket (a race burst).
    pub fn note_burst(&self, host: &str, extra: u64) {
        self.with_host(host, |st| st.sent += extra);
    }

    /// Carries over what an earlier part of the run already sent to `host`.
    /// Backoff is not carried over: a throttling host says so again.
    pub fn restore(&self, host: &str, status: Option<u16>) {
        self.with_host(host, |st| {
            st.sent += 1;
            if matches!(status, Some(429 | 503)) {
                st.throttled += 1;
            }
        });
    }

    /// Statistics for every host contacted, sorted by host.
    pub fn all_stats(&self) -> Vec<(String, HostStats)> {
        let map = self.hosts.lock().expect("governor poisoned");
        let now = Instant::now();
        let mut v: Vec<_> = map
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

    #[tokio::test]
    async fn a_host_that_stops_answering_is_left_alone() {
        let g = Governor::new(tests_limits());
        g.record("down.example.com", None, None);
        g.record("down.example.com", None, None);
        assert!(
            g.acquire("down.example.com").await.is_ok(),
            "two misses are not enough"
        );
        g.record("down.example.com", None, None);
        let e = g.acquire("down.example.com").await.err().expect("refused");
        assert!(e.contains("stopped answering"), "{e}");
        assert!(
            g.acquire("other.example.com").await.is_ok(),
            "only that host"
        );
        // An answer clears the count for later misses.
        let h = Governor::new(tests_limits());
        h.record("flaky.example.com", None, None);
        h.record("flaky.example.com", None, None);
        h.record("flaky.example.com", Some(200), None);
        h.record("flaky.example.com", None, None);
        assert!(h.acquire("flaky.example.com").await.is_ok());
    }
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
        let g = Governor::new(limits(2.0, 3.0, 10));
        let t0 = Instant::now();
        for _ in 0..3 {
            g.acquire("a").await.unwrap();
        }
        assert_eq!(t0.elapsed(), Duration::ZERO, "burst goes at once");
        for _ in 0..4 {
            g.acquire("a").await.unwrap();
        }
        // Four more at 2/s take 2s.
        let e = t0.elapsed();
        assert!(
            e >= Duration::from_millis(1990) && e <= Duration::from_millis(2010),
            "{e:?}"
        );
        // Another host has its own bucket.
        let t1 = Instant::now();
        g.acquire("b").await.unwrap();
        assert_eq!(t1.elapsed(), Duration::ZERO);
        assert_eq!(g.stats("a").sent, 7);
    }

    #[tokio::test(start_paused = true)]
    async fn in_flight_cap() {
        let g = Arc::new(Governor::new(limits(1000.0, 1000.0, 2)));
        let a = g.acquire("h").await.unwrap();
        let _b = g.acquire("h").await.unwrap();
        let g2 = g.clone();
        let third = tokio::spawn(async move { g2.acquire("h").await.map(|_| Instant::now()) });
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!third.is_finished(), "third waits while two are in flight");
        let released = Instant::now();
        drop(a);
        let started = third.await.unwrap().unwrap();
        assert_eq!(started, released);
    }

    #[tokio::test(start_paused = true)]
    async fn retry_after_pauses_the_host() {
        let g = Governor::new(limits(100.0, 100.0, 10));
        g.acquire("h").await.unwrap();
        g.record("h", Some(429), Some(Duration::from_secs(7)));
        assert!(g.stats("h").paused);
        let t0 = Instant::now();
        g.acquire("h").await.unwrap();
        assert!(t0.elapsed() >= Duration::from_secs(7));
        assert_eq!(g.stats("h").throttled, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn exponential_backoff_then_reset() {
        let g = Governor::new(limits(100.0, 100.0, 10));
        g.record("h", Some(503), None);
        let t0 = Instant::now();
        g.acquire("h").await.unwrap();
        assert!(t0.elapsed() >= Duration::from_secs(2));

        g.record("h", Some(503), None);
        let t1 = Instant::now();
        g.acquire("h").await.unwrap();
        assert!(t1.elapsed() >= Duration::from_secs(4), "doubles");

        g.record("h", Some(200), None);
        g.record("h", Some(503), None);
        let t2 = Instant::now();
        g.acquire("h").await.unwrap();
        let e = t2.elapsed();
        assert!(
            e >= Duration::from_secs(2) && e < Duration::from_secs(3),
            "reset: {e:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn long_pause_is_refused_not_waited() {
        let g = Governor::new(limits(100.0, 100.0, 10));
        g.record("h", Some(429), Some(Duration::from_secs(50)));
        let t0 = Instant::now();
        let err = g.acquire("h").await.err().unwrap();
        assert!(err.contains("is throttling David"));
        assert_eq!(t0.elapsed(), Duration::ZERO, "refused at once");
        // Other hosts are unaffected.
        g.acquire("other").await.unwrap();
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
        let g = Governor::new(limits(100.0, 100.0, 10));
        g.wait_until_clear("h").await.unwrap();
        assert_eq!(g.stats("h").sent, 0);
        g.record("h", Some(429), Some(Duration::from_secs(3)));
        let t0 = Instant::now();
        g.wait_until_clear("h").await.unwrap();
        assert!(t0.elapsed() >= Duration::from_secs(3));
        g.record("h", Some(429), Some(Duration::from_secs(50)));
        assert!(g.wait_until_clear("h").await.is_err());
    }
}
