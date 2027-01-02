//! Notices that an endpoint gives one answer whatever it is sent.
//!
//! A login wall, a catch-all page or a filter in front of the application
//! answers every payload alike. A model tends to keep varying the payload;
//! the recorded traffic shows that it cannot matter.

use std::collections::HashSet;

use crate::dedup::normalize_endpoint;
use crate::evidence::Exchange;

/// Different inputs with one answer after which a worker is told.
pub const NOTED_AT: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Key {
    host: String,
    method: String,
    endpoint: String,
    identity: Option<String>,
}

fn key(ex: &Exchange) -> Option<Key> {
    let single = ex.visit.is_none()
        && ex.received.is_none()
        && ex.timed.is_none()
        && ex.probe.is_none()
        && ex.desync.is_none()
        && !ex.is_raw();
    Some(Key {
        host: ex.host.clone(),
        method: ex.method.clone(),
        endpoint: normalize_endpoint(&ex.url).filter(|_| single)?,
        identity: ex.identity.clone(),
    })
}

/// Collects one worker's requests to the endpoint of its latest one.
pub struct Watch<'a> {
    last: &'a Exchange,
    key: Option<Key>,
    inputs: HashSet<String>,
    differs: bool,
}

impl<'a> Watch<'a> {
    pub fn new(last: &'a Exchange) -> Self {
        Self {
            key: key(last).filter(|_| last.status.is_some()),
            last,
            inputs: HashSet::new(),
            differs: false,
        }
    }

    pub fn add(&mut self, ex: &Exchange) {
        if self.differs
            || self.key.is_none()
            || ex.intent != self.last.intent
            || ex.status.is_none()
            || key(ex) != self.key
        {
            return;
        }
        if ex.status != self.last.status || ex.response_body != self.last.response_body {
            self.differs = true;
            return;
        }
        let sent = ex
            .replay
            .as_ref()
            .map(|r| format!("{:?}{:?}{:?}", r.headers, r.body, r.body_base64));
        self.inputs
            .insert(format!("{}\n{}", ex.url, sent.unwrap_or_default()));
    }

    /// How many different inputs got the same answer, when it is time to say
    /// so: at `NOTED_AT` and each time that many more have been tried.
    pub fn told(self) -> Option<usize> {
        let n = self.inputs.len();
        (!self.differs && n >= NOTED_AT && n.is_multiple_of(NOTED_AT)).then_some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(url: &str, intent: usize, status: u16, body: &str) -> Exchange {
        serde_json::from_value(serde_json::json!({
            "id": "r1", "intent": intent, "method": "GET", "url": url, "host": "a.test",
            "request_raw": "", "status": status, "response_head": "", "response_body": body,
            "body_truncated": false, "error": null, "elapsed_ms": 1,
            "at": "2026-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    fn told(all: &[Exchange]) -> Option<usize> {
        let mut w = Watch::new(all.last().unwrap());
        all.iter().for_each(|e| w.add(e));
        w.told()
    }

    fn same(n: usize) -> Vec<Exchange> {
        (0..n)
            .map(|i| ex(&format!("https://a.test/s?q={i}"), 1, 200, "login"))
            .collect()
    }

    #[test]
    fn one_answer_to_many_inputs_is_told_now_and_then() {
        assert_eq!(told(&same(4)), None);
        assert_eq!(told(&same(5)), Some(5));
        assert_eq!(told(&same(6)), None);
        assert_eq!(told(&same(10)), Some(10));
    }

    #[test]
    fn any_other_answer_means_the_input_is_read() {
        let mut all = same(9);
        all.insert(2, ex("https://a.test/s?q=x", 1, 500, "oops"));
        assert_eq!(told(&all), None);
    }

    #[test]
    fn repeats_other_places_and_other_workers_do_not_count() {
        let mut all = same(4);
        all.push(ex("https://a.test/s?q=1", 1, 200, "login"));
        all.push(ex("https://a.test/other?q=77", 1, 200, "login"));
        all.push(ex("https://a.test/s?q=88", 2, 200, "login"));
        all.push(ex("https://a.test/s?q=0", 1, 200, "login"));
        assert_eq!(told(&all), None);
    }
}
