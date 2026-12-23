//! Proof of a race: a limit that holds when requests come one after another
//! and breaks when they come together.
//!
//! What a race leaves behind cannot be shown twice on the same object: a
//! coupon is used once. So every trial works on a new one. `{canary}` is a
//! word David makes up for each trial, and `setup` may create the object
//! first, whose id in the answer then fills `{made}`.
//!
//! A trial sends N copies and counts how often they took effect: how often
//! the canary stands on the page that lists the result (`readback`), or, when
//! there is no such page, how many copies got the answer that the first one
//! gets. One trial sends the copies one by one and shows the limit. Others
//! send them at once. The race is proved if at least two of those went over
//! what one by one allowed, and one by one still gives the same at the end.
//!
//! Like a blind comparison, this is a ledger entry (method `RACE`) that a
//! finding cites and that is made anew when the finding is checked.

use chrono::Utc;
use david_core::{Exchange, NodeId, Replayable, TrafficLedger};
use rand::RngExt;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::identities::Identity;
use crate::prove::{replayable, settle_identity};
use crate::race::{RaceSpec, race};
use crate::reach::{Bare, RENEWED, Reach};
use crate::run::is_safe_method;

pub const METHOD: &str = "RACE";
/// The only sentences that prove something. A finding quotes one of them.
pub const PROOFS: [&str; 2] = [
    "sent at once, more copies took effect than one after another",
    "sent at once, more copies were accepted than one after another",
];
pub const MAX_COPIES: usize = 10;
const PARALLEL_TRIALS: usize = 5;
/// Trials that must go over the limit: one could be another user's doing.
const NEEDED: usize = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Readback {
    /// Page, read with GET, where each effect shows once more, such as the list of orders. May
    /// contain {canary} and {made}.
    pub url: String,
    /// Text that stands there once per effect. Default {canary}, or {made} if the request has no
    /// {canary}.
    #[serde(default)]
    pub count: Option<String>,
}

/// The whole trial with its placeholders. Kept as the entry's replay body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Template {
    pub request: Request,
    pub copies: usize,
    pub setup: Option<Request>,
    /// JSON field of the setup's answer that fills `{made}`.
    pub capture: Option<String>,
    pub readback: Option<Readback>,
}

/// What fills the placeholders in one trial.
struct Fill {
    canary: String,
    made: String,
}

impl Fill {
    fn apply(&self, s: &str) -> String {
        s.replace("{canary}", &self.canary)
            .replace("{made}", &self.made)
    }

    fn request(&self, r: &Request) -> Bare {
        let headers = r.headers.iter();
        Bare {
            method: r.method.trim().to_ascii_uppercase(),
            url: self.apply(&r.url),
            headers: headers.map(|(k, v)| (k.clone(), self.apply(v))).collect(),
            body: r.body.as_deref().map(|b| self.apply(b)),
        }
    }
}

fn mentions(r: &Request, what: &str) -> bool {
    let headers = r.headers.iter().any(|(_, v)| v.contains(what));
    r.url.contains(what) || headers || r.body.as_deref().is_some_and(|b| b.contains(what))
}

impl Template {
    fn requests(&self) -> impl Iterator<Item = &Request> {
        self.setup.iter().chain([&self.request])
    }

    fn reads_only(&self) -> bool {
        self.requests().all(|r| is_safe_method(&r.method))
    }

    pub fn check(&self) -> Result<(), String> {
        if !(2..=MAX_COPIES).contains(&self.copies) {
            return Err(format!("copies must be between 2 and {MAX_COPIES}"));
        }
        let made = mentions(&self.request, "{made}");
        if made && (self.setup.is_none() || self.capture.is_none()) {
            return Err("{made} needs a setup request and capture, the field it comes from".into());
        }
        if !made && !self.requests().any(|r| mentions(r, "{canary}")) {
            return Err(
                "every trial needs an object of its own: put {canary} where the request names it \
                 (such as a new user name or code), or create it with a setup request"
                    .into(),
            );
        }
        Ok(())
    }

    /// Every host this sends to, checked against the scope.
    pub fn hosts(&self, cx: &Reach<'_>) -> Result<Vec<String>, String> {
        let any = Fill {
            canary: "a".into(),
            made: "1".into(),
        };
        let back = self.readback.iter().map(|r| r.url.as_str());
        let mut out = Vec::new();
        for url in self.requests().map(|r| r.url.as_str()).chain(back) {
            let (_, h) = cx.net.check_url(&any.apply(url))?;
            if !out.contains(&h) {
                out.push(h);
            }
        }
        Ok(out)
    }
}

fn template(ex: &Exchange) -> Option<Template> {
    let body = ex.replay.as_ref()?.body.as_deref()?;
    (ex.method == METHOD)
        .then(|| serde_json::from_str(body).ok())
        .flatten()
}

/// Whether running it again could change data on the target.
pub fn changes_state(ex: &Exchange) -> bool {
    template(ex).is_none_or(|t| !t.reads_only())
}

pub struct Outcome {
    pub entry: Exchange,
    pub holds: bool,
    /// The last copy sent one by one: a request the limit applied to.
    pub control: String,
}

/// The answer without what differs from trial to trial.
type Shape = (u16, String);

struct Trial {
    /// How often the copies took effect.
    count: usize,
    first: Shape,
    /// The copies' request ids.
    ids: Vec<String>,
}

fn usable(ex: &Exchange, what: &str) -> Result<u16, String> {
    match (ex.status, &ex.error) {
        (Some(s), None) if !matches!(s, 429 | 502..=504) => Ok(s),
        (Some(s), _) => Err(format!(
            "{what} {} was answered {s}; the trial does not count",
            ex.id
        )),
        (None, e) => {
            let why = e.as_deref().unwrap_or("no response");
            Err(format!("{what} {} got no answer: {why}", ex.id))
        }
    }
}

struct Lab<'a> {
    cx: &'a Reach<'a>,
    ledger: &'a TrafficLedger,
    intent: Option<NodeId>,
    identity: Option<&'a Identity>,
    t: &'a Template,
}

impl Lab<'_> {
    async fn send(&self, bare: &Bare) -> Result<Exchange, String> {
        let sent = self.cx.send(bare, self.identity, self.intent).await?;
        let mut ex = sent.first;
        ex.id = self.ledger.record(ex.clone());
        if let Some(mut again) = sent.again {
            again.id = self.ledger.record(again.clone());
            return Ok(again);
        }
        if sent.renewed {
            return Err(RENEWED.into());
        }
        Ok(ex)
    }

    async fn send_at_once(&self, bare: &Bare) -> Result<Vec<Exchange>, String> {
        let (url, host) = self.cx.net.check_url(&bare.url)?;
        let _ticket = self.cx.net.governor().acquire(&host).await?;
        let call = self.cx.call(bare, self.identity);
        let spec = RaceSpec {
            method: call.method,
            url,
            host: host.clone(),
            headers: call.headers,
            body: call.body,
            copies: self.t.copies,
        };
        let out = race(&spec, self.cx.net.allow_internal(), self.intent).await?;
        let gov = self.cx.net.governor();
        gov.note_burst(&host, out.exchanges.len().saturating_sub(1) as u64);
        let mut all = Vec::new();
        for mut ex in out.exchanges {
            let secrets = self.cx.identities.secrets();
            for text in [
                &mut ex.request_raw,
                &mut ex.response_head,
                &mut ex.response_body,
            ] {
                *text = crate::identities::scrub(text, &secrets);
            }
            if let Some(id) = self.identity {
                settle_identity(self.cx.identities, id, &mut ex);
            }
            gov.record(&host, ex.status, None);
            ex.id = self.ledger.record(ex.clone());
            all.push(ex);
        }
        Ok(all)
    }

    /// One trial on a new object. `accepted` is the answer that counts as
    /// success when there is nothing to read back.
    async fn trial(&self, at_once: bool, accepted: Option<&Shape>) -> Result<Trial, String> {
        let mut fill = Fill {
            canary: {
                let mut rng = rand::rng();
                let letters = (0..10).map(|_| rng.random_range(b'a'..=b'z') as char);
                format!("dv{}", letters.collect::<String>())
            },
            made: String::new(),
        };
        if let Some(setup) = &self.t.setup {
            let ex = self.send(&fill.request(setup)).await?;
            let status = usable(&ex, "the setup request")?;
            if status >= 400 {
                return Err(format!(
                    "the setup request {} was refused ({status})",
                    ex.id
                ));
            }
            if let Some(field) = &self.t.capture {
                fill.made = json_field(&ex.response_body, field).ok_or_else(|| {
                    format!(
                        "the answer to the setup request {} has no field {field:?}",
                        ex.id
                    )
                })?;
            }
        }
        let bare = fill.request(&self.t.request);
        let answers = if at_once {
            self.send_at_once(&bare).await?
        } else {
            let mut all = Vec::new();
            for _ in 0..self.t.copies {
                all.push(self.send(&bare).await?);
            }
            all
        };
        let mut shapes = Vec::new();
        for ex in &answers {
            shapes.push((usable(ex, "copy")?, shape(&ex.response_body, &fill)));
        }
        let first = shapes[0].clone();
        let count = match &self.t.readback {
            Some(r) => {
                let get = Request {
                    method: "GET".into(),
                    url: r.url.clone(),
                    headers: self.t.request.headers.clone(),
                    body: None,
                };
                let mut bare = fill.request(&get);
                // A body's type says nothing about a request without one.
                bare.headers
                    .retain(|(k, _)| !k.to_ascii_lowercase().starts_with("content-"));
                let ex = self.send(&bare).await?;
                if usable(&ex, "the readback")? >= 400 {
                    return Err(format!("the readback {} was refused", ex.id));
                }
                let own = match mentions(&self.t.request, "{canary}") {
                    true => "{canary}",
                    false => "{made}",
                };
                let text = fill.apply(r.count.as_deref().unwrap_or(own));
                ex.response_body.matches(text.as_str()).count()
            }
            None => {
                let accepted = accepted.unwrap_or(&first);
                shapes.iter().filter(|s| *s == accepted).count()
            }
        };
        Ok(Trial {
            count,
            first,
            ids: answers.into_iter().map(|e| e.id).collect(),
        })
    }
}

fn shape(body: &str, fill: &Fill) -> String {
    let mut s = body.replace(&fill.canary, "@");
    if fill.made.len() >= 3 {
        s = s.replace(&fill.made, "@");
    }
    let mut out = String::new();
    for c in s.chars() {
        match c.is_ascii_digit() {
            true if out.ends_with('#') => {}
            true => out.push('#'),
            false => out.push(c),
        }
    }
    out
}

/// The first value of `field` anywhere in a JSON answer.
fn json_field(body: &str, field: &str) -> Option<String> {
    fn find(v: &serde_json::Value, field: &str) -> Option<String> {
        use serde_json::Value::*;
        match v {
            Object(o) => match o.get(field) {
                Some(String(s)) => Some(s.clone()),
                Some(Number(n)) => Some(n.to_string()),
                _ => o.values().find_map(|v| find(v, field)),
            },
            Array(a) => a.iter().find_map(|v| find(v, field)),
            _ => None,
        }
    }
    find(&serde_json::from_str(body).ok()?, field).filter(|s| !s.is_empty())
}

/// Runs the trials and records the result.
pub async fn run(
    cx: &Reach<'_>,
    ledger: &TrafficLedger,
    intent: Option<NodeId>,
    t: &Template,
    identity: Option<&Identity>,
) -> Result<Outcome, String> {
    t.check()?;
    t.hosts(cx)?;
    let lab = Lab {
        cx,
        ledger,
        intent,
        identity,
        t,
    };
    let one_by_one = lab.trial(false, None).await?;
    let limit = one_by_one.count;
    let mut why = None;
    if t.readback.is_none() && one_by_one.first.0 >= 400 {
        why = Some("the first copy was refused already".to_string());
    } else if limit == 0 {
        why = Some("one after another, no copy took effect".to_string());
    } else if limit >= t.copies {
        why = Some("one after another, every copy counted too: there is no limit to break".into());
    }
    let mut lines = vec![("one after another", limit, one_by_one.ids.clone())];
    let mut over = 0;
    if why.is_none() {
        for _ in 0..PARALLEL_TRIALS {
            let r = lab.trial(true, Some(&one_by_one.first)).await?;
            over += usize::from(r.count > limit);
            lines.push(("at once", r.count, r.ids));
            if over == NEEDED {
                break;
            }
        }
        if over < NEEDED {
            why = Some(format!("at once, the limit was broken in {over} trial(s)"));
        } else {
            let again = lab.trial(false, Some(&one_by_one.first)).await?;
            if again.count != limit {
                why = Some("one after another gave another result the second time".into());
            }
            lines.push(("one after another", again.count, again.ids));
        }
    }
    let effect = match t.readback {
        Some(_) => 0,
        None => 1,
    };
    let holds = why.is_none();
    // Only David's own words and numbers: the target cannot write this entry.
    let mut text = match &why {
        None => format!("Result: {}\n", PROOFS[effect]),
        Some(why) => format!("Result: no race shown; {why}\n"),
    };
    let verb = ["took effect", "accepted"][effect];
    for (how, n, ids) in &lines {
        let (first, last) = (&ids[0], &ids[ids.len() - 1]);
        text.push_str(&format!(
            "{} copies {how}: {n} {verb} ({first} to {last})\n",
            t.copies
        ));
    }
    let recipe = serde_json::to_string(t).expect("a template serializes");
    let headers: Vec<_> = t.requests().flat_map(|r| r.headers.clone()).collect();
    let (_, host) = cx.net.check_url(&t.request.url.replace(['{', '}'], ""))?;
    let mut entry = Exchange {
        id: String::new(),
        intent,
        method: METHOD.into(),
        url: t.request.url.clone(),
        host,
        request_raw: format!(
            "{METHOD} {} x {} {}\n\n{}",
            t.copies,
            t.request.method,
            t.request.url,
            t.request.body.as_deref().unwrap_or_default()
        ),
        status: Some(one_by_one.first.0),
        response_head: format!("{METHOD}\n"),
        response_body: text,
        body_truncated: false,
        error: None,
        elapsed_ms: 0,
        identity: identity.map(|i| i.name.clone()),
        replay: replayable(cx.identities, &headers, Some(&recipe)).map(|_| Replayable {
            headers: Vec::new(),
            body: Some(recipe),
        }),
        at: Utc::now(),
    };
    entry.id = ledger.record(entry.clone());
    Ok(Outcome {
        entry,
        holds,
        control: one_by_one.ids.last().cloned().unwrap_or_default(),
    })
}

/// Runs recorded trials again, on new objects.
pub async fn repeat(
    cx: &Reach<'_>,
    ledger: &TrafficLedger,
    intent: Option<NodeId>,
    original: &Exchange,
    identity: Option<&Identity>,
) -> Result<Exchange, String> {
    let t = template(original).ok_or("the race was not recorded in a usable form")?;
    Ok(run(cx, ledger, intent, &t, identity).await?.entry)
}
