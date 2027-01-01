//! `sweep_inputs`: the cheap first tests on every input nobody has tested.
//!
//! What to test comes from the checklist (`coverage`), how from the tests that
//! `test_injection` runs, so a hit here is evidence like any other. It costs a
//! model turn for many inputs. Each input is taken once per account.
//!
//! The engine also starts sweeps by itself as inputs turn up (`by_code`). Then
//! nobody has looked at the request first, so more is left to a worker.

use std::sync::Arc;
use std::time::Duration;

use david_core::dedup::normalize_endpoint;
use david_core::probe::{CONTEXTS, Runs, Template, VALUE};
use david_core::{Exchange, ExplorationGraph, IntentStatus, NodeId};
use regex::Regex;
use url::Url;

use crate::coverage::{Entry, State};
use crate::endpoints::HOLE;
use crate::inject::{Ready, status, test_runs, test_sql};
use crate::inputs::{self, Place};
use crate::run::{Run, WritePolicy, is_safe_method};
use crate::sweep::may_act;
use crate::tools::{HeaderInput, HttpRequestInput, SweepInputsInput};

/// Requests of one call. The input under test is finished.
const REQUESTS_MAX: usize = 200;
/// Requests of all sweeps of a run, so that they stay its smaller part.
const RUN_REQUESTS_MAX: usize = 2_000;
/// Requests that code alone sends to one endpoint that changes data.
const WRITES_MAX: usize = 150;
const TIME_MAX: Duration = Duration::from_secs(120);
/// Inputs in a row that get no usable answer before a call gives up.
const FAILURES: usize = 3;
/// Most that one input costs, for the operator who is asked.
const PER_INPUT: usize = 50;
const NORMAL_MAX: usize = 200;
const LINES: usize = 60;

/// Classes a sweep can judge, in the order they are tried.
const CLASSES: &[&str] = &["sqli", "xss", "ssti", "rce", "lfi", "open-redirect", "ssrf"];

/// A name that never resolves; nothing is sent there.
const ELSEWHERE: &str = "david-check.invalid";
const FILES: &[&str] = &[
    "../../../../../../../../etc/passwd",
    "/etc/passwd",
    "..\\..\\..\\..\\..\\..\\windows\\win.ini",
];

/// An input that a sweep will test.
struct Job {
    method: String,
    title: String,
    template: Template,
    normal: String,
    identity: Option<String>,
    classes: Vec<&'static str>,
}

impl Job {
    fn key(&self) -> String {
        format!(
            "{} as {}",
            self.title,
            self.identity.as_deref().unwrap_or("-")
        )
    }
}

/// Classes of an input that nobody has tested and a sweep can.
fn open(e: &Entry, callbacks: bool) -> Vec<&'static str> {
    let fits = |c: &&&str| {
        e.checks
            .get(**c)
            .is_some_and(|k| k.state == State::Untested)
            && (callbacks || **c != "ssrf")
    };
    CLASSES.iter().filter(fits).copied().collect()
}

/// A request for an input that only the site's code names.
fn made_up(e: &Entry) -> Option<Template> {
    let url = match e.place {
        Place::Query => format!("{}?{}={VALUE}", e.url.replace(HOLE, "1"), e.name),
        Place::Path => {
            let (nth, _) = inputs::holes(e.path())
                .into_iter()
                .find(|h| h.1 == e.name)?;
            let origin = e.url.strip_suffix(e.path())?;
            let segs = e.path().split('/').filter(|s| !s.is_empty()).enumerate();
            let segs: Vec<&str> = segs
                .map(|(n, s)| match s {
                    HOLE if n == nth => VALUE,
                    HOLE => "1",
                    s => s,
                })
                .collect();
            format!("{origin}/{}", segs.join("/"))
        }
        _ => return None,
    };
    Some(Template {
        url,
        headers: Vec::new(),
        body: None,
        through: None,
    })
}

/// The job for an input, or why a sweep leaves it to a worker. `by_code` when
/// no worker asked for it.
fn job(run: &Run, e: &Entry, i: &SweepInputsInput, by_code: bool) -> Result<Job, &'static str> {
    let method = e.method.clone().unwrap_or_else(|| "GET".into());
    if !is_safe_method(&method) {
        if matches!(
            run.approver.policy(),
            WritePolicy::Deny | WritePolicy::Listed
        ) {
            return Err("changes data, which this run may not");
        }
        if !i.changes_data {
            return Err("changes data; set changes_data to include it");
        }
        if method == "DELETE" {
            return Err("deletes data");
        }
    }
    if may_act(e.path()) {
        return Err("its path sounds as if every request does something");
    }
    // Guesses at a real account's password can lock it.
    if crate::coverage::is_secret(&e.name) {
        return Err("a password or another secret");
    }
    let (template, normal, mut sender) = match &e.request {
        Some(id) => {
            let ex = run.ledger.get(id).ok_or("its request is gone")?;
            if by_code
                && !is_safe_method(&method)
                && let Some(why) = hands_off(run, &ex, e.path())
            {
                return Err(why);
            }
            let (t, had) = inputs::template(&ex, e.path(), e.place, &e.name)
                .ok_or("a request of this form needs a worker")?;
            (t, had, ex.identity)
        }
        None if is_safe_method(&method) => (
            made_up(e).ok_or("nobody has sent it yet")?,
            String::new(),
            None,
        ),
        None => return Err("nobody has sent it yet"),
    };
    if by_code && !e.works && sender.is_none() && is_safe_method(&method) {
        sender = ordinary(run);
    }
    if normal.len() > NORMAL_MAX {
        return Err("its value is long");
    }
    Ok(Job {
        title: format!("{method} {} {} ({})", e.url, e.name, e.place),
        method,
        template,
        normal: if normal.is_empty() {
            "1".into()
        } else {
            normal
        },
        identity: i.as_identity.clone().or(sender),
        classes: open(e, run.callbacks.is_some()),
    })
}

fn sent(run: &Run, intent: NodeId) -> usize {
    let mine = run.ledger.map(|e| e.intent == Some(intent));
    mine.into_iter().filter(|m| *m).count()
}

/// Requests of an intent that may have changed data at the endpoint of a job.
fn writes(run: &Run, intent: NodeId, j: &Job) -> usize {
    let at = normalize_endpoint(&j.template.url);
    let same = run.ledger.map(|e| {
        e.intent == Some(intent) && e.method == j.method && normalize_endpoint(&e.url) == at
    });
    same.into_iter().filter(|s| *s).count()
}

/// Inputs to test, and why the others are left to a worker.
type Todo = (Vec<Job>, Vec<(&'static str, String)>);

fn todo(run: &Run, i: &SweepInputsInput, by_code: bool) -> Todo {
    let want = i.filter.as_deref().unwrap_or_default();
    let want = want.trim().to_ascii_lowercase();
    let list = crate::coverage::of(run);
    let (mut jobs, mut left) = (Vec::new(), Vec::new());
    // The most valuable first: a call may not get to all.
    for g in crate::coverage::gaps(run, &list) {
        let e = g.input;
        let title = format!(
            "{} {} {}",
            e.method.as_deref().unwrap_or("?"),
            e.path(),
            e.name
        );
        if open(e, run.callbacks.is_some()).is_empty()
            || !title.to_ascii_lowercase().contains(&want)
        {
            continue;
        }
        match job(run, e, i, by_code) {
            Ok(j) => jobs.push(j),
            Err(why) => left.push((why, title)),
        }
    }
    let map = run.endpoints.lock().expect("endpoints poisoned");
    jobs.retain(|j| !map.input_claimed(&j.key()));
    (jobs, left)
}

/// An input taken by one sweep. It is free again unless it was tested, also
/// when the sweep is aborted.
struct Claim<'a> {
    run: &'a Run,
    key: String,
    keep: bool,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if !self.keep
            && let Ok(mut map) = self.run.endpoints.lock()
        {
            map.free_input(&self.key);
        }
    }
}

/// What one pass over the inputs did.
#[derive(Default)]
struct Pass {
    swept: usize,
    requests: usize,
    rest: usize,
    stopped: Option<&'static str>,
    limited: bool,
    signs: Vec<String>,
    quiet: Vec<String>,
    unclear: Vec<String>,
}

async fn pass(run: &Arc<Run>, intent: NodeId, jobs: &[Job], by_code: bool) -> Pass {
    let mut p = Pass::default();
    let before = run
        .endpoints
        .lock()
        .expect("endpoints poisoned")
        .probe_requests;
    let started = tokio::time::Instant::now();
    let start = sent(run, intent);
    let (mut done, mut failures) = (0, 0);
    for j in jobs {
        let used = sent(run, intent) - start;
        if before + used >= RUN_REQUESTS_MAX {
            p.stopped = Some(
                "the sweeps of this run have sent all the requests they may; test what is left one by one",
            );
            break;
        }
        if used >= REQUESTS_MAX
            || started.elapsed() > TIME_MAX
            || run.control.stopping()
            || (by_code && !may_start(run))
        {
            break;
        }
        done += 1;
        if by_code && !is_safe_method(&j.method) && writes(run, intent, j) >= WRITES_MAX {
            continue;
        }
        // Another worker may be sweeping too.
        if !run
            .endpoints
            .lock()
            .expect("endpoints poisoned")
            .claim_input(j.key())
        {
            continue;
        }
        let mut claim = Claim {
            run,
            key: j.key(),
            keep: false,
        };
        p.swept += 1;
        let r = test(run, intent, j).await;
        if by_code && !is_safe_method(&j.method) {
            // Workers wait for their turn to change data.
            crate::worker::give_back_leases(run, intent);
        }
        p.signs
            .extend(r.signs.iter().map(|s| format!("{}: {s}", j.title)));
        p.unclear
            .extend(r.unclear.iter().map(|s| format!("{}: {s}", j.title)));
        let Some(why) = r.trouble else {
            claim.keep = true;
            failures = 0;
            if r.signs.is_empty() && r.unclear.is_empty() {
                p.quiet
                    .push(format!("{}: {}", j.title, j.classes.join(", ")));
            }
            continue;
        };
        p.unclear.push(format!("{}: {why}", j.title));
        if r.limited {
            p.limited = true;
            p.stopped = Some("the target limits the rate, so wait before you go on");
            break;
        }
        // Its turn to change data did not come: later.
        claim.keep = !why.contains(crate::worker::NOT_ITS_TURN);
        failures += 1;
        if failures == FAILURES {
            p.stopped = Some("several inputs in a row got no usable answer");
            break;
        }
    }
    p.rest = jobs.len() - done;
    p.requests = sent(run, intent) - start;
    run.endpoints
        .lock()
        .expect("endpoints poisoned")
        .probe_requests += p.requests;
    p
}

/// The `sweep_inputs` tool.
pub async fn sweep(run: &Arc<Run>, intent: NodeId, i: SweepInputsInput) -> Result<String, String> {
    run.identities.resolve_name(i.as_identity.as_deref())?;
    let (jobs, mut left) = todo(run, &i, false);
    let p = pass(run, intent, &jobs, false).await;

    let mut s = format!("swept {} input(s) with {} request(s)", p.swept, p.requests);
    match (p.rest, p.stopped) {
        (rest, Some(why)) => s.push_str(&format!("; stopped: {why} ({rest} are left)")),
        (0, None) => {}
        (rest, None) => s.push_str(&format!("; {rest} are left, call again to go on")),
    }
    let mut block = |title: &str, lines: &[String]| {
        if lines.is_empty() {
            return;
        }
        let more = match lines.len().saturating_sub(LINES) {
            0 => String::new(),
            n => format!("\n{n} more in list_inputs"),
        };
        let first = &lines[..lines.len().min(LINES)];
        s.push_str(&format!(
            "\n\n{title}\n{}{more}",
            run.boundary.wrap("sweep_inputs", &first.join("\n"))
        ));
    };
    block(
        "LOOKS LIKE A HIT. Check each and record it as a finding, or say why it is none:",
        &p.signs,
    );
    block("NO CLEAR ANSWER, so not tested:", &p.unclear);
    block(
        "NO SIGN of what was tried. A first pass, not proof that the input is safe:",
        &p.quiet,
    );
    left.sort();
    let left: Vec<String> = left
        .into_iter()
        .map(|(why, t)| format!("{t}: {why}"))
        .collect();
    block("LEFT TO A WORKER:", &left);
    Ok(s)
}

// ---------- sweeps that code starts ----------

/// The intent that all sweeps started by code belong to.
pub const BY_CODE: &str = "First tests on new inputs, sent by David's code without a worker";
/// Hits listed in its outcome.
const HITS: usize = 30;

/// How a sweep that code started went.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Went {
    /// Something looks like a hit, so the planner should look.
    pub hits: bool,
    /// Inputs are left that the next pass can take.
    pub more: bool,
    /// The target asked for a pause.
    pub limited: bool,
}

/// Whether there is still somebody to follow up what a sweep finds.
pub fn may_start(run: &Run) -> bool {
    let concluded = || {
        let g = run.graph.lock().expect("graph poisoned");
        g.goal_proved.is_some()
    };
    run.cfg.sweep_inputs
        && !run.control.stopping()
        && !run.budget.exhausted()
        && !run.budget.in_reserve()
        && !concluded()
}

/// Ends the intent of the sweeps by code if it is still marked as running, as
/// after a stop or a restart. It has no worker that could go on.
pub fn settle(run: &Run) {
    let mut g = run.graph.lock().expect("graph poisoned");
    let node = g.nodes.iter().find(|n| n.title == BY_CODE).map(|n| n.id);
    if let Some(id) = node {
        g.set_status(id, IntentStatus::Done);
        drop(g);
        crate::worker::give_back_leases(run, id);
    }
}

/// One pass over the inputs nobody has tested, started by the engine. No
/// model takes part. `None` when there was nothing to test.
pub async fn by_code(run: &Arc<Run>) -> Option<Went> {
    let input = SweepInputsInput {
        changes_data: run.approver.policy() == WritePolicy::Allow,
        ..SweepInputsInput::default()
    };
    let (jobs, _) = todo(run, &input, true);
    if jobs.is_empty() {
        return None;
    }
    let (intent, earlier) = {
        let mut g = run.graph.lock().expect("graph poisoned");
        let known = g.nodes.iter().find(|n| n.title == BY_CODE);
        let (id, earlier) = match known {
            Some(n) => (n.id, n.outcome.clone().unwrap_or_default()),
            None => {
                let why = "Each input that turns up gets the cheap tests for injection once.";
                let id = g.add_intent(ExplorationGraph::GOAL, BY_CODE, why, None)?;
                (id, String::new())
            }
        };
        // Under the same lock, so that no worker takes it.
        g.set_status(id, IntentStatus::Running);
        (id, earlier)
    };
    let p = pass(run, intent, &jobs, true).await;
    tracing::info!(
        inputs = p.swept,
        requests = p.requests,
        hits = p.signs.len(),
        left = p.rest,
        "first tests on new inputs"
    );
    let mut hits: Vec<String> = earlier
        .lines()
        .filter(|l| l.starts_with("- "))
        .map(str::to_string)
        .collect();
    hits.extend(p.signs.iter().map(|s| format!("- {s}")));
    hits.truncate(HITS);
    let mut outcome = format!(
        "{} request(s) so far; the last pass took {} input(s).",
        sent(run, intent),
        p.swept
    );
    if let Some(why) = p.stopped {
        outcome.push_str(&format!(" It stopped: {why}."));
    }
    if hits.is_empty() {
        outcome.push_str(" Nothing looked like a hit, which is no proof that the inputs are safe.");
    } else {
        outcome.push_str(&format!(
            "\nLooked like a hit, for a worker to check and record:\n{}",
            hits.join("\n")
        ));
    }
    run.graph
        .lock()
        .expect("graph poisoned")
        .set_outcome(intent, &outcome);
    settle(run);
    Some(Went {
        hits: !p.signs.is_empty(),
        more: p.rest > 0 && p.stopped.is_none(),
        limited: p.limited,
    })
}

/// Words in a path whose requests may reach people or cost something.
const REACHES: &[&str] = &[
    "mail",
    "email",
    "sms",
    "message",
    "messages",
    "chat",
    "notify",
    "notification",
    "notifications",
    "invite",
    "invites",
    "invitation",
    "invitations",
    "contact",
    "support",
    "ticket",
    "tickets",
    "pay",
    "payment",
    "payments",
    "checkout",
    "purchase",
    "buy",
    "order",
    "orders",
    "transfer",
    "transfers",
    "withdraw",
    "withdrawal",
    "payout",
    "refund",
    "donate",
    "charge",
    "publish",
    "deploy",
    "import",
];
/// Words in a path whose objects are accounts, which other tests need.
const ACCOUNTS: &[&str] = &[
    "user",
    "users",
    "account",
    "accounts",
    "profile",
    "member",
    "members",
    "me",
    "customer",
    "customers",
    "settings",
    "passkey",
    "2fa",
    "mfa",
];

/// Why code alone does not vary a request that changes data. Adding objects is
/// what the run allows; changing one is only right if the run made it.
fn hands_off(run: &Run, ex: &Exchange, path: &str) -> Option<&'static str> {
    let any = |list: &[&str]| {
        path.split('/')
            .any(|s| list.contains(&s.to_ascii_lowercase().as_str()))
    };
    let parts = |list: &[&str]| {
        let w = inputs::words(path);
        w.iter().any(|w| list.contains(&w.as_str()))
    };
    // "order-history" orders nothing.
    let looks = parts(&["history", "search", "list", "find", "filter", "query"]);
    if any(REACHES) || (parts(REACHES) && !looks) {
        return Some("it may reach people or cost something");
    }
    match ex.method.as_str() {
        "POST" => None,
        "PUT" | "PATCH" if any(ACCOUNTS) => Some("it changes an account"),
        "PUT" | "PATCH" if made_here(run, ex) => None,
        _ => Some("it changes an object that this run did not make"),
    }
}

/// Whether the object that a request changes came from a POST of the same
/// sender in this run.
fn made_here(run: &Run, ex: &Exchange) -> bool {
    let parsed = Url::parse(&ex.url).ok();
    let Some((parent, id)) = parsed.as_ref().and_then(|u| u.path().rsplit_once('/')) else {
        return false;
    };
    if id.is_empty() {
        return false;
    }
    let id = regex::escape(id);
    let Ok(named) = Regex::new(&format!(r#"(?i)"_?id"\s*:\s*(?:{id}\b|"{id}")"#)) else {
        return false;
    };
    let mut made = false;
    run.ledger.each(|e| {
        made = made
            || (e.method == "POST"
                && e.identity == ex.identity
                && e.host == ex.host
                && e.status.is_some_and(|s| (200..300).contains(&s))
                && Url::parse(&e.url).is_ok_and(|u| u.path().trim_end_matches('/') == parent)
                && named.is_match(&e.response_body));
    });
    made
}

/// An account to ask for what visitors are refused: the first that does not
/// sound like an administrator.
fn ordinary(run: &Run) -> Option<String> {
    let high = ["admin", "root", "super", "staff", "operator"];
    let low = |n: &String| !high.iter().any(|h| n.to_ascii_lowercase().contains(h));
    run.identities
        .names()
        .into_iter()
        .filter(low)
        .find(|n| matches!(run.identities.known(Some(n)), Ok(Some(i)) if i.signed_in()))
}

#[derive(Default)]
struct Tested {
    signs: Vec<String>,
    /// Classes that gave no clear answer; the others were tested.
    unclear: Vec<String>,
    /// Why nothing more could be tried.
    trouble: Option<String>,
    limited: bool,
}

async fn test(run: &Arc<Run>, intent: NodeId, j: &Job) -> Tested {
    let mut out = Tested::default();
    if let Err(why) = tests(run, intent, j, &mut out).await {
        out.limited = why.contains("the server answered 429");
        out.trouble = Some(why);
    }
    out
}

/// How a value of this look most likely stands in a statement.
fn contexts(normal: &str) -> Vec<(&'static str, &'static str)> {
    let number = normal.parse::<f64>().is_ok();
    let fits = |name: &str| {
        name == "in single quotes"
            || name
                == if number {
                    "a number"
                } else {
                    "in single quotes in LIKE"
                }
    };
    CONTEXTS.iter().filter(|c| fits(c.0)).copied().collect()
}

async fn tests(run: &Arc<Run>, intent: NodeId, j: &Job, out: &mut Tested) -> Result<(), String> {
    let signs = &mut out.signs;
    let t = &j.template;
    let headers = t.headers.iter().map(|(k, v)| HeaderInput {
        name: k.clone(),
        value: v.clone(),
    });
    let r = Ready::new(
        run,
        intent,
        j.method.clone(),
        t.url.clone(),
        headers.collect(),
        t.body.clone(),
        j.identity.as_deref(),
        (&j.normal, PER_INPUT, "with test values (sweep)"),
        None,
    )
    .await?;
    let has = |c: &str| j.classes.contains(&c);
    // What refuses the normal value lets nothing be tested.
    let first = r.send_value(&j.normal).await?;
    let closed = match first.status {
        Some(401) => !crate::coverage::signs_in(&first),
        s => matches!(s, Some(403 | 406)),
    };
    if closed {
        return Err(format!(
            "the normal value is refused ({}) [{}]",
            status(&first),
            first.id
        ));
    }
    if has("sqli") {
        let said = test_sql(&r, &j.normal, &contexts(&j.normal)).await?;
        if said.contains("\nINJECTABLE") || said.contains("One quote gives a") {
            // The first line only repeats the normal value.
            let said = said.split_once('\n').map_or("", |s| s.1);
            signs.push(format!("sqli: {}", said.replace('\n', " ")));
        } else if let Some((_, why)) = said.split_once("UNCLEAR: ") {
            out.unclear.push(format!("sqli: {why}"));
        }
    }
    let mut echoes = false;
    let word = format!("dv{:07}", rand::random::<u32>() % 10_000_000);
    if has("xss") {
        let value = format!("{}<{word} x=\"'>", j.normal);
        let ex = r.send_value(&value).await?;
        echoes = ex.contains(&word);
        let html = ex.response_head.to_ascii_lowercase().contains("text/html");
        if html && ex.response_body.contains(&value) {
            signs.push(format!(
                "xss: a tag with both quotes comes back in the page as sent [{}]",
                ex.id
            ));
        }
    }
    for (class, kind) in [("ssti", Runs::Template), ("rce", Runs::Command)] {
        // What comes back may have gone through a template.
        if has(class) || (class == "ssti" && echoes) {
            let said = test_runs(&r, kind, &j.normal).await?;
            if said.starts_with("RAN") {
                signs.push(format!("{class}: {}", said.replace('\n', " ")));
            }
        }
    }
    if has("lfi") {
        for v in FILES {
            let ex = r.send(r.template.fill(v)?).await?;
            limit(&ex)?;
            if crate::coverage::worked("lfi", v, &ex) {
                signs.push(format!("lfi: {v} gives a file of the system [{}]", ex.id));
                break;
            }
        }
    }
    if has("open-redirect") {
        for v in [format!("https://{ELSEWHERE}/"), format!("//{ELSEWHERE}/")] {
            let ex = r.send(r.template.fill(&v)?).await?;
            limit(&ex)?;
            if crate::coverage::worked("open-redirect", &v, &ex) {
                signs.push(format!("open-redirect: {v} is redirected to [{}]", ex.id));
                break;
            }
        }
    }
    if has("ssrf") {
        signs.extend(callback(run, intent, j).await?);
    }
    Ok(())
}

fn limit(ex: &Exchange) -> Result<(), String> {
    match ex.status {
        Some(429) => Err(format!("{}: the server answered 429", ex.id)),
        _ => Ok(()),
    }
}

/// Sends a callback address. One that is contacted later reaches the planner
/// like any late callback.
async fn callback(run: &Arc<Run>, intent: NodeId, j: &Job) -> Result<Option<String>, String> {
    let marker = "{{callback_url}}";
    let (url, headers, body) = j.template.fill(marker)?;
    let headers = headers.into_iter();
    let input = HttpRequestInput {
        method: j.method.clone(),
        url,
        headers: headers
            .map(|(name, value)| HeaderInput { name, value })
            .collect(),
        body: body.map(|b| String::from_utf8_lossy(&b).into_owned()),
        as_identity: j.identity.clone(),
        ..HttpRequestInput::default()
    };
    crate::worker::http_request(run, intent, input).await?;
    let mut asked = None;
    let mut came = Vec::new();
    run.ledger.each(|e| match &e.received {
        Some(r) => came.push((r.request.clone(), e.id.clone())),
        None if e.intent == Some(intent) && e.callback.is_some() => asked = Some(e.id.clone()),
        None => {}
    });
    let hit = came.into_iter().find(|(of, _)| Some(of) == asked.as_ref());
    Ok(hit.map(|(of, id)| format!("ssrf: the address sent in {of} was contacted [{id}]")))
}
