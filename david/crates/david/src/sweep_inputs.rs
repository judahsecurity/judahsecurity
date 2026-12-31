//! `sweep_inputs`: the cheap first tests on every input nobody has tested.
//!
//! What to test comes from the checklist (`coverage`), how from the tests that
//! `test_injection` runs, so a hit here is evidence like any other. It costs a
//! model turn for many inputs. Each input is taken once per account.

use std::sync::Arc;
use std::time::Duration;

use david_core::probe::{CONTEXTS, Runs, Template, VALUE};
use david_core::{Exchange, NodeId};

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

/// The job for an input, or why a sweep leaves it to a worker.
fn job(run: &Run, e: &Entry, i: &SweepInputsInput) -> Result<Job, &'static str> {
    let method = e.method.clone().unwrap_or_else(|| "GET".into());
    if !is_safe_method(&method) {
        if run.approver.policy() == WritePolicy::Deny {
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
    let (template, normal, sender) = match &e.request {
        Some(id) => {
            let ex = run.ledger.get(id).ok_or("its request is gone")?;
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

pub async fn sweep(run: &Arc<Run>, intent: NodeId, i: SweepInputsInput) -> Result<String, String> {
    run.identities.resolve_name(i.as_identity.as_deref())?;
    let want = i
        .filter
        .clone()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let list = crate::coverage::of(run);
    let mut jobs = Vec::new();
    let mut left: Vec<(&'static str, String)> = Vec::new();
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
        match job(run, e, &i) {
            Ok(j) => jobs.push(j),
            Err(why) => left.push((why, title)),
        }
    }
    let key = |j: &Job| format!("{} as {}", j.title, j.identity.as_deref().unwrap_or("-"));
    let before = {
        let map = run.endpoints.lock().expect("endpoints poisoned");
        jobs.retain(|j| !map.input_claimed(&key(j)));
        map.probe_requests
    };

    let started = tokio::time::Instant::now();
    let start = sent(run, intent);
    let (mut done, mut others, mut failures) = (0, 0, 0);
    let (mut signs, mut quiet, mut unclear) = (Vec::new(), Vec::new(), Vec::new());
    let mut stopped = None;
    for j in &jobs {
        let used = sent(run, intent) - start;
        if before + used >= RUN_REQUESTS_MAX {
            stopped = Some(
                "the sweeps of this run have sent all the requests they may; test what is left one by one",
            );
            break;
        }
        if used >= REQUESTS_MAX || started.elapsed() > TIME_MAX || run.control.stopping() {
            break;
        }
        // Another worker may be sweeping too.
        let mine = {
            let mut map = run.endpoints.lock().expect("endpoints poisoned");
            map.claim_input(key(j))
        };
        done += 1;
        if !mine {
            others += 1;
            continue;
        }
        let r = test(run, intent, j).await;
        signs.extend(r.signs.iter().map(|s| format!("{}: {s}", j.title)));
        match r.trouble {
            Some(why) if r.limited => {
                unclear.push(format!("{}: {why}", j.title));
                stopped = Some("the target limits the rate, so wait before you go on");
                break;
            }
            Some(why) => {
                failures += 1;
                unclear.push(format!("{}: {why}", j.title));
                if failures == FAILURES {
                    stopped = Some("several inputs in a row got no usable answer");
                    break;
                }
            }
            None => {
                failures = 0;
                if r.signs.is_empty() {
                    quiet.push(format!("{}: {}", j.title, j.classes.join(", ")));
                }
            }
        }
    }
    let requests = sent(run, intent) - start;
    run.endpoints
        .lock()
        .expect("endpoints poisoned")
        .probe_requests += requests;

    let mut s = format!(
        "swept {} input(s) with {requests} request(s)",
        done - others
    );
    match (jobs.len() - done, stopped) {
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
        &signs,
    );
    block("NO CLEAR ANSWER, so not tested:", &unclear);
    block(
        "NO SIGN of what was tried. A first pass, not proof that the input is safe:",
        &quiet,
    );
    left.sort();
    let left: Vec<String> = left
        .into_iter()
        .map(|(why, t)| format!("{t}: {why}"))
        .collect();
    block("LEFT TO A WORKER:", &left);
    Ok(s)
}

#[derive(Default)]
struct Tested {
    signs: Vec<String>,
    /// Why nothing more could be tried.
    trouble: Option<String>,
    limited: bool,
}

async fn test(run: &Arc<Run>, intent: NodeId, j: &Job) -> Tested {
    let mut out = Tested::default();
    if let Err(why) = tests(run, intent, j, &mut out.signs).await {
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

async fn tests(
    run: &Arc<Run>,
    intent: NodeId,
    j: &Job,
    signs: &mut Vec<String>,
) -> Result<(), String> {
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
    if matches!(first.status, Some(401 | 403 | 406)) {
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
