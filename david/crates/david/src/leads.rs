//! What the recorded traffic already shows, read by code without sending
//! anything: `traffic_leads` and `search_traffic`.
//!
//! Every exchange is read once, in the order it was recorded. A lead says
//! where to test. It is never a finding.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

use david_core::Exchange;
use regex::Regex;
use serde_json::Value;
use url::Url;

use crate::identities::ANONYMOUS;
use crate::run::Run;
use crate::tools::{SearchTrafficInput, TrafficLeadsInput};

/// Bytes of a response that are read.
const READ_MAX: usize = 256 * 1024;
const LEADS_MAX: usize = 400;
const VALUES_MAX: usize = 20_000;
const SHOWN_MAX: usize = 60;
const PLANNER_LINES: usize = 12;

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid pattern")
}

static STACK: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"Traceback \(most recent call last\)|\n\s+at [\w$.<>]+ ?\([^)\n]{1,200}:\d+(?::\d+)?\)",
        r"|(?:Fatal error|Uncaught \w+): .{1,200} on line \d+|\bat [\w.]+\([\w.]+\.java:\d+\)",
        r"|System\.\w+Exception:",
    ))
});
pub(crate) static SECRET: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        r"|\bgh[pousr]_[A-Za-z0-9]{36}\b|\bxox[abprs]-[A-Za-z0-9-]{20,}|\bsk_live_[A-Za-z0-9]{20,}",
        r"|\bglpat-[A-Za-z0-9_-]{20}\b|\bAIza[0-9A-Za-z_-]{35}\b",
    ))
});
static LISTING: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)<title>\s*(?:index of|directory listing)"));
static SOURCE_MAP: LazyLock<Regex> =
    LazyLock::new(|| re(r"[#@] ?sourceMappingURL=([^\s*]{1,200})"));
static MESSAGE: LazyLock<Regex> =
    LazyLock::new(|| re(r#"addEventListener\(\s*["']message["']|\bonmessage\s*="#));
static FETCHES: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^(?:.*_)?(?:url|uri|redirect|redirect_to|next|return|return_to|returnurl|dest|destination|callback|webhook|feed|image_url|domain)$",
    )
});
static SESSION_COOKIE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)sess|sid$|token|auth|jwt|remember"));
static UUID: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^[0-9a-f]{24,64}$")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Secret,
    SourceAccess,
    SourceFlow,
    SourceChange,
    CrossAccount,
    DatabaseError,
    Cors,
    Redirect,
    Reflection,
    ObjectFlow,
    Workflow,
    MassAssignment,
    Race,
    AccessGap,
    StackTrace,
    SourceMap,
    Listing,
    ApiDescription,
    AiSurface,
    UrlParameter,
    WeakToken,
    MessageHandler,
    Cookie,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::SourceAccess => "source_access",
            Self::SourceFlow => "source_flow",
            Self::SourceChange => "source_change",
            Self::CrossAccount => "cross_account",
            Self::DatabaseError => "database_error",
            Self::Cors => "cors",
            Self::Redirect => "redirect",
            Self::Reflection => "reflection",
            Self::ObjectFlow => "object_flow",
            Self::Workflow => "workflow",
            Self::MassAssignment => "mass_assignment",
            Self::Race => "race",
            Self::AccessGap => "access_gap",
            Self::StackTrace => "stack_trace",
            Self::SourceMap => "source_map",
            Self::Listing => "listing",
            Self::ApiDescription => "api_description",
            Self::AiSurface => "ai_surface",
            Self::UrlParameter => "url_parameter",
            Self::WeakToken => "weak_token",
            Self::MessageHandler => "message_handler",
            Self::Cookie => "cookie",
        }
    }
}

type Route = (String, String, String);

struct Made {
    route: Route,
    field: String,
    party: String,
    request: String,
}

struct Flow {
    made: usize,
    place: String,
    /// Account -> first request that used it successfully.
    used: BTreeMap<String, String>,
}

/// What has been read so far. Built from the traffic, so it is not saved.
#[derive(Default)]
pub struct Leads {
    read: usize,
    sources_read: bool,
    found: BTreeMap<(Kind, String), Vec<String>>,
    /// Route -> account -> (status, request).
    routes: BTreeMap<Route, BTreeMap<String, (u16, String)>>,
    made: Vec<Made>,
    by_value: HashMap<String, usize>,
    flows: BTreeMap<(usize, Route, String), Flow>,
    states: crate::states::States,
}

/// A path with its ids replaced, so `/orders/7` and `/orders/8` are one route.
pub fn template(path: &str) -> String {
    path.split('/')
        .map(|s| {
            if !s.is_empty() && (s.bytes().all(|b| b.is_ascii_digit()) || UUID.is_match(s)) {
                "{id}"
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn headers<'a>(head: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .filter(move |(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

/// Names and values the request carried in its query and body.
pub fn parameters(ex: &Exchange) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Url::parse(&ex.url)
        .map(|u| u.query_pairs().into_owned().collect())
        .unwrap_or_default();
    let Some(body) = ex.replay.as_ref().and_then(|r| r.body.as_deref()) else {
        return out;
    };
    if let Ok(doc) = serde_json::from_str::<Value>(body) {
        walk(&doc, "", &mut |path, v| out.push((path.into(), v)));
    } else if headers(&ex.request_raw, "content-type").any(|t| t.contains("x-www-form-urlencoded"))
    {
        out.extend(url::form_urlencoded::parse(body.as_bytes()).into_owned());
    }
    out
}

/// Text and numbers in a JSON document, with list indexes left out.
fn walk(v: &Value, path: &str, f: &mut impl FnMut(&str, String)) {
    match v {
        Value::Object(o) => {
            for (k, v) in o {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                walk(v, &p, f);
            }
        }
        Value::Array(a) => a.iter().take(200).for_each(|v| walk(v, path, f)),
        Value::String(s) => f(path, s.clone()),
        Value::Number(n) => f(path, n.to_string()),
        _ => {}
    }
}

fn names_an_object(field: &str) -> bool {
    let last = field.rsplit('.').next().unwrap_or(field);
    let low = last.to_ascii_lowercase();
    matches!(low.as_str(), "id" | "uuid" | "guid")
        || low.ends_with("_id")
        || low.ends_with("uuid")
        || last.ends_with("Id")
        || last.ends_with("ID")
}

/// Whether two places with the same value are likely the same object. Small
/// numbers are everywhere, so they also need a name in common.
fn same_object(value: &str, made: &Made, place: &str, used: &Route) -> bool {
    if value.len() >= 4 {
        return true;
    }
    let field = made.field.rsplit('.').next().unwrap_or_default();
    if place == "path" {
        // `/orders/7` after `/orders`: the same collection.
        used.0 == made.route.0
            && field.eq_ignore_ascii_case("id")
            && used
                .2
                .split("/{id}")
                .next()
                .is_some_and(|c| c == made.route.2)
    } else {
        !field.eq_ignore_ascii_case("id") && field.eq_ignore_ascii_case(place)
    }
}

impl Leads {
    /// Reads what was recorded since the last time.
    fn catch_up(run: &Run) -> std::sync::MutexGuard<'_, Self> {
        let mut l = run.leads.lock().expect("leads poisoned");
        let from = l.read;
        // What source maps held is kept with the run and not in the traffic.
        if !l.sources_read {
            l.sources_read = true;
            for u in crate::sources::all(run) {
                l.take_sources(&u);
            }
            for (kind, text, at) in run.code.iter().flat_map(|c| c.leads()) {
                let kind = match kind {
                    "secret" => Kind::Secret,
                    "source_access" => Kind::SourceAccess,
                    "source_flow" => Kind::SourceFlow,
                    _ => Kind::SourceChange,
                };
                l.note(kind, text, &at);
            }
        }
        run.ledger.each_from(from, |ex| l.take(ex));
        l
    }

    fn note(&mut self, kind: Kind, text: String, request: &str) {
        let full = self.found.len() >= LEADS_MAX;
        match self.found.get_mut(&(kind, text.clone())) {
            Some(ids) if ids.len() < 3 => ids.push(request.into()),
            Some(_) => {}
            None if full => {}
            None => {
                self.found.insert((kind, text), vec![request.into()]);
            }
        }
    }

    /// Notes what an API description at `path` says that is worth a test.
    pub fn describe(&mut self, doc: &Value, path: &str, request: &str) {
        for r in crate::apidoc::remarks(doc) {
            self.note(Kind::ApiDescription, format!("{path} says {r}"), request);
        }
    }

    /// Notes the keys in original source files. Returns where they are.
    pub fn take_sources(&mut self, u: &crate::sources::Unpacked) -> Vec<String> {
        let mut out = Vec::new();
        for f in &u.files {
            let Some(m) = SECRET.find(&f.text) else {
                continue;
            };
            let line = f.text[..m.start()].matches('\n').count() + 1;
            let start: String = m.as_str().chars().take(8).collect();
            let text = format!(
                "source file {} line {line} contains what looks like a key, starting {start}",
                f.name
            );
            if !self.found.contains_key(&(Kind::Secret, text.clone())) {
                self.note(Kind::Secret, text, u.request.as_deref().unwrap_or(&u.map));
            }
            out.push(format!("{}:{line}", f.name));
        }
        out
    }

    fn take(&mut self, ex: &Exchange) {
        self.read += 1;
        let (Some(status), None, None, None) = (ex.status, &ex.visit, &ex.received, &ex.test)
        else {
            return;
        };
        let Ok(url) = Url::parse(&ex.url) else { return };
        let origin = url.origin().ascii_serialization();
        let path = template(url.path());
        let method = ex.method.to_ascii_uppercase();
        let at = format!("{method} {path}");
        let route: Route = (origin, method, path);
        let mut end = ex.response_body.len().min(READ_MAX);
        while !ex.response_body.is_char_boundary(end) {
            end -= 1;
        }
        let body = &ex.response_body[..end];
        let content_type = headers(&ex.response_head, "content-type")
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let script = content_type.contains("javascript");
        let id = ex.id.as_str();
        let sent = parameters(ex);

        // ---- one answer on its own ----
        if let Some(e) = crate::probe::db_error(body).filter(|_| !script) {
            self.note(Kind::DatabaseError, format!("{at}: {e}"), id);
        }
        if !script && STACK.is_match(body) {
            self.note(Kind::StackTrace, format!("{at} shows a stack trace"), id);
        }
        if let Some(m) = SECRET.find(body) {
            let start: String = m.as_str().chars().take(8).collect();
            self.note(
                Kind::Secret,
                format!("{at} contains what looks like a key, starting {start}"),
                id,
            );
        }
        if LISTING.is_match(body) {
            self.note(Kind::Listing, format!("{at} lists a directory"), id);
        }
        if script {
            // Library code ends with the map of the bundle: the last one counts.
            if let Some(m) = SOURCE_MAP.captures_iter(body).last()
                && !m[1].starts_with("data:")
                && let Ok(u) = url.join(&m[1])
            {
                self.note(
                    Kind::SourceMap,
                    format!("{at} names its source map {u}: if it is public, it holds the original source"),
                    id,
                );
            }
            if MESSAGE.is_match(body) && !body.contains(".origin") {
                self.note(
                    Kind::MessageHandler,
                    format!("{at} handles window messages and never looks at their origin"),
                    id,
                );
            }
        }
        if (200..300).contains(&status)
            && let Some(doc) = crate::apidoc::parse(&ex.response_body)
        {
            self.describe(&doc, url.path(), id);
        }
        let allow = headers(&ex.response_head, "access-control-allow-origin").next();
        let with_session = headers(&ex.response_head, "access-control-allow-credentials")
            .any(|v| v.eq_ignore_ascii_case("true"));
        if let Some(a) = allow
            && with_session
            && (a == "null" || headers(&ex.request_raw, "origin").any(|o| o == a && o != route.0))
        {
            self.note(
                Kind::Cors,
                format!("{at} lets another origin read it with the visitor's session"),
                id,
            );
        }
        for c in headers(&ex.response_head, "set-cookie") {
            let name = c.split('=').next().unwrap_or_default();
            let low = c.to_ascii_lowercase();
            if SESSION_COOKIE.is_match(name) && !low.contains("httponly") {
                self.note(Kind::Cookie, format!("cookie {name} lacks HttpOnly"), id);
            }
        }
        if let Some(t) = crate::jwt::find(body)
            && let (Some(h), Some(c)) = (crate::jwt::part(t, 0), crate::jwt::part(t, 1))
        {
            let weak = if h["alg"]
                .as_str()
                .is_some_and(|a| a.eq_ignore_ascii_case("none"))
            {
                Some("is not signed")
            } else if c.get("password").is_some() || c["data"].get("password").is_some() {
                Some("carries a password field")
            } else if c.get("exp").is_none() {
                Some("never expires")
            } else {
                None
            };
            if let Some(w) = weak {
                self.note(Kind::WeakToken, format!("{at} issues a JWT that {w}"), id);
            }
        }

        // ---- rules of the business, and models ----
        let doc = |t: &str| {
            matches!(t.trim_start().as_bytes().first(), Some(b'{' | b'['))
                .then(|| serde_json::from_str::<Value>(t).ok())
                .flatten()
        };
        let asked = ex
            .replay
            .as_ref()
            .and_then(|r| r.body.as_deref())
            .and_then(doc);
        let told = doc(body);
        let request_head = ex.request_raw.split("\n\n").next().unwrap_or_default();
        let notes = self.states.take(&crate::states::Seen {
            id,
            route: &route,
            path: url.path(),
            party: ex.party(),
            worked: (200..300).contains(&status),
            missing: matches!(status, 404 | 405),
            sent: asked.as_ref(),
            sent_names: sent.iter().map(|(n, _)| n.as_str()).collect(),
            head: &ex.response_head,
            request_head,
            answer: told.as_ref(),
            body,
        });
        for n in notes {
            use crate::states::Note;
            let (kind, text) = match n {
                Note::MassAssignment(t) => (Kind::MassAssignment, t),
                Note::Race(t) => (Kind::Race, t),
                Note::SetsState(t) => (Kind::Workflow, t),
            };
            self.note(kind, text, id);
        }

        // ---- what was sent against what came back ----
        let location = headers(&ex.response_head, "location").next().unwrap_or("");
        for (name, value) in &sent {
            if FETCHES.is_match(name.rsplit('.').next().unwrap_or(name)) {
                self.note(
                    Kind::UrlParameter,
                    format!("{at} takes an address in {name}: try SSRF or open redirect"),
                    id,
                );
            }
            if value.len() >= 6
                && (300..400).contains(&status)
                && location.starts_with(value.as_str())
            {
                self.note(
                    Kind::Redirect,
                    format!("{at} redirects to what {name} says"),
                    id,
                );
            }
            if value.len() >= 6 && content_type.contains("html") && body.contains(value.as_str()) {
                let raw = value.contains(['<', '"', '\'']);
                self.note(
                    Kind::Reflection,
                    format!(
                        "{at} writes {name} into the page{}",
                        if raw { " without escaping it" } else { "" }
                    ),
                    id,
                );
            }
        }

        // ---- across requests ----
        let Some(party) = ex.party().map(str::to_string) else {
            return;
        };
        let worked = (200..300).contains(&status);
        // One success outweighs refusals.
        let seen = self.routes.entry(route.clone()).or_default();
        if worked || !seen.contains_key(&party) {
            seen.insert(party.clone(), (status, ex.id.clone()));
        }
        if !worked {
            return;
        }
        let segments = url
            .path_segments()
            .into_iter()
            .flatten()
            .zip(route.2.split('/').skip(1))
            .filter(|(_, t)| *t == "{id}")
            .map(|(s, _)| ("path".to_string(), s.to_string()));
        let used: Vec<(String, String)> = segments
            .chain(sent.into_iter().filter(|(n, _)| names_an_object(n)))
            .collect();
        for (place, value) in used {
            let Some(&m) = self.by_value.get(&value) else {
                continue;
            };
            let made = &self.made[m];
            if made.route == route || !same_object(&value, made, &place, &route) {
                continue;
            }
            // The same field of the same route is one flow, whatever the value.
            let first = self
                .made
                .iter()
                .position(|x| {
                    x.route == made.route && x.field == made.field && x.party == made.party
                })
                .unwrap_or(m);
            self.flows
                .entry((first, route.clone(), place.clone()))
                .or_insert(Flow {
                    made: first,
                    place,
                    used: BTreeMap::new(),
                })
                .used
                .entry(party.clone())
                .or_insert(ex.id.clone());
        }
        if matches!(body.trim_start().as_bytes().first(), Some(b'{' | b'['))
            && let Ok(doc) = serde_json::from_str::<Value>(body)
        {
            walk(&doc, "", &mut |field, value| {
                if names_an_object(field)
                    && (1..=64).contains(&value.len())
                    && self.made.len() < VALUES_MAX
                    && !self.by_value.contains_key(&value)
                {
                    self.by_value.insert(value, self.made.len());
                    self.made.push(Made {
                        route: route.clone(),
                        field: field.to_string(),
                        party: party.clone(),
                        request: ex.id.clone(),
                    });
                }
            });
        }
    }

    /// Every lead as (kind, origin or nothing, line), the most telling first.
    fn lines(&self, accounts: &[String]) -> Vec<(Kind, String)> {
        let mut out: BTreeSet<(Kind, String)> = self
            .found
            .iter()
            .map(|((k, t), ids)| (*k, format!("{t} ({})", ids.join(", "))))
            .collect();
        for (kind, lines) in [
            (Kind::AiSurface, self.states.ai_lines()),
            (Kind::Workflow, self.states.workflow_lines()),
            (Kind::CrossAccount, self.states.shared()),
        ] {
            out.extend(lines.into_iter().map(|t| (kind, t)));
        }
        let everyone: Vec<&str> = accounts
            .iter()
            .map(String::as_str)
            .chain([ANONYMOUS])
            .collect();
        for ((_, route, _), f) in &self.flows {
            let m = &self.made[f.made];
            let (from, to) = (
                format!("{} {}", m.route.1, m.route.2),
                format!("{} {}", route.1, route.2),
            );
            for (who, rid) in f.used.iter().filter(|(w, _)| **w != m.party) {
                out.insert((
                    Kind::CrossAccount,
                    format!(
                        "{who} got an answer from {to} ({rid}) with an id in {} that {from} gave {} \
                         ({}): check whose object it is",
                        f.place, m.party, m.request
                    ),
                ));
            }
            let tried = self.routes.get(route);
            let open: Vec<&str> = everyone
                .iter()
                .filter(|w| !tried.is_some_and(|t| t.contains_key(**w)))
                .copied()
                .collect();
            if !open.is_empty() {
                out.insert((
                    Kind::ObjectFlow,
                    format!(
                        "{from} gives {} ({}), which {to} takes in {} ({}); not tried as {}",
                        m.field,
                        m.request,
                        f.place,
                        f.used.values().next().cloned().unwrap_or_default(),
                        open.join(", ")
                    ),
                ));
            }
        }
        for (route, who) in &self.routes {
            let ok = |w: &str| who.get(w).is_some_and(|(s, _)| (200..300).contains(s));
            if ok(ANONYMOUS) {
                continue;
            }
            let Some((name, (_, rid))) = who.iter().find(|(w, _)| ok(w)) else {
                continue;
            };
            let open: Vec<&str> = everyone
                .iter()
                .filter(|w| !who.contains_key(**w))
                .copied()
                .collect();
            if !open.is_empty() {
                out.insert((
                    Kind::AccessGap,
                    format!(
                        "{} {} works as {name} ({rid}) and was never tried as {}",
                        route.1,
                        route.2,
                        open.join(", ")
                    ),
                ));
            }
        }
        out.into_iter().collect()
    }
}

fn written(run: &Run, lines: &[&(Kind, String)]) -> String {
    let text: Vec<String> = lines
        .iter()
        .map(|(k, t)| format!("[{}] {t}", k.name()))
        .collect();
    run.boundary.wrap("leads from traffic", &text.join("\n"))
}

pub fn list(run: &Run, i: TrafficLeadsInput) -> String {
    let all = Leads::catch_up(run).lines(&run.identities.names());
    let kind = i.kind.unwrap_or_default().trim().to_ascii_lowercase();
    let text = i.filter.unwrap_or_default().trim().to_ascii_lowercase();
    let fits: Vec<&(Kind, String)> = all
        .iter()
        .filter(|(k, t)| {
            (kind.is_empty() || k.name() == kind) && t.to_ascii_lowercase().contains(&text)
        })
        .collect();
    if fits.is_empty() {
        return format!("no lead matches ({} known)", all.len());
    }
    let mut s = format!(
        "{} lead(s), read from recorded traffic. Each says where to test, and is not a finding.\n{}",
        fits.len(),
        written(run, &fits[..fits.len().min(SHOWN_MAX)])
    );
    if fits.len() > SHOWN_MAX {
        s.push_str(&format!(
            "\n{} more; give kind or filter.",
            fits.len() - SHOWN_MAX
        ));
    }
    s
}

/// The most telling leads, for the planner's round.
pub fn for_planner(run: &Run) -> Option<String> {
    let all = Leads::catch_up(run).lines(&run.identities.names());
    if all.is_empty() {
        return None;
    }
    // A few of each kind, so one kind does not hide the others.
    let mut of_kind: BTreeMap<Kind, usize> = BTreeMap::new();
    let first: Vec<&(Kind, String)> = all
        .iter()
        .filter(|(k, _)| {
            let n = of_kind.entry(*k).or_default();
            *n += 1;
            *n <= 3
        })
        .take(PLANNER_LINES)
        .collect();
    let mut s = format!(
        "LEADS code read from the recorded traffic{}, {} in all. They are places to test and not \
         findings; skip those an intent covered:\n{}",
        if run.code.is_some() {
            " and the application's source"
        } else {
            ""
        },
        all.len(),
        written(run, &first)
    );
    if all.len() > first.len() {
        s.push_str("\ntraffic_leads shows the rest.");
    }
    Some(s)
}

// ---------- search_traffic ----------

const MATCHES_MAX: usize = 40;
const AROUND: usize = 60;

/// `text` around the first place that holds `want`, in one line.
fn around(text: &str, want: &str) -> Option<String> {
    // Byte offsets of a lower-cased copy only fit ASCII, so match that way.
    let at = text
        .as_bytes()
        .windows(want.len())
        .position(|w| w.eq_ignore_ascii_case(want.as_bytes()))?;
    let (mut a, mut b) = (
        at.saturating_sub(AROUND),
        (at + want.len() + AROUND).min(text.len()),
    );
    while !text.is_char_boundary(a) {
        a -= 1;
    }
    while !text.is_char_boundary(b) {
        b += 1;
    }
    Some(text[a..b].split_whitespace().collect::<Vec<_>>().join(" "))
}

pub fn search(run: &Run, i: SearchTrafficInput) -> Result<String, String> {
    let clean = |s: Option<String>| s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let (text, url, method, who) = (
        clean(i.contains),
        clean(i.url).map(|u| u.to_ascii_lowercase()),
        clean(i.method),
        clean(i.identity).map(|w| w.to_ascii_lowercase()),
    );
    if text.is_none() && url.is_none() && method.is_none() && who.is_none() && i.status.is_none() {
        return Err("give at least one of contains, url, method, status and identity".into());
    }
    let mut hits = Vec::new();
    let mut total = 0;
    run.ledger.each_from(0, |ex| {
        if url
            .as_ref()
            .is_some_and(|u| !ex.url.to_ascii_lowercase().contains(u))
            || method
                .as_ref()
                .is_some_and(|m| !ex.method.eq_ignore_ascii_case(m))
            || i.status.is_some_and(|s| ex.status != Some(s))
            || who.as_ref().is_some_and(|w| ex.party() != Some(w.as_str()))
        {
            return;
        }
        let mut found = String::new();
        if let Some(t) = &text {
            let places = [
                ("request", &ex.request_raw),
                ("response headers", &ex.response_head),
                ("response", &ex.response_body),
            ];
            match places
                .iter()
                .find_map(|(n, p)| around(p, t).map(|s| format!(" | {n}: {s}")))
            {
                Some(s) => found = s,
                None => return,
            }
        }
        total += 1;
        if hits.len() < MATCHES_MAX {
            let by = match (&ex.imported, ex.intent) {
                (Some(_), _) => " (imported)".to_string(),
                (None, Some(n)) => format!(" by n{n}"),
                (None, None) => String::new(),
            };
            hits.push(format!(
                "{} {} {} -> {} as {}{by}, {} bytes{found}",
                ex.id,
                ex.method,
                ex.url.chars().take(200).collect::<String>(),
                ex.status.map_or("no answer".into(), |s| s.to_string()),
                ex.party().unwrap_or("a token set by hand"),
                ex.response_body.len(),
            ));
        }
    });
    if hits.is_empty() {
        return Ok("no recorded request matches".into());
    }
    let mut s = format!(
        "{total} request(s) match. read_response shows any of them.\n{}",
        run.boundary.wrap("traffic", &hits.join("\n"))
    );
    if total > hits.len() {
        s.push_str(&format!(
            "\n{} more; narrow the search.",
            total - hits.len()
        ));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(
        n: usize,
        who: Option<&str>,
        method: &str,
        url: &str,
        status: u16,
        head: &str,
        body: &str,
    ) -> Exchange {
        Exchange {
            id: format!("r{n}"),
            intent: None,
            method: method.into(),
            url: format!("http://h{url}"),
            host: "h".into(),
            request_raw: String::new(),
            status: Some(status),
            response_head: head.into(),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: who.map(str::to_string),
            replay: None,
            visit: None,
            callback: None,
            received: None,
            test: None,
            imported: None,
            at: chrono::Utc::now(),
        }
    }

    fn leads(all: &[Exchange], accounts: &[&str]) -> Vec<String> {
        let mut l = Leads::default();
        all.iter().for_each(|e| l.take(e));
        let names: Vec<String> = accounts.iter().map(|s| s.to_string()).collect();
        l.lines(&names)
            .into_iter()
            .map(|(k, t)| format!("[{}] {t}", k.name()))
            .collect()
    }

    #[test]
    fn ids_are_followed_between_requests_and_accounts() {
        let json = "content-type: application/json";
        let all = [
            ex(
                1,
                Some("alice"),
                "GET",
                "/api/orders",
                200,
                json,
                r#"{"orders":[{"id":7},{"id":8}]}"#,
            ),
            ex(
                2,
                Some("alice"),
                "GET",
                "/api/orders/7",
                200,
                json,
                r#"{"id":7,"total":3}"#,
            ),
            ex(3, Some("alice"), "GET", "/api/other/7", 200, json, "{}"),
        ];
        let l = leads(&all, &["alice", "bob"]);
        assert_eq!(l.len(), 4, "{l:#?}");
        assert_eq!(
            l[0],
            "[object_flow] GET /api/orders gives orders.id (r1), which GET /api/orders/{id} takes \
             in path (r2); not tried as bob, anonymous"
        );
        assert!(
            l[1..].iter().all(|x| x.starts_with("[access_gap]")),
            "{l:#?}"
        );

        let mut more = all.to_vec();
        more.push(ex(4, Some("bob"), "GET", "/api/orders/8", 200, json, "{}"));
        let l = leads(&more, &["alice", "bob"]);
        assert!(
            l[0].starts_with("[cross_account] bob got an answer from GET /api/orders/{id} (r4)"),
            "{l:#?}"
        );
        // Refused is no cross-account access.
        more.pop();
        more.push(ex(4, Some("bob"), "GET", "/api/orders/8", 403, json, "{}"));
        assert!(
            !leads(&more, &["alice", "bob"])
                .join("\n")
                .contains("cross_account")
        );
    }

    #[test]
    fn answers_on_their_own() {
        let js = "content-type: application/javascript";
        let html = "content-type: text/html";
        let l = leads(
            &[
                ex(
                    1,
                    None,
                    "GET",
                    "/a.js",
                    200,
                    js,
                    "x()\n//# sourceMappingURL=a.js.map",
                ),
                ex(2, None, "GET", "/s?q=zzzzzz<i>", 200, html, "for zzzzzz<i>"),
                ex(
                    3,
                    None,
                    "GET",
                    "/go?next=//e.example",
                    302,
                    "location: //e.example",
                    "",
                ),
                ex(4, None, "GET", "/k", 200, "", "AKIAABCDEFGHIJKLMNOP"),
                ex(
                    5,
                    None,
                    "GET",
                    "/l",
                    200,
                    "set-cookie: sessionid=1; Path=/",
                    "ok",
                ),
                ex(
                    6,
                    None,
                    "GET",
                    "/ok",
                    200,
                    "set-cookie: sessionid=1; HttpOnly",
                    "fine",
                ),
            ],
            &[],
        )
        .join("\n");
        for want in [
            "[source_map] GET /a.js names its source map http://h/a.js.map",
            "[reflection] GET /s writes q into the page without escaping it (r2)",
            "[redirect] GET /go redirects to what next says (r3)",
            "[url_parameter] GET /go takes an address in next",
            "[secret] GET /k contains what looks like a key, starting AKIAABCD (r4)",
            "[cookie] cookie sessionid lacks HttpOnly (r5)",
        ] {
            assert!(l.contains(want), "{want}\n{l}");
        }
        assert_eq!(l.lines().count(), 6, "{l}");
    }

    fn with_body(mut e: Exchange, body: &str) -> Exchange {
        e.replay = Some(david_core::Replayable::new(vec![], Some(body.as_bytes())));
        e
    }

    #[test]
    fn rules_of_the_business_are_read_from_traffic() {
        let json = "content-type: application/json";
        let e = |n, who, m, u: &str, b: &str| ex(n, Some(who), m, u, 200, json, b);
        let all = [
            with_body(
                e(
                    1,
                    "alice",
                    "POST",
                    "/orders",
                    r#"{"id":71,"status":"draft","total":9}"#,
                ),
                r#"{"item":"chair"}"#,
            ),
            e(
                2,
                "alice",
                "POST",
                "/orders/71/approve",
                r#"{"message":"done"}"#,
            ),
            e(
                3,
                "alice",
                "GET",
                "/orders/71",
                r#"{"order":{"id":71,"status":"approved"}}"#,
            ),
            e(
                4,
                "alice",
                "POST",
                "/orders/71/pay",
                r#"{"id":71,"status":"paid"}"#,
            ),
            e(
                5,
                "bob",
                "POST",
                "/orders/71/pay",
                r#"{"id":71,"status":"paid"}"#,
            ),
            with_body(
                e(
                    6,
                    "alice",
                    "PATCH",
                    "/tickets/5",
                    r#"{"id":5,"state":"closed"}"#,
                ),
                r#"{"state":"closed"}"#,
            ),
            with_body(
                e(7, "alice", "POST", "/cart", r#"{"status":"success"}"#),
                r#"{"coupon":"SAVE"}"#,
            ),
        ];
        let has = |all: &[Exchange], want: &str, yes: bool| {
            let l = leads(all, &["alice", "bob"]).join("\n");
            assert_eq!(l.contains(want), yes, "{want}\n{l}");
        };
        for want in [
            "[workflow] /orders goes draft -> approved (POST /orders/{id}/approve, r2) -> paid \
             (POST /orders/{id}/pay, r4): send the second",
            "[workflow] PATCH /tickets/{id} lets the client name the new state",
            "[mass_assignment] POST /orders answers with total, which",
            "[race] POST /cart moves something limited (it takes coupon)",
            "[cross_account] alice and bob all changed /orders/71",
        ] {
            has(&all, want, true);
        }
        has(&all, "success", false);
        // Another order went there at once.
        let mut more = all.to_vec();
        more.push(e(
            8,
            "alice",
            "GET",
            "/orders",
            r#"[{"id":72,"status":"draft"}]"#,
        ));
        more.push(e(
            9,
            "alice",
            "POST",
            "/orders/72/pay",
            r#"{"id":72,"status":"paid"}"#,
        ));
        has(
            &more,
            "one went draft -> paid at once (POST /orders/{id}/pay, r9)",
            true,
        );
    }

    #[test]
    fn model_endpoints_are_told_by_what_they_say() {
        let json = "content-type: application/json";
        let weak = ex(1, None, "GET", "/documents", 200, json, "[]");
        assert!(
            !leads(std::slice::from_ref(&weak), &[])
                .join("")
                .contains("ai_surface")
        );
        let chat = with_body(
            ex(
                2,
                None,
                "POST",
                "/support/talk",
                200,
                "content-type: text/event-stream",
                "data: {\"model\":\"small-1\",\"choices\":[{\"delta\":{}}]}\n\ndata: [DONE]\n",
            ),
            r#"{"messages":[{"role":"user","content":"hi"}],"tools":[{"function":{"name":"find_order"}}]}"#,
        );
        let tools = with_body(
            ex(
                3,
                None,
                "POST",
                "/rpc",
                200,
                json,
                r#"{"result":{"tools":[{"name":"read_file"}]}}"#,
            ),
            r#"{"jsonrpc":"2.0","method":"tools/list"}"#,
        );
        let l = leads(&[weak, chat, tools], &[]).join("\n");
        for want in [
            "[ai_surface] GET /documents is rag by its path only (r1)",
            "POST /support/talk is agent_tools and llm_chat, model small-1, tools find_order, \
             streams (r2)",
            "POST /rpc is mcp_server, tools read_file (r3)",
        ] {
            assert!(l.contains(want), "{want}\n{l}");
        }
    }

    #[test]
    fn text_is_found_whatever_its_case() {
        assert_eq!(
            around("é é Hello wörld", "hello").unwrap(),
            "é é Hello wörld"
        );
        assert!(around("abc", "abcd").is_none());
    }
}
