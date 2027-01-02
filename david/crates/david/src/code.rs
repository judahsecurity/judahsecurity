//! The application's own source, when the operator has it.
//!
//! `--source DIR` is read once, before the run starts, and only as text. What
//! it says goes to the endpoint map and the leads; a finding still needs the
//! requests that show it. Excerpts go to the model provider like everything a
//! worker reads, with what looks like a key cut out.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use anyhow::{Context, Result, bail};
use david_core::boundary::Boundary;
use david_source::{Ask, Base, Changes, Flows, Index, Limits, Matrix, Route};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::apidoc::plain;
use crate::endpoints::Found;
use crate::leads::SECRET;
use crate::run::Run;

const SHOWN: usize = 24_000;
const LINES_MAX: usize = 400;
const MATCHES_MAX: usize = 60;

/// What the run was started with, kept so that a resume reads it again.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Given {
    pub dir: PathBuf,
    pub base: Option<String>,
    /// Where the application is, if its paths do not start at the target's root.
    pub at: Option<String>,
}

impl Given {
    /// `DIR`, or `https://app.example.com/shop=DIR`.
    pub fn parse(arg: &str, base: Option<String>) -> Result<Self> {
        let (at, dir) = match arg.split_once('=') {
            Some((u, d)) if u.starts_with("http://") || u.starts_with("https://") => {
                Url::parse(u).context("the address of the application")?;
                (Some(u.trim_end_matches('/').to_string()), d)
            }
            _ => (None, arg),
        };
        // Absolute, since a resume can start somewhere else.
        let full = |p: &Path| std::path::absolute(p).with_context(|| format!("{}", p.display()));
        let base = match base {
            Some(b) if Path::new(&b).exists() => Some(full(Path::new(&b))?.display().to_string()),
            b => b,
        };
        Ok(Self {
            dir: full(Path::new(dir))?,
            base,
            at,
        })
    }
}

pub struct Code {
    pub index: Index,
    pub matrix: Matrix,
    pub flows: Flows,
    pub changes: Option<(String, Changes)>,
    /// Where keys stand, with the start of each.
    keys: Vec<(String, String)>,
    at: Option<String>,
}

/// Cuts keys out of all files before anything can quote them.
fn clean(x: &mut Index) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for f in &mut x.files {
        let Some(m) = SECRET.find(&f.text) else {
            continue;
        };
        if !f.test {
            let line = f.text[..m.start()].matches('\n').count() + 1;
            found.push((
                format!("{}:{line}", f.path),
                m.as_str().chars().take(8).collect(),
            ));
        }
        f.text = without_keys(&f.text);
    }
    found
}

pub fn read(g: &Given) -> Result<Code> {
    let limits = Limits::default();
    let mut index = Index::read(&g.dir, limits)?;
    let base = match &g.base {
        Some(b) => {
            let (old, name) = index
                .read_base(&g.dir, &Base::parse(b), limits)
                .with_context(|| format!("reading what to compare the source with, {b}"))?;
            Some((name, old))
        }
        None => None,
    };
    let keys = clean(&mut index);
    let changes = base.map(|(name, mut old)| {
        clean(&mut old);
        (name, david_source::changes(&old, &index))
    });
    Ok(Code {
        matrix: david_source::matrix(&index, ""),
        flows: david_source::flows(&index, &Ask::default())?,
        index,
        changes,
        keys,
        at: g.at.clone(),
    })
}

/// `read`, away from the threads that answer requests.
pub async fn load(g: Option<Given>) -> Result<Option<std::sync::Arc<Code>>> {
    let Some(g) = g else { return Ok(None) };
    let c = tokio::task::spawn_blocking(move || read(&g)).await??;
    Ok(Some(std::sync::Arc::new(c)))
}

static BLOCK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(-----END [A-Z ]*PRIVATE KEY-----|\z)")
        .expect("valid pattern")
});

/// Text from the source as it may be shown: keys keep only their start, and
/// every line stays where it is.
fn without_keys(s: &str) -> String {
    let s = BLOCK.replace_all(s, |c: &regex::Captures<'_>| {
        let inner = c[0].matches('\n').count();
        format!("{} [removed]{}{}", &c[1], "\n".repeat(inner), &c[2])
    });
    SECRET
        .replace_all(&s, |c: &regex::Captures<'_>| {
            if c[0].starts_with("-----") {
                c[0].to_string()
            } else {
                format!("{}[removed]", c[0].chars().take(8).collect::<String>())
            }
        })
        .into_owned()
}

fn cut(mut s: String) -> String {
    if s.len() > SHOWN {
        let mut at = SHOWN;
        while !s.is_char_boundary(at) {
            at -= 1;
        }
        s.truncate(at);
        s.push_str("\n... cut here; ask for less, with under or a narrower pattern");
    }
    s
}

fn shown(b: &Boundary, text: &str) -> String {
    b.wrap("the application's source", &cut(without_keys(text)))
}

fn route_line(r: &Route) -> String {
    let guards: Vec<String> = r
        .guards
        .iter()
        .map(|g| format!("{} ({} at {})", g.name, g.kind.what(), g.at))
        .collect();
    let mut s = format!("{} {} at {} -> {}", r.method, r.path, r.at, r.handler_name);
    if !r.params.is_empty() {
        let p: Vec<&str> = r.params.iter().map(String::as_str).collect();
        s.push_str(&format!(" [{}]", p.join(", ")));
    }
    s.push_str(" checks: ");
    s.push_str(&if guards.is_empty() {
        "none seen".to_string()
    } else {
        guards.join("; ")
    });
    if r.open {
        s.push_str("; marked as open");
    }
    if r.loose {
        s.push_str("; where its router is mounted was not found");
    }
    s
}

fn flow_text(f: &david_source::Flow) -> String {
    let mut s = format!(
        "[{}] {} reaches {} at {}{}{}",
        f.class,
        f.source,
        f.sink,
        f.at,
        f.route
            .as_ref()
            .map(|r| format!(", by {r}"))
            .unwrap_or_default(),
        if f.exact {
            ""
        } else {
            " (a call on the way is matched by its name only)"
        }
    );
    for l in &f.steps {
        s.push_str(&format!("\n    {l}"));
    }
    for c in &f.checks {
        s.push_str(&format!("\n    condition passed: {c}"));
    }
    if let Some(b) = &f.blocked {
        s.push_str(&format!("\n    made harmless by {b}"));
    }
    s
}

impl Code {
    /// What to test, by kind of lead, with the place in the source.
    pub fn leads(&self) -> Vec<(&'static str, String, String)> {
        let mut out = Vec::new();
        for (at, start) in &self.keys {
            let text = format!("the source contains what looks like a key, starting {start}");
            out.push(("secret", text, at.clone()));
        }
        for o in self
            .matrix
            .outliers
            .iter()
            .filter(|o| o.explained.is_none())
            .take(60)
        {
            let r = &o.rule;
            out.push((
                "source_access",
                format!(
                    "{} {} has no {} in the source, while {} of {} in {} have one{} [{}]",
                    o.method,
                    o.path,
                    o.kind.what(),
                    r.holds,
                    r.of,
                    r.group,
                    if r.guard.is_empty() {
                        String::new()
                    } else {
                        format!(", such as {}", r.guard)
                    },
                    o.confidence
                ),
                o.at.clone(),
            ));
        }
        let mut seen = BTreeSet::new();
        for f in self.flows.flows.iter().filter(|f| f.blocked.is_none()) {
            // Without a request that gets there, there is nothing to try.
            let Some(route) = &f.route else { continue };
            if seen.len() >= 60 || !seen.insert((route, &f.at, &f.class)) {
                continue;
            }
            out.push((
                "source_flow",
                format!(
                    "{route}: {} reaches {} ({})",
                    plain(&f.source, 120),
                    plain(&f.sink, 60),
                    f.class
                ),
                f.at.clone(),
            ));
        }
        if let Some((_, c)) = &self.changes {
            for (what, all) in [
                ("a check in front of a route went away", &c.guards_lost),
                ("a check in the code went away", &c.checks_lost),
                ("new dangerous call", &c.risky_new),
                ("new route", &c.routes_new),
            ] {
                for l in all.iter().take(15) {
                    out.push(("source_change", format!("{what}: {l}"), "the change".into()));
                }
            }
        }
        for l in &mut out {
            l.1 = without_keys(&l.1);
        }
        out
    }

    fn overview(&self) -> String {
        let x = &self.index;
        let langs: Vec<String> = x
            .languages()
            .iter()
            .map(|(l, n)| format!("{n} {l:?}"))
            .collect();
        let real = self
            .matrix
            .outliers
            .iter()
            .filter(|o| o.explained.is_none())
            .count();
        let open = self
            .flows
            .flows
            .iter()
            .filter(|f| f.blocked.is_none())
            .count();
        let mut s = format!(
            "{} file(s): {}\n{} route(s), {real} without a check that similar ones have\n{open} way(s) from a request \
             to a dangerous call{}",
            x.files.len(),
            langs.join(", "),
            x.routes.len(),
            if self.flows.truncated {
                ", and the search was not finished"
            } else {
                ""
            }
        );
        if let Some((name, c)) = &self.changes {
            s.push_str(&format!(
                "\nCompared with {name}: {} file(s), {} new route(s), {} check(s) gone",
                c.files.len(),
                c.routes_new.len(),
                c.guards_lost.len() + c.checks_lost.len()
            ));
        }
        for n in &x.notes {
            s.push_str(&format!("\nNot looked at: {n}"));
        }
        s
    }
}

/// Puts the routes on the endpoint map. Called once, when a run starts.
pub fn import(run: &Run, code: &Code) -> Result<String> {
    let target = Url::parse(&format!("https://{}/", run.target))?;
    let base = code.at.clone().unwrap_or_default();
    let at = target.join(&format!("{base}/"))?;
    if run.net.check_url(at.as_str()).is_err() {
        bail!("the source is said to run at {at}, which is not in scope");
    }
    let found: Vec<Found> = code
        .index
        .routes
        .iter()
        .filter(|r| !r.path.contains(['*', '(', '\\', '?']))
        .map(|r| Found {
            method: (r.method != "ANY").then(|| r.method.clone()),
            url: format!("{base}{}", r.path),
            params: r.params.clone(),
        })
        .collect();
    run.endpoints.lock().expect("endpoints poisoned").add_from(
        &target,
        "the application's source",
        found,
        |h| run.scope.allows(h),
    );
    let host = at.host_str().unwrap_or_default().to_string();
    let overview = code.overview();
    let mut g = run.graph.lock().expect("graph poisoned");
    g.discover_asset(&host);
    g.add_fact(
        david_core::ExplorationGraph::GOAL,
        &format!(
            "The operator gave the application's source: {} file(s), {} route(s)",
            code.index.files.len(),
            code.index.routes.len()
        ),
        &format!(
            "Workers read it with the code_ tools, and what it suggests is in the leads \
             source_access, source_flow and source_change. What runs at the target can be another \
             version.\n{overview}"
        ),
        Some(host),
    );
    Ok(overview.replace('\n', "; "))
}

/// For the prompts.
pub fn describe(run: &Run) -> String {
    let Some(c) = &run.code else {
        return String::new();
    };
    format!(
        "The operator gave the application's source ({} files). Use it to choose what to send: \
         code_search finds functions, routes and text, code_read shows lines, code_calls who calls \
         whom, code_flows how a request's value reaches a dangerous call, code_access which route \
         lacks a check that its neighbours have{}. These answers are read from text: they can miss \
         and mistake things, nothing follows from what is absent in them, and what runs at the \
         target can be another version. A route that answers everyone although it should not is recorded as info-disclosure, with \
         a request without any session as evidence. A finding needs requests that show it, like any other; \
         name the place in the source in its description.\n\n",
        c.index.files.len(),
        if c.changes.is_some() {
            ", code_changes what the last change touched"
        } else {
            ""
        }
    )
}

/// For the report. Empty without source.
pub fn report(run: &Run) -> String {
    let Some(c) = &run.code else {
        return String::new();
    };
    let mut s = String::from(
        "## Seen in the source\n\nRead from the code given with `--source`, and not shown by requests unless a \
         finding above says so. Places to look at, not findings.\n\n",
    );
    let quiet = |t: &str| t.replace(['`', '\n', '<', '|'], " ");
    let mut n = 0;
    for (kind, text, at) in c.leads().iter().filter(|l| l.0 != "source_change") {
        if n < 60 {
            s.push_str(&format!("- {kind}: `{}` (`{}`)\n", quiet(text), quiet(at)));
        }
        n += 1;
    }
    if n > 60 {
        s.push_str(&format!("- and {} more\n", n - 60));
    }
    if n == 0 {
        s.push_str("Nothing that stands out.\n");
    }
    s.push('\n');
    s
}

// ---------- tools ----------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CodeSearchInput {
    /// Text to find.
    pub find: String,
    /// symbols (functions and classes, the default), routes, or text (lines of all files).
    #[serde(default)]
    pub within: Option<String>,
    /// Only below this folder or file.
    #[serde(default)]
    pub under: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CodeReadInput {
    /// Path of the file, or an end of it that fits only one.
    pub file: String,
    /// First line.
    #[serde(default)]
    pub line: Option<usize>,
    /// How many lines, up to 400.
    #[serde(default)]
    pub lines: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CodeCallsInput {
    /// A function such as load, Orders.load, or file:line for the one around that line.
    pub symbol: String,
    /// callers (the default) or callees.
    #[serde(default)]
    pub direction: Option<String>,
    /// How many calls far, up to 8. Three by default.
    #[serde(default)]
    pub depth: Option<usize>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct CodeFlowsInput {
    /// Where values come in: names such as req.body, re: patterns, or file:line. Without it, all
    /// that requests carry.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Calls they should not reach, written the same way. Without it, every dangerous call known.
    #[serde(default)]
    pub sinks: Vec<String>,
    /// Calls that make a value harmless, besides those known.
    #[serde(default)]
    pub sanitizers: Vec<String>,
    /// Only values that come in below this folder or file.
    #[serde(default)]
    pub under: Option<String>,
    /// Only this class, such as sql, command, file, request, template, html.
    #[serde(default)]
    pub class: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CodeAccessInput {
    /// Only routes whose path or file starts with this, such as /api/orders.
    #[serde(default)]
    pub under: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CodeChangesInput {}

pub fn tools(changes: bool) -> Vec<anthropic::types::beta::messages::BetaTool> {
    use crate::tools::describe;
    let mut t = vec![
        describe::<CodeSearchInput>(
            "code_search",
            "Search the application's source: functions and classes by name, routes with their \
             handler, parameters and checks, or any text.",
        ),
        describe::<CodeReadInput>("code_read", "Read lines of a source file."),
        describe::<CodeCallsInput>(
            "code_calls",
            "Who calls a function, or what it calls. exact: an import, a type or the class leads \
             there. name: only the name fits.",
        ),
        describe::<CodeFlowsInput>(
            "code_flows",
            "Ways on which a value gets from a request to a dangerous call, with each step, the \
             conditions passed and what makes it harmless. Read the steps before you rely on one.",
        ),
        describe::<CodeAccessInput>(
            "code_access",
            "Routes that lack a login, role, tenant or ownership check that similar routes have, \
             and all routes with no check seen. A check can stand where it was not recognised: try \
             the request.",
        ),
    ];
    if changes {
        t.push(describe::<CodeChangesInput>(
            "code_changes",
            "What changed since the version to compare with: routes, checks that went away, \
             dangerous calls that are new, and the routes the change reaches.",
        ));
    }
    t
}

/// Answers a `code_` tool.
pub async fn call(run: &Run, name: &str, input: serde_json::Value) -> Result<String, String> {
    let Some(c) = &run.code else {
        return Err("this run was not given the application's source".into());
    };
    let bad = |e: serde_json::Error| format!("invalid input: {e}");
    // Following flows and grouping routes takes a moment.
    let (own, run, name) = (c.clone(), run.boundary.clone(), name.to_string());
    let work = move || {
        let c = &*own;
        match name.as_str() {
            "code_search" => search(&run, c, serde_json::from_value(input).map_err(bad)?),
            "code_read" => show(&run, c, serde_json::from_value(input).map_err(bad)?),
            "code_calls" => calls(&run, c, serde_json::from_value(input).map_err(bad)?),
            "code_flows" => flows(&run, c, serde_json::from_value(input).map_err(bad)?),
            "code_access" => Ok(access(&run, c, serde_json::from_value(input).map_err(bad)?)),
            "code_changes" => changed(c).map(|t| shown(&run, &t)),
            _ => Err(format!("unknown tool {name}")),
        }
    };
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| "the source could not be searched".to_string())?
}

fn start(under: Option<String>) -> String {
    under
        .unwrap_or_default()
        .trim()
        .trim_start_matches("./")
        .to_string()
}

fn search(run: &Boundary, c: &Code, i: CodeSearchInput) -> Result<String, String> {
    let find = i.find.trim();
    let under = start(i.under);
    let low = find.to_ascii_lowercase();
    let mut lines: Vec<String> = match i.within.as_deref().unwrap_or("symbols") {
        "symbols" => c
            .index
            .symbols(find, &under)
            .iter()
            .map(|s| {
                let test = if s.test { ", in a test" } else { "" };
                format!(
                    "{}({}) at {}, called {} time(s){test}",
                    s.name,
                    s.params.join(", "),
                    s.at,
                    s.called
                )
            })
            .collect(),
        "routes" => c
            .index
            .routes
            .iter()
            .filter(|r| r.at.starts_with(&under) || r.path.starts_with(&under))
            .map(route_line)
            .filter(|l| l.to_ascii_lowercase().contains(&low))
            .collect(),
        "text" => {
            if find.is_empty() {
                return Err("give the text to find".into());
            }
            let files = c.index.files.iter().filter(|f| f.path.starts_with(&under));
            files
                .flat_map(|f| {
                    f.text
                        .lines()
                        .enumerate()
                        .filter(|(_, l)| l.to_ascii_lowercase().contains(&low))
                        .map(|(n, l)| {
                            format!("{}:{}: {}", f.path, n + 1, david_source::short(l, 200))
                        })
                })
                .take(2_000)
                .collect()
        }
        w => return Err(format!("within is symbols, routes or text, not {w}")),
    };
    if lines.is_empty() {
        return Ok(format!("nothing found for {find:?}"));
    }
    let n = lines.len();
    lines.truncate(MATCHES_MAX);
    let more = if n > MATCHES_MAX {
        format!(", the first {MATCHES_MAX} shown")
    } else {
        String::new()
    };
    Ok(format!(
        "{n} match(es){more}\n{}",
        shown(run, &lines.join("\n"))
    ))
}

fn show(run: &Boundary, c: &Code, i: CodeReadInput) -> Result<String, String> {
    let Some(f) = c.index.find_file(i.file.trim()) else {
        let all: Vec<&str> = c
            .index
            .files
            .iter()
            .map(|f| f.path.as_str())
            .filter(|p| p.ends_with(i.file.rsplit('/').next().unwrap_or("")))
            .take(20)
            .collect();
        return Err(format!(
            "no such file, or several. Near it: {}",
            all.join(", ")
        ));
    };
    let f = &c.index.files[f as usize];
    let from = i.line.unwrap_or(1).max(1);
    let n = i.lines.unwrap_or(120).clamp(1, LINES_MAX);
    let all: Vec<&str> = f.text.lines().collect();
    let part: Vec<String> = all
        .iter()
        .enumerate()
        .skip(from - 1)
        .take(n)
        .map(|(n, l)| format!("{:>5}  {l}", n + 1))
        .collect();
    if part.is_empty() {
        return Err(format!("{} has {} lines", f.path, all.len()));
    }
    Ok(format!(
        "{} of {} lines from line {from}\n{}",
        part.len(),
        all.len(),
        shown(run, &format!("{}\n{}", f.path, part.join("\n")))
    ))
}

fn calls(run: &Boundary, c: &Code, i: CodeCallsInput) -> Result<String, String> {
    let callers = match i.direction.as_deref().unwrap_or("callers") {
        "callers" => true,
        "callees" => false,
        d => return Err(format!("direction is callers or callees, not {d}")),
    };
    let start = c.index.lookup(&i.symbol);
    if start.is_empty() {
        return Err(format!(
            "no function {:?} in the source; code_search finds names",
            i.symbol
        ));
    }
    if start.len() > 8 {
        return Err(format!(
            "{} functions have that name: give Class.name or file:line",
            start.len()
        ));
    }
    let f = c
        .index
        .neighbours(&start, callers, i.depth.unwrap_or(3).clamp(1, 8), 150);
    let mut s = format!("from {}", f.start.join(" and "));
    for n in &f.items {
        let edge = if n.edge == david_source::Edge::Exact {
            "exact"
        } else {
            "name"
        };
        s.push_str(&format!(
            "\n{}{} at {} [{edge}], call at {}: {}",
            "  ".repeat(n.depth),
            n.name,
            n.at,
            n.call,
            n.code
        ));
    }
    if f.items.is_empty() {
        s.push_str("\nnone found. Calls by a framework, by reflection or by a name made at run time are not seen");
    }
    if !f.open.is_empty() {
        s.push_str(&format!(
            "\nalso calls, outside the source or unclear: {}",
            f.open
                .iter()
                .take(60)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    if f.truncated {
        s.push_str("\nand more; ask with a smaller depth");
    }
    Ok(shown(run, &s))
}

fn flows(run: &Boundary, c: &Code, i: CodeFlowsInput) -> Result<String, String> {
    let under = start(i.under);
    let own = !(i.sources.is_empty() && i.sinks.is_empty() && i.sanitizers.is_empty());
    let made;
    let all = if own {
        let ask = Ask {
            sources: i.sources,
            sinks: i.sinks,
            sanitizers: i.sanitizers,
            under: under.clone(),
            time: None,
        };
        made = david_source::flows(&c.index, &ask).map_err(|e| e.to_string())?;
        &made
    } else {
        &c.flows
    };
    let class = i.class.unwrap_or_default();
    let fits: Vec<&david_source::Flow> = all
        .flows
        .iter()
        .filter(|f| class.is_empty() || f.class == class)
        .filter(|f| {
            own || under.is_empty() || f.steps.first().is_some_and(|s| s.starts_with(&under))
        })
        .collect();
    let mut head = format!("{} way(s) found", fits.len());
    if all.truncated {
        head.push_str("; the search stopped at its limit, so there can be more");
    }
    if !all.unmatched.is_empty() {
        head.push_str(&format!("; found nowhere: {}", all.unmatched.join(", ")));
    }
    if fits.is_empty() {
        return Ok(format!(
            "{head}. That shows nothing about ways the reading cannot follow."
        ));
    }
    let text: Vec<String> = fits.iter().take(40).map(|f| flow_text(f)).collect();
    Ok(format!("{head}\n{}", shown(run, &text.join("\n"))))
}

fn access(run: &Boundary, c: &Code, i: CodeAccessInput) -> String {
    let under = start(i.under);
    let text = access_text(c, &under);
    shown(run, &text)
}

fn access_text(c: &Code, under: &str) -> String {
    let made;
    let m = if under.is_empty() {
        &c.matrix
    } else {
        made = david_source::matrix(&c.index, under);
        &made
    };
    let mut s = String::from("Routes without a check that similar ones have:");
    for o in m.outliers.iter().take(60) {
        s.push_str(&format!(
            "\n- [{}] {} {} at {} -> {}: no {}; {} of {} in {} have it{}",
            o.confidence,
            o.method,
            o.path,
            o.at,
            o.handler,
            o.kind.what(),
            o.rule.holds,
            o.rule.of,
            o.rule.group,
            o.explained
                .as_ref()
                .map(|e| format!(" (perhaps because {e})"))
                .unwrap_or_default()
        ));
    }
    if m.outliers.is_empty() {
        s.push_str(" none");
    }
    let bare: Vec<&Route> = c
        .index
        .routes
        .iter()
        .filter(|r| r.path.starts_with(under) || r.at.starts_with(under))
        .filter(|r| {
            !r.guards
                .iter()
                .any(|g| david_source::names_a_check(&g.name) || g.name.contains("itself"))
        })
        .collect();
    s.push_str(&format!(
        "\nRoutes with no check seen at all: {}",
        bare.len()
    ));
    for r in bare.iter().take(80) {
        s.push_str(&format!(
            "\n- {} {} at {} -> {}",
            r.method, r.path, r.at, r.handler_name
        ));
    }
    for n in &m.notes {
        s.push_str(&format!("\nNote: {n}"));
    }
    s
}

fn changed(c: &Code) -> Result<String, String> {
    let Some((name, c)) = &c.changes else {
        return Err("the run was not told what to compare the source with".into());
    };
    let mut s = format!("compared with {name}");
    for (what, all) in [
        ("Checks in front of routes that went away", &c.guards_lost),
        ("Checks in functions that went away", &c.checks_lost),
        ("New dangerous calls", &c.risky_new),
        ("New routes", &c.routes_new),
        ("Routes that reach changed code", &c.routes_touched),
        ("Checks that are new", &c.guards_new),
        ("Routes that are gone", &c.routes_gone),
        ("Functions", &c.functions),
        ("Files", &c.files),
    ] {
        if all.is_empty() {
            continue;
        }
        s.push_str(&format!("\n{what}: {}", all.len()));
        for l in all.iter().take(40) {
            s.push_str(&format!("\n- {l}"));
        }
    }
    Ok(s)
}

// ---------- david source ----------

#[derive(clap::Parser)]
pub struct SourceArgs {
    /// Folder with the application's source.
    dir: PathBuf,
    /// Compare with this: a commit, a folder with the older version, or a patch.
    #[arg(long)]
    base: Option<String>,
    /// List every route with its checks as well.
    #[arg(long)]
    routes: bool,
}

pub fn print(a: &SourceArgs) -> Result<()> {
    let c = read(&Given {
        dir: a.dir.clone(),
        base: a.base.clone(),
        at: None,
    })?;
    let mut s = format!(
        "{}\n\n{}\n\nWays from a request to a dangerous call:\n",
        c.overview(),
        access_text(&c, "")
    );
    for f in c.flows.flows.iter().filter(|f| f.blocked.is_none()) {
        s.push_str(&format!("{}\n", flow_text(f)));
    }
    if c.changes.is_some() {
        s.push_str(&format!("\n{}\n", changed(&c).map_err(anyhow::Error::msg)?));
    }
    if a.routes {
        s.push_str("\nRoutes:\n");
        for r in &c.index.routes {
            s.push_str(&format!("{}\n", route_line(r)));
        }
    }
    println!("{}", without_keys(&s));
    Ok(())
}
