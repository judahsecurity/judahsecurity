//! `david preflight`: does everything a live run needs work, before one is
//! paid for? It asks every model profile for one tool call, runs one command
//! in the sandbox, logs the test accounts in, and opens the target's first
//! page once over HTTP and once in the browser. Nothing else is sent to the
//! target.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anthropic::types::beta::messages::{BetaEffortLevel, BetaTool};
use david_core::{Budget, BudgetLimits, Scope, TrafficLedger};

use crate::identities::Identities;
use crate::llm::Llm;
use crate::net::Net;
use crate::reach::{Bare, Reach};
use crate::run::WritePolicy;
use crate::sandbox::{Job, SandboxClient, Work};
use crate::tools::GraphDetailInput;

const TOOLS: [&str; 7] = [
    "curl", "sqlmap", "ffuf", "nmap", "python3", "nuclei", "httpx",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Ok,
    /// A run works without it, but with less.
    Warn,
    Fail,
}

pub struct Report(Vec<(Mark, String)>);

impl Report {
    fn add(&mut self, mark: Mark, line: impl Into<String>) {
        self.0.push((mark, line.into()));
    }

    pub fn ready(&self) -> bool {
        self.0.iter().all(|(m, _)| *m != Mark::Fail)
    }

    pub fn text(&self) -> String {
        let mut s = String::new();
        for (mark, line) in &self.0 {
            let label = match mark {
                Mark::Ok => "ok  ",
                Mark::Warn => "WARN",
                Mark::Fail => "FAIL",
            };
            s.push_str(&format!("{label}  {}\n", line.replace('\n', " ")));
        }
        s.push_str(match self.ready() {
            true => "\nReady for a run.\n",
            false => "\nNot ready: fix the lines marked FAIL.\n",
        });
        s
    }
}

pub struct Setting<'a> {
    pub llm: &'a Llm,
    pub decision_model: Option<&'a str>,
    pub net: &'a Net,
    pub scope: &'a Arc<Scope>,
    pub sandbox: Option<&'a SandboxClient>,
    pub proxied: bool,
    pub identities: &'a Identities,
    /// Page to open, such as https://app.example.com/.
    pub url: &'a str,
    pub out: &'a Path,
}

pub async fn check(s: &Setting<'_>) -> Report {
    let mut r = Report(Vec::new());
    let probe = s.out.join(".preflight");
    match std::fs::create_dir_all(s.out).and_then(|()| std::fs::write(&probe, "")) {
        Ok(()) => {
            let _ = std::fs::remove_file(probe);
            r.add(Mark::Ok, format!("runs are saved in {}", s.out.display()));
        }
        Err(e) => r.add(
            Mark::Fail,
            format!("cannot write to {}: {e}", s.out.display()),
        ),
    }
    models(s, &mut r).await;

    let nonce = format!("{:016x}", rand::random::<u64>());
    let cx = Reach {
        net: s.net,
        scope: s.scope,
        sandbox: s.sandbox,
        identities: s.identities,
        writes: WritePolicy::Deny,
        nonce: &nonce,
    };
    target(s, &cx, &mut r).await;
    sandbox(s, &cx, &mut r).await;

    if s.identities.is_empty() {
        r.add(
            Mark::Warn,
            "no test accounts: access control cannot be tested",
        );
    } else {
        crate::login::start(&cx).await;
        for name in s.identities.names() {
            match s.identities.resolve_name(Some(&name)) {
                Ok(_) => r.add(Mark::Ok, format!("test account {name} can be used")),
                Err(e) => r.add(Mark::Fail, format!("test account {name}: {e}")),
            }
        }
    }
    r
}

async fn models(s: &Setting<'_>, r: &mut Report) {
    let tool =
        || BetaTool::for_type::<GraphDetailInput>("graph_detail").description("Read a node.");
    for (i, name) in s.llm.profile_names().into_iter().enumerate() {
        let ask = "This is a connection test. Call graph_detail once, for node n0.";
        let ask = s.llm.start(
            "You test a connection.",
            vec![tool()],
            ask.into(),
            BetaEffortLevel::Low,
        );
        match s.llm.ping(i, &ask).await {
            Ok(reply) if reply.tool_uses().next().is_some() => {
                r.add(
                    Mark::Ok,
                    format!("model profile {name}: {} calls tools", reply.model),
                );
            }
            Ok(reply) => r.add(
                Mark::Warn,
                format!(
                    "model profile {name}: {} answers but called no tool",
                    reply.model
                ),
            ),
            Err(e) => {
                // A run needs one profile that works; the others are spares.
                let mark = if i == 0 { Mark::Fail } else { Mark::Warn };
                r.add(mark, format!("model profile {name}: {e:#}"));
            }
        }
    }
    let Some(model) = s.decision_model else {
        return;
    };
    let budget = Budget::new(BudgetLimits::default());
    let decider = crate::decide::Decider::new(model);
    let same = ("Test id for SQL injection", "");
    match decider.same_work(s.llm, &budget, same, same, None).await {
        Some(_) => r.add(Mark::Ok, format!("decision model {model} answers")),
        None => r.add(
            Mark::Warn,
            format!("decision model {model} does not answer"),
        ),
    }
}

async fn target(s: &Setting<'_>, cx: &Reach<'_>, r: &mut Report) {
    let host = match s.net.check_url(s.url) {
        Ok((_, host)) => host,
        Err(e) => return r.add(Mark::Fail, format!("target {}: {e}", s.url)),
    };
    let bare = Bare {
        method: "GET".into(),
        url: s.url.into(),
        headers: Vec::new(),
        body: None,
    };
    let via = if s.proxied {
        " through the traffic proxy"
    } else {
        ""
    };
    match cx.send(&bare, None, None).await.map(|sent| sent.first) {
        Ok(ex) => match (ex.status, ex.error) {
            (Some(403 | 429 | 503), _) => r.add(
                Mark::Warn,
                format!(
                    "target {host} answers {}{via}: it may block scanners",
                    ex.status.unwrap_or(0)
                ),
            ),
            (Some(status), _) => r.add(Mark::Ok, format!("target {host} answers {status}{via}")),
            (None, e) => r.add(
                Mark::Fail,
                format!("target {host}{via}: {}", e.unwrap_or("no response".into())),
            ),
        },
        Err(e) => r.add(Mark::Fail, format!("target {host}{via}: {e}")),
    }
}

async fn sandbox(s: &Setting<'_>, cx: &Reach<'_>, r: &mut Report) {
    let Some(sandbox) = s.sandbox else {
        let line = "no sandbox (DAVID_SANDBOX_URL): no sqlmap, nuclei or browser";
        return r.add(Mark::Warn, line);
    };
    let rules = s.scope.sandbox_rules();
    let command = format!(
        "for t in {}; do command -v $t || echo missing $t; done",
        TOOLS.join(" ")
    );
    let job = Job {
        work: Work::Command(&command),
        rules: &rules,
        allow_writes: false,
        post_paths: &[],
        timeout_secs: 20.0,
        workspace: &format!("dv-{}-0", cx.nonce),
    };
    match sandbox.run(&job).await {
        Err(e) => return r.add(Mark::Fail, format!("sandbox: {e}")),
        Ok(out) => {
            let missing: Vec<&str> = out
                .stdout
                .lines()
                .filter_map(|l| l.strip_prefix("missing "))
                .collect();
            match (out.exit_code, missing.is_empty()) {
                (Some(0), true) => r.add(Mark::Ok, format!("sandbox has {}", TOOLS.join(", "))),
                (Some(0), false) => r.add(
                    Mark::Warn,
                    format!(
                        "the sandbox has no {}; rebuild probe-runner",
                        missing.join(", ")
                    ),
                ),
                _ => r.add(
                    Mark::Fail,
                    format!("sandbox: {} {}", out.error.unwrap_or_default(), out.stderr),
                ),
            }
        }
    }
    if !sandbox.has_browser() {
        return r.add(Mark::Warn, "the browser is off (DAVID_SANDBOX_BROWSER)");
    }
    // The model has had time to answer; the site gets a moment as well.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ledger = TrafficLedger::new();
    match crate::browser::visit(cx, &ledger, None, s.url, &[], None, false).await {
        Ok(v) => match v.page.error {
            None => r.add(Mark::Ok, format!("the browser opens {}", s.url)),
            Some(e) => r.add(Mark::Fail, format!("browser: {e}")),
        },
        Err(e) => r.add(Mark::Fail, format!("browser: {e}")),
    }
}
