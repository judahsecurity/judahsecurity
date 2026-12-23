//! Who may let a state-changing request through, and what was decided.
//!
//! In `ask` mode every such request waits for a person: on the terminal, or,
//! when Judah's page follows the run, there. The page gets an
//! `approval_request`, answers through the service, and sees an
//! `approval_done`. No answer in time counts as a no. The operator can also
//! allow everything for the rest of the run.

use std::io::{BufRead, IsTerminal, Write};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::json;
use tokio::sync::oneshot;

use crate::events::{Events, clip};
use crate::run::WritePolicy;

/// How long the page may take to answer.
const PATIENCE: Duration = Duration::from_secs(15 * 60);
/// Decisions kept for the report.
const MAX_LOG: usize = 500;

pub struct Answer {
    pub allow: bool,
    /// Also for the rest of the run.
    pub all: bool,
    pub by: String,
}

#[derive(Default)]
struct Asked {
    number: u64,
    waiting: Option<oneshot::Sender<Answer>>,
    all_by: Option<String>,
    log: Vec<String>,
}

pub struct Approver {
    policy: WritePolicy,
    /// One question at a time.
    turn: tokio::sync::Mutex<()>,
    page: Events,
    asked: Mutex<Asked>,
}

impl Approver {
    pub fn new(policy: WritePolicy, page: Events, log: Vec<String>) -> Self {
        let asked = Asked {
            log,
            ..Asked::default()
        };
        Self {
            policy,
            turn: Default::default(),
            page,
            asked: Mutex::new(asked),
        }
    }

    pub fn policy(&self) -> WritePolicy {
        self.policy
    }

    fn asked(&self) -> std::sync::MutexGuard<'_, Asked> {
        self.asked.lock().expect("approvals poisoned")
    }

    /// The operator's decisions so far, for the report.
    pub fn log(&self) -> Vec<String> {
        self.asked().log.clone()
    }

    /// Takes the page's answer to question `number`. False if that question
    /// is not waiting (any more).
    pub fn answer(&self, number: u64, answer: Answer) -> bool {
        let mut a = self.asked();
        if a.number != number {
            return false;
        }
        a.waiting.take().is_some_and(|w| w.send(answer).is_ok())
    }

    /// Decides a state-changing request. Returns `Err` with the reason when refused.
    pub async fn approve(&self, what: String) -> Result<(), String> {
        match self.policy {
            WritePolicy::Allow => return Ok(()),
            WritePolicy::Deny => {
                return Err("state-changing requests are disabled for this run".into());
            }
            WritePolicy::Ask => {}
        }
        let _one_at_a_time = self.turn.lock().await;
        if self.asked().all_by.is_some() {
            return Ok(());
        }
        let answer = match self.page.is_live() {
            true => self.ask_page(&what).await?,
            false => ask_terminal(&what).await?,
        };
        let verdict = if answer.allow { "allowed" } else { "declined" };
        let rest = if answer.allow && answer.all {
            ", and everything after it"
        } else {
            ""
        };
        let mut a = self.asked();
        if a.log.len() < MAX_LOG {
            let what = clip(&what, 300);
            a.log
                .push(format!("{verdict} by {}{rest}: {what}", answer.by));
        }
        if !answer.allow {
            return Err("the operator declined this request".into());
        }
        if answer.all {
            a.all_by = Some(answer.by);
        }
        Ok(())
    }

    async fn ask_page(&self, what: &str) -> Result<Answer, String> {
        let (tx, rx) = oneshot::channel();
        let number = {
            let mut a = self.asked();
            a.number += 1;
            a.waiting = Some(tx);
            a.number
        };
        // Tells the page that the question is over, also when the run is
        // stopped and this future is dropped.
        let _over = Over(self, number);
        self.page.emit(json!({
            "type": "approval_request", "approval": number, "what": clip(what, 1_000),
            "timeout_s": PATIENCE.as_secs(),
        }));
        match tokio::time::timeout(PATIENCE, rx).await {
            Ok(Ok(answer)) => Ok(answer),
            _ => Err(format!(
                "the operator did not answer within {} minutes",
                PATIENCE.as_secs() / 60
            )),
        }
    }
}

struct Over<'a>(&'a Approver, u64);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        self.0.asked().waiting = None;
        let page = &self.0.page;
        page.emit(json!({ "type": "approval_done", "approval": self.1 }));
    }
}

async fn ask_terminal(what: &str) -> Result<Answer, String> {
    if !std::io::stdin().is_terminal() {
        return Err("this run has no operator terminal to approve the request".into());
    }
    let what = what.to_string();
    let answer = tokio::task::spawn_blocking(move || {
        let mut err = std::io::stderr();
        let _ = write!(err, "\n[approval] {what}\nAllow? [y/N] ");
        let _ = err.flush();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).map(|_| line)
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;
    Ok(Answer {
        allow: matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
        all: false,
        by: "the terminal".into(),
    })
}
