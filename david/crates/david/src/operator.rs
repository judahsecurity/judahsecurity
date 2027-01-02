//! What goes between the run and the person responsible for it beyond
//! steering: questions David asks, objectives that have to be settled, and the
//! check before the planner may conclude.

use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::sync::Arc;
use std::time::Duration;

use david_core::{IntentStatus, NodeId, Verification};
use serde::{Deserialize, Serialize};

use crate::run::Run;
use crate::tools::{AskOperatorInput, ProveGoalInput, SettleObjectiveInput};

const QUESTIONS_MAX: usize = 20;
const OPEN_MAX: usize = 5;
const WAIT_MAX: u64 = 600;
const TEXT_MAX: usize = 1_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    pub id: usize,
    /// The worker's intent; `None` for the planner.
    pub by: Option<NodeId>,
    pub text: String,
    pub answer: Option<String>,
}

/// `q2: yes` answers question 2.
fn answers(message: &str) -> Option<(usize, &str)> {
    let m = message.trim_start();
    let rest = m.strip_prefix(['q', 'Q'])?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let id = rest[..digits].parse().ok()?;
    let text = rest[digits..].trim_start();
    let text = text.strip_prefix([':', '=', '-'])?.trim();
    (!text.is_empty()).then_some((id, text))
}

/// Takes a message that answers an open question. Returns whether it did.
pub fn take_answer(c: &crate::run::Control, message: &str) -> bool {
    let Some((id, text)) = answers(message) else {
        return false;
    };
    let by = {
        let mut all = c.questions.lock().expect("questions poisoned");
        let Some(q) = all.iter_mut().find(|q| q.id == id && q.answer.is_none()) else {
            return false;
        };
        q.answer = Some(text.to_string());
        (q.by, q.text.clone())
    };
    if let (Some(intent), asked) = by {
        c.tell(
            intent,
            format!("the operator answered your question q{id} ({asked}): {text}"),
        );
    }
    true
}

/// Whether somebody can answer: the page's operator, or one at the terminal.
fn reachable(run: &Run) -> bool {
    run.control.events.is_live() || std::io::stdin().is_terminal()
}

/// The `ask_operator` tool.
pub async fn ask(
    run: &Arc<Run>,
    by: Option<NodeId>,
    i: AskOperatorInput,
) -> Result<String, String> {
    // It is shown in a terminal, so nothing that could steer one stays in it.
    let text: String = i
        .question
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if text.is_empty() || text.len() > TEXT_MAX {
        return Err(format!("the question must be 1 to {TEXT_MAX} characters"));
    }
    if !reachable(run) {
        return Err(
            "nobody is there to answer in this run. Decide within the scope and the rules, and \
             say in your summary what you could not ask"
                .into(),
        );
    }
    let id = {
        let mut all = run.control.questions.lock().expect("questions poisoned");
        if let Some(q) = all.iter().find(|q| q.text.eq_ignore_ascii_case(&text)) {
            return Ok(match &q.answer {
                Some(a) => format!("q{} was asked before. The operator answered: {a}", q.id),
                None => format!("q{} asks this already and has no answer yet", q.id),
            });
        }
        if all.len() >= QUESTIONS_MAX {
            return Err(format!("this run has asked its {QUESTIONS_MAX} questions"));
        }
        if all.iter().filter(|q| q.answer.is_none()).count() >= OPEN_MAX {
            return Err(format!(
                "{OPEN_MAX} questions wait for an answer already; go on without this one"
            ));
        }
        let id = all.len() + 1;
        all.push(Question {
            id,
            by,
            text: text.clone(),
            answer: None,
        });
        id
    };
    let who = by.map_or("The planner".to_string(), |n| format!("Worker n{n}"));
    run.control.events.thinking(
        if by.is_some() { "testing" } else { "planning" },
        &format!("QUESTION q{id}. {who} asks you: {text}\nTo answer, steer the run with: q{id}: your answer"),
    );
    if !run.control.events.is_live() {
        at_terminal(run.clone(), id, who, text.clone());
    }
    crate::notify::question(run, id, &text);
    crate::checkpoint::save(run).await;

    let wait = Duration::from_secs(i.wait_seconds.unwrap_or(0).min(WAIT_MAX));
    let until = tokio::time::Instant::now() + wait;
    if let Some(intent) = by.filter(|_| !wait.is_zero()) {
        // Others may change the host while a person thinks.
        crate::worker::release_leases(run, intent);
    }
    while tokio::time::Instant::now() < until && !run.control.stopping() {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let all = run.control.questions.lock().expect("questions poisoned");
        if let Some(a) = all
            .iter()
            .find(|q| q.id == id)
            .and_then(|q| q.answer.clone())
        {
            drop(all);
            // It is told here, so not once more with the next results.
            if let Some(intent) = by {
                let (told, stop) = run.control.take_orders(intent);
                let mine = format!("your question q{id} (");
                for m in told.into_iter().filter(|m| !m.contains(&mine)) {
                    run.control.tell(intent, m);
                }
                if let Some(why) = stop {
                    run.control.stop_intent(intent, why);
                }
            }
            return Ok(format!("The operator answered q{id}: {a}"));
        }
    }
    Ok(format!(
        "asked as q{id}, no answer yet. Go on with what does not depend on it; the answer comes \
         {} if there is one",
        if by.is_some() {
            "with your next results"
        } else {
            "with a later round"
        }
    ))
}

/// Asks where the run was started. The thread is left behind if nobody
/// answers, so the run can end.
fn at_terminal(run: Arc<Run>, id: usize, who: String, text: String) {
    std::thread::spawn(move || {
        let _one_at_a_time = run.approver.terminal();
        let mut err = std::io::stderr();
        let _ = write!(
            err,
            "\n[question q{id}] {who} asks: {text}\nAnswer (empty to skip): "
        );
        let _ = err.flush();
        let mut line = String::new();
        if std::io::stdin().lock().read_line(&mut line).is_ok() && !line.trim().is_empty() {
            run.control.steer(&format!("q{id}: {}", line.trim()));
        }
    });
}

// ---------- objectives ----------

/// The `settle_objective` tool.
pub fn settle(run: &Run, i: SettleObjectiveInput) -> Result<String, String> {
    let why = i.why.trim();
    if why.is_empty() {
        return Err("say in why what shows it, or what was tried".into());
    }
    if i.met {
        let mut any = false;
        for e in i.evidence.iter().map(|e| e.trim()) {
            if let Some(n) = e.strip_prefix('n').and_then(|n| n.parse::<usize>().ok()) {
                let all = run.findings.lock().expect("findings poisoned");
                let f = all
                    .iter()
                    .find(|f| f.node == n)
                    .ok_or_else(|| format!("{e} is not a finding"))?;
                if f.verification != Verification::Verified {
                    return Err(format!("finding {e} is not confirmed"));
                }
            } else {
                let ex = run
                    .ledger
                    .get(e)
                    .ok_or_else(|| format!("{e} is neither a finding nor a recorded request"))?;
                if ex.imported.is_some() {
                    return Err(ex.not_ours());
                }
                if ex.status.is_none() && ex.received.is_none() {
                    return Err(format!("request {e} got no answer"));
                }
            }
            any = true;
        }
        if !any {
            return Err(
                "an objective is met by evidence: give a confirmed finding (n12) or the requests \
                 (r34) that show it"
                    .into(),
            );
        }
    }
    let mut g = run.graph.lock().expect("graph poisoned");
    let count = g.objectives.len();
    let o = i
        .objective
        .checked_sub(1)
        .and_then(|k| g.objectives.get_mut(k))
        .ok_or_else(|| format!("there are objectives 1 to {count}"))?;
    o.met = Some(i.met);
    o.why = why.to_string();
    o.evidence = i.evidence;
    Ok(format!(
        "objective {} is settled as {}",
        i.objective,
        if i.met { "met" } else { "not met" }
    ))
}

/// Objectives and questions, for the planner's round.
pub fn for_planner(run: &Run) -> String {
    let mut s = String::new();
    let g = run.graph.lock().expect("graph poisoned");
    if !g.objectives.is_empty() {
        s.push_str("\nOBJECTIVES of the operator. Settle each with settle_objective:\n");
        for (n, o) in g.objectives.iter().enumerate() {
            let state = match o.met {
                None => "open".to_string(),
                Some(true) => format!("MET ({}): {}", o.evidence.join(", "), o.why),
                Some(false) => format!("not met: {}", o.why),
            };
            s.push_str(&format!("{}. {} [{state}]\n", n + 1, o.text));
        }
    }
    s.push_str(&crate::hypotheses::for_planner(&g));
    drop(g);
    let q = run.control.questions.lock().expect("questions poisoned");
    if !q.is_empty() {
        s.push_str("\nQUESTIONS to the operator:\n");
        for q in q.iter() {
            s.push_str(&format!(
                "- q{}{}: {} -> {}\n",
                q.id,
                q.by.map(|n| format!(" by n{n}")).unwrap_or_default(),
                q.text,
                q.answer.as_deref().unwrap_or("no answer yet")
            ));
        }
    }
    s
}

// ---------- concluding ----------

/// What code can tell is still open.
fn gaps(run: &Run) -> Vec<String> {
    let lab = run.cfg.mode == crate::modes::Mode::Lab;
    let mut out = Vec::new();
    let untouched = if lab {
        Vec::new()
    } else {
        crate::mapper::untouched(run)
    };
    if !untouched.is_empty() {
        let shown: Vec<&str> = untouched.iter().take(20).map(String::as_str).collect();
        out.push(format!(
            "{} known endpoint(s) were never requested, not even in a sweep:\n{}",
            untouched.len(),
            run.boundary.wrap("endpoints", &shown.join("\n"))
        ));
    }
    out.extend(crate::coverage::gap(run));
    let g = run.graph.lock().expect("graph poisoned");
    for (n, o) in g.objectives.iter().enumerate() {
        if o.met.is_none() {
            out.push(format!("objective {} is open: {}", n + 1, o.text));
        }
    }
    out.extend(crate::hypotheses::open_ones(&g));
    let busy = g.count_status(IntentStatus::Queued) + g.count_status(IntentStatus::Running);
    if busy > 0 {
        out.push(format!("{busy} intent(s) are queued or running"));
    }
    for (host, c) in g.assets.iter().filter(|_| !lab) {
        if c.requests == 0 {
            out.push(format!("{host} is in scope and nothing was sent to it"));
        }
    }
    out
}

/// Ends the engagement, or says what is open first. `forced` when no more
/// work can start anyway.
pub fn conclude(run: &Run, i: ProveGoalInput, forced: bool) -> Result<String, String> {
    use std::sync::atomic::Ordering;
    let reason = i.left_open.as_deref().map(str::trim).unwrap_or_default();
    let open = if forced { Vec::new() } else { gaps(run) };
    if !open.is_empty() {
        // A reason given before the list was seen does not speak about it.
        let seen = run.control.told_gaps.swap(true, Ordering::SeqCst);
        if !seen || reason.len() < 20 {
            return Err(format!(
                "not concluded yet. Code sees this open:\n- {}\nDispatch what is worth testing. \
                 For the rest, call prove_goal again and say in left_open why it stays open; that \
                 goes into the report.",
                open.join("\n- ")
            ));
        }
    }
    let mut summary = i.summary;
    if !reason.is_empty() {
        summary.push_str(&format!("\n\nLeft open: {reason}"));
    }
    run.graph.lock().expect("graph poisoned").goal_proved = Some(summary);
    Ok("engagement concluded".into())
}

/// Objectives and unanswered questions, for the report. Empty if none.
pub fn closing(run: &Run) -> String {
    let mut s = String::new();
    let g = run.graph.lock().expect("graph poisoned");
    if !g.objectives.is_empty() {
        s.push_str("**Objectives**\n\n");
        for o in &g.objectives {
            let state = match o.met {
                Some(true) => "met",
                Some(false) => "not met",
                None => "not settled",
            };
            s.push_str(&format!("- {}: {state}", o.text));
            if !o.why.is_empty() {
                s.push_str(&format!(". {}", o.why));
            }
            if !o.evidence.is_empty() {
                s.push_str(&format!(" ({})", o.evidence.join(", ")));
            }
            s.push('\n');
        }
    }
    drop(g);
    let q = run.control.questions.lock().expect("questions poisoned");
    let open: Vec<String> = q
        .iter()
        .filter(|q| q.answer.is_none())
        .map(|q| format!("- q{}: {}\n", q.id, q.text))
        .collect();
    if !open.is_empty() {
        s.push_str(&format!(
            "\n**Questions without an answer**\n\n{}",
            open.concat()
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_names_its_question() {
        assert_eq!(answers("q2: yes, go on"), Some((2, "yes, go on")));
        assert_eq!(answers(" Q12 = no"), Some((12, "no")));
        for no in [
            "quick: yes",
            "q2",
            "q2:",
            "2: yes",
            "q2 yes",
            "look at q2: x",
        ] {
            assert_eq!(answers(no), None, "{no}");
        }
        let c = crate::run::Control::default();
        c.questions.lock().unwrap().push(Question {
            id: 1,
            by: Some(4),
            text: "May I?".into(),
            answer: None,
        });
        assert!(!take_answer(&c, "q3: yes"));
        assert!(take_answer(&c, "q1: yes"));
        assert!(!take_answer(&c, "q1: no"), "answered once");
        assert!(c.take_orders(4).0[0].ends_with("(May I?): yes"));
    }
}
