//! `david mcp`: saved runs for an MCP client, to read and nothing else.

use std::path::{Path, PathBuf};

use anyhow::Result;
use david_core::{Boundary, Verification};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

const LINE_MAX: u64 = 1024 * 1024;
const TEXT_MAX: usize = 60_000;
const VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

#[derive(clap::Args)]
pub struct McpArgs {
    /// Directory that holds the runs' directories.
    #[arg(default_value = "david-runs")]
    runs: PathBuf,
}

fn tools() -> Value {
    let run = json!({"type": "object", "required": ["run"], "properties": {
        "run": {"type": "string", "description": "A run's name from list_runs"}}});
    let tool = |name: &str, what: &str, schema: &Value| {
        json!({"name": name, "description": what, "inputSchema": schema,
            "annotations": {"readOnlyHint": true, "openWorldHint": false}})
    };
    json!([
        tool(
            "list_runs",
            "David's saved runs, newest first: target, status and number of findings.",
            &json!({"type": "object", "properties": {}})
        ),
        tool(
            "get_findings",
            "A run's findings with severity, whether each was confirmed, and how to reproduce it.",
            &run
        ),
        tool("get_report", "A run's report, as Markdown.", &run),
        tool(
            "get_status",
            "A run's goal, objectives, questions to the operator and conclusion.",
            &run
        ),
    ])
}

fn saved(runs: &Path, args: &Value) -> Result<(PathBuf, crate::checkpoint::State), String> {
    let name = args["run"].as_str().ok_or("run is missing")?;
    let plain = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c))
        && !name.starts_with('.')
        && !name.is_empty();
    if !plain {
        return Err("that is no run's name".into());
    }
    let dir = runs.join(name);
    match crate::checkpoint::peek(&dir) {
        Ok(Some(s)) => Ok((dir, s)),
        Ok(None) => Err(format!("there is no run {name}")),
        Err(e) => Err(format!("{e:#}")),
    }
}

fn call(runs: &Path, name: &str, args: &Value) -> Result<String, String> {
    let text = match name {
        "list_runs" => {
            let mut all = Vec::new();
            for e in std::fs::read_dir(runs)
                .map_err(|e| format!("{}: {e}", runs.display()))?
                .flatten()
            {
                let Ok(Some(s)) = crate::checkpoint::peek(&e.path()) else {
                    continue;
                };
                let name = e.file_name().to_string_lossy().into_owned();
                let confirmed = s
                    .findings
                    .iter()
                    .filter(|f| f.verification == Verification::Verified)
                    .count();
                let line = format!(
                    "{name}: {} [{:?}], {confirmed} confirmed of {} finding(s)",
                    s.params.target,
                    s.progress.status,
                    s.findings.len()
                );
                all.push((s.saved_at, line));
            }
            all.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
            let lines: Vec<String> = all.into_iter().take(100).map(|(_, l)| l).collect();
            if lines.is_empty() {
                "no saved runs".into()
            } else {
                lines.join("\n")
            }
        }
        "get_findings" => {
            let (_, s) = saved(runs, args)?;
            let all: Vec<Value> = s
                .findings
                .iter()
                .map(|f| {
                    let (confirmed, why) = match &f.verification {
                        Verification::Verified => (true, None),
                        Verification::Unverified(w) => (false, Some(w)),
                    };
                    json!({"id": format!("n{}", f.node), "title": f.title, "severity": f.severity,
                        "class": f.vuln_type, "host": f.host, "url": f.url,
                        "confirmed": confirmed, "why_not_confirmed": why,
                        "description": f.description, "reproduction": f.reproduction,
                        "remediation": f.remediation, "requests": f.request_ids})
                })
                .collect();
            serde_json::to_string_pretty(&all).expect("plain values")
        }
        "get_report" => {
            let (dir, _) = saved(runs, args)?;
            std::fs::read_to_string(dir.join("report.md"))
                .map_err(|_| "the run has no report yet".to_string())?
        }
        "get_status" => {
            let (_, s) = saved(runs, args)?;
            serde_json::to_string_pretty(&json!({
                "target": s.params.target, "status": format!("{:?}", s.progress.status),
                "goal": s.graph.nodes.first().map(|n| &n.title),
                "objectives": s.graph.objectives, "questions": s.questions,
                "conclusion": s.graph.goal_proved,
            }))
            .expect("plain values")
        }
        other => return Err(format!("there is no tool {other}")),
    };
    let long = text.chars().count() > TEXT_MAX;
    let mut text: String = text.chars().take(TEXT_MAX).collect();
    if long {
        text.push_str("\n[cut]");
    }
    // Titles and quotes come from the systems that were tested.
    let b = Boundary::new();
    Ok(format!(
        "{}\n{}",
        b.instruction(),
        b.wrap("david run", &text)
    ))
}

fn answer(runs: &Path, m: &Value) -> Option<Value> {
    let id = m.get("id").filter(|i| !i.is_null())?;
    let result = match m["method"].as_str().unwrap_or_default() {
        "initialize" => {
            let asked = m["params"]["protocolVersion"].as_str().unwrap_or_default();
            let version = VERSIONS
                .iter()
                .find(|v| **v == asked)
                .unwrap_or(&VERSIONS[0]);
            json!({"protocolVersion": version, "capabilities": {"tools": {}},
                "serverInfo": {"name": "david", "version": env!("CARGO_PKG_VERSION")}})
        }
        "ping" => json!({}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => {
            let name = m["params"]["name"].as_str().unwrap_or_default();
            let (text, bad) = match call(runs, name, &m["params"]["arguments"]) {
                Ok(t) => (t, false),
                Err(e) => (e, true),
            };
            json!({"content": [{"type": "text", "text": text}], "isError": bad})
        }
        _ => {
            return Some(json!({"jsonrpc": "2.0", "id": id,
                "error": {"code": -32601, "message": "no such method"}}));
        }
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

pub async fn serve(
    a: &McpArgs,
    input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
) -> Result<()> {
    let mut input = BufReader::new(input);
    loop {
        let mut line = Vec::new();
        let n = (&mut input)
            .take(LINE_MAX)
            .read_until(b'\n', &mut line)
            .await?;
        if n == 0 {
            return Ok(());
        }
        if n as u64 == LINE_MAX {
            anyhow::bail!("a message is over {LINE_MAX} bytes");
        }
        if line.trim_ascii().is_empty() {
            continue;
        }
        let out = match serde_json::from_slice::<Value>(&line) {
            Ok(m) => answer(&a.runs, &m),
            Err(_) => Some(json!({"jsonrpc": "2.0", "id": null,
                "error": {"code": -32700, "message": "not JSON"}})),
        };
        if let Some(v) = out {
            output.write_all(format!("{v}\n").as_bytes()).await?;
            output.flush().await?;
        }
    }
}
