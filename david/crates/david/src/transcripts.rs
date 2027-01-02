//! Search over what every worker said, did and saw, after it ended too.

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use crate::run::Run;
use crate::tools::SearchTranscriptsInput;

const HITS_MAX: usize = 20;
const PER_WORKER: usize = 5;
const AROUND: usize = 200;
const CALLS_MAX: usize = 150;

/// One thing in a conversation: what kind, and its text.
type Part = (String, String);

fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .filter_map(|b| b["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn parts(conversation: &Value) -> Vec<Part> {
    let mut names: HashMap<String, String> = HashMap::new();
    let mut out = Vec::new();
    for m in conversation["messages"].as_array().into_iter().flatten() {
        let assistant = m["role"] == "assistant";
        let Some(blocks) = m["content"].as_array() else {
            continue;
        };
        for b in blocks {
            match b["type"].as_str().unwrap_or_default() {
                // The brief repeats the graph, which has a search of its own.
                "text" if assistant => out.push(("said".into(), text_of(&b["text"]))),
                "tool_use" => {
                    let name = b["name"].as_str().unwrap_or_default().to_string();
                    if let Some(id) = b["id"].as_str() {
                        names.insert(id.to_string(), name.clone());
                    }
                    out.push((format!("called {name}"), b["input"].to_string()));
                }
                "tool_result" => {
                    let name = b["tool_use_id"].as_str().and_then(|i| names.get(i));
                    // What a search found would be found again.
                    if name.is_some_and(|n| n != "search_transcripts") {
                        let name = name.expect("checked");
                        out.push((format!("result of {name}"), text_of(&b["content"])));
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn around(text: &str, at: usize, len: usize) -> String {
    let mut from = at.saturating_sub(AROUND);
    while !text.is_char_boundary(from) {
        from -= 1;
    }
    let mut to = (at + len + AROUND).min(text.len());
    while !text.is_char_boundary(to) {
        to += 1;
    }
    text[from..to]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn look(dir: &Path, query: &str, intent: Option<usize>) -> Result<String, String> {
    let mut files: Vec<(usize, std::path::PathBuf)> = Vec::new();
    for sub in [crate::checkpoint::WORKERS, crate::checkpoint::TRANSCRIPTS] {
        for f in std::fs::read_dir(dir.join(sub))
            .into_iter()
            .flatten()
            .flatten()
        {
            let path = f.path();
            let number = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix('n')?.strip_suffix(".json")?.parse().ok());
            if let Some(n) = number.filter(|n| intent.is_none_or(|i| i == *n)) {
                files.push((n, path));
            }
        }
    }
    files.sort_by_key(|(n, _)| std::cmp::Reverse(*n));
    files.dedup_by_key(|(n, _)| *n);
    if files.is_empty() {
        return Err(match intent {
            Some(i) => format!("no worker has worked on n{i}"),
            None => "no worker has a conversation yet".into(),
        });
    }
    let needle = query.to_ascii_lowercase();
    let (mut out, mut hits) = (Vec::new(), 0);
    for (n, path) in &files {
        let Some(doc) = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        else {
            continue;
        };
        let parts = parts(&doc);
        if needle.is_empty() {
            let skipped = parts.len().saturating_sub(CALLS_MAX);
            if skipped > 0 {
                out.push(format!("({skipped} earlier entries left out)"));
            }
            for (what, text) in parts.iter().skip(skipped) {
                if !what.starts_with("result") {
                    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
                    out.push(format!(
                        "n{n} {what}: {}",
                        line.chars().take(160).collect::<String>()
                    ));
                }
            }
            continue;
        }
        let mut here = 0;
        for (what, text) in &parts {
            // ASCII only, so positions stay those of the text.
            let Some(at) = text.to_ascii_lowercase().find(&needle) else {
                continue;
            };
            hits += 1;
            here += 1;
            if here <= PER_WORKER && out.len() < HITS_MAX {
                out.push(format!("n{n} {what}: {}", around(text, at, needle.len())));
            }
        }
    }
    if out.is_empty() {
        return Ok(format!(
            "nothing in {} conversation(s) contains {query:?}",
            files.len()
        ));
    }
    if hits > out.len() && !needle.is_empty() {
        out.push(format!(
            "{} more; name an intent or search for more",
            hits - out.len()
        ));
    }
    Ok(out.join("\n"))
}

/// The `search_transcripts` tool.
pub async fn search(run: &Run, i: SearchTranscriptsInput) -> Result<String, String> {
    let query = i.query.unwrap_or_default().trim().to_string();
    if query.is_empty() && i.intent.is_none() {
        return Err("give query, or intent to see what one worker did".into());
    }
    let dir = run
        .checkpoint
        .as_ref()
        .ok_or("this run keeps no conversations")?
        .dir()
        .to_path_buf();
    let found = tokio::task::spawn_blocking(move || look(&dir, &query, i.intent))
        .await
        .map_err(|e| format!("the search failed: {e}"))??;
    Ok(run.boundary.wrap("worker conversations", &found))
}
