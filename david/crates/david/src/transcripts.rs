//! What every worker said, called and got back, searchable by the others.
//!
//! The graph keeps what workers recorded; this keeps the rest of their work:
//! payloads tried, answers seen, reasoning. A worker searches it before
//! repeating something another may already have done.

use std::sync::Mutex;

use david_core::NodeId;
use serde_json::Value;

/// Text kept per entry; a longer tool result keeps its start.
pub const ENTRY_MAX: usize = 4_000;
/// Entries kept in all; the oldest go first.
pub const ENTRIES_MAX: usize = 20_000;
/// Hits returned by one search.
pub const HITS_MAX: usize = 10;
/// Characters shown around a hit.
const CONTEXT: usize = 160;

#[derive(Debug, Clone)]
struct Entry {
    intent: NodeId,
    what: String,
    text: String,
}

#[derive(Debug, Default)]
pub struct Transcripts {
    entries: Mutex<Vec<Entry>>,
}

fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl Transcripts {
    fn push(&self, intent: NodeId, what: String, text: &str) {
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        let mut e = self.entries.lock().expect("transcripts poisoned");
        if e.len() >= ENTRIES_MAX {
            let drop = e.len() + 1 - ENTRIES_MAX;
            e.drain(..drop);
        }
        e.push(Entry {
            intent,
            what,
            text: clip(text, ENTRY_MAX).to_string(),
        });
    }

    /// The worker's own words in a turn.
    pub fn said(&self, intent: NodeId, text: &str) {
        self.push(intent, "said".into(), text);
    }

    /// A tool call and its result.
    pub fn tool(&self, intent: NodeId, name: &str, input: &Value, result: &str, ok: bool) {
        self.push(intent, format!("called {name}"), &input.to_string());
        let what = if ok {
            format!("result of {name}")
        } else {
            format!("{name} refused")
        };
        self.push(intent, what, result);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.lock().expect("transcripts poisoned").len()
    }

    /// Entries in which every word of `query` appears, newest first: from
    /// `only` if given, else from every intent but `asking`.
    pub fn search(&self, query: &str, asking: NodeId, only: Option<NodeId>) -> Vec<String> {
        let words: Vec<String> = query.split_whitespace().map(str::to_lowercase).collect();
        if words.is_empty() {
            return Vec::new();
        }
        let e = self.entries.lock().expect("transcripts poisoned");
        e.iter()
            .rev()
            .filter(|x| match only {
                Some(n) => x.intent == n,
                None => x.intent != asking,
            })
            .filter_map(|x| {
                let lower = x.text.to_lowercase();
                if !words.iter().all(|w| lower.contains(w.as_str())) {
                    return None;
                }
                // `lower` can differ in length from `text`, so the window is cut from it.
                let at = lower.find(words[0].as_str()).unwrap_or(0);
                let mut start = at.saturating_sub(CONTEXT);
                while !lower.is_char_boundary(start) {
                    start -= 1;
                }
                let rest = &lower[start..];
                let shown = clip(rest, 2 * CONTEXT + words[0].len());
                Some(format!(
                    "n{} {}: {}{}{}",
                    x.intent,
                    x.what,
                    if start > 0 { "..." } else { "" },
                    shown.replace('\n', " "),
                    if shown.len() < rest.len() { "..." } else { "" }
                ))
            })
            .take(HITS_MAX)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn search_finds_other_workers_work() {
        let t = Transcripts::default();
        t.tool(
            1,
            "http_request",
            &json!({ "url": "https://a.example.com/item?id=1'" }),
            "HTTP 500 You have an error in your SQL syntax",
            true,
        );
        t.said(2, "The admin panel at /manage answers 403 to everyone.");
        t.tool(
            2,
            "run_command",
            &json!({ "command": "ffuf" }),
            "not allowed",
            false,
        );

        let hits = t.search("SQL syntax", 3, None);
        assert_eq!(hits.len(), 1);
        assert!(
            hits[0].starts_with("n1 result of http_request: "),
            "{}",
            hits[0]
        );
        // Every word must appear; case does not matter.
        assert_eq!(t.search("ADMIN 403", 3, None).len(), 1);
        assert!(t.search("admin 404", 3, None).is_empty());
        // A worker does not find itself, unless it names itself.
        assert!(t.search("admin", 2, None).is_empty());
        assert_eq!(t.search("admin", 2, Some(2)).len(), 1);
        assert!(t.search("ffuf", 3, None)[0].starts_with("n2 called run_command"));
        assert!(t.search("allowed", 3, None)[0].starts_with("n2 run_command refused"));
        assert!(t.search("  ", 3, None).is_empty());
    }

    #[test]
    fn entries_are_bounded() {
        let t = Transcripts::default();
        t.said(1, &"é".repeat(ENTRY_MAX));
        for k in 0..ENTRIES_MAX + 5 {
            t.said(2, &format!("note {k}"));
        }
        assert_eq!(t.len(), ENTRIES_MAX);
        assert!(t.search("é", 9, None).is_empty(), "the oldest went first");
        let long = "x".repeat(1000) + "needle" + &"y".repeat(1000);
        t.said(3, &long);
        let hit = &t.search("needle", 9, None)[0];
        assert!(
            hit.len() < 500 && hit.contains("...xxx") && hit.ends_with("yyy..."),
            "{hit}"
        );
    }
}
