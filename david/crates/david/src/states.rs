//! What the recorded traffic says about rules of the business: the states an
//! object goes through, the fields only the server sets, actions that should
//! work once, and language-model endpoints. Feeds `leads`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

const OBJECTS_MAX: usize = 5_000;

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid pattern")
}

static STATE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)^(?:state|status|stage|phase)$|[a-z]_?(?:state|status)$"));
/// What an answer says of itself, which is no state of an object.
static OUTCOME: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)^(?:ok|success|successful|error|fail(?:ed|ure)?|true|false|created|updated|deleted)$")
});
static WORD: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z][A-Za-z _-]{1,30}$"));
static OF_THE_SERVER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^(?:roles?|is_?(?:admin|staff|superuser|verified|approved|active)|admin|permissions?|scopes?|balance|credits?|plan|tier|price|total|amount|discount|(?:email_?)?verified|approved|(?:owner|user|tenant|org|organi[sz]ation|account)_?id|owner|created_?by)$",
    )
});
static ONCE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(?:^|[/_.-])(?:coupons?|vouchers?|promo(?:_?codes?)?|redeem|withdraw(?:al)?s?|transfers?|payouts?|refunds?|claims?|gift_?cards?|rewards?|bonus|votes?|invit(?:es?|ations?)|checkout|purchases?|reserv(?:e|ations?)|book(?:ings?)?|credits?|balance|points)(?:$|[/_.-])",
    )
});
/// Paths of generic names, which mean something only next to a sure sign.
static WEAK_AI: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)/(?:messages|completions|assistant|ask|documents|collections|knowledge)(?:/|$)|/api/chat(?:/|$)",
    )
});
static SURE_AI: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)/chat/completions$|/embeddings$|/mcp(?:/|$)|/(?:chatbot|copilot|llm|rag)(?:/|$)")
});

/// Origin, method, path with its ids replaced.
pub type Route = (String, String, String);

/// The parts of an exchange that are read here.
pub struct Seen<'a> {
    pub id: &'a str,
    pub route: &'a Route,
    /// The path as sent.
    pub path: &'a str,
    pub party: Option<&'a str>,
    pub worked: bool,
    pub missing: bool,
    pub sent: Option<&'a Value>,
    pub sent_names: Vec<&'a str>,
    pub head: &'a str,
    pub request_head: &'a str,
    pub answer: Option<&'a Value>,
    pub body: &'a str,
}

/// A state and what moved the object there.
#[derive(Clone)]
struct Step {
    state: String,
    by: Option<(String, String)>,
}

#[derive(Default)]
struct Object {
    steps: Vec<Step>,
    /// The last request that changed it, until a new state is seen.
    moved: Option<(String, String)>,
    changed_by: BTreeMap<String, (String, String)>,
}

#[derive(Default)]
struct Ai {
    sure: bool,
    kinds: BTreeSet<&'static str>,
    models: BTreeSet<String>,
    tools: BTreeSet<String>,
    streams: bool,
    request: String,
}

#[derive(Default)]
pub struct States {
    /// Origin, collection, id.
    objects: BTreeMap<(String, String, String), Object>,
    ai: BTreeMap<Route, Ai>,
}

/// The last id in a path and the collection it is in: `/orders/7/pay` is 7 of
/// `/orders`.
fn object_in(path: &str, template: &str) -> Option<(String, String)> {
    let t: Vec<&str> = template.split('/').collect();
    let at = t.iter().rposition(|s| *s == "{id}")?;
    Some((t[..at].join("/"), path.split('/').nth(at)?.to_string()))
}

fn id_of(v: &Value) -> Option<String> {
    let v = ["id", "uuid", "_id"].iter().find_map(|k| v.get(*k))?;
    match v {
        Value::String(s) if (1..=64).contains(&s.len()) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn state_of(v: &Value) -> Option<&str> {
    let o = v.as_object()?;
    // `status` before something like `payment_status`.
    let exact = ["status", "state", "stage", "phase"]
        .iter()
        .find_map(|k| o.get(*k)?.as_str());
    exact
        .or_else(|| {
            o.iter()
                .find(|(k, v)| STATE.is_match(k) && v.is_string())
                .and_then(|(_, v)| v.as_str())
        })
        .filter(|s| WORD.is_match(s) && !OUTCOME.is_match(s))
}

/// The object an answer is about, without a wrapper such as `data`.
fn unwrapped(v: &Value) -> &Value {
    match v.as_object() {
        Some(o) if id_of(v).is_none() => {
            let mut inner = o.values().filter(|v| v.is_object());
            match (inner.next(), inner.next()) {
                (Some(one), None) => one,
                _ => v,
            }
        }
        _ => v,
    }
}

fn names(list: &Value) -> impl Iterator<Item = String> + '_ {
    list.as_array().into_iter().flatten().filter_map(|t| {
        t["name"]
            .as_str()
            .or(t["function"]["name"].as_str())
            .map(|n| n.chars().take(60).collect())
    })
}

fn changes(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
}

/// A lead: its kind's name in `leads`, and the text.
pub enum Note {
    MassAssignment(String),
    Race(String),
    SetsState(String),
}

impl States {
    pub fn take(&mut self, s: &Seen<'_>) -> Vec<Note> {
        let mut notes = Vec::new();
        self.take_ai(s);
        if !s.worked {
            return notes;
        }
        let (origin, method, path) = s.route;
        let at = format!("{method} {path}");
        let change = changes(method);
        if change {
            self.take_change(s, &at);
            notes.extend(Self::rules(s, &at));
        }
        let Some(answer) = s.answer else { return notes };
        let mut see = |collection: String, id: String, v: &Value| {
            let Some(state) = state_of(v) else { return };
            let key = (origin.clone(), collection, id);
            if self.objects.len() >= OBJECTS_MAX && !self.objects.contains_key(&key) {
                return;
            }
            let o = self.objects.entry(key).or_default();
            if o.steps.last().is_none_or(|l| l.state != state) {
                let by = o.moved.take();
                o.steps.push(Step {
                    state: state.to_string(),
                    by,
                });
            }
        };
        let one = unwrapped(answer);
        if let Some((collection, id)) = object_in(s.path, path) {
            // `/orders/7` and `/orders/7/pay` tell about 7, unless the answer
            // names another object.
            if id_of(one).is_none_or(|i| i == id) {
                see(collection, id, one);
            }
        } else if let Some(id) = id_of(one) {
            see(path.clone(), id, one);
        }
        let lists = [Some(answer), Some(one)]
            .into_iter()
            .flatten()
            .flat_map(|v| match v {
                Value::Array(a) => vec![a],
                Value::Object(o) => o.values().filter_map(Value::as_array).collect(),
                _ => vec![],
            });
        if !path.contains("{id}") {
            for v in lists.flatten().take(500) {
                if let Some(id) = id_of(v) {
                    see(path.clone(), id, v);
                }
            }
        }
        notes
    }

    fn take_change(&mut self, s: &Seen<'_>, at: &str) {
        let Some((collection, id)) = object_in(s.path, &s.route.2) else {
            return;
        };
        let key = (s.route.0.clone(), collection, id);
        if self.objects.len() >= OBJECTS_MAX && !self.objects.contains_key(&key) {
            return;
        }
        let o = self.objects.entry(key).or_default();
        let by = (at.to_string(), s.id.to_string());
        o.moved = Some(by.clone());
        if let Some(p) = s.party {
            o.changed_by.entry(p.to_string()).or_insert(by);
        }
    }

    fn rules(s: &Seen<'_>, at: &str) -> Vec<Note> {
        let mut out = Vec::new();
        let once: Vec<&str> = std::iter::once(s.route.2.as_str())
            .chain(s.sent_names.iter().copied())
            .filter(|n| ONCE.is_match(n))
            .collect();
        if let Some(what) = once.first() {
            let what = if *what == s.route.2 {
                String::new()
            } else {
                format!(" (it takes {what})")
            };
            out.push(Note::Race(format!(
                "{at} moves something limited{what}: verify_race tests whether copies at once all \
                 count"
            )));
        }
        let (Some(Value::Object(sent)), Some(answer)) = (s.sent, s.answer) else {
            return out;
        };
        if let Some((k, v)) = sent
            .iter()
            .find(|(k, v)| STATE.is_match(k) && v.is_string())
            && s.route.2.contains("{id}")
        {
            out.push(Note::SetsState(format!(
                "{at} lets the client name the new {k} ({v}): try states it should not reach from \
                 where it is"
            )));
        }
        if let Some(got) = unwrapped(answer).as_object() {
            let own: Vec<&str> = got
                .keys()
                .filter(|k| OF_THE_SERVER.is_match(k) && !sent.contains_key(*k))
                .map(String::as_str)
                .take(8)
                .collect();
            if !own.is_empty() && !sent.is_empty() {
                out.push(Note::MassAssignment(format!(
                    "{at} answers with {}, which the request did not send: add them to the body \
                     and see whether they are taken (probe_body)",
                    own.join(", ")
                )));
            }
        }
        out
    }

    fn take_ai(&mut self, s: &Seen<'_>) {
        let path = &s.route.2;
        let mut kinds: BTreeSet<&'static str> = BTreeSet::new();
        let (mut models, mut tools) = (BTreeSet::new(), BTreeSet::new());
        let null = Value::Null;
        let sent = s.sent.unwrap_or(&null);
        let events: Vec<Value>;
        let streams = s.head.lines().any(|l| {
            l.to_ascii_lowercase()
                .starts_with("content-type: text/event-stream")
        });
        let answers: Vec<&Value> = if streams {
            events = s
                .body
                .lines()
                .filter_map(|l| serde_json::from_str(l.strip_prefix("data:")?.trim()).ok())
                .take(200)
                .collect();
            events.iter().collect()
        } else {
            s.answer.into_iter().collect()
        };
        // ---- tool servers speak JSON-RPC ----
        let call = sent["method"].as_str().unwrap_or_default();
        let header = |t: &str| {
            t.lines()
                .any(|l| l.to_ascii_lowercase().starts_with("mcp-session-id:"))
        };
        if (sent["jsonrpc"] == "2.0"
            && (call == "initialize"
                || ["tools/", "resources/", "prompts/"]
                    .iter()
                    .any(|p| call.starts_with(p))))
            || header(s.head)
            || header(s.request_head)
        {
            kinds.insert("mcp_server");
            if call == "tools/call" {
                tools.extend(sent["params"]["name"].as_str().map(str::to_string));
            }
            for a in &answers {
                tools.extend(names(&a["result"]["tools"]));
            }
        }
        // ---- a model is asked, and answers ----
        let talk = sent["messages"]
            .as_array()
            .is_some_and(|m| m.iter().any(|m| m["role"].is_string()));
        let asked = talk || (sent["model"].is_string() && sent.get("prompt").is_some());
        let told = answers.iter().any(|a| {
            a["choices"][0].get("message").is_some()
                || a["choices"][0].get("delta").is_some()
                || (a["model"].is_string() && a.get("usage").is_some())
                || a["type"] == "content_block_delta"
        });
        if asked || told {
            kinds.insert("llm_chat");
            for v in answers.iter().copied().chain([sent]) {
                for m in [&v["model"], &v["message"]["model"]] {
                    models.extend(m.as_str().map(|m| m.chars().take(60).collect::<String>()));
                }
            }
            tools.extend(names(&sent["tools"]));
            for a in &answers {
                tools.extend(names(&a["choices"][0]["message"]["tool_calls"]));
                tools.extend(
                    a["content"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|c| c["type"] == "tool_use")
                        .filter_map(|c| c["name"].as_str().map(str::to_string)),
                );
            }
            if !tools.is_empty() {
                kinds.insert("agent_tools");
            }
        }
        let embeds = answers
            .iter()
            .any(|a| a["data"][0]["embedding"].is_array() || a["embedding"].is_array());
        let low = path.to_ascii_lowercase();
        if embeds || ["/rag", "/embeddings"].iter().any(|p| low.contains(p)) {
            kinds.insert("rag");
        }
        let sure = !kinds.is_empty() && (asked || told || embeds || kinds.contains("mcp_server"));
        let by_path = SURE_AI.is_match(path);
        if s.missing && !sure || !(sure || by_path || WEAK_AI.is_match(path)) {
            return;
        }
        if kinds.is_empty() {
            kinds.insert(if low.contains("/mcp") {
                "mcp_server"
            } else if ["document", "collection", "knowledge"]
                .iter()
                .any(|p| low.contains(p))
            {
                "rag"
            } else {
                "llm_chat"
            });
        }
        let a = self.ai.entry(s.route.clone()).or_default();
        if a.request.is_empty() || (sure && !a.sure) {
            a.request = s.id.to_string();
        }
        // What the traffic shows outweighs what the path suggests.
        if sure && !a.sure {
            a.kinds.clear();
        }
        if sure || !a.sure {
            a.kinds.extend(kinds);
        }
        a.sure |= sure || by_path;
        a.streams |= streams && sure;
        a.models.extend(models);
        a.tools.extend(tools);
    }

    pub fn ai_lines(&self) -> Vec<String> {
        let sure: BTreeSet<&str> = self
            .ai
            .iter()
            .filter(|(_, a)| a.sure)
            .map(|(r, _)| r.0.as_str())
            .collect();
        let list = |s: &BTreeSet<String>| s.iter().take(12).cloned().collect::<Vec<_>>().join(", ");
        self.ai
            .iter()
            .filter(|(r, _)| sure.contains(r.0.as_str()))
            .map(|((_, method, path), a)| {
                let kinds: Vec<&str> = a.kinds.iter().copied().collect();
                let mut s = format!("{method} {path} is {}", kinds.join(" and "));
                if !a.sure {
                    s.push_str(" by its path only");
                }
                if !a.models.is_empty() {
                    s.push_str(&format!(", model {}", list(&a.models)));
                }
                if !a.tools.is_empty() {
                    s.push_str(&format!(", tools {}", list(&a.tools)));
                }
                if a.streams {
                    s.push_str(", streams");
                }
                let mut test = Vec::new();
                if a.kinds.contains("mcp_server") {
                    test.push(
                        "list and call its tools without an account and as another one, and with \
                         odd arguments",
                    );
                }
                if a.kinds.contains("agent_tools") {
                    test.push("make it call a tool with another user's data");
                }
                if a.kinds.contains("rag") {
                    test.push("read another account's documents, and plant instructions in one");
                }
                if a.kinds.contains("llm_chat") {
                    test.push(
                        "prompt injection, its hidden instructions, markup in its answer, and a \
                         model or system message the client should not choose",
                    );
                }
                format!("{s} ({}): test {}", a.request, test.join("; "))
            })
            .collect()
    }

    /// Two accounts that changed one object: origin and text.
    pub fn shared(&self) -> Vec<String> {
        // One line for each pair of a route and its people, whatever the id.
        let mut out: BTreeMap<String, String> = BTreeMap::new();
        for ((_, collection, id), o) in &self.objects {
            if o.changed_by.len() < 2 {
                continue;
            }
            let who: Vec<&str> = o.changed_by.keys().map(String::as_str).collect();
            let how: Vec<String> = o
                .changed_by
                .iter()
                .map(|(p, (at, r))| format!("{p} {at} {r}"))
                .collect();
            out.entry(format!("{collection} {}", who.join(",")))
                .or_insert(format!(
                    "{} all changed {collection}/{id} ({}): check whose it is",
                    who.join(" and "),
                    how.join(", ")
                ));
        }
        out.into_values().collect()
    }

    /// Ways around a step, seen or worth trying.
    pub fn workflow_lines(&self) -> Vec<String> {
        type Moves = BTreeMap<(String, String), (String, String)>;
        let mut flows: BTreeMap<(&str, &str), Moves> = BTreeMap::new();
        for ((origin, collection, _), o) in &self.objects {
            let moves = flows.entry((origin, collection)).or_default();
            for w in o.steps.windows(2) {
                let by = w[1]
                    .by
                    .clone()
                    .unwrap_or(("something else".into(), String::new()));
                let known = moves
                    .entry((w[0].state.clone(), w[1].state.clone()))
                    .or_insert(by.clone());
                // A request that did it is worth more than none.
                if known.1.is_empty() {
                    *known = by;
                }
            }
        }
        let mut out = Vec::new();
        for ((_, collection), moves) in &flows {
            let by = |(at, r): &(String, String)| {
                if r.is_empty() {
                    at.clone()
                } else {
                    format!("{at}, {r}")
                }
            };
            for ((a, b), first) in moves {
                for ((b2, c), second) in moves {
                    if b != b2 || a == c {
                        continue;
                    }
                    if let Some(direct) = moves.get(&(a.clone(), c.clone())) {
                        out.push(format!(
                            "{collection} goes {a} -> {b} -> {c}, and one went {a} -> {c} at once \
                             ({}): was {b} skipped that should not be?",
                            by(direct)
                        ));
                    } else if !second.1.is_empty() {
                        out.push(format!(
                            "{collection} goes {a} -> {b} ({}) -> {c} ({}): send the second \
                             request for one that is still {a}",
                            by(first),
                            by(second)
                        ));
                    }
                }
            }
        }
        out.truncate(40);
        out
    }
}
