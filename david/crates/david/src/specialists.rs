//! Specialists: workers with a skill pack and a tool allowlist.
//!
//! A specialist is a methodology for one family of vulnerabilities (what to
//! test, how to prove it, what is not a finding) plus the tools that family
//! needs. The planner names one when it dispatches an intent, or David picks
//! it from the intent's vulnerability class; the worker then gets the pack
//! in its system prompt and only the allowed tools (the record, read and
//! finish tools are always kept). An intent without a specialist gets the
//! general worker, with every tool.
//!
//! Twelve packs are built in (`david/skills/*.md`). An operator can add or
//! replace packs with a directory of the same files (`--skills-dir` /
//! `DAVID_SKILLS_DIR`): a pack with a built-in name replaces it. A pack is a
//! markdown file with a small header:
//!
//! ```text
//! ---
//! name: sqli
//! description: One line the planner reads.
//! classes: sqli, nosqli
//! tools: http_request, blind_diff, run_command
//! ---
//! The methodology, in markdown.
//! ```
//!
//! Packs are operator configuration, like the model profiles: they go into
//! the system prompt as instructions, so only trusted files belong there.

use std::path::Path;

use anyhow::{Context, Result, bail};

/// Every worker tool a pack may name.
pub const WORKER_TOOLS: &[&str] = &[
    "http_request",
    "race_requests",
    "race_probe",
    "blind_diff",
    "read_response",
    "search_graph",
    "graph_detail",
    "dns_lookup",
    "record_fact",
    "record_finding",
    "record_dead_end",
    "finish_intent",
    "compare_identities",
    "run_command",
    "browse",
    "relogin",
    crate::backend::LIST,
    crate::backend::APK,
    crate::backend::BINARY,
    crate::backend::BBOT,
    crate::backend::SUBDOMAINS,
    crate::backend::APP_RISK,
    crate::backend::INSPECT,
    crate::backend::APP_CHECK,
];

/// Tools every specialist keeps: reading the run's state, recording and
/// finishing.
pub const ALWAYS: &[&str] = &[
    "read_response",
    "search_graph",
    "search_transcripts",
    "graph_detail",
    "record_fact",
    "record_finding",
    "record_dead_end",
    "finish_intent",
    "relogin",
];

/// Longest methodology text kept.
const SKILL_MAX: usize = 12_000;

const BUILTIN: &[(&str, &str)] = &[
    ("recon", include_str!("../../../skills/recon.md")),
    ("sqli", include_str!("../../../skills/sqli.md")),
    ("xss", include_str!("../../../skills/xss.md")),
    (
        "access-control",
        include_str!("../../../skills/access-control.md"),
    ),
    ("auth", include_str!("../../../skills/auth.md")),
    (
        "server-side",
        include_str!("../../../skills/server-side.md"),
    ),
    ("api", include_str!("../../../skills/api.md")),
    ("logic", include_str!("../../../skills/logic.md")),
    ("http", include_str!("../../../skills/http.md")),
    (
        "android-surface",
        include_str!("../../../skills/android-surface.md"),
    ),
    ("ghidra", include_str!("../../../skills/ghidra.md")),
    ("bbot", include_str!("../../../skills/bbot.md")),
];

#[derive(Debug, Clone, PartialEq)]
pub struct Specialist {
    pub name: String,
    pub description: String,
    /// Canonical vulnerability classes it takes by default.
    pub classes: Vec<String>,
    /// Tools beyond `ALWAYS`; `None` means every tool.
    pub tools: Option<Vec<String>>,
    pub skill: String,
    /// Where it came from: "built-in" or the file path.
    pub source: String,
}

impl Specialist {
    /// Whether a worker of this specialist gets `tool`.
    /// The tools this specialist may call, for its brief and refusals.
    pub fn tool_names(&self) -> String {
        match &self.tools {
            None => "all".into(),
            Some(t) => ALWAYS
                .iter()
                .map(|s| s.to_string())
                .chain(t.iter().filter(|x| !ALWAYS.contains(&x.as_str())).cloned())
                .collect::<Vec<_>>()
                .join(", "),
        }
    }

    pub fn allows(&self, tool: &str) -> bool {
        ALWAYS.contains(&tool)
            || self
                .tools
                .as_ref()
                .is_none_or(|t| t.iter().any(|x| x == tool))
    }
}

/// Parses one pack.
pub fn parse(text: &str, source: &str) -> Result<Specialist> {
    let text = text.trim_start_matches('\u{feff}');
    let rest = text
        .strip_prefix("---")
        .with_context(|| format!("{source}: a pack starts with a --- header"))?;
    let end = rest
        .find("\n---")
        .with_context(|| format!("{source}: the header has no closing ---"))?;
    let (header, body) = (&rest[..end], &rest[end + 4..]);
    let (mut name, mut description, mut classes, mut tools) = (None, None, Vec::new(), None);
    for line in header.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (k, v) = line
            .split_once(':')
            .with_context(|| format!("{source}: header line {line:?} is not key: value"))?;
        let list = || -> Vec<String> {
            v.split(',')
                .map(|x| x.trim().to_ascii_lowercase())
                .filter(|x| !x.is_empty())
                .collect()
        };
        match k.trim() {
            "name" => name = Some(v.trim().to_ascii_lowercase()),
            "description" => description = Some(v.trim().to_string()),
            "classes" => {
                classes = list()
                    .iter()
                    .filter_map(|c| david_core::dedup::normalize_class(c))
                    .collect()
            }
            "tools" => tools = Some(list()),
            other => bail!("{source}: unknown header field {other:?}"),
        }
    }
    let name = name.with_context(|| format!("{source}: the header needs a name"))?;
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        bail!("{source}: name {name:?} must be 1-32 of a-z, 0-9 and -");
    }
    let description = description
        .filter(|d| !d.is_empty() && d.len() <= 300)
        .with_context(|| {
            format!("{source}: the header needs a description up to 300 characters")
        })?;
    if let Some(t) = &tools {
        for tool in t {
            if !WORKER_TOOLS.contains(&tool.as_str()) {
                bail!(
                    "{source}: unknown tool {tool:?}; tools are {}",
                    WORKER_TOOLS.join(", ")
                );
            }
        }
    }
    let skill = body.trim().to_string();
    if skill.is_empty() || skill.len() > SKILL_MAX {
        bail!("{source}: the methodology must be 1 to {SKILL_MAX} characters");
    }
    Ok(Specialist {
        name,
        description,
        classes,
        tools,
        skill,
        source: source.into(),
    })
}

#[derive(Debug, Clone, Default)]
pub struct Specialists {
    list: Vec<Specialist>,
}

impl Specialists {
    /// The built-in packs, shared (the default when nothing else is given).
    pub fn builtin_arc() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::builtin())
    }

    /// The built-in packs.
    pub fn builtin() -> Self {
        let list = BUILTIN
            .iter()
            .map(|(name, text)| {
                let s = parse(text, "built-in").expect("built-in packs parse");
                assert_eq!(&s.name, name, "built-in pack file and name agree");
                s
            })
            .collect();
        Self { list }
    }

    /// The built-in packs, plus (replacing by name) every `*.md` in `dir`.
    pub fn load(dir: Option<&Path>) -> Result<Self> {
        let mut out = Self::builtin();
        let Some(dir) = dir else {
            return Ok(out);
        };
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .with_context(|| format!("reading skills from {}", dir.display()))?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "md"))
            .collect();
        paths.sort();
        for p in paths {
            let text =
                std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
            let s = parse(&text, &p.display().to_string())?;
            out.list.retain(|x| x.name != s.name);
            out.list.push(s);
        }
        if out.list.len() > 40 {
            bail!("at most 40 specialists");
        }
        Ok(out)
    }

    /// The packs that work without Judah's backend: one that names a backend
    /// tool would only send workers to tools that are not there.
    pub fn without_backend(&self) -> Self {
        let needs = |s: &Specialist| {
            s.tools.as_ref().is_some_and(|t| {
                t.iter()
                    .any(|x| crate::backend::TOOLS.contains(&x.as_str()))
            })
        };
        Self {
            list: self.list.iter().filter(|s| !needs(s)).cloned().collect(),
        }
    }

    pub fn get(&self, name: &str) -> Option<&Specialist> {
        let n = name.trim().to_ascii_lowercase();
        self.list.iter().find(|s| s.name == n)
    }

    /// The specialist that takes a class by default, if one does.
    pub fn for_class(&self, class: &str) -> Option<&Specialist> {
        let c = david_core::dedup::normalize_class(class)?;
        self.list.iter().find(|s| s.classes.contains(&c))
    }

    pub fn names(&self) -> Vec<&str> {
        self.list.iter().map(|s| s.name.as_str()).collect()
    }

    /// What the planner reads: one line each.
    pub fn describe(&self) -> String {
        self.list
            .iter()
            .map(|s| {
                let classes = if s.classes.is_empty() {
                    String::new()
                } else {
                    format!(" (default for: {})", s.classes.join(", "))
                };
                format!("- {}: {}{classes}", s.name, s.description)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Picks the specialist for an intent: the one named, else the class's.
    /// Returns an error for a name that does not exist.
    pub fn choose(
        &self,
        named: Option<&str>,
        class: Option<&str>,
    ) -> Result<Option<&Specialist>, String> {
        match named.map(str::trim).filter(|n| !n.is_empty()) {
            Some(n) if n.eq_ignore_ascii_case("general") => Ok(None),
            Some(n) => self.get(n).map(Some).ok_or_else(|| {
                format!(
                    "no specialist named {n}; available: {} (or general)",
                    self.names().join(", ")
                )
            }),
            None => Ok(class.and_then(|c| self.for_class(c))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_packs_cover_every_known_class_once() {
        let s = Specialists::builtin();
        assert_eq!(s.names().len(), 12);
        let cli = s.without_backend();
        assert_eq!(cli.names().len(), 9);
        for name in ["android-surface", "ghidra", "bbot"] {
            assert!(s.get(name).is_some() && cli.get(name).is_none(), "{name}");
        }
        for class in [
            "sqli",
            "nosqli",
            "xss",
            "idor",
            "ssrf",
            "lfi",
            "rce",
            "ssti",
            "xxe",
            "open-redirect",
            "csrf",
            "auth-bypass",
            "access-control",
            "jwt",
            "cors",
            "race",
            "deserialization",
            "file-upload",
            "info-disclosure",
            "misconfig",
            "graphql",
            "smuggling",
            "cache-poisoning",
            "prototype-pollution",
        ] {
            let owners: Vec<&str> = s
                .list
                .iter()
                .filter(|x| x.classes.contains(&class.to_string()))
                .map(|x| x.name.as_str())
                .collect();
            assert_eq!(owners.len(), 1, "{class}: {owners:?}");
        }
        assert_eq!(s.for_class("SQL injection").unwrap().name, "sqli");
        assert_eq!(s.for_class("IDOR").unwrap().name, "access-control");
        let ac = s.get("access-control").unwrap();
        assert!(ac.allows("compare_identities") && ac.allows("record_finding"));
        assert!(!ac.allows("run_command"));
    }

    #[test]
    fn packs_are_validated() {
        let ok = "---\nname: graphql-deep\ndescription: GraphQL only.\nclasses: graphql\ntools: http_request\n---\nDo X.";
        let s = parse(ok, "t").unwrap();
        assert_eq!(
            (s.name.as_str(), s.classes[0].as_str()),
            ("graphql-deep", "graphql")
        );
        assert!(s.allows("http_request") && s.allows("finish_intent") && !s.allows("browse"));
        let all = parse("---\nname: any\ndescription: d\n---\nbody", "t").unwrap();
        assert!(all.allows("run_command"), "no tools line: every tool");
        for bad in [
            "name: x\n---\nbody",
            "---\nname: x\ndescription: d\nbody",
            "---\nname: Bad Name\ndescription: d\n---\nbody",
            "---\nname: x\n---\nbody",
            "---\nname: x\ndescription: d\ntools: http_request, shell\n---\nbody",
            "---\nname: x\ndescription: d\nmodel: big\n---\nbody",
            "---\nname: x\ndescription: d\n---\n",
        ] {
            assert!(parse(bad, "t").is_err(), "{bad}");
        }
    }

    #[test]
    fn choosing_and_loading() {
        let dir = std::env::temp_dir().join(format!("david-skills-{:08x}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("sqli.md"),
            "---\nname: sqli\ndescription: House SQLi method.\nclasses: sqli\ntools: http_request\n---\nOur way.",
        )
        .unwrap();
        std::fs::write(
            dir.join("payments.md"),
            "---\nname: payments\ndescription: Payment flows.\n---\nCheck refunds.",
        )
        .unwrap();
        std::fs::write(dir.join("notes.txt"), "ignored").unwrap();
        let s = Specialists::load(Some(&dir)).unwrap();
        assert_eq!(s.get("sqli").unwrap().skill, "Our way.", "replaced by name");
        assert!(s.get("payments").is_some());
        assert_eq!(s.names().len(), 13);
        assert_eq!(
            s.choose(Some("payments"), Some("sqli"))
                .unwrap()
                .unwrap()
                .name,
            "payments"
        );
        assert_eq!(
            s.choose(None, Some("nosqli"))
                .unwrap()
                .map(|x| x.name.clone()),
            None,
            "the house pack took only sqli"
        );
        assert_eq!(s.choose(None, Some("xss")).unwrap().unwrap().name, "xss");
        assert!(s.choose(Some("general"), Some("xss")).unwrap().is_none());
        assert!(
            s.choose(Some("nope"), None)
                .unwrap_err()
                .contains("available")
        );
        assert!(s.choose(None, None).unwrap().is_none());
        std::fs::write(dir.join("broken.md"), "no header").unwrap();
        assert!(
            Specialists::load(Some(&dir)).is_err(),
            "a broken pack is an error, not skipped"
        );
    }
}
