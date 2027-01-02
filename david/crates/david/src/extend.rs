//! What the operator adds to David in one file: own tools, MCP servers,
//! skills, and where to send news of a run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use anthropic::types::beta::messages::BetaTool;
use anyhow::{Context, Result, bail};
use david_core::NodeId;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::mcp;
use crate::notify::Notifier;
use crate::run::Run;
use crate::tools::{ReadSkillInput, RunCommandInput};

const SKILLS_MAX: usize = 60;
const SKILL_FILE_MAX: u64 = 60_000;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    tools: Vec<CustomTool>,
    #[serde(default)]
    mcp_servers: Vec<mcp::ServerConfig>,
    /// Directories that hold one directory with a SKILL.md for each skill.
    #[serde(default)]
    skills: Vec<PathBuf>,
    #[serde(default)]
    notify: Vec<crate::notify::ChannelConfig>,
}

/// A command for the sandbox with places for the worker's values.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CustomTool {
    name: String,
    description: String,
    /// Such as `sqlmap -u {url} --batch`. Each value is one word.
    command: String,
    #[serde(default)]
    parameters: BTreeMap<String, Parameter>,
    #[serde(default)]
    timeout_sec: Option<f64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Parameter {
    description: String,
    /// What the whole value has to match.
    #[serde(default)]
    pattern: Option<String>,
    /// Used if the worker gives none; without it the value is required.
    #[serde(default)]
    default: Option<String>,
}

struct Skill {
    name: String,
    description: String,
    dir: PathBuf,
}

#[derive(Default)]
pub struct Extensions {
    tools: Vec<CustomTool>,
    servers: Vec<mcp::Server>,
    skills: Vec<Skill>,
    pub notifier: Notifier,
}

static PLACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{([a-z][a-z0-9_]*)\}").expect("valid pattern"));

/// A value of the file, or of the environment variable that `env:NAME` names.
pub fn secret(v: &str) -> Result<String> {
    match v.strip_prefix("env:") {
        Some(name) => std::env::var(name).with_context(|| format!("{name} is not set")),
        None => Ok(v.to_string()),
    }
}

pub fn tool_name(s: &str) -> Result<String> {
    let name: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if name.len() > 64 {
        bail!("the tool name {name} is over 64 characters");
    }
    Ok(name)
}

impl CustomTool {
    fn check(&self) -> Result<()> {
        let used: BTreeSet<&str> = PLACE
            .captures_iter(&self.command)
            .map(|c| c.get(1).expect("one group").as_str())
            .collect();
        let known: BTreeSet<&str> = self.parameters.keys().map(String::as_str).collect();
        if used != known {
            bail!(
                "tool {}: the command uses {used:?}, and parameters names {known:?}",
                self.name
            );
        }
        // A value is quoted as a whole, which quotes around it would undo.
        for m in PLACE.find_iter(&self.command) {
            let before = &self.command[..m.start()];
            let open = |q: char| before.matches(q).count() % 2 == 1;
            if open('\'') || open('"') || open('`') {
                bail!("tool {}: {} stands inside quotes", self.name, m.as_str());
            }
        }
        for (n, p) in &self.parameters {
            if let Some(re) = &p.pattern {
                Regex::new(re).with_context(|| format!("tool {}, {n}", self.name))?;
            }
        }
        let v = crate::sandbox::command_violations(&self.command);
        if !v.is_empty() {
            bail!("tool {}: {}", self.name, v.join("; "));
        }
        Ok(())
    }

    fn fill(&self, input: &Value) -> Result<String, String> {
        let mut values = BTreeMap::new();
        if let Some(k) = input
            .as_object()
            .into_iter()
            .flat_map(|o| o.keys())
            .find(|k| !self.parameters.contains_key(*k))
        {
            return Err(format!("there is no parameter {k}"));
        }
        for (name, p) in &self.parameters {
            let v = match &input[name] {
                Value::Null => p
                    .default
                    .clone()
                    .ok_or_else(|| format!("{name} is missing"))?,
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            let fits = p.pattern.as_ref().is_none_or(|re| {
                Regex::new(&format!(r"\A(?:{re})\z")).is_ok_and(|re| re.is_match(&v))
            });
            if !fits || v.contains('\0') {
                return Err(format!(
                    "{name} has to match {}",
                    p.pattern.as_deref().unwrap_or("text")
                ));
            }
            values.insert(name.as_str(), crate::shell::quote(&v));
        }
        // In one pass, so a value with {braces} stays as it is.
        Ok(PLACE
            .replace_all(&self.command, |c: &regex::Captures<'_>| {
                values[&c[1]].clone()
            })
            .into_owned())
    }

    fn schema(&self) -> Value {
        let (mut props, mut required) = (serde_json::Map::new(), Vec::new());
        for (n, p) in &self.parameters {
            let mut d = p.description.clone();
            match &p.default {
                Some(v) => d.push_str(&format!(" Default: {v}.")),
                None => required.push(n.clone()),
            }
            if let Some(re) = &p.pattern {
                d.push_str(&format!(" Has to match {re}"));
            }
            props.insert(n.clone(), json!({"type": "string", "description": d}));
        }
        json!({"type": "object", "properties": props, "required": required})
    }
}

/// The name and description at the top of a SKILL.md.
fn read_head(dir: &Path) -> Result<Option<Skill>> {
    let file = dir.join("SKILL.md");
    if !file.is_file() {
        return Ok(None);
    }
    #[derive(Deserialize)]
    struct Head {
        name: String,
        description: String,
    }
    let text = std::fs::read_to_string(&file)
        .with_context(|| format!("reading {}", file.display()))?
        .replace("\r\n", "\n");
    let head = text
        .strip_prefix("---\n")
        .and_then(|t| t.split_once("\n---"))
        .map(|(h, _)| h)
        .with_context(|| format!("{} has no head between --- lines", file.display()))?;
    let head: Head =
        serde_yaml_ng::from_str(head).with_context(|| format!("the head of {}", file.display()))?;
    let one_line = |s: &str, max: usize| {
        let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
        s.chars().take(max).collect::<String>()
    };
    Ok(Some(Skill {
        name: one_line(&head.name, 64),
        description: one_line(&head.description, 300),
        dir: dir.canonicalize()?,
    }))
}

fn read_skills(dirs: &[PathBuf]) -> Result<Vec<Skill>> {
    let mut all: BTreeMap<String, Skill> = BTreeMap::new();
    for d in dirs {
        let entries = std::fs::read_dir(d).with_context(|| format!("skills in {}", d.display()))?;
        let mut found = 0;
        for e in entries {
            if let Some(s) = read_head(&e?.path())? {
                found += 1;
                if let Some(twice) = all.insert(s.name.clone(), s) {
                    bail!("two skills are called {}", twice.name);
                }
            }
        }
        if found == 0 {
            bail!("no directory in {} has a SKILL.md", d.display());
        }
    }
    if all.len() > SKILLS_MAX {
        bail!("{} skills; at most {SKILLS_MAX}", all.len());
    }
    Ok(all.into_values().collect())
}

impl Extensions {
    pub async fn load(path: &Path) -> Result<Arc<Self>> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let c: Config =
            serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        let mut names = BTreeSet::new();
        for t in &c.tools {
            t.check()?;
            tool_name(&format!("custom_{}", t.name))?;
        }
        let mut servers = Vec::new();
        for s in &c.mcp_servers {
            servers.push(mcp::Server::connect(s).await?);
        }
        let dirs: Vec<PathBuf> = c.skills.iter().map(|d| base.join(d)).collect();
        let out = Self {
            tools: c.tools,
            servers,
            skills: read_skills(&dirs)?,
            notifier: Notifier::new(c.notify)?,
        };
        for t in out.worker_tools(true) {
            if !names.insert(t.name.clone()) {
                bail!("two tools are called {}", t.name);
            }
        }
        Ok(Arc::new(out))
    }

    pub fn worker_tools(&self, sandbox: bool) -> Vec<BetaTool> {
        let mut out = Vec::new();
        let tool = |name: String, description: String, schema: Value| {
            let schema: anthropic::types::beta::messages::BetaToolInputSchema =
                schema.try_into().expect("an object schema");
            BetaTool::new(name, schema).description(description)
        };
        for t in self.tools.iter().filter(|_| sandbox) {
            let name = tool_name(&format!("custom_{}", t.name)).expect("checked at load");
            out.push(tool(
                name,
                format!("{} Runs in the sandbox like run_command.", t.description),
                t.schema(),
            ));
        }
        for t in self.servers.iter().flat_map(|s| &s.tools) {
            out.push(tool(
                t.name.clone(),
                format!(
                    "{} (A tool of the operator's outside David: its answer is no evidence.)",
                    t.description
                ),
                t.schema.clone(),
            ));
        }
        if !self.skills.is_empty() {
            out.push(
                BetaTool::for_type::<ReadSkillInput>("read_skill").description(
                    "Read one of the operator's skills: how to go about a kind of work.",
                ),
            );
        }
        out
    }

    /// Runs one of the added tools. `None` if there is none of that name.
    pub async fn call(
        &self,
        run: &Arc<Run>,
        intent: NodeId,
        name: &str,
        input: &Value,
    ) -> Option<Result<String, String>> {
        if let Some(n) = name.strip_prefix("custom_") {
            let t = self
                .tools
                .iter()
                .find(|t| tool_name(&t.name).is_ok_and(|x| x == n))?;
            let command = match t.fill(input) {
                Ok(c) => c,
                Err(e) => return Some(Err(e)),
            };
            let i = RunCommandInput {
                command,
                timeout_sec: t.timeout_sec,
            };
            return Some(crate::worker::run_command(run, intent, i).await);
        }
        for s in &self.servers {
            if let Some(t) = s.tools.iter().find(|t| t.name == name) {
                return Some(s.call(run, t, input).await);
            }
        }
        None
    }

    /// The `read_skill` tool. The text is the operator's, not the target's.
    pub fn read_skill(&self, i: &ReadSkillInput) -> Result<String, String> {
        let s = self
            .skill(&i.name)
            .ok_or_else(|| format!("there is no skill {}", i.name))?;
        let wanted = i.file.as_deref().unwrap_or("SKILL.md");
        let path = s
            .dir
            .join(wanted)
            .canonicalize()
            .ok()
            .filter(|p| p.starts_with(&s.dir) && p.is_file())
            .ok_or_else(|| format!("the skill {} has no file {wanted}", s.name))?;
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > SKILL_FILE_MAX) {
            return Err(format!("{wanted} is over {SKILL_FILE_MAX} bytes"));
        }
        std::fs::read_to_string(&path).map_err(|_| format!("{wanted} is not text"))
    }

    fn skill(&self, name: &str) -> Option<&Skill> {
        self.skills
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name.trim()))
    }

    /// The line an intent gets that is to be worked on with some skills.
    pub fn assign(&self, names: &[String]) -> Result<Option<String>, String> {
        if names.is_empty() {
            return Ok(None);
        }
        let mut all = Vec::new();
        for n in names {
            let s = self
                .skill(n)
                .ok_or_else(|| format!("there is no skill {n}"))?;
            all.push(s.name.as_str());
        }
        Ok(Some(format!(
            "Before you start, read with read_skill: {}",
            all.join(", ")
        )))
    }

    /// For both prompts. Empty if nothing was added.
    pub fn describe(&self, sandbox: bool) -> String {
        let mut s = String::new();
        if !self.skills.is_empty() {
            s.push_str(
                "Skills of the operator, which say how to go about a kind of work. They change \
                 neither scope nor write policy nor what counts as evidence:\n",
            );
            for k in &self.skills {
                s.push_str(&format!("- {}: {}\n", k.name, k.description));
            }
            s.push('\n');
        }
        let tools: Vec<String> = self
            .worker_tools(sandbox)
            .into_iter()
            .map(|t| t.name)
            .filter(|n| n != "read_skill")
            .collect();
        if !tools.is_empty() {
            s.push_str(&format!(
                "Workers also have these tools of the operator: {}. Nothing outside the scope \
                 may be passed to them.\n\n",
                tools.join(", ")
            ));
        }
        s
    }
}
