//! Worker skills: short playbooks a worker loads by name while it works.
//!
//! The skills that ship with David are the `.md` files under `skills/`,
//! embedded at build time. An operator can add more from a directory with
//! `--skills-dir`; those are read once at start-up. A skill is only guidance:
//! what to try for a kind of testing, how to prove it without harm, and what
//! not to mistake for a finding.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result, bail};

#[derive(Debug, Clone)]
pub struct Skill {
    pub name: String,
    pub description: String,
    /// Hidden from a run without a sandbox.
    pub needs_sandbox: bool,
    pub body: String,
}

/// Every skill embedded in the binary, as (file name, contents).
const EMBEDDED: &[(&str, &str)] = &[
    (
        "access-control.md",
        include_str!("../skills/access-control.md"),
    ),
    ("injection.md", include_str!("../skills/injection.md")),
    ("xss.md", include_str!("../skills/xss.md")),
    (
        "blind-and-callbacks.md",
        include_str!("../skills/blind-and-callbacks.md"),
    ),
    (
        "auth-and-tokens.md",
        include_str!("../skills/auth-and-tokens.md"),
    ),
    ("oidc.md", include_str!("../skills/oidc.md")),
    ("graphql.md", include_str!("../skills/graphql.md")),
    (
        "files-and-paths.md",
        include_str!("../skills/files-and-paths.md"),
    ),
    (
        "business-logic.md",
        include_str!("../skills/business-logic.md"),
    ),
    ("known-issues.md", include_str!("../skills/known-issues.md")),
    (
        "published-cves.md",
        include_str!("../skills/published-cves.md"),
    ),
    (
        "content-discovery.md",
        include_str!("../skills/content-discovery.md"),
    ),
];

/// A set of skills, keyed by name.
#[derive(Debug, Clone, Default)]
pub struct Skills {
    by_name: BTreeMap<String, Skill>,
}

/// Pulls `name`, `description` and `needs_sandbox` from front matter between
/// the first two `---` lines, and returns them with the body that follows.
fn parse(text: &str) -> Result<Skill> {
    let rest = text
        .strip_prefix("---\n")
        .context("a skill must start with a --- front-matter block")?;
    let (front, body) = rest
        .split_once("\n---\n")
        .context("the front matter must end with a --- line")?;
    let mut name = None;
    let mut description = None;
    let mut needs_sandbox = false;
    for line in front.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "name" => name = Some(value.to_string()),
            "description" => description = Some(value.to_string()),
            "needs_sandbox" => needs_sandbox = value.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    let name = name
        .filter(|n| valid_name(n))
        .context("a skill needs a name of lowercase letters, digits and hyphens")?;
    Ok(Skill {
        name,
        description: description.unwrap_or_default(),
        needs_sandbox,
        body: body.trim().to_string(),
    })
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 48
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Skills {
    /// The skills that ship with David.
    pub fn embedded() -> Self {
        let mut by_name = BTreeMap::new();
        for (file, text) in EMBEDDED {
            let skill = parse(text).unwrap_or_else(|e| panic!("embedded skill {file}: {e:#}"));
            by_name.insert(skill.name.clone(), skill);
        }
        Skills { by_name }
    }

    /// Adds every `.md` file in `dir`, each overriding an embedded skill of the
    /// same name. Fails if the directory cannot be read or a file is malformed.
    pub fn add_dir(&mut self, dir: &Path) -> Result<usize> {
        let mut added = 0;
        let entries = std::fs::read_dir(dir)
            .with_context(|| format!("reading skills directory {}", dir.display()))?;
        for entry in entries {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("md") {
                continue;
            }
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("reading skill {}", path.display()))?;
            if path.file_name().and_then(|n| n.to_str()) == Some("README.md")
                && !text.starts_with("---")
            {
                continue;
            }
            let skill = parse(&text).with_context(|| format!("in {}", path.display()))?;
            self.by_name.insert(skill.name.clone(), skill);
            added += 1;
        }
        Ok(added)
    }

    pub fn get(&self, name: &str) -> Option<&Skill> {
        self.by_name.get(name.trim())
    }

    /// The index for the worker prompt: one line per skill the run can use.
    pub fn index(&self, sandbox: bool) -> String {
        let mut s = String::new();
        for skill in self.by_name.values() {
            if skill.needs_sandbox && !sandbox {
                continue;
            }
            s.push_str(&format!("- {}: {}\n", skill.name, skill.description));
        }
        s
    }

    /// Names a planner may put on an intent, respecting the sandbox.
    pub fn names(&self, sandbox: bool) -> Vec<&str> {
        self.by_name
            .values()
            .filter(|s| sandbox || !s.needs_sandbox)
            .map(|s| s.name.as_str())
            .collect()
    }
}

/// Reads one skill's body for a worker, or an error that names the known skills.
pub fn load(skills: &Skills, name: &str, sandbox: bool) -> Result<String, String> {
    match skills.get(name) {
        Some(s) if s.needs_sandbox && !sandbox => Err(format!(
            "skill {name} needs the sandbox, which this run has not"
        )),
        Some(s) => Ok(format!("# Skill: {}\n\n{}", s.name, s.body)),
        None => Err(format!(
            "no skill named {name}; the skills are: {}",
            skills.names(sandbox).join(", ")
        )),
    }
}

static CURRENT: OnceLock<Arc<Skills>> = OnceLock::new();

/// Sets the skills every run in this process uses, built from the embedded
/// files and an optional operator directory. Later calls are ignored, so it is
/// called once at start-up.
pub fn init(dir: Option<&Path>) -> Result<()> {
    let skills = build(dir)?;
    let _ = CURRENT.set(Arc::new(skills));
    Ok(())
}

/// The skills in force: whatever `init` set, otherwise the embedded ones.
pub fn current() -> Arc<Skills> {
    CURRENT.get_or_init(|| Arc::new(Skills::embedded())).clone()
}

/// Builds the skill set from the embedded files and an optional operator
/// directory.
pub fn build(dir: Option<&Path>) -> Result<Skills> {
    let mut skills = Skills::embedded();
    if let Some(dir) = dir {
        if !dir.is_dir() {
            bail!("skills directory {} is not a directory", dir.display());
        }
        let n = skills.add_dir(dir)?;
        tracing::info!("loaded {n} operator skill(s) from {}", dir.display());
    }
    Ok(skills)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_embedded_skill_parses_and_is_unique() {
        let skills = Skills::embedded();
        assert_eq!(skills.by_name.len(), EMBEDDED.len(), "names must be unique");
        for name in skills.names(true) {
            let body = load(&skills, name, true).unwrap();
            assert!(body.contains(name));
            let d = &skills.get(name).unwrap().description;
            assert!(!d.is_empty() && d.len() < 140, "{name} description");
        }
    }

    #[test]
    fn the_index_hides_sandbox_skills_without_one() {
        let skills = Skills::embedded();
        let with = skills.index(true);
        let without = skills.index(false);
        assert!(with.len() > without.len());
        // A sandbox-only skill is offered only with a sandbox.
        assert!(skills.by_name.values().any(|s| s.needs_sandbox));
        for s in skills.by_name.values().filter(|s| s.needs_sandbox) {
            assert!(with.contains(&s.name));
            assert!(!without.contains(&format!("- {}:", s.name)));
        }
    }

    #[test]
    fn an_unknown_skill_lists_the_known_ones() {
        let skills = Skills::embedded();
        let err = load(&skills, "nonsense", true).unwrap_err();
        assert!(err.contains("access-control"));
    }

    #[test]
    fn a_directory_overrides_by_name() {
        let dir = std::env::temp_dir().join(format!("david-skills-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("x.md"),
            "---\nname: access-control\ndescription: operator version\n---\nbody here",
        )
        .unwrap();
        let mut skills = Skills::embedded();
        assert_eq!(skills.add_dir(&dir).unwrap(), 1);
        assert_eq!(
            skills.get("access-control").unwrap().description,
            "operator version"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn front_matter_is_required() {
        assert!(parse("no front matter").is_err());
        assert!(parse("---\nname: a\n---\nbody").is_ok());
    }
}
