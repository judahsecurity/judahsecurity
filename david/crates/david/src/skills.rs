//! Short playbooks for a worker, on trial behind `--skills` (off by default).
//!
//! Code picks them from the intent's vulnerability class and title, so a
//! worker gets the one that fits and pays for no other. They go into the
//! worker's first message, not the system prompt, which all workers share in
//! the prompt cache. With the trial off, no prompt changes at all.

use david_core::{ExplorationGraph, IntentStatus, NodeId, Target};

pub struct Skill {
    pub name: &'static str,
    /// Values of `Target::class` it applies to.
    classes: &'static [&'static str],
    /// Phrases in an intent's title that also select it.
    phrases: &'static [&'static str],
    text: &'static str,
}

/// Most skills one intent gets.
const MAX_PER_INTENT: usize = 2;

const SKILLS: &[Skill] = &[
    Skill {
        name: "idor",
        classes: &["idor", "access-control"],
        phrases: &["idor", "bola"],
        text: include_str!("../skills/idor.md"),
    },
    Skill {
        name: "jwt",
        classes: &["jwt"],
        phrases: &["jwt", "jwts", "json web token"],
        text: include_str!("../skills/jwt.md"),
    },
    Skill {
        name: "ssti",
        classes: &["ssti"],
        phrases: &["ssti", "template injection"],
        text: include_str!("../skills/ssti.md"),
    },
    Skill {
        name: "padding-oracle",
        classes: &["padding-oracle", "cbc-padding-oracle"],
        phrases: &["padding oracle"],
        text: include_str!("../skills/padding-oracle.md"),
    },
    Skill {
        name: "xslt-injection",
        classes: &["xslt-injection", "xslt", "xsl-injection"],
        phrases: &["xslt", "xsl injection"],
        text: include_str!("../skills/xslt-injection.md"),
    },
];

/// The skills for an intent: a match on the class first, then on the title.
pub fn select(target: Option<&Target>, title: &str) -> Vec<&'static Skill> {
    let class = target.and_then(|t| t.class.as_deref());
    let words: Vec<String> = title
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect();
    let title = format!(" {} ", words.join(" "));
    let by_class = |s: &&Skill| class.is_some_and(|c| s.classes.contains(&c));
    let by_title = |s: &&Skill| s.phrases.iter().any(|p| title.contains(&format!(" {p} ")));
    SKILLS
        .iter()
        .filter(by_class)
        .chain(SKILLS.iter().filter(|s| !by_class(s) && by_title(s)))
        .take(MAX_PER_INTENT)
        .collect()
}

/// The part of a worker's first message that holds its skills; empty if none.
pub fn brief(skills: &[&Skill]) -> String {
    if skills.is_empty() {
        return String::new();
    }
    let mut s = String::from(
        "\n\nPlaybook for this kind of bug. It is background, not a checklist: follow what you \
         observe, skip what does not fit, and stay within your intent, the scope and the write \
         policy. Your instructions win where they differ.\n",
    );
    for k in skills {
        s.push_str(&format!("\n[{}]\n{}\n", k.name, k.text.trim()));
    }
    s
}

/// Added to the planner's prompt, so that intents carry the class that
/// selects a skill.
pub fn planner_note() -> String {
    let names: Vec<_> = SKILLS.iter().map(|s| s.name).collect();
    format!(
        "\n\nA worker whose intent has one of these values in vuln_class gets a short playbook for \
it: {}. Use exactly these names when they apply. That a playbook exists is no reason to dispatch \
an intent; what was observed on the target is.",
        names.join(", ")
    )
}

/// Which skills each intent that ran was given, for the run's artifacts.
pub fn given(g: &ExplorationGraph) -> Vec<(NodeId, Vec<&'static str>)> {
    g.nodes
        .iter()
        .filter(|n| {
            !matches!(
                n.status,
                None | Some(IntentStatus::Queued | IntentStatus::Skipped)
            )
        })
        .map(|n| {
            let names = select(n.target.as_ref(), &n.title);
            (n.id, names.iter().map(|s| s.name).collect())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(class: Option<&str>, title: &str) -> Vec<&'static str> {
        let t = Target::new(class, Some("a.example.com"), Some("/x"), None, title);
        select(Some(&t), title).iter().map(|s| s.name).collect()
    }

    #[test]
    fn class_or_title_selects() {
        assert_eq!(names(Some("BOLA"), "Read another user's order"), ["idor"]);
        assert_eq!(
            names(Some("XSLT injection"), "Test style"),
            ["xslt-injection"]
        );
        assert_eq!(
            names(Some("Padding_Oracle"), "Test state"),
            ["padding-oracle"]
        );
        assert_eq!(names(None, "Test q for template injection"), ["ssti"]);
        // The class comes first, then what the title names.
        assert_eq!(
            names(Some("idor"), "Forge a JWT to read another order"),
            ["idor", "jwt"]
        );
    }

    #[test]
    fn unrelated_work_gets_none() {
        assert!(names(Some("sqli"), "Test id for SQL injection").is_empty());
        assert!(names(None, "Map the endpoints of the app").is_empty());
        // Whole words only.
        assert!(names(None, "Read /myjwtdocs and the abolaji page").is_empty());
        assert_eq!(brief(&[]), "");
    }

    #[test]
    fn at_most_two_and_each_is_short() {
        let all = "idor jwt ssti padding oracle xslt";
        assert_eq!(select(None, all).len(), MAX_PER_INTENT);
        for s in SKILLS {
            assert!(s.text.len() < 3_500, "{} is {} bytes", s.name, s.text.len());
            // Every name the planner is told selects its own skill.
            assert_eq!(names(Some(s.name), "Test it"), [s.name]);
        }
    }
}
