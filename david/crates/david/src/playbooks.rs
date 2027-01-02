//! Short working notes per class of vulnerability: where to look, what to try
//! first, and what proves it with David's tools. A worker gets the one its
//! intent is about, and can read the others. An operator can add their own, or
//! replace some, from a folder.

use std::path::Path;
use std::sync::OnceLock;

use anyhow::{Context, Result, bail};
use david_core::dedup::normalize_class;

macro_rules! books {
    ($($name:literal),+ $(,)?) => {
        const BOOKS: &[(&str, &str)] = &[
            $(($name, include_str!(concat!("../playbooks/", $name, ".md")))),+
        ];
    };
}

books!(
    "access-control",
    "auth-bypass",
    "business-logic",
    "cache-poisoning",
    "cors",
    "csrf",
    "deserialization",
    "file-upload",
    "graphql",
    "idor",
    "info-disclosure",
    "jwt",
    "lfi",
    "nosqli",
    "oauth",
    "open-redirect",
    "race",
    "rce",
    "recon",
    "sqli",
    "ssrf",
    "ssti",
    "wordpress",
    "xss",
    "xxe",
);

/// Most of one file of the operator's: a worker carries it in every turn.
const OWN_MAX: usize = 8_000;

/// A playbook of the operator's.
struct Own {
    name: String,
    text: String,
}

static OWN: OnceLock<Vec<Own>> = OnceLock::new();

/// Takes the operator's playbooks from a folder, for every run of this
/// process. Called once, at the start.
pub fn use_folder(dir: &Path) -> Result<()> {
    let own = read_folder(dir)?;
    let names: Vec<&str> = own.iter().map(|o| o.name.as_str()).collect();
    tracing::info!("playbooks from {}: {}", dir.display(), names.join(", "));
    if OWN.set(own).is_err() {
        bail!("the playbook folder is already set");
    }
    Ok(())
}

/// Every `.md` file but README.md, named after its class.
fn read_folder(dir: &Path) -> Result<Vec<Own>> {
    let files = std::fs::read_dir(dir)
        .with_context(|| format!("reading the playbook folder {}", dir.display()))?;
    let mut own: Vec<Own> = Vec::new();
    for f in files {
        let path = f?.path();
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if path.extension().is_none_or(|e| e != "md") || stem.eq_ignore_ascii_case("readme") {
            continue;
        }
        let at = path.display();
        let plain = |c: char| c.is_ascii_alphanumeric() || "-_ ".contains(c);
        let name = normalize_class(stem)
            .filter(|_| stem.chars().all(plain))
            .with_context(|| format!("{at}: use letters, digits and - in the file name"))?;
        let text = std::fs::read_to_string(&path).with_context(|| format!("reading {at}"))?;
        if text.trim().is_empty() || text.len() > OWN_MAX {
            bail!(
                "{at} has {} bytes; a playbook has 1 to {OWN_MAX}",
                text.len()
            );
        }
        if own.iter().any(|o| o.name == name) {
            bail!("{at}: another file is also for {name}");
        }
        own.push(Own { name, text });
    }
    if own.is_empty() {
        bail!("{} has no .md file", dir.display());
    }
    own.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(own)
}

fn own() -> &'static [Own] {
    OWN.get().map_or(&[], Vec::as_slice)
}

pub fn names() -> String {
    names_with(own())
}

/// The names. One that David does not have is followed by its first line,
/// since its name alone may not say what it is for.
fn names_with(own: &[Own]) -> String {
    let mut all: Vec<String> = BOOKS.iter().map(|(n, _)| n.to_string()).collect();
    for o in own
        .iter()
        .filter(|o| !all.contains(&o.name))
        .collect::<Vec<_>>()
    {
        let first = o.text.trim().lines().next().unwrap_or("");
        let title: String = first.trim_matches(['#', ' ']).chars().take(80).collect();
        all.push(format!("{} ({title})", o.name));
    }
    all.join(", ")
}

/// The playbook for a class, by any name the class goes by.
pub fn of_class(class: &str) -> Option<&'static str> {
    find(own(), class)
}

/// The operator's comes before David's.
fn find<'a>(own: &'a [Own], class: &str) -> Option<&'a str> {
    let class = normalize_class(class)?;
    let theirs = own.iter().find(|o| o.name == class);
    theirs.map(|o| o.text.as_str()).or_else(|| {
        let built_in = BOOKS.iter().find(|(n, _)| *n == class);
        built_in.map(|(_, t)| *t)
    })
}

pub fn read(name: &str) -> std::result::Result<String, String> {
    of_class(name)
        .map(str::to_string)
        .ok_or_else(|| format!("there is no playbook {name:?}; there are: {}", names()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_playbook_is_found_and_short() {
        for (name, text) in BOOKS {
            assert_eq!(of_class(name), Some(*text), "{name}");
            assert!(text.len() < 1_800, "{name} has {} bytes", text.len());
        }
        assert_eq!(of_class("SQL Injection"), of_class("sqli"));
        assert!(of_class("command injection").is_some());
        assert!(read("nonsense").unwrap_err().contains("sqli"));
    }

    #[test]
    fn no_file_is_left_out() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/playbooks");
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), BOOKS.len());
    }

    /// A playbook may only send a worker to tools that exist.
    #[test]
    fn named_tools_exist() {
        let tools = crate::tools::worker_tools(true, true, true, true, true);
        for (name, text) in BOOKS {
            for word in text.split(|c: char| !(c.is_ascii_lowercase() || c == '_')) {
                let looks = [
                    "test_", "try_", "list_", "map_", "open_in", "compare_", "check_", "confirm_",
                ];
                if looks.iter().any(|p| word.starts_with(p)) {
                    assert!(tools.iter().any(|t| t.name == word), "{name}: {word}");
                }
            }
        }
    }

    #[test]
    fn an_operators_playbook_is_added_or_comes_first() {
        let dir = std::env::temp_dir().join(format!("david-books-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(read_folder(&dir).is_err(), "nothing in it");
        let put = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
        put("README.md", "how we use these");
        put("notes.txt", "not a playbook");
        put("SQL_Injection.md", "Our SQL notes");
        put("payments.md", "# Payment flows\n- Try a refund twice.");
        let own = read_folder(&dir).unwrap();
        assert_eq!(own.len(), 2);
        assert_eq!(find(&own, "sqli"), Some("Our SQL notes"));
        assert!(find(&own, "Payments").unwrap().contains("refund"));
        assert_eq!(find(&own, "xss"), find(&[], "xss"), "the others stay");
        let names = names_with(&own);
        assert!(names.ends_with("xxe, payments (Payment flows)"), "{names}");

        let refused = |name: &str, text: &str, why: &str| {
            put(name, text);
            let e = read_folder(&dir).err().unwrap().to_string();
            assert!(e.contains(why), "{e}");
            std::fs::remove_file(dir.join(name)).unwrap();
        };
        refused("sqli.md", "twice", "another file is also for sqli");
        refused("empty.md", " \n", "a playbook has 1 to");
        refused("long.md", &"x".repeat(OWN_MAX + 1), "a playbook has 1 to");
        refused("a(b).md", "text", "file name");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
