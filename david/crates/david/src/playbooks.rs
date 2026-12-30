//! Short working notes per class of vulnerability: where to look, what to try
//! first, and what proves it with David's tools. A worker gets the one its
//! intent is about, and can read the others.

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

pub fn names() -> String {
    let names: Vec<&str> = BOOKS.iter().map(|(n, _)| *n).collect();
    names.join(", ")
}

/// The playbook for a class, by any name the class goes by.
pub fn of_class(class: &str) -> Option<&'static str> {
    let class = normalize_class(class)?;
    BOOKS.iter().find(|(n, _)| *n == class).map(|(_, t)| *t)
}

pub fn read(name: &str) -> Result<String, String> {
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
                let looks = ["test_", "try_", "list_", "map_", "open_in", "compare_"];
                if looks.iter().any(|p| word.starts_with(p)) {
                    assert!(tools.iter().any(|t| t.name == word), "{name}: {word}");
                }
            }
        }
    }
}
