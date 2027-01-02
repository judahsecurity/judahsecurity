//! The original source files that a site's source maps give away.
//!
//! The mapper reads the map a script names, like the script itself. What it
//! holds is kept with the run, one file per map, and read back with the
//! `read_source` tool. Names come from the target and are never used as paths.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::run::Run;
use crate::tools::ReadSourceInput;

/// Bytes of one map that are read.
pub const MAP_MAX: usize = 32 * 1024 * 1024;
const FILES_MAX: usize = 5_000;
const NAMES_SHOWN: usize = 300;
const LINES_SHOWN: usize = 40;
const TEXT_SHOWN: usize = 12_000;
const DIR: &str = "sources";

#[derive(Debug, Serialize, Deserialize)]
pub struct Unpacked {
    /// Where the map was, and the recorded request for it, if there was one.
    pub map: String,
    pub request: Option<String>,
    pub files: Vec<File>,
    /// Files of libraries, which are left out, and files named without text.
    pub libraries: usize,
    pub without_text: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
    pub name: String,
    pub text: String,
}

/// What a script says about its map: the last comment counts, since library
/// code inside a bundle can have its own.
pub fn named_in(script: &str, head: &str) -> Option<String> {
    let header = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("sourcemap") || k.eq_ignore_ascii_case("x-sourcemap"))
        .map(|(_, v)| v.trim().to_string());
    let start = script.rfind("sourceMappingURL=").filter(|p| {
        let before = &script.as_bytes()[..*p];
        matches!(before.trim_ascii_end().last(), Some(b'#' | b'@'))
    });
    start
        .map(|p| &script[p + "sourceMappingURL=".len()..])
        .map(|s| s.split([' ', '\n', '\r', '\t', '*']).next().unwrap_or(""))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(header)
}

/// The map itself, when it is written into the script.
pub fn inline(named: &str) -> Option<String> {
    let (kind, data) = named.strip_prefix("data:")?.split_once(',')?;
    if !kind.ends_with("base64") {
        return None;
    }
    String::from_utf8(STANDARD.decode(data).ok()?).ok()
}

/// `webpack://shop/./src/a.ts?1f2e` is `src/a.ts`.
fn short(name: &str) -> String {
    let n = name.split('?').next().unwrap_or(name);
    let n = match n.split_once("://") {
        Some((scheme, rest)) if scheme.starts_with("webpack") || scheme == "turbopack" => {
            rest.split_once('/').map_or(rest, |(_, p)| p)
        }
        _ => n,
    };
    let mut n = n.trim_start_matches('/');
    while let Some(r) = n.strip_prefix("./").or(n.strip_prefix("../")) {
        n = r;
    }
    n.chars().filter(|c| !c.is_control()).take(300).collect()
}

fn is_library(name: &str) -> bool {
    name.contains("node_modules/")
        || name.starts_with("webpack/")
        || name.starts_with("(webpack)")
        || name.contains("/bower_components/")
}

/// Reads a source map. `None` if the text is none.
pub fn unpack(map: &str, url: &str, request: Option<String>) -> Option<Unpacked> {
    let doc: Value = serde_json::from_str(map.trim_start_matches(")]}'").trim_start()).ok()?;
    let mut out = Unpacked {
        map: url.to_string(),
        request,
        files: Vec::new(),
        libraries: 0,
        without_text: 0,
    };
    let mut parts = vec![&doc];
    // An index map holds the maps of its parts.
    if let Some(s) = doc["sections"].as_array() {
        parts.extend(s.iter().map(|s| &s["map"]));
    }
    let mut any = false;
    for p in parts {
        let Some(names) = p["sources"].as_array() else {
            continue;
        };
        any = true;
        for (n, name) in names.iter().enumerate() {
            let name = short(name.as_str().unwrap_or_default());
            if is_library(&name) {
                out.libraries += 1;
            } else if let Some(text) = p["sourcesContent"][n].as_str()
                && out.files.len() < FILES_MAX
            {
                out.files.push(File {
                    name,
                    text: text.to_string(),
                });
            } else {
                out.without_text += 1;
            }
        }
    }
    any.then_some(out)
}

fn dir(run: &Run) -> PathBuf {
    run.cfg.out_dir.join(DIR)
}

/// Keeps a map's files with the run.
pub fn keep(run: &Run, u: &Unpacked) -> anyhow::Result<()> {
    let dir = dir(run);
    std::fs::create_dir_all(&dir)?;
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, u.map.as_bytes());
    let name: String = hash.as_ref()[..12]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    crate::checkpoint::replace(&dir.join(format!("{name}.json")), &serde_json::to_vec(u)?)
}

fn read_all(dir: &Path) -> Vec<Unpacked> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    paths
        .iter()
        .filter_map(|p| {
            let read = std::fs::read(p).map_err(anyhow::Error::from);
            read.and_then(|b| Ok(serde_json::from_slice(&b)?))
                .inspect_err(|e| tracing::warn!("{} cannot be read: {e:#}", p.display()))
                .ok()
        })
        .collect()
}

pub fn all(run: &Run) -> Vec<Unpacked> {
    read_all(&dir(run))
}

fn clip(line: &str) -> String {
    line.trim().chars().take(200).collect()
}

/// The `read_source` tool.
pub fn read(run: &Run, i: ReadSourceInput) -> Result<String, String> {
    let maps = all(run);
    let clean = |s: Option<String>| s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let (name, find) = (clean(i.file), clean(i.find));
    let files: Vec<(&File, &Unpacked)> = maps
        .iter()
        .flat_map(|m| m.files.iter().map(move |f| (f, m)))
        .collect();
    if files.is_empty() {
        return Ok(
            "no original source is known. David reads it from the source maps that scripts name, \
             when a worker requests the page that loads them; a .map address you find yourself \
             can be requested with http_request"
                .into(),
        );
    }
    let exact = files
        .iter()
        .any(|(f, _)| name.as_ref().is_some_and(|n| f.name == *n));
    let fits: Vec<&(&File, &Unpacked)> = files
        .iter()
        .filter(|(f, _)| match &name {
            Some(n) if exact => f.name == *n,
            Some(n) => f
                .name
                .to_ascii_lowercase()
                .contains(&n.to_ascii_lowercase()),
            None => true,
        })
        .collect();
    if fits.is_empty() {
        return Err(format!(
            "no source file has {:?} in its name",
            name.unwrap()
        ));
    }

    if let Some(find) = find {
        let low = find.to_ascii_lowercase();
        let (mut hits, mut total) = (Vec::new(), 0);
        for (f, _) in &fits {
            for (n, line) in f.text.lines().enumerate() {
                let Some(at) = line.to_ascii_lowercase().find(&low) else {
                    continue;
                };
                total += 1;
                if hits.len() < LINES_SHOWN {
                    // Long lines are shown from a little before the match.
                    let skip = line[..at].chars().count().saturating_sub(60);
                    let part: String = line.chars().skip(skip).collect();
                    hits.push(format!("{}:{}: {}", f.name, n + 1, clip(&part)));
                }
            }
        }
        if hits.is_empty() {
            return Ok(format!("{find:?} is in none of {} file(s)", fits.len()));
        }
        return Ok(format!(
            "{total} line(s) contain it{}.\n{}",
            if total > hits.len() {
                format!(", the first {}", hits.len())
            } else {
                String::new()
            },
            run.boundary.wrap("original source", &hits.join("\n"))
        ));
    }

    if name.is_some() && fits.len() == 1 {
        let (f, m) = fits[0];
        let lines: Vec<&str> = f.text.lines().collect();
        let from = i.line.unwrap_or(1).max(1);
        if from > lines.len() {
            return Err(format!("{} has {} lines", f.name, lines.len()));
        }
        let (mut text, mut n) = (String::new(), from);
        for l in &lines[from - 1..] {
            if text.len() + l.len() > TEXT_SHOWN && !text.is_empty() {
                break;
            }
            text.extend(l.chars().take(TEXT_SHOWN));
            text.push('\n');
            n += 1;
        }
        let mut s = format!(
            "{} from {}{}, lines {from} to {} of {}\n{}",
            f.name,
            m.map,
            m.request
                .as_ref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default(),
            n - 1,
            lines.len(),
            run.boundary.wrap("original source", &text)
        );
        if n <= lines.len() {
            s.push_str(&format!("\n[more from line {n}]"));
        }
        return Ok(s);
    }

    let listed: Vec<String> = fits
        .iter()
        .take(NAMES_SHOWN)
        .map(|(f, _)| format!("{} ({} bytes)", f.name, f.text.len()))
        .collect();
    let (libraries, without): (usize, usize) = (
        maps.iter().map(|m| m.libraries).sum(),
        maps.iter().map(|m| m.without_text).sum(),
    );
    let mut s = format!(
        "{} file(s) from {} source map(s); {libraries} library files left out, {without} named \
         without their text. Give file to read one, find to search.\n{}",
        fits.len(),
        maps.len(),
        run.boundary.wrap("original source", &listed.join("\n"))
    );
    if fits.len() > NAMES_SHOWN {
        s.push_str(&format!(
            "\n{} more; give part of a name.",
            fits.len() - NAMES_SHOWN
        ));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_map_is_unpacked_without_its_libraries() {
        let map = json!({"version": 3,
            "sources": ["webpack://shop/./src/api.ts?ab12", "webpack://shop/./node_modules/x/i.js",
                "../../../etc/passwd", "webpack/bootstrap"],
            "sourcesContent": ["call()", "lib", null, "boot"]});
        let u = unpack(&format!(")]}}'\n{map}"), "https://h/a.js.map", None).unwrap();
        assert_eq!(u.files.len(), 1);
        assert_eq!(u.files[0].name, "src/api.ts");
        assert_eq!((u.libraries, u.without_text), (2, 1));
        assert_eq!(short("../../../etc/passwd"), "etc/passwd");
        let index = json!({"version": 3, "sections": [{"offset": {}, "map": map}]}).to_string();
        assert_eq!(unpack(&index, "u", None).unwrap().files.len(), 1);
        assert!(unpack("<html>", "u", None).is_none());
        assert!(unpack("{}", "u", None).is_none());
    }

    #[test]
    fn the_last_name_counts_and_the_header_is_second() {
        let js = "//# sourceMappingURL=lib.map\nx()\n//# sourceMappingURL=app.js.map\n";
        assert_eq!(named_in(js, "").as_deref(), Some("app.js.map"));
        let head = "HTTP/1.1 200 OK\nSourceMap: /m/app.map";
        assert_eq!(named_in("x()", head).as_deref(), Some("/m/app.map"));
        assert!(named_in("let sourceMappingURL=1", "").is_none());
        let data = format!(
            "data:application/json;charset=utf-8;base64,{}",
            STANDARD.encode("{}")
        );
        assert_eq!(inline(&data).as_deref(), Some("{}"));
        assert!(inline("app.js.map").is_none());
    }
}
