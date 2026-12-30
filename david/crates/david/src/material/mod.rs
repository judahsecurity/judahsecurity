//! What the operator gives David besides a running target: source code, an
//! Android package, compiled programs, infrastructure files and exports of a
//! cloud account.
//!
//! Code reads it all once, before the first planner round: it unpacks
//! packages, lists the routes the source declares, and marks places and
//! settings worth a look. Nothing is run. Workers read the files with three
//! tools, and a part they read gets an id like a request, so a finding can
//! cite it. What a file says is not what a running target does: a finding that
//! rests on files alone stays unverified, with the file and line.

mod android;
mod binary;
mod config;
mod source;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use regex::Regex;

use crate::endpoints::Found;

const FILES_MAX: usize = 40_000;
/// Largest file kept as text.
const TEXT_MAX: u64 = 2 * 1024 * 1024;
/// Largest package or program that is looked into.
const PACKAGE_MAX: u64 = 512 * 1024 * 1024;
/// Text of all files together, and bytes of all programs together.
const TOTAL_MAX: usize = 400 * 1024 * 1024;
/// Packages inside packages.
const DEPTH_MAX: usize = 3;
const READ_LINES: usize = 200;
const READ_BYTES: usize = 14_000;
const LIST_MAX: usize = 200;
const MATCHES_MAX: usize = 40;
/// Notes of one kind kept, and shown to the planner.
const NOTES_MAX: usize = 2_000;
const NOTES_SHOWN: usize = 40;
const ROUTES_SHOWN: usize = 60;

/// Folders that hold other people's code or build results.
const SKIPPED: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".terraform",
    ".next",
    ".nuxt",
    ".gradle",
    ".idea",
    ".tox",
    ".venv",
    "__pycache__",
    "bower_components",
    "node_modules",
    "site-packages",
    "venv",
];

/// A place or setting that code marked. It is a lead, never a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// 0 is the most telling.
    pub rank: u8,
    pub class: &'static str,
    pub place: String,
    pub text: String,
}

/// One route the source declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub method: Option<String>,
    pub path: String,
    pub place: String,
    /// Something near it looks like an access check.
    pub guarded: bool,
}

#[derive(Default)]
struct Content {
    texts: BTreeMap<String, Arc<str>>,
    programs: BTreeMap<String, Arc<[u8]>>,
    notes: Vec<Note>,
    routes: Vec<Route>,
    /// Paths that whole routers are put under.
    mounts: Vec<String>,
    /// Addresses named in packages and programs.
    urls: BTreeSet<String>,
    /// What was found, one line per package or program.
    about: Vec<String>,
    skipped: usize,
    bytes: usize,
}

pub struct Material {
    inner: Mutex<Content>,
    ghidra: Option<Ghidra>,
}

/// Judah's optional Ghidra service.
#[derive(Clone)]
pub struct Ghidra {
    pub url: String,
    pub token: String,
}

impl Ghidra {
    pub fn from_env() -> Option<Self> {
        let var = |n: &str| std::env::var(n).ok().filter(|v| !v.trim().is_empty());
        Some(Self {
            url: var("DAVID_GHIDRA_URL")?.trim_end_matches('/').to_string(),
            token: var("DAVID_GHIDRA_TOKEN")?,
        })
    }
}

impl Content {
    fn text(&mut self, name: String, text: String) {
        if self.texts.len() >= FILES_MAX || self.bytes + text.len() > TOTAL_MAX {
            self.skipped += 1;
            return;
        }
        self.bytes += text.len();
        self.texts.insert(name, text.into());
    }

    fn note(&mut self, rank: u8, class: &'static str, place: String, text: String) {
        if self.notes.len() < NOTES_MAX {
            self.notes.push(Note {
                rank,
                class,
                place,
                text,
            });
        }
    }

    /// Takes in one file by what it is, not by what it is called.
    fn file(&mut self, name: &str, data: Vec<u8>, depth: usize) {
        if data.starts_with(b"PK\x03\x04") {
            return self.package(name, data, depth);
        }
        if binary::is_program(&data) {
            if self.bytes + data.len() > TOTAL_MAX {
                self.skipped += 1;
                return;
            }
            binary::read(self, name, &data);
            self.bytes += data.len();
            self.programs.insert(name.to_string(), data.into());
            return;
        }
        if data.len() as u64 > TEXT_MAX || data.iter().take(8_000).any(|b| *b == 0) {
            self.skipped += 1;
            return;
        }
        self.text(
            name.to_string(),
            String::from_utf8_lossy(&data).into_owned(),
        );
    }

    fn package(&mut self, name: &str, data: Vec<u8>, depth: usize) {
        if depth >= DEPTH_MAX {
            self.skipped += 1;
            return;
        }
        let Ok(mut zip) = zip::ZipArchive::new(std::io::Cursor::new(data)) else {
            self.skipped += 1;
            return;
        };
        if zip.index_for_name("AndroidManifest.xml").is_some() {
            return android::read(self, name, &mut zip, depth);
        }
        for k in 0..zip.len().min(FILES_MAX) {
            let Some((inner, data)) = entry(&mut zip, k, |n| !is_skipped(n)) else {
                continue;
            };
            self.file(&format!("{name}!/{inner}"), data, depth + 1);
        }
    }
}

type Zip = zip::ZipArchive<std::io::Cursor<Vec<u8>>>;

/// One file of a package, if `wanted` and not larger than it may be. The size
/// a package states is not believed.
fn entry(zip: &mut Zip, k: usize, wanted: impl Fn(&str) -> bool) -> Option<(String, Vec<u8>)> {
    let mut f = zip.by_index(k).ok()?;
    let name = f.name().trim_start_matches('/').to_string();
    if !f.is_file() || !wanted(&name) {
        return None;
    }
    let mut data = Vec::new();
    f.by_ref()
        .take(PACKAGE_MAX / 4)
        .read_to_end(&mut data)
        .ok()?;
    Some((name, data))
}

fn is_skipped(path: &str) -> bool {
    path.split('/').any(|p| SKIPPED.contains(&p))
}

/// Files under `root`, without following links out of it.
fn walk(root: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(root)
        .with_context(|| format!("reading {}", root.display()))?
        .collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        if out.len() >= FILES_MAX {
            return Ok(());
        }
        let kind = e.file_type()?;
        if kind.is_dir() {
            if !SKIPPED.iter().any(|s| e.file_name() == *s) {
                walk(&e.path(), out)?;
            }
        } else if kind.is_file() {
            out.push(e.path());
        }
    }
    Ok(())
}

/// `s` without the middle, to tell a secret apart without showing it.
fn redacted(s: &str) -> String {
    let head: String = s.chars().take(4).collect();
    format!("{head}...({} characters)", s.chars().count())
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid pattern")
}

impl Material {
    /// Reads files and folders. Slow for a large tree: call it off the runtime.
    pub fn load(paths: &[PathBuf], ghidra: Option<Ghidra>) -> Result<Option<Self>> {
        if paths.is_empty() {
            return Ok(None);
        }
        let mut c = Content::default();
        for path in paths {
            let meta = std::fs::metadata(path)
                .with_context(|| format!("material {} cannot be read", path.display()))?;
            let name = path
                .canonicalize()?
                .file_name()
                .map_or("material".into(), |n| n.to_string_lossy().into_owned());
            let mut files = Vec::new();
            if meta.is_dir() {
                walk(path, &mut files)?;
            } else {
                files.push(path.clone());
            }
            for f in files {
                if std::fs::metadata(&f)?.len() > PACKAGE_MAX {
                    c.skipped += 1;
                    continue;
                }
                let inner = f.strip_prefix(path).unwrap_or(Path::new(""));
                let shown = if inner.as_os_str().is_empty() {
                    name.clone()
                } else {
                    format!("{name}/{}", inner.to_string_lossy())
                };
                match std::fs::read(&f) {
                    Ok(data) => c.file(&shown, data, 0),
                    Err(_) => c.skipped += 1,
                }
            }
        }
        if c.texts.is_empty() && c.programs.is_empty() {
            bail!("the material holds no file that can be read");
        }
        let texts: Vec<(String, Arc<str>)> = c
            .texts
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (name, text) in texts {
            source::read(&mut c, &name, &text);
            config::read(&mut c, &name, &text);
        }
        c.notes.sort_by_key(|n| n.rank);
        Ok(Some(Self {
            inner: Mutex::new(c),
            ghidra,
        }))
    }

    /// Whether `analyze_program` can be offered.
    pub fn can_analyze(&self) -> bool {
        self.ghidra.is_some() && !self.lock().programs.is_empty()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Content> {
        self.inner.lock().expect("material poisoned")
    }

    /// The routes the source declares and the addresses a package names, for
    /// the endpoint map, which keeps those in scope.
    pub fn endpoints(&self) -> Vec<Found> {
        let c = self.lock();
        let named = c.urls.iter().map(|u| (None, u.clone()));
        c.routes
            .iter()
            .map(|r| (r.method.clone(), r.path.clone()))
            .chain(named)
            .map(|(method, url)| Found {
                method,
                url,
                params: Default::default(),
            })
            .collect()
    }

    /// What the planner is told each round.
    pub fn overview(&self) -> String {
        let c = self.lock();
        let mut s = format!(
            "{} text file(s) and {} program(s) can be read{}.\n",
            c.texts.len(),
            c.programs.len(),
            match c.skipped {
                0 => String::new(),
                n => format!("; {n} other file(s) were left out (too large, or not text)"),
            }
        );
        for a in c.about.iter().take(30) {
            s.push_str(&format!("- {a}\n"));
        }
        if !c.routes.is_empty() {
            // Those without a visible check first: they are the ones to try.
            let mut routes: Vec<&Route> = c.routes.iter().collect();
            routes.sort_by_key(|r| r.guarded);
            s.push_str(&format!(
                "\n{} route(s) declared in the source; those with no access check in sight first \
                 (one may be applied elsewhere):\n",
                routes.len()
            ));
            for r in routes.iter().take(ROUTES_SHOWN) {
                s.push_str(&format!("- {}\n", route_line(r)));
            }
            more(&mut s, routes.len(), ROUTES_SHOWN);
        }
        if !c.mounts.is_empty() {
            s.push_str(&format!(
                "Whole routers are put under these paths, which the routes above may lack: {}\n",
                c.mounts[..c.mounts.len().min(20)].join(", ")
            ));
        }
        if !c.notes.is_empty() {
            s.push_str(&format!(
                "\n{} place(s) worth a look, marked by pattern and not yet checked:\n",
                c.notes.len()
            ));
            for n in c.notes.iter().take(NOTES_SHOWN) {
                s.push_str(&format!("- [{}] {}: {}\n", n.class, n.place, n.text));
            }
            more(&mut s, c.notes.len(), NOTES_SHOWN);
        }
        s
    }

    /// Files, routes and marked places whose line contains `filter`.
    pub fn list(&self, what: &str, filter: &str) -> Result<String, String> {
        let c = self.lock();
        let lines: Vec<String> = match what {
            "files" => c
                .texts
                .iter()
                .map(|(n, t)| format!("{n} ({} lines)", t.lines().count()))
                .chain(
                    c.programs
                        .iter()
                        .map(|(n, b)| format!("{n} (program, {} bytes)", b.len())),
                )
                .collect(),
            "routes" => c.routes.iter().map(route_line).collect(),
            "leads" => c
                .notes
                .iter()
                .map(|n| format!("[{}] {}: {}", n.class, n.place, n.text))
                .collect(),
            _ => return Err("what is files, routes or leads".into()),
        };
        let wanted = filter.to_ascii_lowercase();
        let hits: Vec<&String> = lines
            .iter()
            .filter(|l| l.to_ascii_lowercase().contains(&wanted))
            .collect();
        let mut s = format!("{} of {} {what}:\n", hits.len(), lines.len());
        for h in hits.iter().take(LIST_MAX) {
            s.push_str(&format!("{h}\n"));
        }
        more(&mut s, hits.len(), LIST_MAX);
        Ok(s)
    }

    /// Lines that match a regular expression, in files whose name contains `path`.
    pub fn search(&self, pattern: &str, path: &str) -> Result<String, String> {
        let re = regex::RegexBuilder::new(pattern)
            .size_limit(1 << 20)
            .build()
            .map_err(|e| format!("the pattern is not valid: {e}"))?;
        let texts: Vec<(String, Arc<str>)> = {
            let c = self.lock();
            c.texts
                .iter()
                .filter(|(n, _)| n.contains(path))
                .map(|(n, t)| (n.clone(), t.clone()))
                .collect()
        };
        let (mut s, mut n) = (String::new(), 0);
        for (name, text) in texts {
            for (k, line) in text.lines().enumerate() {
                if !re.is_match(line) {
                    continue;
                }
                n += 1;
                if n <= MATCHES_MAX {
                    s.push_str(&format!("{name}:{}: {}\n", k + 1, clip(line.trim(), 240)));
                }
            }
        }
        if n == 0 {
            return Ok("no line matches".into());
        }
        more(&mut s, n, MATCHES_MAX);
        Ok(s)
    }

    /// Lines of a file: its full name, the first line shown, and the text.
    pub fn read(&self, path: &str, from: usize, lines: usize) -> Result<Part, String> {
        let c = self.lock();
        let name = match c.texts.contains_key(path) {
            true => path.to_string(),
            // A path as the source itself writes it, if only one file ends so.
            false => {
                let end = format!("/{}", path.trim_start_matches("./").trim_start_matches('/'));
                let hits: Vec<&String> = c.texts.keys().filter(|k| k.ends_with(&end)).collect();
                match hits[..] {
                    [one] => one.clone(),
                    [] => return Err(format!("no file {path}; list_material shows the names")),
                    _ => {
                        return Err(format!(
                            "{} files end in {path}; give more of it",
                            hits.len()
                        ));
                    }
                }
            }
        };
        let text = &c.texts[&name];
        let total = text.lines().count();
        let from = from.max(1);
        if from > total.max(1) {
            return Err(format!("{name} has {total} lines"));
        }
        let mut shown = String::new();
        let mut to = from - 1;
        for line in text.lines().skip(from - 1).take(lines.clamp(1, READ_LINES)) {
            if shown.len() + line.len() > READ_BYTES && !shown.is_empty() {
                break;
            }
            // A minified file is one line.
            shown.push_str(clip(line, READ_BYTES));
            shown.push('\n');
            to += 1;
        }
        Ok(Part {
            name,
            from,
            to,
            total,
            text: shown,
        })
    }

    /// Has Ghidra analyse a program; its report becomes a file to read.
    pub async fn analyze(&self, path: &str) -> Result<String, String> {
        let ghidra = self.ghidra.as_ref().ok_or("Ghidra is not configured")?;
        let report = format!("{path}!/ghidra.txt");
        let data = {
            let c = self.lock();
            if c.texts.contains_key(&report) {
                return Ok(report);
            }
            c.programs
                .get(path)
                .cloned()
                .ok_or_else(|| format!("no program {path}; list_material shows the names"))?
        };
        let text = binary::ghidra(ghidra, path, &data).await?;
        self.lock().text(report.clone(), text);
        Ok(report)
    }
}

/// Lines of one file.
#[derive(Debug)]
pub struct Part {
    pub name: String,
    pub from: usize,
    pub to: usize,
    pub total: usize,
    pub text: String,
}

fn more(s: &mut String, all: usize, shown: usize) {
    if all > shown {
        s.push_str(&format!(
            "... and {} more; narrow it with a filter\n",
            all - shown
        ));
    }
}

fn route_line(r: &Route) -> String {
    format!(
        "{} {} ({}{})",
        r.method.as_deref().unwrap_or("ANY"),
        r.path,
        r.place,
        if r.guarded {
            ", a check is near"
        } else {
            ", no check in sight"
        }
    )
}

fn clip(s: &str, max: usize) -> &str {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests;
