//! The files of a source tree, from a folder, a git commit or a patch.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::calls::Targets;
use crate::model::*;
use crate::routes::Route;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub files: usize,
    pub file: u64,
    pub total: u64,
    pub time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            files: 6_000,
            file: 512 * 1024,
            total: 48 * 1024 * 1024,
            time: Duration::from_secs(90),
        }
    }
}

/// Folders that hold what others wrote, or what a build made.
const SKIPPED: &[&str] = &[
    "node_modules",
    "bower_components",
    "vendor",
    "third_party",
    "site-packages",
    "__pycache__",
    "venv",
    "dist",
    "build",
    "target",
    "obj",
    "coverage",
];

const TEST_DIRS: &[&str] = &[
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "e2e",
    "cypress",
    "testdata",
    "fixtures",
    "examples",
    "example",
    "mocks",
    "__mocks__",
];

fn is_test(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    let mut parts = low.split('/').rev();
    let name = parts.next().unwrap_or("");
    let stem = name.split('.').next().unwrap_or("");
    parts.any(|d| TEST_DIRS.contains(&d))
        || name.contains(".test.")
        || name.contains(".spec.")
        || stem.ends_with("_test")
        || stem.starts_with("test_")
        || stem == "conftest"
        || path.ends_with("Test.java")
        || path.ends_with("Tests.cs")
}

fn skipped(path: &str) -> bool {
    let mut dirs: Vec<&str> = path.split('/').collect();
    let name = dirs.pop().unwrap_or("");
    dirs.iter()
        .any(|d| SKIPPED.contains(d) || (d.starts_with('.') && d.len() > 1))
        || name.contains(".min.")
        || name.ends_with(".d.ts")
        || name.ends_with("_pb2.py")
        || name.ends_with(".pb.go")
}

/// What to compare a tree with.
#[derive(Debug, Clone)]
pub enum Base {
    Folder(PathBuf),
    /// A commit, tag or branch of the repository that holds the tree.
    Commit(String),
    /// A patch that led to the tree.
    Patch(PathBuf),
}

impl Base {
    pub fn parse(s: &str) -> Self {
        let p = Path::new(s);
        if p.is_dir() {
            Self::Folder(p.into())
        } else if p.is_file() {
            Self::Patch(p.into())
        } else {
            Self::Commit(s.into())
        }
    }
}

#[derive(Debug, Default)]
pub struct Index {
    pub files: Vec<File>,
    /// What was left out, and why.
    pub notes: Vec<String>,
    /// Who a call goes to, by file and call.
    pub(crate) targets: HashMap<(u32, u32), Targets>,
    pub(crate) callers: HashMap<Fid, Vec<(u32, u32)>>,
    pub routes: Vec<Route>,
}

type Texts = BTreeMap<String, String>;

struct Gather {
    limits: Limits,
    texts: Texts,
    total: u64,
    large: usize,
    over: usize,
    unread: usize,
}

impl Gather {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            texts: Texts::new(),
            total: 0,
            large: 0,
            over: 0,
            unread: 0,
        }
    }

    fn wants(&mut self, path: &str, size: u64) -> bool {
        if crate::lower::language(path).is_none() || skipped(path) {
            return false;
        }
        if size > self.limits.file {
            self.large += 1;
            return false;
        }
        if self.texts.len() >= self.limits.files || self.total + size > self.limits.total {
            self.over += 1;
            return false;
        }
        true
    }

    fn take(&mut self, path: String, bytes: &[u8]) {
        self.total += bytes.len() as u64;
        self.texts
            .insert(path, String::from_utf8_lossy(bytes).into_owned());
    }

    fn notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (n, why) in [
            (self.large, "larger than the limit for one file"),
            (self.over, "past the limit for the whole tree"),
            (self.unread, "not readable"),
        ] {
            if n > 0 {
                out.push(format!("{n} file(s) left out: {why}"));
            }
        }
        out
    }
}

fn from_folder(root: &Path, limits: Limits) -> Result<Gather> {
    let root = root
        .canonicalize()
        .with_context(|| format!("reading {}", root.display()))?;
    let mut g = Gather::new(limits);
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            g.unread += 1;
            continue;
        };
        let mut all: Vec<_> = entries.flatten().collect();
        all.sort_by_key(|e| e.file_name());
        for e in all {
            let path = e.path();
            let Some(name) = path.strip_prefix(&root).ok().and_then(|p| p.to_str()) else {
                continue;
            };
            let name = name.replace('\\', "/");
            // The type of the entry itself: links lead out of the tree.
            let Ok(kind) = e.file_type() else { continue };
            if kind.is_dir() {
                if !skipped(&format!("{name}/x")) {
                    stack.push(path);
                }
            } else if kind.is_file() {
                let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                if g.wants(&name, size) {
                    match std::fs::read(&path) {
                        Ok(b) => g.take(name, &b),
                        Err(_) => g.unread += 1,
                    }
                }
            }
        }
    }
    Ok(g)
}

/// Only commands that print what is stored: no hook, filter or pager runs.
fn git(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(dir)
        .args([
            "-c",
            "safe.directory=*",
            "-c",
            "core.fsmonitor=false",
            "--no-pager",
        ])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stderr(Stdio::piped());
    c
}

fn git_text(dir: &Path, args: &[&str]) -> Result<String> {
    let o = git(dir, args).output().context("starting git")?;
    if !o.status.success() {
        bail!(
            "git {}: {}",
            args[0],
            short(&String::from_utf8_lossy(&o.stderr), 200)
        );
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

fn from_commit(dir: &Path, name: &str, limits: Limits) -> Result<(Gather, String)> {
    if name.starts_with('-') || name.contains(char::is_whitespace) {
        bail!("{name:?} is no commit");
    }
    let id = git_text(
        dir,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{name}^{{commit}}"),
        ],
    )
    .with_context(|| format!("{name} is no folder, no patch and no commit that can be found"))?;
    let mut id = id.trim().to_string();
    // What came into the base since the two parted is no change of this tree.
    if let Ok(m) = git_text(dir, &["merge-base", &id, "HEAD"]) {
        id = m.trim().to_string();
    }
    let under = git_text(dir, &["rev-parse", "--show-prefix"])?
        .trim_end_matches('\n')
        .to_string();
    let list = git_text(dir, &["ls-tree", "-r", "-z", "-l", "--full-tree", &id])?;
    let mut g = Gather::new(limits);
    let mut wanted = Vec::new();
    let mut size = 0;
    for e in list.split('\0') {
        let Some((head, path)) = e.split_once('\t') else {
            continue;
        };
        let h: Vec<&str> = head.split_whitespace().collect();
        let (Some(path), [mode, "blob", blob, len]) = (path.strip_prefix(&under), &h[..]) else {
            continue;
        };
        let len: u64 = len.parse().unwrap_or(u64::MAX);
        if mode.starts_with("100") && g.wants(path, len) && wanted.len() < limits.files {
            size += len;
            if size > limits.total {
                g.over += 1;
                continue;
            }
            wanted.push((path.to_string(), blob.to_string()));
        }
    }
    let mut child = git(dir, &["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("starting git")?;
    let mut stdin = child.stdin.take().expect("piped");
    let ids: String = wanted.iter().map(|(_, b)| format!("{b}\n")).collect();
    let writer = std::thread::spawn(move || stdin.write_all(ids.as_bytes()));
    let mut all = Vec::new();
    child.stdout.take().expect("piped").read_to_end(&mut all)?;
    child.wait()?;
    let _ = writer.join();
    let mut at = 0;
    for (path, _) in wanted {
        let Some(nl) = all[at..].iter().position(|b| *b == b'\n') else {
            break;
        };
        let head = String::from_utf8_lossy(&all[at..at + nl]).into_owned();
        at += nl + 1;
        let Some(len) = head.split(' ').nth(2).and_then(|n| n.parse::<usize>().ok()) else {
            g.unread += 1;
            continue;
        };
        let Some(bytes) = all.get(at..at + len) else {
            break;
        };
        g.take(path, bytes);
        at += len + 1;
    }
    Ok((g, id))
}

/// Takes a patch back: the texts as they were before it.
fn before_patch(now: &Texts, patch: &str) -> Result<Texts> {
    let mut out = now.clone();
    let name = |l: &str| {
        let p = l[4..].split('\t').next().unwrap_or("").trim_matches('"');
        (p != "/dev/null").then(|| {
            p.strip_prefix("a/")
                .or(p.strip_prefix("b/"))
                .unwrap_or(p)
                .to_string()
        })
    };
    let lines: Vec<&str> = patch.lines().collect();
    let (mut i, mut seen) = (0, 0);
    while i + 1 < lines.len() {
        if !(lines[i].starts_with("--- ") && lines[i + 1].starts_with("+++ ")) {
            i += 1;
            continue;
        }
        let (old, new) = (name(lines[i]), name(lines[i + 1]));
        i += 2;
        // The tree may be a folder below the one the patch is for.
        let known = |p: &String| -> Option<String> {
            let mut p = p.as_str();
            loop {
                if now.contains_key(p) {
                    return Some(p.to_string());
                }
                p = p.split_once('/')?.1;
            }
        };
        let here = new.as_ref().and_then(known);
        let text: Vec<&str> = here
            .as_ref()
            .map(|p| now[p].lines().collect())
            .unwrap_or_default();
        let (mut was, mut at) = (Vec::new(), 0);
        while i < lines.len() && lines[i].starts_with("@@") {
            let nums: Vec<usize> = lines[i]
                .split('+')
                .nth(1)
                .unwrap_or("")
                .split([',', ' '])
                .map_while(|n| n.parse().ok())
                .collect();
            let (start, mut left) = (
                *nums.first().context("a hunk")?,
                nums.get(1).copied().unwrap_or(1),
            );
            let old_n: Vec<usize> = lines[i]
                .split('-')
                .nth(1)
                .unwrap_or("")
                .split([',', ' '])
                .map_while(|n| n.parse().ok())
                .collect();
            let mut old_left = old_n.get(1).copied().unwrap_or(1);
            let from = if left == 0 {
                start
            } else {
                start.saturating_sub(1)
            };
            if here.is_some() {
                if from < at || from > text.len() {
                    bail!(
                        "the patch does not fit the source at {}",
                        here.unwrap_or_default()
                    );
                }
                was.extend_from_slice(&text[at..from]);
                at = from;
            }
            i += 1;
            while i < lines.len() && (left > 0 || old_left > 0) {
                let (mark, l) = lines[i].split_at_checked(1).unwrap_or((" ", ""));
                match mark {
                    "+" | " " => {
                        if here.is_some()
                            && text.get(at).is_none_or(|t| t.trim_end() != l.trim_end())
                        {
                            bail!(
                                "the patch does not fit the source at {}:{}",
                                here.unwrap_or_default(),
                                at + 1
                            );
                        }
                        at += 1;
                        left = left.saturating_sub(1);
                        if mark == " " {
                            was.push(l);
                            old_left = old_left.saturating_sub(1);
                        }
                    }
                    "-" => {
                        was.push(l);
                        old_left = old_left.saturating_sub(1);
                    }
                    _ => {}
                }
                i += 1;
            }
            while i < lines.len() && lines[i].starts_with('\\') {
                i += 1;
            }
        }
        let wanted = |p: &str| crate::lower::language(p).is_some() && !skipped(p);
        match (&here, &old) {
            (Some(p), None) => {
                out.remove(p);
                seen += 1;
            }
            (Some(p), Some(o)) => {
                was.extend_from_slice(&text[at.min(text.len())..]);
                out.remove(p);
                // A new name keeps what the tree lacks in front of it.
                let cut = new.as_ref().map_or(0, |n| n.len() - p.len());
                let o = if new.as_ref() == Some(o) {
                    p.as_str()
                } else {
                    o.get(cut..).unwrap_or(o)
                };
                out.insert(o.to_string(), was.join("\n"));
                seen += 1;
            }
            (None, Some(o)) if new.is_none() && wanted(o) => {
                out.insert(o.clone(), was.join("\n"));
                seen += 1;
            }
            _ => {}
        }
    }
    if seen == 0 {
        bail!("the patch changes no source file of this tree");
    }
    Ok(out)
}

impl Index {
    pub fn read(root: &Path, limits: Limits) -> Result<Self> {
        let g = from_folder(root, limits)?;
        if g.texts.is_empty() {
            bail!(
                "{} holds no source file in a language that is read",
                root.display()
            );
        }
        let notes = g.notes();
        Ok(Self::build(g.texts, notes, limits.time))
    }

    /// The tree at `root` as it was at `base`, and what to call it.
    pub fn read_base(&self, root: &Path, base: &Base, limits: Limits) -> Result<(Self, String)> {
        let (g, name) = match base {
            Base::Folder(p) => (from_folder(p, limits)?, p.display().to_string()),
            Base::Commit(c) => {
                let (g, id) = from_commit(root, c, limits)?;
                (g, format!("{c} (commit {})", &id[..id.len().min(12)]))
            }
            Base::Patch(p) => {
                if std::fs::metadata(p)?.len() > 8 * 1024 * 1024 {
                    bail!("{} is larger than 8 MB", p.display());
                }
                let patch = String::from_utf8_lossy(&std::fs::read(p)?).into_owned();
                let now: Texts = self
                    .files
                    .iter()
                    .map(|f| (f.path.clone(), f.text.clone()))
                    .collect();
                let mut g = Gather::new(limits);
                g.texts = before_patch(&now, &patch)?;
                (g, format!("the source before {}", p.display()))
            }
        };
        let notes = g.notes();
        Ok((Self::build(g.texts, notes, limits.time), name))
    }

    /// For tests: a tree from names and texts.
    pub fn of(files: &[(&str, &str)]) -> Self {
        let texts = files
            .iter()
            .map(|(p, t)| (p.to_string(), t.to_string()))
            .collect();
        Self::build(texts, Vec::new(), Duration::from_secs(60))
    }

    fn build(texts: Texts, mut notes: Vec<String>, time: Duration) -> Self {
        let end = Instant::now() + time;
        let all: Vec<(String, String)> = texts.into_iter().collect();
        let n = std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .clamp(1, 4);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let (mut read, mut late) = (Vec::new(), 0);
        std::thread::scope(|s| {
            let work = || {
                let (mut out, mut late) = (Vec::new(), 0);
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((path, text)) = all.get(i) else {
                        return (out, late);
                    };
                    if Instant::now() > end {
                        late += 1;
                        continue;
                    }
                    let Some(lang) = crate::lower::language(path) else {
                        continue;
                    };
                    let f = crate::lower::read(path.clone(), text.clone(), lang, is_test(path));
                    out.extend(f.map(|f| (i, f)));
                }
            };
            // Nested code is followed by recursion, so the stack is large.
            let hands: Vec<_> = (0..n)
                .map(|_| {
                    std::thread::Builder::new()
                        .stack_size(64 * 1024 * 1024)
                        .spawn_scoped(s, work)
                        .expect("a thread")
                })
                .collect();
            for h in hands {
                if let Ok((out, l)) = h.join() {
                    read.extend(out);
                    late += l;
                }
            }
        });
        read.sort_by_key(|(i, _)| *i);
        let files: Vec<File> = read.into_iter().map(|(_, f)| f).collect();
        if late > 0 {
            notes.push(format!("{late} file(s) left out: no time was left"));
        }
        let partial = files.iter().filter(|f| f.partial).count();
        if partial > 0 {
            notes.push(format!("{partial} file(s) were not understood completely"));
        }
        let mut x = Self {
            files,
            notes,
            ..Default::default()
        };
        x.link();
        x.routes = crate::routes::find(&x);
        x
    }

    pub fn file(&self, f: Fid) -> &File {
        &self.files[f.0 as usize]
    }

    pub fn func(&self, f: Fid) -> &Func {
        &self.files[f.0 as usize].funcs[f.1 as usize]
    }

    /// `Orders.find`, or the name of the file for its own code.
    pub fn name(&self, f: Fid) -> String {
        let (file, func) = (self.file(f), self.func(f));
        match func.class {
            Some(c) if !func.module => format!("{}.{}", file.classes[c as usize].name, func.name),
            _ => func.name.clone(),
        }
    }

    pub fn at(&self, f: Fid) -> String {
        format!("{}:{}", self.file(f).path, self.func(f).line)
    }

    pub(crate) fn fids(&self) -> impl Iterator<Item = Fid> + '_ {
        self.files
            .iter()
            .enumerate()
            .flat_map(|(i, f)| (0..f.funcs.len()).map(move |j| Fid(i as u32, j as u32)))
    }

    /// The function around a line.
    pub fn around(&self, file: u32, line: u32) -> Fid {
        let f = &self.files[file as usize];
        let i = (0..f.funcs.len())
            .filter(|i| f.funcs[*i].module || (f.funcs[*i].line <= line && line <= f.funcs[*i].end))
            .min_by_key(|i| f.funcs[*i].end - f.funcs[*i].line.min(f.funcs[*i].end))
            .unwrap_or(0);
        Fid(file, i as u32)
    }

    /// A file by its path, or by an end of it that fits only one.
    pub fn find_file(&self, name: &str) -> Option<u32> {
        let name = name.trim_start_matches("./");
        if let Some(i) = self.files.iter().position(|f| f.path == name) {
            return Some(i as u32);
        }
        let end = format!("/{name}");
        let mut fits = self
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| f.path.ends_with(&end));
        match (fits.next(), fits.next()) {
            (Some((i, _)), None) => Some(i as u32),
            _ => None,
        }
    }

    pub fn languages(&self) -> Vec<(Lang, usize)> {
        let mut m: BTreeMap<Lang, usize> = BTreeMap::new();
        for f in &self.files {
            *m.entry(f.lang).or_default() += 1;
        }
        let mut v: Vec<_> = m.into_iter().collect();
        v.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        v
    }
}
