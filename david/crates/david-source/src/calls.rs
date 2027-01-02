//! Who calls whom.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use serde::Serialize;

use crate::model::*;
use crate::tree::Index;

/// A name that fits more functions than this says nothing about the target.
const SAME_NAME: usize = 4;

#[derive(Debug, Default, Clone)]
pub struct Targets {
    pub to: Vec<Fid>,
    /// An import, a type or the class leads there, and not only the name.
    pub exact: bool,
    /// Functions of that name, when they are too many.
    pub candidates: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Edge {
    Exact,
    Name,
}

#[derive(Debug, Serialize)]
pub struct Symbol {
    pub name: String,
    pub at: String,
    pub params: Vec<String>,
    pub calls: usize,
    pub called: usize,
    pub test: bool,
}

#[derive(Debug, Serialize)]
pub struct Neighbour {
    pub depth: usize,
    pub name: String,
    /// Where it is defined.
    pub at: String,
    /// Where the call stands.
    pub call: String,
    pub code: String,
    pub edge: Edge,
}

#[derive(Debug, Default)]
pub struct Found {
    pub start: Vec<String>,
    pub items: Vec<Neighbour>,
    /// Calls that lead out of the tree, or to too many functions.
    pub open: Vec<String>,
    pub truncated: bool,
}

/// Names that every library has, which alone say nothing.
const COMMON: &[&str] = &[
    "get", "set", "add", "push", "pop", "map", "filter", "forEach", "then", "catch", "find",
    "next", "toString", "join", "split", "replace", "append", "update", "close", "open", "read",
    "write", "send", "json", "status", "log", "info", "error", "debug", "warn", "warning",
    "format", "keys", "values", "items", "length", "size", "start", "stop", "run", "call", "apply",
    "bind", "test", "delete", "remove", "has", "contains", "put", "post", "print", "Error",
    "String", "Close", "Get", "Set", "Add", "Write", "Read", "equals", "hashCode", "build",
    "execute", "query", "exec", "save", "create", "all", "first", "one", "copy", "index", "count",
    "strip", "lower", "upper", "encode", "decode", "end", "on", "use", "is", "to", "from", "new",
    "trim", "include", "echo",
];

pub(crate) struct Names {
    funcs: HashMap<String, Vec<Fid>>,
    classes: HashMap<String, Vec<(u32, u32)>>,
    /// Class -> its methods.
    methods: HashMap<(u32, u32), Vec<Fid>>,
    /// Parts of one class in several places, as Go, Rust and C# allow.
    parts: HashMap<(u32, u32), Vec<(u32, u32)>>,
    dirs: HashMap<String, Vec<u32>>,
    paths: HashMap<String, u32>,
}

fn dir(p: &str) -> &str {
    p.rsplit_once('/').map_or("", |(d, _)| d)
}

fn join_path(base: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = base.split('/').filter(|p| !p.is_empty()).collect();
    for p in rel.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

const MAKERS: &[&str] = &[
    "constructor",
    "__init__",
    "__construct",
    "initialize",
    "new",
];

impl Names {
    fn of(x: &Index) -> Self {
        let mut n = Self {
            funcs: HashMap::new(),
            classes: HashMap::new(),
            methods: HashMap::new(),
            parts: HashMap::new(),
            dirs: HashMap::new(),
            paths: HashMap::new(),
        };
        for (i, f) in x.files.iter().enumerate() {
            let i = i as u32;
            n.paths.insert(f.path.clone(), i);
            n.dirs.entry(dir(&f.path).to_string()).or_default().push(i);
            for (j, c) in f.classes.iter().enumerate() {
                n.classes
                    .entry(c.name.clone())
                    .or_default()
                    .push((i, j as u32));
            }
            for (j, g) in f.funcs.iter().enumerate() {
                if g.module || g.anon {
                    continue;
                }
                let id = Fid(i, j as u32);
                n.funcs.entry(g.name.clone()).or_default().push(id);
                if let Some(c) = g.class {
                    n.methods.entry((i, c)).or_default().push(id);
                }
            }
        }
        let mut same: HashMap<(&str, &str), Vec<(u32, u32)>> = HashMap::new();
        for (i, f) in x.files.iter().enumerate() {
            if matches!(f.lang, Lang::Go | Lang::Rust | Lang::CSharp) {
                for (j, c) in f.classes.iter().enumerate() {
                    same.entry((dir(&f.path), &c.name))
                        .or_default()
                        .push((i as u32, j as u32));
                }
            }
        }
        for all in same.into_values().filter(|v| v.len() > 1) {
            for c in &all {
                n.parts.insert(*c, all.clone());
            }
        }
        n
    }

    fn parts(&self, c: (u32, u32)) -> Vec<(u32, u32)> {
        self.parts.get(&c).cloned().unwrap_or_else(|| vec![c])
    }

    /// The files an import names.
    pub(crate) fn module(&self, x: &Index, from: u32, m: &str) -> Vec<u32> {
        let f = &x.files[from as usize];
        let here = dir(&f.path);
        match f.lang {
            Lang::JavaScript | Lang::TypeScript => {
                let base = if m.starts_with('.') {
                    join_path(here, m)
                } else if let Some(r) = m.strip_prefix("@/").or(m.strip_prefix("~/")) {
                    let all = ["src/", "", "app/"];
                    return all
                        .iter()
                        .find_map(|a| self.js(&format!("{a}{r}")))
                        .into_iter()
                        .collect();
                } else {
                    return Vec::new();
                };
                self.js(&base).into_iter().collect()
            }
            Lang::Python => {
                let dots = m.chars().take_while(|c| *c == '.').count();
                let rest = m[dots..].replace('.', "/");
                let base = if dots > 0 {
                    let mut d = here;
                    for _ in 1..dots {
                        d = dir(d);
                    }
                    join_path(d, &rest)
                } else {
                    rest
                };
                let want = [format!("{base}.py"), join_path(&base, "__init__.py")];
                // The root of the packages need not be the root of the tree.
                let mut up = here;
                loop {
                    for w in &want {
                        let p = if dots > 0 {
                            w.clone()
                        } else {
                            join_path(up, w)
                        };
                        if let Some(i) = self.paths.get(&p) {
                            return vec![*i];
                        }
                    }
                    if up.is_empty() || dots > 0 {
                        return Vec::new();
                    }
                    up = dir(up);
                }
            }
            Lang::Go => {
                // example.com/app/internal/web is the folder internal/web.
                let mut p = m;
                loop {
                    if let Some(d) = self.dirs.get(p) {
                        return d
                            .iter()
                            .copied()
                            .filter(|i| x.files[*i as usize].lang == Lang::Go)
                            .collect();
                    }
                    let Some((_, rest)) = p.split_once('/') else {
                        return Vec::new();
                    };
                    p = rest;
                }
            }
            _ => Vec::new(),
        }
    }

    fn js(&self, base: &str) -> Option<u32> {
        let stem = base.strip_suffix(".js").unwrap_or(base);
        let mut all = vec![base.to_string()];
        for e in ["js", "ts", "tsx", "jsx", "mjs", "cjs"] {
            all.push(format!("{stem}.{e}"));
            all.push(format!("{base}/index.{e}"));
        }
        all.iter().find_map(|p| self.paths.get(p).copied())
    }

    /// The class of that name that is nearest to a file.
    pub(crate) fn class(&self, x: &Index, from: u32, name: &str) -> Option<(u32, u32)> {
        let all = self.classes.get(name)?;
        let lang = x.files[from as usize].lang;
        let here = &x.files[from as usize].path;
        let same = |c: &&(u32, u32)| x.files[c.0 as usize].lang == lang;
        all.iter()
            .filter(same)
            .max_by_key(|c| {
                let p = &x.files[c.0 as usize].path;
                (
                    c.0 == from,
                    p.bytes()
                        .zip(here.bytes())
                        .take_while(|(a, b)| a == b)
                        .count(),
                )
            })
            .copied()
    }

    pub(crate) fn method(&self, x: &Index, c: (u32, u32), name: &str) -> Vec<Fid> {
        self.method_in(x, c, name, 0)
    }

    fn method_in(&self, x: &Index, c: (u32, u32), name: &str, d: usize) -> Vec<Fid> {
        let own: Vec<Fid> = self
            .parts(c)
            .iter()
            .filter_map(|p| self.methods.get(p))
            .flatten()
            .filter(|f| x.func(**f).name == name)
            .copied()
            .collect();
        if !own.is_empty() || d > 6 {
            return own;
        }
        for b in &x.files[c.0 as usize].classes[c.1 as usize].bases {
            if let Some(b) = self.class(x, c.0, b).filter(|b| *b != c) {
                let got = self.method_in(x, b, name, d + 1);
                if !got.is_empty() {
                    return got;
                }
            }
        }
        // An interface: whoever implements it.
        let cname = &x.files[c.0 as usize].classes[c.1 as usize].name;
        let mut out = Vec::new();
        if d == 0 {
            for (k, all) in &self.methods {
                if x.files[k.0 as usize].classes[k.1 as usize]
                    .bases
                    .contains(cname)
                {
                    out.extend(all.iter().filter(|f| x.func(**f).name == name));
                }
            }
            out.sort();
            out.truncate(SAME_NAME);
        }
        out
    }

    fn maker(&self, x: &Index, c: (u32, u32)) -> Vec<Fid> {
        let name = &x.files[c.0 as usize].classes[c.1 as usize].name;
        MAKERS
            .iter()
            .copied()
            .chain([name.as_str()])
            .map(|m| self.method(x, c, m))
            .find(|v| !v.is_empty())
            .unwrap_or_default()
    }

    pub(crate) fn in_file(&self, x: &Index, file: u32, name: &str) -> Vec<Fid> {
        self.funcs
            .get(name)
            .into_iter()
            .flatten()
            .filter(|f| f.0 == file)
            .filter(|f| x.func(**f).class.is_none() || x.files[file as usize].lang != Lang::Python)
            .copied()
            .collect()
    }

    /// What a module gives when it is used as a function.
    fn main_of(&self, x: &Index, file: u32, called: &str) -> Vec<Fid> {
        let f = &x.files[file as usize];
        let own = |g: &Func| {
            g.name == "exports" || g.name == "default" || f.line(g.line).contains("export default")
        };
        let all: Vec<Fid> = f
            .funcs
            .iter()
            .enumerate()
            .filter(|(_, g)| !g.module && !g.anon && g.class.is_none() && own(g))
            .map(|(i, _)| Fid(file, i as u32))
            .collect();
        if all.is_empty() {
            self.in_file(x, file, called)
        } else {
            all
        }
    }

    /// What `path` means where it stands. `func` is the function around it.
    pub(crate) fn resolve(&self, x: &Index, at: Fid, class: Option<u32>, path: &str) -> Targets {
        let f = x.file(at);
        let exact = |to: Vec<Fid>| Targets {
            to,
            exact: true,
            candidates: 0,
        };
        let parts: Vec<&str> = path.split('.').collect();
        let name = *parts.last().unwrap_or(&"");
        if name.is_empty() {
            return Targets::default();
        }
        let same = || Vec::from_iter(class.map(|c| (at.0, c)));
        match &parts[..] {
            [_] => {
                let implied = !matches!(
                    f.lang,
                    Lang::Python
                        | Lang::JavaScript
                        | Lang::TypeScript
                        | Lang::Go
                        | Lang::Rust
                        | Lang::Php
                );
                if implied {
                    for c in same() {
                        let got = self.method(x, c, name);
                        if !got.is_empty() {
                            return exact(got);
                        }
                    }
                }
                let mut got = self.in_file(x, at.0, name);
                if got.len() > 1 {
                    got.retain(|g| x.func(*g).class.is_none());
                }
                if !got.is_empty() {
                    return exact(got);
                }
                if let Some(i) = f.imports.get(name) {
                    for m in self.module(x, at.0, &i.module) {
                        let got = match &i.name {
                            Some(n) => self.exported(x, m, n),
                            None => self.main_of(x, m, name),
                        };
                        if !got.is_empty() {
                            return exact(got);
                        }
                    }
                }
                if let Some(c) = self.class(x, at.0, name) {
                    let got = self.maker(x, c);
                    return if got.is_empty() {
                        Targets::default()
                    } else {
                        exact(got)
                    };
                }
                if f.lang == Lang::Go {
                    let near = self.dirs.get(dir(&f.path)).into_iter().flatten();
                    let got: Vec<Fid> = near
                        .flat_map(|i| self.in_file(x, *i, name))
                        .filter(|g| x.func(*g).class.is_none())
                        .collect();
                    if !got.is_empty() {
                        return exact(got);
                    }
                }
                // A name from a library.
                if f.imports.contains_key(name) {
                    return Targets::default();
                }
                self.by_name(x, at, name, false)
            }
            ["this" | "super" | "base", _] => {
                for c in same() {
                    let got = self.method(x, c, name);
                    if !got.is_empty() {
                        return exact(got);
                    }
                }
                self.by_name(x, at, name, true)
            }
            [recv @ .., _] => {
                let own = recv[0] == "this";
                let var = recv[usize::from(own)..].join(".");
                let kind = (!own)
                    .then(|| {
                        let t = |g: &Func| g.types.get(&var).cloned();
                        t(x.func(at)).or_else(|| t(&f.funcs[0]))
                    })
                    .flatten()
                    .or_else(|| {
                        let all = self.parts((at.0, class?));
                        let t = |c: &(u32, u32)| {
                            x.files[c.0 as usize].classes[c.1 as usize]
                                .types
                                .get(&var)
                                .cloned()
                        };
                        all.iter().find_map(t)
                    });
                if let Some(k) = kind {
                    if let Some(c) = self.class(x, at.0, &k) {
                        let got = self.method(x, c, name);
                        if !got.is_empty() {
                            return exact(got);
                        }
                    } else {
                        // Its type is known, and is none of this tree.
                        return Targets::default();
                    }
                }
                if let Some(i) = f.imports.get(recv[0]) {
                    let mut files = self.module(x, at.0, &i.module);
                    if let Some(n) = &i.name {
                        // from app import orders
                        let sub = format!(
                            "{}{}{n}",
                            i.module,
                            if i.module.ends_with('.') { "" } else { "." }
                        );
                        if f.lang == Lang::Python {
                            files.extend(self.module(x, at.0, &sub));
                        }
                        if let Some(c) = self.class(x, at.0, n) {
                            let got = self.method(x, c, name);
                            if !got.is_empty() {
                                return exact(got);
                            }
                        }
                    }
                    for m in &files {
                        let got = self.exported(x, *m, name);
                        if !got.is_empty() {
                            return exact(got);
                        }
                    }
                    if files.is_empty()
                        && !matches!(f.lang, Lang::Java | Lang::Php | Lang::CSharp | Lang::Rust)
                    {
                        return Targets::default();
                    }
                }
                if recv.len() == 1
                    && let Some(c) = self.class(x, at.0, recv[0])
                {
                    let got = self.method(x, c, name);
                    if !got.is_empty() {
                        return exact(got);
                    }
                }
                self.by_name(x, at, name, true)
            }
            [] => Targets::default(),
        }
    }

    fn exported(&self, x: &Index, file: u32, name: &str) -> Vec<Fid> {
        let got = self.in_file(x, file, name);
        if !got.is_empty() {
            return got;
        }
        if let Some(c) = x.files[file as usize]
            .classes
            .iter()
            .position(|c| c.name == name)
        {
            return self.maker(x, (file, c as u32));
        }
        // Passed on from another module, one step.
        if let Some(i) = x.files[file as usize].imports.get(name) {
            for m in self.module(x, file, &i.module) {
                let got = self.in_file(x, m, i.name.as_deref().unwrap_or(name));
                if !got.is_empty() {
                    return got;
                }
            }
        }
        Vec::new()
    }

    fn by_name(&self, x: &Index, at: Fid, name: &str, method: bool) -> Targets {
        if COMMON.contains(&name) || name.len() < 3 {
            return Targets::default();
        }
        let lang = x.file(at).lang;
        let kin = |l: Lang| match l {
            Lang::TypeScript => Lang::JavaScript,
            Lang::Cpp => Lang::C,
            l => l,
        };
        let to: Vec<Fid> = self
            .funcs
            .get(name)
            .into_iter()
            .flatten()
            .filter(|f| {
                kin(x.file(**f).lang) == kin(lang) && (!x.file(**f).test || x.file(at).test)
            })
            .filter(|f| method || x.func(**f).class.is_none())
            .copied()
            .collect();
        if to.len() > SAME_NAME {
            return Targets {
                candidates: to.len(),
                ..Default::default()
            };
        }
        Targets {
            to,
            exact: false,
            candidates: 0,
        }
    }
}

impl Index {
    pub(crate) fn names(&self) -> Names {
        Names::of(self)
    }

    pub(crate) fn link(&mut self) {
        let names = Names::of(self);
        let mut targets = HashMap::new();
        for (i, f) in self.files.iter().enumerate() {
            for (j, s) in f.calls.iter().enumerate() {
                let t = names.resolve(self, Fid(i as u32, s.func), s.class, &s.callee);
                if !t.to.is_empty() || t.candidates > 0 {
                    targets.insert((i as u32, j as u32), t);
                }
            }
        }
        let mut callers: HashMap<Fid, Vec<(u32, u32)>> = HashMap::new();
        for (site, t) in &targets {
            for f in &t.to {
                callers.entry(*f).or_default().push(*site);
            }
        }
        for v in callers.values_mut() {
            v.sort_unstable();
        }
        (self.targets, self.callers) = (targets, callers);
    }

    /// Functions by name, `Class.name`, or `file:line`.
    pub fn lookup(&self, want: &str) -> Vec<Fid> {
        let want = want.trim();
        if let Some((file, line)) = want.rsplit_once(':')
            && let Ok(line) = line.parse::<u32>()
        {
            return self
                .find_file(file)
                .map(|f| self.around(f, line))
                .into_iter()
                .collect();
        }
        let plain = want.replace("::", ".").replace("->", ".");
        let all: Vec<Fid> = self.fids().filter(|f| !self.func(*f).module).collect();
        let fits = |low: bool| -> Vec<Fid> {
            let same = |a: &str, b: &str| {
                if low {
                    a.eq_ignore_ascii_case(b)
                } else {
                    a == b
                }
            };
            all.iter()
                .filter(|f| same(&self.func(**f).name, &plain) || same(&self.name(**f), &plain))
                .copied()
                .collect()
        };
        let exact = fits(false);
        if exact.is_empty() { fits(true) } else { exact }
    }

    /// Functions and classes whose name holds a text.
    pub fn symbols(&self, want: &str, under: &str) -> Vec<Symbol> {
        let want = want.trim().to_lowercase();
        let mut out: Vec<(u8, Symbol)> = Vec::new();
        for f in self.fids() {
            let (file, func) = (self.file(f), self.func(f));
            if func.module || func.anon || !file.path.starts_with(under) {
                continue;
            }
            let name = self.name(f);
            let low = name.to_lowercase();
            if !low.contains(&want) {
                continue;
            }
            let last = func.name.to_lowercase();
            let rank = if low == want || last == want {
                0
            } else if last.starts_with(&want) {
                1
            } else {
                2
            };
            let of = |s: &&Site| s.func == f.1;
            out.push((
                rank + 3 * u8::from(file.test),
                Symbol {
                    name,
                    at: self.at(f),
                    params: func.params.iter().map(|p| p.text.clone()).collect(),
                    calls: file.calls.iter().filter(of).count(),
                    called: self.callers.get(&f).map_or(0, Vec::len),
                    test: file.test,
                },
            ));
        }
        for file in self.files.iter().filter(|f| f.path.starts_with(under)) {
            for c in &file.classes {
                if c.name.to_lowercase().contains(&want) {
                    let rank = u8::from(c.name.to_lowercase() != want) * 2;
                    out.push((
                        rank + 3 * u8::from(file.test),
                        Symbol {
                            name: format!("class {}", c.name),
                            at: format!("{}:{}", file.path, c.line),
                            params: c.bases.clone(),
                            calls: 0,
                            called: 0,
                            test: file.test,
                        },
                    ));
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.at.cmp(&b.1.at)));
        out.into_iter().map(|(_, s)| s).collect()
    }

    pub fn neighbours(&self, start: &[Fid], callers: bool, depth: usize, max: usize) -> Found {
        let mut out = Found {
            start: start
                .iter()
                .map(|f| format!("{} at {}", self.name(*f), self.at(*f)))
                .collect(),
            ..Default::default()
        };
        let mut seen: HashSet<Fid> = start.iter().copied().collect();
        let mut queue: VecDeque<(Fid, usize)> = start.iter().map(|f| (*f, 1)).collect();
        let mut open: BTreeMap<String, String> = BTreeMap::new();
        while let Some((f, d)) = queue.pop_front() {
            let mut next: Vec<(Fid, (u32, u32), bool)> = Vec::new();
            if callers {
                for s in self.callers.get(&f).into_iter().flatten() {
                    let site = &self.files[s.0 as usize].calls[s.1 as usize];
                    next.push((self.named(Fid(s.0, site.func)), *s, self.targets[s].exact));
                }
            } else {
                let file = self.file(f);
                for (j, s) in file.calls.iter().enumerate() {
                    if self.named(Fid(f.0, s.func)) != f {
                        continue;
                    }
                    let id = (f.0, j as u32);
                    match self.targets.get(&id) {
                        Some(t) if !t.to.is_empty() => {
                            next.extend(t.to.iter().map(|g| (*g, id, t.exact)));
                        }
                        t if d == 1 && !s.callee.is_empty() => {
                            let many = t.map_or(0, |t| t.candidates);
                            let what = if many > 0 {
                                format!("{} (fits {many} functions)", s.callee)
                            } else {
                                s.callee.clone()
                            };
                            open.entry(what)
                                .or_insert(format!("{}:{}", file.path, s.line));
                        }
                        _ => {}
                    }
                }
            }
            for (g, s, exact) in next {
                if !seen.insert(g) {
                    continue;
                }
                if out.items.len() >= max {
                    out.truncated = true;
                    break;
                }
                let file = &self.files[s.0 as usize];
                let line = file.calls[s.1 as usize].line;
                out.items.push(Neighbour {
                    depth: d,
                    name: self.name(g),
                    at: self.at(g),
                    call: format!("{}:{line}", file.path),
                    code: short(file.line(line), 140),
                    edge: if exact { Edge::Exact } else { Edge::Name },
                });
                if d < depth {
                    queue.push_back((g, d + 1));
                }
            }
        }
        out.open = open
            .into_iter()
            .map(|(w, at)| format!("{w} at {at}"))
            .collect();
        out
    }

    /// A function without a name counts as part of the one around it.
    pub(crate) fn named(&self, f: Fid) -> Fid {
        let func = self.func(f);
        if !func.anon {
            return f;
        }
        let file = self.file(f);
        let i = (0..file.funcs.len())
            .filter(|i| {
                let g = &file.funcs[*i];
                !g.anon && (g.module || (g.line <= func.line && func.end <= g.end))
            })
            .min_by_key(|i| file.funcs[*i].end - file.funcs[*i].line.min(file.funcs[*i].end))
            .unwrap_or(0);
        Fid(f.0, i as u32)
    }
}
