//! Reads a web app's JavaScript for what it talks to: API endpoints with their
//! methods and parameters, client-side routes, GraphQL operations, and the
//! further script files that a bundler loads only when they are needed.
//!
//! The code is split into tokens, never run. Bundlers name lazy files with a
//! small function (`e => "js/" + e + "." + {7: "a1b2"}[e] + ".js"`); those are
//! worked out for every file they can name.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use url::Url;

const MAX_PATH: usize = 300;
/// Files one script may name.
const MAX_FILES: usize = 1_000;
/// Ids kept for other scripts' naming functions, and such functions.
const MAX_LOADS: usize = 500;
const MAX_NAMERS: usize = 10;
const MAX_DEPTH: usize = 40;
/// Reading a script of several megabytes takes well under a second.
const MAX_TIME: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// The target of a request the code makes.
    Call,
    WebSocket,
    /// A path that appears in the code.
    Mention,
    /// A page of the app itself, handled in the browser.
    Route,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Uses {
    pub methods: BTreeSet<String>,
    pub params: BTreeSet<String>,
}

#[derive(Debug, Default)]
pub struct Found {
    /// By kind and by path or absolute URL. Values filled in at run time are
    /// shown as `{name}`.
    pub endpoints: BTreeMap<(Kind, String), Uses>,
    /// Such as `mutation DeleteUser`.
    pub graphql: BTreeSet<String>,
    /// Values given to names such as `baseURL`.
    pub bases: BTreeSet<String>,
    /// Further scripts, as absolute URLs, in the order found.
    pub scripts: Vec<Url>,
    pub source_map: Option<Url>,
    /// Functions here that name files by id, for ids used in other scripts.
    pub namers: Vec<Namer>,
    /// Ids of lazy files this script loads.
    pub loads: BTreeSet<String>,
    /// Reading took too long and stopped early.
    pub partial: bool,
}

// ---------- tokens ----------

#[derive(Debug, Clone, PartialEq)]
enum Tok<'a> {
    Id(&'a str),
    Num(&'a str),
    Str(String),
    Tpl(Template<'a>),
    Regex,
    P(u8),
    /// `=>`
    Arrow,
    /// `==` or `===`
    Eq,
    /// `||` or `??`
    Or,
}

#[derive(Debug, Clone, PartialEq, Default)]
struct Template<'a> {
    /// The text, with `{name}` in place of each `${...}`.
    shown: String,
    /// Each `${...}` with the text before it.
    holes: Vec<(String, &'a str)>,
    tail: String,
}

struct Lexed<'a> {
    toks: Vec<Tok<'a>>,
    /// Code inside `${...}`, read on its own.
    inner: Vec<&'a str>,
    map: Option<&'a str>,
}

fn is_id(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Reads a quoted string from just after its quote. Returns the text and the
/// position after the closing quote, or `None` if the line ends first.
fn quoted(src: &str, start: usize, quote: u8) -> Option<(String, usize)> {
    let b = src.as_bytes();
    let (mut i, mut from) = (start, start);
    let mut out = String::new();
    loop {
        match *b.get(i)? {
            c if c == quote => {
                out.push_str(&src[from..i]);
                return Some((out, i + 1));
            }
            b'\n' => return None,
            b'\\' => {
                out.push_str(&src[from..i]);
                i = escape(src, i + 1, &mut out)?;
                from = i;
            }
            _ => i += 1,
        }
    }
}

/// Adds the character an escape stands for; `i` is just after the backslash.
fn escape(src: &str, i: usize, out: &mut String) -> Option<usize> {
    let c = src[i..].chars().next()?;
    let hex = |from: usize, to: usize| {
        let v = u32::from_str_radix(src.get(from..to)?, 16).ok()?;
        Some((char::from_u32(v)?, to))
    };
    let special = match c {
        'x' => hex(i + 1, i + 3),
        'u' if src[i + 1..].starts_with('{') => src[i + 2..]
            .find('}')
            .and_then(|n| hex(i + 2, i + 2 + n))
            .map(|(c, end)| (c, end + 1)),
        'u' => hex(i + 1, i + 5),
        _ => None,
    };
    let (c, end) = special.unwrap_or_else(|| {
        let plain = match c {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            c => c,
        };
        (plain, i + c.len_utf8())
    });
    out.push(c);
    Some(end)
}

/// The end of the `${...}` whose code starts at `i`.
fn hole_end(src: &str, mut i: usize, depth: usize) -> Option<usize> {
    let b = src.as_bytes();
    let mut open = 0usize;
    loop {
        match *b.get(i)? {
            b'}' if open == 0 => return Some(i),
            b'}' => open -= 1,
            b'{' => open += 1,
            q @ (b'"' | b'\'') => {
                if let Some((_, end)) = quoted(src, i + 1, q) {
                    i = end;
                    continue;
                }
            }
            b'`' if depth < MAX_DEPTH => {
                i = template(src, i + 1, depth + 1)?.1;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
}

fn template(src: &str, start: usize, depth: usize) -> Option<(Template<'_>, usize)> {
    let b = src.as_bytes();
    let (mut i, mut from) = (start, start);
    let mut out = Template::default();
    let mut text = String::new();
    loop {
        match *b.get(i)? {
            b'`' => {
                text.push_str(&src[from..i]);
                out.shown.push_str(&text);
                out.tail = text;
                return Some((out, i + 1));
            }
            b'\\' => {
                text.push_str(&src[from..i]);
                i = escape(src, i + 1, &mut text)?;
                from = i;
            }
            b'$' if b.get(i + 1) == Some(&b'{') => {
                text.push_str(&src[from..i]);
                let end = hole_end(src, i + 2, depth)?;
                let code = &src[i + 2..end];
                out.shown.push_str(&text);
                out.shown.push_str(&hole(last_name(code)));
                out.holes.push((std::mem::take(&mut text), code));
                i = end + 1;
                from = i;
            }
            _ => i += 1,
        }
    }
}

/// The last name in an expression, which usually says what it is.
fn last_name(code: &str) -> &str {
    code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
        .rfind(|w| w.starts_with(|c: char| !c.is_ascii_digit()))
        .unwrap_or("")
}

fn hole(name: &str) -> String {
    // A minified name says nothing.
    if name.len() < 2 || name.len() > 40 || name == "toString" {
        "{x}".into()
    } else {
        format!("{{{name}}}")
    }
}

/// Broken or hostile code can make many scans run to its end for nothing, so
/// past the deadline a failed scan ends the reading.
fn lex(src: &str, deadline: Instant) -> Lexed<'_> {
    let b = src.as_bytes();
    let mut out = Lexed {
        toks: Vec::new(),
        inner: Vec::new(),
        map: None,
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        match c {
            _ if c.is_ascii_whitespace() => i += 1,
            b'/' if next == Some(b'/') => {
                let end = src[i..].find('\n').map_or(src.len(), |n| i + n);
                if let Some(u) = src[i..end].split_once("sourceMappingURL=") {
                    out.map = Some(u.1.trim());
                }
                i = end;
            }
            b'/' if next == Some(b'*') => {
                i = src[i + 2..].find("*/").map_or(src.len(), |n| i + n + 4);
            }
            b'"' | b'\'' => match quoted(src, i + 1, c) {
                Some((s, end)) => {
                    out.toks.push(Tok::Str(s));
                    i = end;
                }
                // An apostrophe in markup, or broken code.
                None if Instant::now() > deadline => break,
                None => i += 1,
            },
            b'`' => match template(src, i + 1, 0) {
                Some((t, end)) => {
                    let code = t.holes.iter().map(|h| h.1);
                    out.inner
                        .extend(code.filter(|c| c.contains(['"', '\'', '`'])));
                    // Minifiers write plain strings this way too.
                    out.toks.push(if t.holes.is_empty() {
                        Tok::Str(t.shown)
                    } else {
                        Tok::Tpl(t)
                    });
                    i = end;
                }
                None if Instant::now() > deadline => break,
                None => i += 1,
            },
            b'/' => {
                let divides = match out.toks.last() {
                    Some(Tok::Id(w)) => !matches!(*w, "return" | "typeof" | "case" | "in" | "of"),
                    Some(Tok::P(p)) => matches!(p, b')' | b']' | b'}'),
                    Some(Tok::Arrow | Tok::Eq | Tok::Or) | None => false,
                    Some(_) => true,
                };
                match (!divides).then(|| regex_end(b, i + 1)).flatten() {
                    Some(end) => {
                        out.toks.push(Tok::Regex);
                        i = end;
                    }
                    None => {
                        out.toks.push(Tok::P(c));
                        i += 1;
                    }
                }
            }
            _ if is_id(c) => {
                let start = i;
                while i < b.len() && is_id(b[i]) {
                    i += 1;
                }
                let w = &src[start..i];
                out.toks.push(if c.is_ascii_digit() {
                    Tok::Num(w)
                } else {
                    Tok::Id(w)
                });
            }
            b'=' if next == Some(b'>') => {
                out.toks.push(Tok::Arrow);
                i += 2;
            }
            b'=' if next == Some(b'=') => {
                out.toks.push(Tok::Eq);
                i += if b.get(i + 2) == Some(&b'=') { 3 } else { 2 };
            }
            b'|' | b'?' if next == Some(c) => {
                out.toks.push(Tok::Or);
                i += 2;
            }
            _ => {
                out.toks.push(Tok::P(c));
                i += 1;
            }
        }
    }
    out
}

fn regex_end(b: &[u8], mut i: usize) -> Option<usize> {
    let mut class = false;
    loop {
        match *b.get(i)? {
            b'\n' => return None,
            b'\\' => i += 1,
            b'[' => class = true,
            b']' => class = false,
            b'/' if !class => {
                i += 1;
                while b.get(i).is_some_and(|c| c.is_ascii_alphabetic()) {
                    i += 1;
                }
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
}

// ---------- names of lazy files ----------

/// Names a bundler's files by their ids.
#[derive(Debug)]
pub struct Namer {
    expr: Expr,
    script: Url,
    public: Option<String>,
}

impl Namer {
    /// The address of the file with this id, if the function names one.
    pub fn file(&self, id: &str) -> Option<Url> {
        let f = self.expr.eval(id).filter(|f| is_script(f))?;
        let public = self.public.as_deref();
        match public.and_then(|p| self.script.join(p).ok()) {
            Some(b) => b.join(&f).ok(),
            None => beside(&self.script, &f).or_else(|| self.script.join(&f).ok()),
        }
    }
}

/// The part of JavaScript that bundlers use to name files.
#[derive(Debug)]
enum Expr {
    Text(String),
    /// The function's parameter: the file's id.
    Param,
    /// `{7: "a1b2"}[e]`
    Look(BTreeMap<String, String>),
    Join(Vec<Expr>),
    /// The first that has a value.
    Or(Vec<Expr>),
    /// `e === 7 ? "a" : e === 8 ? "b" : "c"`
    Choose(Vec<(String, Expr)>, Box<Expr>),
}

struct Parser<'t, 'a> {
    t: &'t [Tok<'a>],
    i: usize,
    param: &'a str,
    ids: BTreeSet<String>,
    depth: usize,
    deadline: Instant,
}

impl<'a> Parser<'_, 'a> {
    fn eat(&mut self, want: &Tok) -> Option<()> {
        (self.t.get(self.i) == Some(want)).then(|| self.i += 1)
    }

    /// `if (e === 7) return "a"; return ...`
    fn body(&mut self) -> Option<Expr> {
        let mut cases = Vec::new();
        while self.eat(&Tok::Id("if")).is_some() {
            self.eat(&Tok::P(b'('))?;
            let id = self.compare()?;
            self.eat(&Tok::P(b')'))?;
            self.eat(&Tok::Id("return"))?;
            cases.push((id, self.expr()?));
            self.eat(&Tok::P(b';'))?;
        }
        self.eat(&Tok::Id("return"))?;
        let last = self.expr()?;
        Some(if cases.is_empty() {
            last
        } else {
            Expr::Choose(cases, Box::new(last))
        })
    }

    /// `e === 7` or `7 === e`: the id compared with.
    fn compare(&mut self) -> Option<String> {
        let id = match self.t.get(self.i..self.i + 3)? {
            [Tok::Id(p), Tok::Eq, v] | [v, Tok::Eq, Tok::Id(p)] if *p == self.param => literal(v)?,
            _ => return None,
        };
        self.i += 3;
        self.ids.insert(id.clone());
        Some(id)
    }

    fn expr(&mut self) -> Option<Expr> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return None;
        }
        // A long chain of choices is a loop here, so it cannot exhaust the stack.
        let mut cases = Vec::new();
        let last = loop {
            let start = self.i;
            if let Some(id) = self.compare()
                && self.eat(&Tok::P(b'?')).is_some()
            {
                let then = self.expr()?;
                self.eat(&Tok::P(b':'))?;
                cases.push((id, then));
                continue;
            }
            self.i = start;
            break self.or()?;
        };
        self.depth -= 1;
        Some(if cases.is_empty() {
            last
        } else {
            Expr::Choose(cases, Box::new(last))
        })
    }

    fn or(&mut self) -> Option<Expr> {
        let mut any = vec![self.sum()?];
        while self.eat(&Tok::Or).is_some() {
            any.push(self.sum()?);
        }
        Some(if any.len() == 1 {
            any.remove(0)
        } else {
            Expr::Or(any)
        })
    }

    fn sum(&mut self) -> Option<Expr> {
        let mut parts = vec![self.value()?];
        while self.eat(&Tok::P(b'+')).is_some() {
            parts.push(self.value()?);
        }
        Some(if parts.len() == 1 {
            parts.remove(0)
        } else {
            Expr::Join(parts)
        })
    }

    fn value(&mut self) -> Option<Expr> {
        let tok = self.t.get(self.i)?;
        self.i += 1;
        Some(match tok {
            Tok::Str(s) => Expr::Text(s.clone()),
            Tok::Tpl(t) => {
                let mut out = Vec::new();
                for (text, code) in &t.holes {
                    let toks = lex(code, self.deadline).toks;
                    let mut p = Parser {
                        t: &toks,
                        i: 0,
                        param: self.param,
                        ids: BTreeSet::new(),
                        depth: self.depth,
                        deadline: self.deadline,
                    };
                    out.push(Expr::Text(text.clone()));
                    out.push(p.expr()?);
                    if p.i != toks.len() {
                        return None;
                    }
                    self.ids.append(&mut p.ids);
                }
                out.push(Expr::Text(t.tail.clone()));
                Expr::Join(out)
            }
            Tok::Id(p) if *p == self.param => Expr::Param,
            // `o.p + ...`: the public path, which is added when resolving.
            Tok::Id(_) if self.t.get(self.i..self.i + 2) == Some(&[Tok::P(b'.'), Tok::Id("p")]) => {
                self.i += 2;
                Expr::Text(String::new())
            }
            Tok::P(b'(') => {
                // `({7: "a"})[e]`
                if self.t.get(self.i) == Some(&Tok::P(b'{')) {
                    let start = self.i;
                    self.i += 1;
                    if let Some(map) = self.table()
                        && self.eat(&Tok::P(b')')).is_some()
                        && self.index().is_some()
                    {
                        return Some(self.look(map));
                    }
                    self.i = start;
                }
                let e = self.expr()?;
                self.eat(&Tok::P(b')'))?;
                e
            }
            Tok::P(b'{') => {
                let map = self.table()?;
                self.index()?;
                self.look(map)
            }
            _ => return None,
        })
    }

    fn look(&mut self, map: BTreeMap<String, String>) -> Expr {
        self.ids.extend(map.keys().cloned());
        Expr::Look(map)
    }

    /// `[e]`
    fn index(&mut self) -> Option<()> {
        self.eat(&Tok::P(b'['))?;
        self.eat(&Tok::Id(self.param))?;
        self.eat(&Tok::P(b']'))
    }

    /// The rest of `{7: "a", b: "c"}`.
    fn table(&mut self) -> Option<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        loop {
            if self.eat(&Tok::P(b'}')).is_some() {
                return Some(map);
            }
            let [k, Tok::P(b':'), v] = self.t.get(self.i..self.i + 3)? else {
                return None;
            };
            map.insert(literal(k)?, literal(v)?);
            self.i += 3;
            let _ = self.eat(&Tok::P(b','));
        }
    }
}

fn literal(t: &Tok) -> Option<String> {
    match t {
        Tok::Str(s) => Some(s.clone()),
        // Minifiers write 14000 as 14e3.
        Tok::Num(n) => Some(match n.split_once('e') {
            Some((m, e)) if !n.starts_with("0x") => {
                let m: u64 = m.parse().ok()?;
                m.checked_mul(10u64.checked_pow(e.parse().ok()?)?)?
                    .to_string()
            }
            _ => n.to_string(),
        }),
        Tok::Id(n) => Some(n.to_string()),
        _ => None,
    }
}

impl Expr {
    fn eval(&self, id: &str) -> Option<String> {
        match self {
            Expr::Text(s) => Some(s.clone()),
            Expr::Param => Some(id.into()),
            Expr::Look(m) => m.get(id).cloned(),
            Expr::Join(parts) => parts.iter().map(|p| p.eval(id)).collect(),
            Expr::Or(any) => any.iter().find_map(|e| e.eval(id)),
            Expr::Choose(cases, last) => match cases.iter().find(|(k, _)| k == id) {
                Some((_, e)) => e.eval(id),
                None => last.eval(id),
            },
        }
    }
}

/// The one-parameter function that starts at `i`, if it names files, and the
/// ids it holds.
fn namer(t: &[Tok], i: usize, deadline: Instant) -> Option<(Expr, BTreeSet<String>)> {
    let (param, at, arrow) = match t.get(i..) {
        Some(
            [
                Tok::Id("function"),
                Tok::P(b'('),
                Tok::Id(p),
                Tok::P(b')'),
                Tok::P(b'{'),
                ..,
            ],
        ) => (*p, i + 5, false),
        Some(
            [
                Tok::Id("function"),
                Tok::Id(_),
                Tok::P(b'('),
                Tok::Id(p),
                Tok::P(b')'),
                Tok::P(b'{'),
                ..,
            ],
        ) => (*p, i + 6, false),
        Some([Tok::Id(p), Tok::Arrow, Tok::P(b'{'), ..]) => (*p, i + 3, false),
        Some([Tok::Id(p), Tok::Arrow, ..]) => (*p, i + 2, true),
        Some([Tok::Id(p), Tok::P(b')'), Tok::Arrow, Tok::P(b'{'), ..]) => (*p, i + 4, false),
        Some([Tok::Id(p), Tok::P(b')'), Tok::Arrow, ..]) => (*p, i + 3, true),
        _ => return None,
    };
    let mut p = Parser {
        t,
        i: at,
        param,
        ids: BTreeSet::new(),
        depth: 0,
        deadline,
    };
    let expr = if arrow { p.expr() } else { p.body() }?;
    // Any id will do when the function has none of its own.
    let sample = p.ids.first().map_or("0", String::as_str);
    let names = |id| expr.eval(id).is_some_and(|f| is_script(&f));
    (names(sample) || p.ids.iter().take(50).any(|id| names(id))).then_some((expr, p.ids))
}

fn is_script(path: &str) -> bool {
    let p = path.split(['?', '#']).next().unwrap_or_default();
    let name = p.rsplit('/').next().unwrap_or_default();
    (name.ends_with(".js") || name.ends_with(".mjs"))
        && !name.starts_with('.')
        && !p.contains("node_modules/")
        && !p.contains(char::is_whitespace)
        && p.len() <= MAX_PATH
}

/// Where a file named without a leading slash is. A bundle's own address
/// usually shows the folder: "static/b.js" named by /app/static/a.js is
/// /app/static/b.js.
fn beside(script: &Url, file: &str) -> Option<Url> {
    let first = file.split_once('/')?.0;
    let folder = script.path().rsplit_once('/')?.0;
    let mut at = 0;
    for part in folder.split('/') {
        if part == first {
            return script.join(&format!("{}{file}", &folder[..at])).ok();
        }
        at += part.len() + 1;
    }
    None
}

// ---------- requests ----------

const VERBS: &[&str] = &[
    "get", "post", "put", "patch", "delete", "del", "head", "options",
];
const SENDERS: &[&str] = &[
    "fetch", "axios", "request", "ajax", "$http", "ky", "got", "$fetch",
];
const STATIC: &[&str] = &[
    "css", "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "woff", "woff2", "ttf",
    "eot", "otf", "map", "js", "mjs", "ts", "tsx", "jsx", "mp4", "webm", "mp3", "vue", "scss",
];

#[derive(Clone, Copy)]
struct View<'t, 'a> {
    t: &'t [Tok<'a>],
}

struct Reader<'t, 'a> {
    v: View<'t, 'a>,
    out: &'t mut Found,
    deadline: Instant,
}

impl View<'_, '_> {
    fn p(&self, i: usize, c: u8) -> bool {
        self.t.get(i) == Some(&Tok::P(c))
    }

    fn text(&self, i: usize) -> Option<&str> {
        match self.t.get(i)? {
            Tok::Str(s) => Some(s),
            Tok::Tpl(t) => Some(&t.shown),
            _ => None,
        }
    }

    fn word(&self, i: usize) -> Option<&str> {
        match self.t.get(i)? {
            Tok::Id(s) => Some(s),
            _ => None,
        }
    }

    /// The position after the bracket that closes the one at `i`.
    fn close(&self, i: usize) -> usize {
        let mut depth = 0usize;
        for n in i..self.t.len().min(i + 4_000) {
            match self.t[n] {
                Tok::P(b'(' | b'[' | b'{') => depth += 1,
                Tok::P(b')' | b']' | b'}') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return n + 1;
                    }
                }
                _ => {}
            }
        }
        self.t.len()
    }

    /// One value of a sum or argument list: its text, and where it ends.
    fn operand(&self, i: usize) -> (String, usize) {
        match self.text(i) {
            Some(s) => self.concats(s.to_string(), i + 1),
            None => self.part(i),
        }
    }

    /// Like `operand`, but not into nested `concat` calls: code could nest
    /// them deep enough to exhaust the stack.
    fn part(&self, i: usize) -> (String, usize) {
        if let Some(s) = self.text(i) {
            return (s.to_string(), i + 1);
        }
        let mut end = i;
        while end < self.t.len() {
            end = match self.t[end] {
                Tok::P(b'(' | b'[' | b'{') => self.close(end),
                Tok::Id(_) | Tok::Num(_) | Tok::P(b'.') => end + 1,
                _ => break,
            };
        }
        let name = self.t[i..end].iter().rev().find_map(|t| match t {
            Tok::Id(w) => Some(*w),
            _ => None,
        });
        (hole(name.unwrap_or("")), end.max(i + 1).min(self.t.len()))
    }

    /// `"/users/".concat(id, "/orders")`, which compilers make of templates.
    fn concats(&self, mut s: String, mut i: usize) -> (String, usize) {
        while self.p(i, b'.') && self.word(i + 1) == Some("concat") && self.p(i + 2, b'(') {
            let end = self.close(i + 2);
            i += 3;
            while i + 1 < end {
                let (part, next) = self.part(i);
                s.push_str(&part);
                i = next;
                if !self.p(i, b',') {
                    break;
                }
                i += 1;
            }
            i = end;
        }
        (s, i)
    }

    /// The whole string that starts at `i`, joins included.
    fn joined(&self, i: usize) -> (String, usize) {
        let (mut s, mut end) = self.operand(i);
        while self.p(end, b'+') && !self.p(end + 1, b'+') && s.len() < 2 * MAX_PATH {
            let (part, next) = self.operand(end + 1);
            s.push_str(&part);
            end = next;
        }
        (s, end)
    }

    /// Keys of the object that opens at `i`, with where each value starts.
    fn keys(&self, i: usize) -> Vec<(String, usize)> {
        let mut out = Vec::new();
        if !self.p(i, b'{') {
            return out;
        }
        let end = self.close(i);
        let mut n = i + 1;
        while n + 1 < end && out.len() < 60 {
            let key = match &self.t[n] {
                Tok::Id(k) => Some(k.to_string()),
                Tok::Str(k) => Some(k.clone()),
                _ => None,
            };
            if let Some(k) = key {
                if self.p(n + 1, b':') {
                    out.push((k, n + 2));
                } else if self.p(n + 1, b',') || self.p(n + 1, b'}') {
                    out.push((k, n));
                }
            }
            while n < end && !self.p(n, b',') {
                n = match self.t[n] {
                    Tok::P(b'(' | b'[' | b'{') => self.close(n),
                    _ => n + 1,
                };
            }
            n += 1;
        }
        out
    }

    /// Adds the method and parameters given in a request's options.
    fn options(&self, i: usize, body_itself: bool, uses: &mut Uses) {
        let keys = self.keys(i);
        let mut told = false;
        for (k, at) in &keys {
            match k.as_str() {
                "method" | "type" => {
                    if let Some(m) = self.text(*at).and_then(method) {
                        uses.methods.insert(m);
                        told = true;
                    }
                }
                "params" | "data" | "body" | "query" | "json" | "form" | "searchParams" => {
                    told = true;
                    // `JSON.stringify({...})`, `new URLSearchParams({...})`
                    let open = (*at..at + 6).find(|n| self.p(*n, b'{') || self.p(*n, b','));
                    let inner = open.map(|n| self.keys(n)).unwrap_or_default();
                    uses.params.extend(inner.into_iter().map(|k| k.0));
                }
                "headers" | "signal" | "credentials" | "url" | "responseType" => told = true,
                _ => {}
            }
        }
        if body_itself && !told {
            uses.params.extend(keys.into_iter().map(|k| k.0));
        }
    }
}

impl Reader<'_, '_> {
    fn add(&mut self, kind: Kind, raw: &str, mut uses: Uses) {
        let Some((path, params)) = tidy(raw, kind != Kind::Mention) else {
            return;
        };
        let api = ["/api/", "/graphql", "/rest/"]
            .iter()
            .any(|a| format!("{path}/").contains(a));
        let kind = if kind == Kind::Route && api {
            Kind::Mention
        } else {
            kind
        };
        uses.params.extend(params);
        uses.params.retain(|p| {
            (1..=60).contains(&p.len()) && !p.contains(|c: char| c.is_whitespace() || c == '{')
        });
        let e = self.out.endpoints.entry((kind, path)).or_default();
        e.methods.extend(uses.methods);
        e.params.extend(uses.params);
    }

    /// Reads the tokens from `i` to `to`; `depth` counts calls inside joins.
    fn read(&mut self, mut i: usize, to: usize, depth: usize) {
        let v = self.v;
        while i < to && Instant::now() < self.deadline {
            if v.text(i).is_none() {
                i += 1;
                continue;
            }
            let (s, end) = v.joined(i);
            self.string(i, end, &s);
            // The join is one string, but calls within it hold their own.
            let mut n = i + 1;
            while n < end {
                let after = match v.t[n] {
                    Tok::P(b'(' | b'[' | b'{') => v.close(n),
                    _ => n + 1,
                };
                if after > n + 1 && depth < 6 && v.word(n - 1) != Some("concat") {
                    self.read(n + 1, after.min(to), depth + 1);
                }
                n = after;
            }
            i = end.max(i + 1);
        }
    }

    fn string(&mut self, i: usize, end: usize, s: &str) {
        let v = self.v;
        if let Some(op) = graphql(s) {
            self.out.graphql.insert(op);
            return;
        }
        if s == "OperationDefinition" {
            self.compiled_graphql(end);
            return;
        }
        let before = |n: usize| i.checked_sub(n);
        let prev = |n: usize| before(n).and_then(|n| v.word(n)).unwrap_or("");
        let after = |n: usize, c: u8| before(n).is_some_and(|n| v.p(n, c));
        let mut uses = Uses::default();

        // `baseURL: "/api/v2"` or `API_URL = "..."`
        if after(1, b':') || after(1, b'=') {
            let key = before(2)
                .and_then(|n| v.word(n).or(v.text(n)))
                .unwrap_or("")
                .to_ascii_lowercase()
                .replace('_', "");
            let base = [
                "baseurl", "apiurl", "apibase", "basepath", "apihost", "endpoint",
            ];
            if base.iter().any(|b| key.ends_with(b))
                && (s.starts_with("http") || s.starts_with('/'))
                && s.len() > 1
                && s.len() <= MAX_PATH
                && !s.contains(char::is_whitespace)
            {
                self.out.bases.insert(s.to_string());
            }
            match key.as_str() {
                "url" | "uri" | "endpoint" if after(1, b':') => {
                    // The object that holds it may give the method and data.
                    let mut depth = 0usize;
                    for n in (i.saturating_sub(400)..i).rev() {
                        match v.t[n] {
                            Tok::P(b')' | b']' | b'}') => depth += 1,
                            Tok::P(b'{') if depth == 0 => {
                                v.options(n, false, &mut uses);
                                break;
                            }
                            Tok::P(b'(' | b'[' | b'{') => depth = depth.saturating_sub(1),
                            _ => {}
                        }
                    }
                    let kind = if uses == Uses::default() {
                        Kind::Mention
                    } else {
                        Kind::Call
                    };
                    return self.add(kind, s, uses);
                }
                "path" | "to" | "href" | "pathname" | "redirect" | "redirectto" => {
                    return self.add(Kind::Route, s, uses);
                }
                _ => {}
            }
        }
        // `xhr.open("POST", "/x")`
        if after(1, b',')
            && after(3, b'(')
            && prev(4) == "open"
            && let Some(m) = before(2).and_then(|n| v.text(n)).and_then(method)
        {
            uses.methods.insert(m);
            return self.add(Kind::Call, s, uses);
        }
        if after(1, b'(') {
            let name = prev(2);
            let options = if v.p(end, b',') { end + 1 } else { end };
            if VERBS.contains(&name) && after(3, b'.') {
                // `map.get("a/b")` is no request, but `api.get("/a")` is.
                if s.starts_with(['/', '{']) || s.contains("://") || is_api(s) {
                    let m = if name == "del" { "delete" } else { name };
                    uses.methods.insert(m.to_ascii_uppercase());
                    let sends = !matches!(name, "get" | "head" | "options");
                    v.options(options, sends, &mut uses);
                    return self.add(Kind::Call, s, uses);
                }
            } else if SENDERS.contains(&name) {
                v.options(options, false, &mut uses);
                if uses.methods.is_empty() && name == "fetch" && !v.p(end, b',') {
                    uses.methods.insert("GET".into());
                }
                return self.add(Kind::Call, s, uses);
            } else if matches!(name, "WebSocket" | "EventSource") {
                return self.add(Kind::WebSocket, s, uses);
            } else if matches!(
                name,
                "navigate" | "push" | "replace" | "Redirect" | "redirect"
            ) {
                return self.add(Kind::Route, s, uses);
            }
        }
        if s.starts_with("ws://") || s.starts_with("wss://") {
            return self.add(Kind::WebSocket, s, uses);
        }
        self.add(Kind::Mention, s, uses);
    }

    /// `{kind: "OperationDefinition", operation: "query", name: {..., value: "Me"}}`
    fn compiled_graphql(&mut self, i: usize) {
        let v = self.v;
        let near = |key: &str, from: usize| {
            (from..(from + 24).min(v.t.len()))
                .find(|n| v.word(*n).or(v.text(*n)) == Some(key) && v.p(n + 1, b':'))
                .map(|n| n + 2)
        };
        let op = near("operation", i).and_then(|n| v.text(n));
        let name = near("name", i)
            .and_then(|n| near("value", n))
            .and_then(|n| v.text(n));
        if let (Some(op), Some(name)) = (op, name) {
            let found = format!("{op} {name}");
            self.out.graphql.insert(found);
        }
    }
}

fn method(s: &str) -> Option<String> {
    let m = s.to_ascii_uppercase();
    ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
        .contains(&m.as_str())
        .then_some(m)
}

/// `mutation DeleteUser($id: ID!) {...}`
fn graphql(s: &str) -> Option<String> {
    let s = s.trim_start();
    let (op, rest) = s.split_once(char::is_whitespace)?;
    if !matches!(op, "query" | "mutation" | "subscription") || !rest.contains('{') {
        return None;
    }
    let name = rest
        .trim_start()
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
    let name = name.into_iter().next().filter(|n| !n.is_empty())?;
    Some(format!("{op} {name}"))
}

fn is_api(s: &str) -> bool {
    let first = s.split(['/', '?']).next().unwrap_or_default();
    let version = first.strip_prefix('v').unwrap_or_default();
    s.contains('/') && matches!(first, "api" | "rest" | "graphql")
        || s.contains('/') && !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
}

/// A path or URL without its query, and the query's parameter names; or
/// nothing if the string is not one.
fn tidy(raw: &str, known: bool) -> Option<(String, Vec<String>)> {
    let mut s = raw.trim();
    // `${API}/users`: what the base is, `Found::bases` may tell.
    while s.starts_with('{') {
        let (_, rest) = s.split_once('}')?;
        s = rest;
    }
    let s = s.split('#').next().unwrap_or_default();
    let (path, query) = s.split_once('?').unwrap_or((s, ""));
    let odd = |c: char| c.is_whitespace() || "<>\\\"'`^|*;()".contains(c);
    if path.len() > MAX_PATH || path.contains(odd) {
        return None;
    }
    let params = query
        .split('&')
        .filter_map(|p| p.split('=').next())
        .filter(|p| !p.is_empty() && !p.starts_with('{'))
        .map(str::to_string)
        .collect();
    let bare = match path.split_once("://") {
        Some(("http" | "https" | "ws" | "wss", rest)) => {
            // A host alone is no endpoint, unless the code calls it.
            let at = rest.find('/').unwrap_or(rest.len());
            if !known && rest[at..].len() <= 1 {
                return None;
            }
            &rest[at..]
        }
        Some(_) => return None,
        None => path,
    };
    let last = bare.rsplit('/').next().unwrap_or_default();
    if let Some((_, ext)) = last.rsplit_once('.')
        && STATIC.contains(&ext.to_ascii_lowercase().as_str())
    {
        return None;
    }
    // The rest is filled in at run time, or is the framework's own.
    let mut fixed = bare
        .split('{')
        .enumerate()
        .map(|(n, p)| match p.split_once('}') {
            Some((_, rest)) if n > 0 => rest,
            _ => p,
        });
    let own = [
        "/_next/",
        "/_app",
        "/_document",
        "/_error",
        "/_not-found",
        "/_global-error",
    ];
    if !known && own.iter().any(|o| bare.starts_with(o)) {
        return None;
    }
    if !bare.is_empty() && !fixed.any(|p| p.bytes().any(|b| b.is_ascii_alphabetic())) {
        return None;
    }
    let absolute = path.contains("://") || path.starts_with("//") && path[2..].contains('.');
    let path = if absolute || path.starts_with('/') && !path.starts_with("//") {
        path.to_string()
    } else if !path.starts_with(['/', '.', '@']) && (is_api(path) || known && path.contains('/')) {
        format!("/{path}")
    } else {
        return None;
    };
    // `/i`, `/g`: usually a piece of something else.
    (path.len() > 2 || known).then_some((path, params))
}

/// Reads one script. `script` is where it came from; for code within a page
/// that is the page.
pub fn analyze(code: &str, script: &Url) -> Found {
    let mut out = Found::default();
    let deadline = Instant::now() + MAX_TIME;
    let mut todo = vec![(code, 0)];
    let mut public = None;
    let mut namers = Vec::new();
    let mut seen = BTreeSet::new();
    let mut add = |out: &mut Found, u: Option<Url>| {
        if let Some(mut u) = u
            && matches!(u.scheme(), "http" | "https")
            && out.scripts.len() < MAX_FILES
        {
            u.set_fragment(None);
            if u != *script && seen.insert(u.clone()) {
                out.scripts.push(u);
            }
        }
    };
    while let Some((code, depth)) = todo.pop() {
        let lexed = lex(code, deadline);
        if depth < 4 {
            todo.extend(lexed.inner.iter().map(|c| (*c, depth + 1)));
        }
        if let Some(m) = lexed.map.filter(|m| !m.starts_with("data:")) {
            out.source_map = script.join(m).ok();
        }
        let t = &lexed.toks[..];
        let is = |n: Option<usize>, want: Tok| n.and_then(|n| t.get(n)) == Some(&want);
        for i in 0..t.len() {
            if i % 256 == 0 && Instant::now() > deadline {
                break;
            }
            match &t[i] {
                Tok::Id(w) => {
                    let public_path = *w == "p"
                        && is(i.checked_sub(1), Tok::P(b'.'))
                        && is(Some(i + 1), Tok::P(b'='));
                    if public_path && let Some(Tok::Str(p)) = t.get(i + 2) {
                        public.get_or_insert(p.clone());
                    }
                    // `r.e(334).then(...)`
                    if *w == "e"
                        && out.loads.len() < MAX_LOADS
                        && is(i.checked_sub(1), Tok::P(b'.'))
                        && is(Some(i + 1), Tok::P(b'('))
                        && is(Some(i + 3), Tok::P(b')'))
                        && let Some(id) = t.get(i + 2)
                        && matches!(id, Tok::Num(_) | Tok::Str(_))
                    {
                        out.loads.extend(literal(id));
                    }
                    if namers.len() < MAX_NAMERS {
                        namers.extend(namer(t, i, deadline));
                    }
                }
                Tok::Str(s) if is_script(s) => {
                    let back = |n: usize| i.checked_sub(n);
                    // `"./src/a.js": function...` names a module, not a file.
                    if is(Some(i + 1), Tok::P(b':')) {
                        continue;
                    }
                    if s.starts_with("./") || s.starts_with("../") {
                        let caller = back(2).and_then(|n| t.get(n));
                        let loads = is(back(1), Tok::Id("from"))
                            || is(back(1), Tok::Id("import"))
                            || is(back(1), Tok::P(b'['))
                            || is(back(1), Tok::P(b','))
                            || is(back(1), Tok::P(b'('))
                                && matches!(
                                    caller,
                                    Some(Tok::Id("import" | "URL" | "Worker" | "importScripts"))
                                );
                        if loads {
                            add(&mut out, script.join(s).ok());
                        }
                    } else if s.starts_with('/') || s.contains("://") {
                        add(&mut out, script.join(s).ok());
                    } else {
                        add(&mut out, beside(script, s));
                    }
                }
                _ => {}
            }
        }
        Reader {
            v: View { t },
            out: &mut out,
            deadline,
        }
        .read(0, t.len(), 0);
    }
    out.partial = Instant::now() > deadline;
    for (expr, ids) in namers {
        let n = Namer {
            expr,
            script: script.clone(),
            public: public.clone().filter(|p| !p.is_empty() && p != "auto"),
        };
        let in_time = |_: &&String| Instant::now() < deadline;
        for id in ids.iter().chain(&out.loads.clone()).take_while(in_time) {
            add(&mut out, n.file(id));
        }
        out.namers.push(n);
    }
    out
}

/// The scripts a page loads, and the code it holds itself.
pub fn page_scripts(html: &str, page: &Url) -> (Vec<Url>, Vec<String>) {
    // Only ASCII changes, so positions are the same in both.
    let lower = html.to_ascii_lowercase();
    let mut base = page.clone();
    let (mut urls, mut inline) = (Vec::new(), Vec::new());
    let mut i = 0;
    while let Some(n) = lower[i..].find('<') {
        let start = i + n + 1;
        i = start;
        if lower[start..].starts_with("!--") {
            i = lower[start..].find("-->").map_or(html.len(), |n| start + n);
            continue;
        }
        let Some(tag) = ["script", "link", "base"]
            .into_iter()
            .find(|t| lower[start..].starts_with(t))
        else {
            continue;
        };
        let (attrs, end) = attributes(html, start + tag.len());
        i = end;
        let get = |k: &str| attrs.get(k).map(String::as_str);
        let src = match tag {
            "base" => {
                if let Some(b) = get("href").and_then(|h| page.join(h).ok()) {
                    base = b;
                }
                None
            }
            "link" => {
                let rel = get("rel").unwrap_or_default().to_ascii_lowercase();
                let script = rel == "modulepreload"
                    || matches!(rel.as_str(), "preload" | "prefetch")
                        && get("as") == Some("script");
                get("href").filter(|_| script)
            }
            _ => {
                let close = lower[end..]
                    .find("</script")
                    .map_or(html.len(), |n| end + n);
                i = close;
                let kind = get("type").unwrap_or_default();
                let code = kind.is_empty() || kind == "module" || kind.contains("javascript");
                if get("src").is_none() && code && close > end {
                    inline.push(html[end..close].to_string());
                }
                get("src")
            }
        };
        if let Some(u) = src.and_then(|s| base.join(s.trim()).ok())
            && matches!(u.scheme(), "http" | "https")
            && !urls.contains(&u)
        {
            urls.push(u);
        }
    }
    (urls, inline)
}

/// Attributes of a tag from after its name, and the position after its `>`.
fn attributes(html: &str, mut i: usize) -> (BTreeMap<String, String>, usize) {
    let b = html.as_bytes();
    let mut out = BTreeMap::new();
    let until = |mut i: usize, stop: &dyn Fn(u8) -> bool| {
        while i < b.len() && !stop(b[i]) {
            i += 1;
        }
        i
    };
    loop {
        i = until(i, &|c| !c.is_ascii_whitespace() && c != b'/');
        if i >= b.len() || b[i] == b'>' {
            return (out, (i + 1).min(b.len()));
        }
        let end = until(i + 1, &|c| {
            c.is_ascii_whitespace() || matches!(c, b'=' | b'>' | b'/')
        });
        let name = html.get(i..end).unwrap_or_default().to_ascii_lowercase();
        i = until(end, &|c| !c.is_ascii_whitespace());
        let mut value = "";
        if b.get(i) == Some(&b'=') {
            i = until(i + 1, &|c| !c.is_ascii_whitespace());
            match b.get(i) {
                Some(&q @ (b'"' | b'\'')) => {
                    let end = until(i + 1, &|c| c == q);
                    value = &html[i + 1..end];
                    i = (end + 1).min(b.len());
                }
                Some(_) => {
                    let end = until(i, &|c| c.is_ascii_whitespace() || c == b'>');
                    value = &html[i..end];
                    i = end;
                }
                None => {}
            }
        }
        out.entry(name).or_insert(value.replace("&amp;", "&"));
    }
}

/// The app's own source files in a source map, with their code.
pub fn source_files(map: &str) -> Vec<(String, String)> {
    // Some servers put a line in front to stop the file being run as a script.
    let map = map.strip_prefix(")]}'").unwrap_or(map);
    let Ok(v) = serde_json::from_str::<serde_json::Value>(map) else {
        return Vec::new();
    };
    let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
    list("sources")
        .into_iter()
        .zip(list("sourcesContent"))
        .filter_map(|(n, c)| Some((n.as_str()?.to_string(), c.as_str()?.to_string())))
        .filter(|(n, _)| !n.contains("node_modules") && !n.contains("webpack/"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(url: &str, code: &str) -> Found {
        analyze(code, &Url::parse(url).unwrap())
    }

    fn scripts(url: &str, code: &str) -> Vec<String> {
        let f = at(url, code);
        f.scripts.iter().map(|u| u.to_string()).collect()
    }

    /// `kind METHOD path params`, one per endpoint.
    fn endpoints(code: &str) -> Vec<String> {
        at("https://a.com/app.js", code)
            .endpoints
            .iter()
            .map(|((k, p), u)| {
                let list = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>().join(",");
                format!("{k:?} {} {p} {}", list(&u.methods), list(&u.params))
                    .trim_end()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn webpack_file_names_are_worked_out() {
        let js = "https://a.com/static/js/main.1.js";
        assert_eq!(
            scripts(
                js,
                r#"r.p="/",r.u=e=>"static/js/"+e+"."+{143:"a1b2",7:"c3d4"}[e]+".chunk.js""#
            ),
            [
                "https://a.com/static/js/143.a1b2.chunk.js",
                "https://a.com/static/js/7.c3d4.chunk.js"
            ]
        );
        // Names for some, the id for the rest; a CDN; 12e3 for 12000.
        assert_eq!(
            scripts(
                js,
                r#"r.u=function(e){return"js/"+(({1:"admin"})[e]||e)+"-"+{1:"aa",12e3:"bb"}[e]+".js"};r.p="https://cdn.a.com/x/""#
            ),
            [
                "https://cdn.a.com/x/js/admin-aa.js",
                "https://cdn.a.com/x/js/12000-bb.js"
            ]
        );
        // Next.js, without a public path in this file.
        assert_eq!(
            scripts(
                "https://a.com/_next/static/chunks/webpack-9.js",
                r#"d.u=e=>5===e?"static/chunks/5-ff.js":e===6?"static/chunks/6-ee.js":"static/chunks/"+e+"."+({8:"dd"})[e]+".js""#
            ),
            [
                "https://a.com/_next/static/chunks/5-ff.js",
                "https://a.com/_next/static/chunks/6-ee.js",
                "https://a.com/_next/static/chunks/8.dd.js"
            ]
        );
        // webpack 4, conditions as statements, and templates.
        assert_eq!(
            scripts(
                js,
                r#"function s(e){return o.p+"static/js/"+({}[e]||e)+"."+{3:"cc"}[e]+".js"}o.p="/v/""#
            ),
            ["https://a.com/v/static/js/3.cc.js"]
        );
        assert_eq!(
            scripts(
                js,
                r#"r.u=(e)=>{if(e===2)return "static/js/two.js";return `static/js/${e}.${{4:"q"}[e]}.js`}"#
            ),
            [
                "https://a.com/static/js/two.js",
                "https://a.com/static/js/4.q.js"
            ]
        );
        // Strings written with backticks, as current minifiers do.
        assert_eq!(
            scripts(
                js,
                "t.u=e=>`js/`+e+`-`+{a_b:`c1`,\"d-e\":`f2`}[e]+`.js`,t.p=`/`"
            ),
            ["https://a.com/js/a_b-c1.js", "https://a.com/js/d-e-f2.js"]
        );
        // A single lazy file: its id is only where it is loaded.
        let f = at(js, r#"l.p="/_n/",l.u=e=>"chunks/"+e+".85.js""#);
        assert!(f.scripts.is_empty());
        let page = at(js, "l.e(334).then(l.bind(l,334));m.e(x)");
        assert_eq!(page.loads, ["334".into()].into());
        assert_eq!(
            f.namers[0].file("334").unwrap().as_str(),
            "https://a.com/_n/chunks/334.85.js"
        );
        // Stylesheets and ordinary functions name no scripts.
        assert!(scripts(js, r#"r.miniCssF=e=>"css/"+{1:"a"}[e]+".css";f=e=>e+1"#).is_empty());
    }

    #[test]
    fn other_bundlers_files_are_found() {
        let js = "https://a.com/base/assets/index-1.js";
        assert_eq!(
            scripts(
                js,
                r#"const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/Admin-2.js","assets/a.css"])))=>i;
                   import{a as b}from"./vendor-3.js";g(()=>import("./Users-4.js"));x={"./src/app.js":1};y("./no.js")"#
            ),
            [
                "https://a.com/base/assets/Admin-2.js",
                "https://a.com/base/assets/vendor-3.js",
                "https://a.com/base/assets/Users-4.js"
            ]
        );
        assert_eq!(
            scripts(
                "https://a.com/_next/static/b1/_buildManifest.js",
                r#"self.__BUILD_MANIFEST={"/admin/[id]":["static/chunks/pages/admin/[id]-9.js"]}"#
            ),
            ["https://a.com/_next/static/chunks/pages/admin/[id]-9.js"]
        );
        let f = at(js, "a()\n//# sourceMappingURL=index-1.js.map\n");
        assert_eq!(
            f.source_map.unwrap().as_str(),
            "https://a.com/base/assets/index-1.js.map"
        );
        assert!(
            at(js, "//# sourceMappingURL=data:application/json,{}")
                .source_map
                .is_none()
        );
    }

    #[test]
    fn requests_have_methods_and_parameters() {
        assert_eq!(
            endpoints(
                r#"fetch("/api/me");
                fetch("/api/orders/"+e.orderId+"/items",{method:"POST",body:JSON.stringify({sku:a,qty:1})});
                c.get(`${B}/api/users/${encodeURIComponent(t.userId)}?full=1`,{params:{page:n}});
                c.delete("/api/keys/".concat(t));
                c.post("/api/login",{email:a,password:b});
                x.open("PUT","/api/profile",!0);
                $.ajax({url:"/legacy/save.php",type:"POST",data:{id:1,note:n}});
                m({method:"patch",url:"api/v2/teams",data:{name:q}});
                new WebSocket("wss://a.com/live");"#
            ),
            [
                "Call DELETE /api/keys/{x}",
                "Call POST /api/login email,password",
                "Call GET /api/me",
                "Call POST /api/orders/{orderId}/items qty,sku",
                "Call PUT /api/profile",
                "Call GET /api/users/{userId} full,page",
                "Call PATCH /api/v2/teams name",
                "Call POST /legacy/save.php id,note",
                "WebSocket  wss://a.com/live",
            ]
        );
    }

    #[test]
    fn paths_routes_and_operations() {
        let f = at(
            "https://a.com/app.js",
            r#"z="a "+go(fetch("/api/nested"))+"/tail";r=[{path:"/admin/users",c:A},{path:"/api/x"}];u="/internal/export?format=csv&to="+d;
               k={baseURL:"https://api.a.com/v3"};
               q=`query Me { me { id } }`;m={kind:"OperationDefinition",operation:"mutation",name:{kind:"Name",value:"DeleteUser"}};
               t=`<b>${e.map(()=>fetch("/api/in-template"))}</b>`"#,
        );
        let has = |k, p: &str| f.endpoints.contains_key(&(k, p.to_string()));
        assert!(has(Kind::Route, "/admin/users"));
        assert!(has(Kind::Mention, "/api/x"));
        assert!(has(Kind::Call, "/api/in-template"));
        assert!(has(Kind::Call, "/api/nested"));
        assert!(!has(Kind::Mention, "/tail"));
        let export = &f.endpoints[&(Kind::Mention, "/internal/export".into())];
        assert_eq!(export.params, ["format".into(), "to".into()].into());
        assert_eq!(f.bases, ["https://api.a.com/v3".into()].into());
        assert_eq!(
            f.graphql,
            ["mutation DeleteUser".into(), "query Me".into()].into()
        );
    }

    #[test]
    fn noise_is_left_out() {
        let none = endpoints(
            r#"m.get("content-type");a="/";b="//";c="text/html";d="/img/x.png";e="./x";f="/a b";
               g="</div>";h=/["'\/]api\/x/g;i="http://www.w3.org";p=`/${a}/${b}`;q="/_next/data/";j="M0/3";k=a/b/c;l="@scope/pkg";
               // fetch("/api/comment")
               n="/*";o="/i""#,
        );
        assert!(none.is_empty(), "{none:?}");
    }

    #[test]
    fn broken_code_does_not_hang_or_panic() {
        for code in [
            "\"abc",
            "'",
            "`${",
            "`${`${",
            "/[",
            "\"\\",
            "\"\\u{",
            "\"\\x4",
            "é`${é}é`+\"é\\é\"",
            "fetch(",
            "fetch(\"/a\",{",
            "e=>",
            "function(e){return",
            "x.u=e=>\"a\"+{1:",
            "\"/a\".concat(",
            "{url:\"/a\"",
            "\"/a\"+",
            "/* ",
            "//",
            "don't </b> isn't",
        ] {
            at("https://a.com/a.js", code);
        }
        for deep in [
            "(",
            "`${",
            "{a:",
            "e=>(",
            "[",
            "e=>{1:",
            "\\'",
            "f(\"/a\"+",
            "=/",
        ] {
            at("https://a.com/a.js", &deep.repeat(4_000));
        }
        at("https://a.com/a.js", &"\"/a/\".concat(e,".repeat(100_000));
        let chain = format!("x.u=e=>{}\"z.js\"", "1===e?\"a.js\":".repeat(4_000));
        assert_eq!(
            scripts("https://a.com/a.js", &chain).len(),
            0,
            "a.js is itself"
        );
    }

    #[test]
    fn page_and_source_map() {
        let page = Url::parse("https://a.com/app/").unwrap();
        let (urls, inline) = page_scripts(
            r#"<!doctype html><!-- <script src=old.js></script> --><base href="/s/"><SCRIPT defer src='a.js?x=1&amp;y=2'></SCRIPT>
               <link rel=modulepreload href="/b.js"><link rel=stylesheet href=c.css><script>go("<a>")</script>
               <script type="application/json">{"no":1}</script><script src=data:x></script><script src=d.js"#,
            &page,
        );
        let urls: Vec<_> = urls.iter().map(|u| u.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://a.com/s/a.js?x=1&y=2",
                "https://a.com/b.js",
                "https://a.com/s/d.js"
            ]
        );
        assert_eq!(inline, ["go(\"<a>\")"]);

        let map = r#"{"sources":["webpack://x/src/api.ts","webpack://x/node_modules/y.js"],"sourcesContent":["a","b"]}"#;
        assert_eq!(
            source_files(map),
            [("webpack://x/src/api.ts".to_string(), "a".to_string())]
        );
        assert!(source_files("<html>").is_empty());
    }
}
