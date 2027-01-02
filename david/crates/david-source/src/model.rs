//! What is kept of a source file: one small form for all languages.

use std::collections::HashMap;

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub enum Lang {
    C,
    Cpp,
    CSharp,
    Go,
    Java,
    JavaScript,
    Php,
    Python,
    Ruby,
    Rust,
    TypeScript,
}

/// A function: its file and its place in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fid(pub u32, pub u32);

/// Code as the analyses see it. Literals and what only decides are gone.
#[derive(Debug, Default)]
pub enum Ir {
    #[default]
    Nothing,
    /// A variable or a field, such as `req.query.id`.
    Path(String, u32),
    /// The value may come from any of these.
    Many(Vec<Ir>),
    /// Carried out, but its value is not its parts': a comparison.
    Drop(Box<Ir>),
    Call(Box<CallIr>),
    /// A function without a name, where it stands.
    Lambda(u32),
    Assign {
        to: Vec<String>,
        value: Box<Ir>,
        /// What was there stays, as with `+=`.
        add: bool,
        line: u32,
    },
    /// A condition.
    Check {
        test: Box<Ir>,
        text: String,
        line: u32,
    },
    /// Perhaps carried out.
    Branch(Box<Ir>),
    Return(Box<Ir>, u32),
}

#[derive(Debug)]
pub struct CallIr {
    /// Index into the file's calls.
    pub site: u32,
    pub recv: Ir,
    pub args: Vec<Ir>,
}

#[derive(Debug, Default, Clone)]
pub struct Arg {
    pub name: Option<String>,
    /// A string, if it is one without parts.
    pub lit: Option<String>,
    pub path: Option<String>,
    pub func: Option<u32>,
    /// Members of a list or an object.
    pub list: Vec<Arg>,
    /// As it stands there, shortened.
    pub text: String,
}

#[derive(Debug, Default)]
pub struct Site {
    /// `db.query`, or `.query` on something that has no name.
    pub callee: String,
    /// `query`.
    pub name: String,
    /// The call whose result this one is made on.
    pub on: Option<u32>,
    pub args: Vec<Arg>,
    pub line: u32,
    pub func: u32,
    pub class: Option<u32>,
    /// The call that has the function around this one as its argument.
    pub within: Option<u32>,
    /// The variable its result goes to.
    pub assigned: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct Param {
    /// Several for a pattern such as `{a, b}`.
    pub names: Vec<String>,
    pub kind: String,
    pub text: String,
}

/// A decorator, annotation or attribute.
#[derive(Debug, Default, Clone)]
pub struct Note {
    pub name: String,
    pub args: Vec<Arg>,
    pub line: u32,
    pub text: String,
}

#[derive(Debug, Default)]
pub struct Func {
    pub name: String,
    pub class: Option<u32>,
    pub line: u32,
    pub end: u32,
    pub params: Vec<Param>,
    /// Stands for the code of the file outside functions.
    pub module: bool,
    /// Has no name of its own, and is read where it stands.
    pub anon: bool,
    pub notes: Vec<Note>,
    pub body: Ir,
    /// What kind of thing a variable holds, where the code says so.
    pub types: HashMap<String, String>,
    pub hash: u64,
}

#[derive(Debug, Default)]
pub struct Class {
    pub name: String,
    pub bases: Vec<String>,
    pub notes: Vec<Note>,
    pub line: u32,
    pub types: HashMap<String, String>,
}

/// Where a name comes from: module, and its name there.
#[derive(Debug, Clone)]
pub struct Import {
    pub module: String,
    pub name: Option<String>,
}

#[derive(Debug)]
pub struct File {
    pub path: String,
    pub lang: Lang,
    pub text: String,
    /// A test or an example: in the symbols, and out of everything else.
    pub test: bool,
    pub funcs: Vec<Func>,
    pub classes: Vec<Class>,
    pub calls: Vec<Site>,
    pub imports: HashMap<String, Import>,
    /// The parser did not understand all of it, or it is nested too deeply.
    pub partial: bool,
}

impl File {
    pub fn lines(&self, from: u32, to: u32) -> String {
        self.text
            .lines()
            .skip(from.saturating_sub(1) as usize)
            .take((to + 1).saturating_sub(from) as usize)
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn line(&self, n: u32) -> &str {
        self.text
            .lines()
            .nth(n.saturating_sub(1) as usize)
            .unwrap_or("")
            .trim()
    }
}

pub fn short(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (n, w) in s.split_whitespace().enumerate() {
        if n > 0 {
            out.push(' ');
        }
        out.push_str(w);
        if out.len() > max * 4 {
            break;
        }
    }
    if out.chars().count() > max {
        out = out.chars().take(max).collect::<String>() + "...";
    }
    out
}
