//! From a syntax tree to the common form.
//!
//! The grammars name the same things alike often enough that one reading by
//! node kind serves all languages.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};

use tree_sitter::{Node, Parser};

use crate::model::*;

const DEPTH_MAX: usize = 400;

pub fn language(path: &str) -> Option<Lang> {
    let ext = path.rsplit('/').next()?.rsplit_once('.')?.1;
    Some(match ext.to_ascii_lowercase().as_str() {
        "js" | "jsx" | "mjs" | "cjs" => Lang::JavaScript,
        "ts" | "tsx" | "mts" | "cts" => Lang::TypeScript,
        "py" => Lang::Python,
        "java" => Lang::Java,
        "go" => Lang::Go,
        "php" | "phtml" => Lang::Php,
        "rb" => Lang::Ruby,
        "cs" => Lang::CSharp,
        "rs" => Lang::Rust,
        "c" | "h" => Lang::C,
        "cc" | "cpp" | "cxx" | "hpp" | "hh" => Lang::Cpp,
        _ => return None,
    })
}

fn grammar(lang: Lang, path: &str) -> tree_sitter::Language {
    match lang {
        Lang::C => tree_sitter_c::LANGUAGE.into(),
        Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        Lang::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
        Lang::Go => tree_sitter_go::LANGUAGE.into(),
        Lang::Java => tree_sitter_java::LANGUAGE.into(),
        Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Lang::Php => tree_sitter_php::LANGUAGE_PHP.into(),
        Lang::Python => tree_sitter_python::LANGUAGE.into(),
        Lang::Ruby => tree_sitter_ruby::LANGUAGE.into(),
        Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
        Lang::TypeScript if path.ends_with('x') => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
    }
}

pub fn read(path: String, text: String, lang: Lang, test: bool) -> Option<File> {
    let mut parser = Parser::new();
    parser.set_language(&grammar(lang, &path)).ok()?;
    let tree = parser.parse(&text, None)?;
    let root = tree.root_node();
    let mut r = Reader {
        src: &text,
        lang,
        funcs: vec![Func {
            name: path.rsplit('/').next().unwrap_or(&path).to_string(),
            line: 1,
            end: text.lines().count() as u32,
            module: true,
            ..Default::default()
        }],
        classes: Vec::new(),
        calls: Vec::new(),
        imports: HashMap::new(),
        func: 0,
        class: None,
        within: None,
        hint: None,
        me: None,
        notes: Vec::new(),
        partial: root.has_error(),
    };
    let body = r.children(root, 0);
    r.funcs[0].body = body;
    let Reader {
        funcs,
        classes,
        calls,
        imports,
        partial,
        ..
    } = r;
    Some(File {
        path,
        lang,
        test,
        funcs,
        classes,
        calls,
        imports,
        partial,
        text,
    })
}

struct Reader<'a> {
    src: &'a str,
    lang: Lang,
    funcs: Vec<Func>,
    classes: Vec<Class>,
    calls: Vec<Site>,
    imports: HashMap<String, Import>,
    func: u32,
    class: Option<u32>,
    within: Option<u32>,
    /// The name that what is read next is assigned to.
    hint: Option<String>,
    /// What a method in Go calls its own object.
    me: Option<String>,
    /// Decorators that belong to the next definition.
    notes: Vec<Note>,
    partial: bool,
}

fn line(n: Node<'_>) -> u32 {
    n.start_position().row as u32 + 1
}

fn kids(n: Node<'_>) -> Vec<Node<'_>> {
    let mut c = n.walk();
    n.named_children(&mut c).collect()
}

fn field<'t>(n: Node<'t>, names: &[&str]) -> Option<Node<'t>> {
    names.iter().find_map(|f| n.child_by_field_name(f))
}

fn join(mut all: Vec<Ir>) -> Ir {
    all.retain(|i| !matches!(i, Ir::Nothing));
    match all.len() {
        0 => Ir::Nothing,
        1 => all.pop().expect("one"),
        _ => Ir::Many(all),
    }
}

/// The text inside a string's quotes.
fn unquote(s: &str) -> &str {
    let s = s.trim_start_matches(['r', 'b', 'u', 'f', 'R', 'B', 'U', 'F', 'L', '@', '$']);
    for q in ["\"\"\"", "'''", "\"", "'", "`"] {
        if let Some(x) = s.strip_prefix(q).and_then(|s| s.strip_suffix(q)) {
            return x;
        }
    }
    s.strip_prefix(':').unwrap_or(s)
}

const MEMBERS: &[&str] = &[
    "member_expression",
    "attribute",
    "field_access",
    "selector_expression",
    "member_access_expression",
    "nullsafe_member_access_expression",
    "scoped_property_access_expression",
    "class_constant_access_expression",
    "field_expression",
    "scope_resolution",
    "scoped_identifier",
    "qualified_identifier",
    "qualified_name",
    "nested_identifier",
];
const SUBSCRIPTS: &[&str] = &[
    "subscript_expression",
    "subscript",
    "array_access",
    "index_expression",
    "element_access_expression",
    "element_reference",
];
const WRAPPERS: &[&str] = &[
    "parenthesized_expression",
    "non_null_expression",
    "await_expression",
    "await",
    "as_expression",
    "satisfies_expression",
    "pointer_expression",
    "reference_expression",
    "argument",
    "parenthesized_statements",
    "expression_list",
    "type_assertion_expression",
    "try_expression",
];

impl<'a> Reader<'a> {
    fn text(&self, n: Node<'_>) -> &'a str {
        self.src.get(n.byte_range()).unwrap_or("")
    }

    fn children(&mut self, n: Node<'_>, d: usize) -> Ir {
        let mut all = Vec::new();
        for c in kids(n) {
            all.push(self.lower(c, d + 1));
        }
        join(all)
    }

    fn func_mut(&mut self) -> &mut Func {
        &mut self.funcs[self.func as usize]
    }

    fn is_string(&self, n: Node<'_>) -> bool {
        matches!(
            n.kind(),
            "string"
                | "string_literal"
                | "interpreted_string_literal"
                | "raw_string_literal"
                | "verbatim_string_literal"
                | "template_string"
                | "encapsed_string"
                | "simple_symbol"
                | "concatenated_string"
                | "interpolated_string_expression"
                | "heredoc"
                | "char_literal"
                | "character_literal"
        )
    }

    /// A string that holds no values.
    fn literal(&self, n: Node<'_>) -> Option<String> {
        if !self.is_string(n) {
            return None;
        }
        let fixed = kids(n).iter().all(|c| {
            c.kind().contains("content")
                || c.kind().contains("fragment")
                || c.kind().contains("escape")
                || matches!(c.kind(), "string_start" | "string_end" | "string_value")
        });
        fixed.then(|| unquote(self.text(n)).to_string())
    }

    /// The name of a variable or field, if it is one.
    fn path(&self, n: Node<'_>) -> Option<String> {
        self.path_to(n, 0)
    }

    fn path_to(&self, n: Node<'_>, d: usize) -> Option<String> {
        if d > 40 {
            return None;
        }
        let k = n.kind();
        if MEMBERS.contains(&k) {
            let (a, b) = self.halves(n)?;
            let Some(a) = a else {
                return Some(self.leaf(b));
            };
            let base = self.path_to(a, d + 1)?;
            return Some(format!("{base}.{}", self.leaf(b)));
        }
        if SUBSCRIPTS.contains(&k) {
            let all = kids(n);
            let base = self.path_to(*all.first()?, d + 1)?;
            let key = field(n, &["subscript", "index"]).or(all.get(1).copied());
            let key = key
                .map(|k| match k.kind() {
                    "argument" | "bracketed_argument_list" => kids(k).first().copied().unwrap_or(k),
                    _ => k,
                })
                .map(|k| {
                    let inner = kids(k).first().copied().filter(|_| k.kind() == "argument");
                    inner.unwrap_or(k)
                })
                .and_then(|k| self.literal(k))
                .filter(|k| !k.contains(['.', ' ']) && !k.is_empty());
            return Some(format!("{base}.{}", key.as_deref().unwrap_or("[]")));
        }
        if WRAPPERS.contains(&k) || (k == "unary_expression" && self.text(n).starts_with('&')) {
            let all = kids(n);
            return match all.len() {
                0 => None,
                1 => self.path_to(all[0], d + 1),
                _ if k.contains("as_") || k.contains("satisfies") => self.path_to(all[0], d + 1),
                _ => None,
            };
        }
        match k {
            "identifier"
            | "type_identifier"
            | "field_identifier"
            | "property_identifier"
            | "package_identifier"
            | "name"
            | "variable_name"
            | "constant"
            | "global_variable"
            | "instance_variable"
            | "class_variable"
            | "this"
            | "self"
            | "super"
            | "base"
            | "namespace_identifier"
            | "shorthand_property_identifier"
            | "relative_scope"
            | "private_property_identifier"
            | "implicit_type"
            | "predefined_type"
            | "this_expression"
            | "base_expression"
            | "generic_name"
            | "generic_type" => Some(self.leaf(n)),
            _ => None,
        }
    }

    /// A single name, written alike in all languages.
    fn leaf(&self, n: Node<'_>) -> String {
        let t = self.text(n);
        let t = t.split(['<', '(']).next().unwrap_or(t).trim();
        if t.starts_with("$_") {
            return t.to_string();
        }
        let own = self.me.as_deref() == Some(t) && n.kind() == "identifier";
        if own || matches!(t, "$this" | "self" | "cls" | "static" | "@") {
            return "this".into();
        }
        if let Some(x) = t.strip_prefix("@@").or(t.strip_prefix('@')) {
            return format!("this.{x}");
        }
        let t = t.trim_start_matches(['$', '#', '&', '*']);
        t.rsplit(['\\', ':']).next().unwrap_or(t).to_string()
    }

    /// Object and member of `a.b`.
    fn halves<'t>(&self, n: Node<'t>) -> Option<(Option<Node<'t>>, Node<'t>)> {
        let b = field(n, &["property", "attribute", "field", "name"]);
        let a = field(
            n,
            &[
                "object",
                "operand",
                "expression",
                "value",
                "argument",
                "scope",
                "path",
                "qualifier",
            ],
        );
        match (a, b) {
            (a, Some(b)) => Some((a.filter(|a| a.id() != b.id()), b)),
            _ => {
                let all = kids(n);
                let b = *all.last()?;
                Some(((all.len() > 1).then(|| all[0]), b))
            }
        }
    }

    /// The names an assignment or a parameter binds.
    fn bound(&self, n: Node<'_>, out: &mut Vec<String>, d: usize) {
        if d > 20 || out.len() > 60 {
            return;
        }
        if let Some(p) = self.path(n) {
            out.push(p);
            return;
        }
        match n.kind() {
            "shorthand_property_identifier_pattern" => out.push(self.text(n).to_string()),
            "pair_pattern" | "pair" => {
                if let Some(v) = field(n, &["value"]) {
                    self.bound(v, out, d + 1);
                }
            }
            "assignment_pattern"
            | "object_assignment_pattern"
            | "default_parameter"
            | "typed_default_parameter"
            | "optional_parameter"
            | "keyword_parameter" => {
                if let Some(v) = field(n, &["left", "name"]).or(kids(n).first().copied()) {
                    self.bound(v, out, d + 1);
                }
            }
            "typed_parameter"
            | "pointer_declarator"
            | "array_declarator"
            | "init_declarator"
            | "reference_declarator"
            | "mut_pattern" => {
                if let Some(v) = field(n, &["declarator"]).or(kids(n)
                    .last()
                    .copied()
                    .filter(|_| n.kind() == "mut_pattern"))
                {
                    self.bound(v, out, d + 1);
                } else if let Some(v) = kids(n).first() {
                    self.bound(*v, out, d + 1);
                }
            }
            k if k.contains("string") || k.contains("literal") || k.contains("type") => {}
            _ => {
                for c in kids(n) {
                    self.bound(c, out, d + 1);
                }
            }
        }
    }

    fn arg(&self, n: Node<'_>, ir: &Ir) -> Arg {
        self.arg_in(n, ir, 0)
    }

    fn arg_in(&self, n: Node<'_>, ir: &Ir, d: usize) -> Arg {
        let mut a = Arg {
            text: short(self.text(n), 90),
            ..Default::default()
        };
        if d > 5 {
            return a;
        }
        match n.kind() {
            "argument" | "attribute_argument" => {
                let all = kids(n);
                if let Some(last) = all.last() {
                    a = self.arg_in(*last, ir, d + 1);
                    if all.len() > 1 {
                        a.name = Some(self.text(all[0]).trim_end_matches([':', '=', ' ']).into());
                    }
                }
            }
            "keyword_argument"
            | "pair"
            | "element_value_pair"
            | "assignment_expression"
            | "assignment"
            | "array_element_initializer"
            | "field_initializer" => {
                let all = kids(n);
                let value = field(n, &["value", "right"]).or(all.last().copied());
                if let Some(v) = value {
                    a = self.arg_in(v, ir, d + 1);
                }
                if let Some(k) = field(n, &["name", "key", "left"]).or(all.first().copied())
                    && value.is_some_and(|v| v.id() != k.id())
                {
                    let k = self.literal(k).unwrap_or_else(|| self.text(k).to_string());
                    a.name = Some(k.trim_end_matches(':').to_string());
                }
            }
            "array"
            | "list"
            | "tuple"
            | "object"
            | "dictionary"
            | "hash"
            | "set"
            | "array_creation_expression"
            | "element_value_array_initializer"
            | "initializer_expression"
            | "collection_expression"
            | "composite_literal"
            | "literal_value"
            | "implicit_array_creation_expression" => {
                for c in kids(n).into_iter().take(40) {
                    a.list.push(self.arg_in(c, &Ir::Nothing, d + 1));
                }
            }
            _ => {
                a.lit = self.literal(n);
                a.path = self.path(n);
            }
        }
        if let Ir::Lambda(f) = ir {
            a.func = Some(*f);
        }
        a
    }

    fn lower(&mut self, n: Node<'_>, d: usize) -> Ir {
        if d > DEPTH_MAX {
            self.partial = true;
            return Ir::Nothing;
        }
        let hint = self.hint.take();
        let k = n.kind();
        let ruby = self.lang == Lang::Ruby;
        match k {
            "comment" | "line_comment" | "block_comment" | "number" | "integer" | "float"
            | "true" | "false" | "null" | "nil" | "none" | "int_literal" | "integer_literal"
            | "text" | "php_tag" | "regex" => return Ir::Nothing,
            "import_statement"
            | "import_from_statement"
            | "import_declaration"
            | "namespace_use_declaration"
            | "future_import_statement" => {
                self.import(n);
                return Ir::Nothing;
            }
            "decorated_definition" => {
                for c in kids(n) {
                    if c.kind() == "decorator" {
                        self.note(c);
                    }
                }
                let Some(def) = field(n, &["definition"]) else {
                    return Ir::Nothing;
                };
                return self.lower(def, d + 1);
            }
            "decorator" | "attribute_item" => {
                self.note(n);
                return Ir::Nothing;
            }
            "function_declaration"
            | "generator_function_declaration"
            | "method_definition"
            | "function_definition"
            | "method_declaration"
            | "constructor_declaration"
            | "function_item"
            | "method"
            | "singleton_method"
            | "local_function_statement" => {
                self.function(n, None, d);
                return Ir::Nothing;
            }
            "arrow_function"
            | "function_expression"
            | "generator_function"
            | "lambda"
            | "lambda_expression"
            | "func_literal"
            | "anonymous_function"
            | "anonymous_function_creation_expression"
            | "closure_expression"
            | "anonymous_method_expression" => return self.function(n, hint, d),
            "block" | "do_block" if ruby => return self.function(n, None, d),
            "class_declaration"
            | "class_definition"
            | "class"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "impl_item"
            | "class_specifier"
            | "struct_specifier"
            | "struct_declaration"
            | "record_declaration"
            | "trait_item"
                if n.child_count() > 1 =>
            {
                self.class(n, d);
                return Ir::Nothing;
            }
            // type Server struct { store *Store }
            "type_spec" if self.lang == Lang::Go => {
                let (Some(name), Some(t)) = (field(n, &["name"]), field(n, &["type"])) else {
                    return Ir::Nothing;
                };
                let id = self.class_named(&type_name(self.text(name)), line(n));
                let mut stack = vec![t];
                while let Some(x) = stack.pop() {
                    if x.kind() == "field_declaration" {
                        let Some(kind) = field(x, &["type"]).map(|t| type_name(self.text(t)))
                        else {
                            continue;
                        };
                        let mut c = x.walk();
                        let names: Vec<Node<'_>> =
                            x.children_by_field_name("name", &mut c).collect();
                        let class = &mut self.classes[id as usize];
                        if names.is_empty() {
                            class.bases.push(kind);
                        } else if kind.starts_with(|c: char| c.is_ascii_alphabetic()) {
                            for x in names {
                                let name = self.src.get(x.byte_range()).unwrap_or("");
                                class.types.insert(name.to_string(), kind.clone());
                            }
                        }
                    } else if matches!(x.kind(), "struct_type" | "field_declaration_list") {
                        stack.extend(kids(x).into_iter().rev());
                    }
                }
                return Ir::Nothing;
            }
            "module" if ruby && n.child_count() > 1 => {
                self.class(n, d);
                return Ir::Nothing;
            }
            "call_expression"
            | "call"
            | "new_expression"
            | "object_creation_expression"
            | "method_invocation"
            | "invocation_expression"
            | "function_call_expression"
            | "member_call_expression"
            | "nullsafe_member_call_expression"
            | "scoped_call_expression"
            | "macro_invocation"
            | "echo_statement"
            | "print_intrinsic"
            | "include_expression"
            | "include_once_expression"
            | "require_expression"
            | "require_once_expression"
            | "shell_command_expression"
            | "subshell"
                if n.named_child_count() > 0 =>
            {
                return self.call(n, hint, d);
            }
            "variable_declarator"
            | "assignment_expression"
            | "assignment"
            | "assignment_statement"
            | "short_var_declaration"
            | "init_declarator"
            | "let_declaration"
            | "var_spec"
            | "const_spec"
            | "named_expression"
            | "public_field_definition"
            | "field_definition"
            | "property_declaration"
            | "augmented_assignment_expression"
            | "augmented_assignment"
            | "operator_assignment"
            | "reference_assignment_expression"
            | "compound_assignment_expr"
            | "property_element"
            | "let_condition"
            | "let_chain" => return self.assign(n, d),
            "for_in_statement"
            | "enhanced_for_statement"
            | "range_clause"
            | "for_in_clause"
            | "foreach_statement"
            | "for_expression"
            | "for_range_loop" => {
                return self.each(n, d);
            }
            "for_statement" | "for" if field(n, &["right", "value"]).is_some() => {
                return self.each(n, d);
            }
            "as_pattern" => {
                // `with open(x) as f`
                let all = kids(n);
                if let [v, t] = all[..] {
                    let mut to = Vec::new();
                    self.bound(t, &mut to, 0);
                    let value = Box::new(self.lower(v, d + 1));
                    return Ir::Assign {
                        to,
                        value,
                        add: false,
                        line: line(n),
                    };
                }
            }
            "return_statement" | "return_expression" | "return" | "arrow_expression_clause" => {
                let v = self.children(n, d);
                return Ir::Return(Box::new(v), line(n));
            }
            "if_statement" | "if_expression" | "if" | "unless" | "elif_clause" | "elsif"
            | "while_statement" | "while_expression" | "if_modifier" | "unless_modifier"
            | "else_if_clause" | "guard" | "while" => {
                let Some(c) = field(n, &["condition"]) else {
                    return self.children(n, d);
                };
                let mut all = Vec::new();
                if let Some(i) = field(n, &["initializer"]) {
                    all.push(self.lower(i, d + 1));
                }
                all.push(Ir::Check {
                    test: Box::new(self.lower(c, d + 1)),
                    text: short(self.text(c), 120),
                    line: line(c),
                });
                let init = field(n, &["initializer"]).map(|i| i.id());
                let mut rest = Vec::new();
                for x in kids(n) {
                    if x.id() != c.id() && Some(x.id()) != init {
                        rest.push(self.lower(x, d + 1));
                    }
                }
                all.push(Ir::Branch(Box::new(join(rest))));
                return join(all);
            }
            "ternary_expression" | "conditional_expression" | "conditional" => {
                let all = kids(n);
                let c = field(n, &["condition"]).or(all.get(1).copied());
                let mut out = Vec::new();
                for x in all {
                    let v = self.lower(x, d + 1);
                    out.push(if Some(x.id()) == c.map(|c| c.id()) {
                        Ir::Drop(Box::new(v))
                    } else {
                        v
                    });
                }
                return join(out);
            }
            "for_statement"
            | "try_statement"
            | "catch_clause"
            | "else_clause"
            | "switch_statement"
            | "except_clause"
            | "case_statement"
            | "switch_case"
            | "match_statement"
            | "match_expression"
            | "expression_switch_statement"
            | "expression_case"
            | "case"
            | "when"
            | "do_statement"
            | "else"
            | "rescue"
            | "switch_section"
            | "match_arm" => {
                return Ir::Branch(Box::new(self.children(n, d)));
            }
            "comparison_operator"
            | "not_operator"
            | "instanceof_expression"
            | "is_pattern_expression"
            | "is_expression" => {
                return Ir::Drop(Box::new(self.children(n, d)));
            }
            "binary_expression"
            | "binary"
            | "unary_expression"
            | "unary"
            | "unary_op_expression"
            | "prefix_unary_expression" => {
                let op = field(n, &["operator"])
                    .or_else(|| n.child(if k.contains("unary") { 0 } else { 1 }));
                let op = op.map(|o| self.text(o)).unwrap_or("");
                let v = self.children(n, d);
                let decides = matches!(
                    op,
                    "==" | "!="
                        | "==="
                        | "!=="
                        | "<"
                        | ">"
                        | "<="
                        | ">="
                        | "<>"
                        | "<=>"
                        | "in"
                        | "instanceof"
                        | "=~"
                        | "!~"
                        | "!"
                        | "not"
                        | "typeof"
                );
                return if decides { Ir::Drop(Box::new(v)) } else { v };
            }
            "pair" | "keyword_argument" | "element_value_pair" | "field_initializer" => {
                let Some(v) = field(n, &["value"]).or(kids(n).last().copied()) else {
                    return Ir::Nothing;
                };
                self.hint = field(n, &["key", "name"])
                    .map(|k| self.literal(k).unwrap_or_else(|| self.leaf(k)));
                return self.lower(v, d + 1);
            }
            "jsx_attribute" => {
                // Shown as an assignment, so that what is dangerous can be told.
                let all = kids(n);
                if let [name, value] = all[..] {
                    let value = Box::new(self.lower(value, d + 1));
                    let to = vec![format!("jsx.{}", self.text(name))];
                    return Ir::Assign {
                        to,
                        value,
                        add: false,
                        line: line(n),
                    };
                }
            }
            "export_statement" => {
                // Decorators may stand before `export`.
                return self.children(n, d);
            }
            _ => {}
        }
        if let Some(p) = self.path(n) {
            return Ir::Path(p, line(n));
        }
        if MEMBERS.contains(&k)
            && let Some((Some(a), _)) = self.halves(n)
        {
            return self.lower(a, d + 1);
        }
        if WRAPPERS.contains(&k) {
            self.hint = hint;
        }
        self.children(n, d)
    }

    fn call(&mut self, n: Node<'_>, assigned: Option<String>, d: usize) -> Ir {
        // Its place first, so that what is inside can refer to it.
        let site = self.calls.len() as u32;
        self.calls.push(Site {
            line: line(n),
            func: self.func,
            class: self.class,
            within: self.within,
            assigned,
            ..Default::default()
        });
        let k = n.kind();
        let word = match k {
            "echo_statement" | "print_intrinsic" => Some("echo"),
            "include_expression"
            | "include_once_expression"
            | "require_expression"
            | "require_once_expression" => Some("include"),
            "shell_command_expression" | "subshell" => Some("shell_exec"),
            _ => None,
        };
        let mut recv = Ir::Nothing;
        let mut args = Vec::new();
        let (callee, name);
        if let Some(w) = word {
            (callee, name) = (w.to_string(), w.to_string());
            args = kids(n);
        } else {
            let on = field(n, &["object", "scope", "receiver"]);
            let f = if on.is_some() || (k == "call" && self.lang == Lang::Ruby) {
                field(n, &["name", "method"])
            } else {
                field(n, &["function", "constructor", "type", "macro", "name"])
                    .or(kids(n).first().copied())
            };
            let before = self.calls.len();
            let obj;
            if on.is_some() {
                obj = on;
                name = f.map(|f| self.leaf(f)).unwrap_or_default();
                let base = on.and_then(|o| self.path(o));
                callee = format!("{}.{name}", base.unwrap_or_default());
            } else if let Some(f) = f {
                let p = self.path(f);
                obj = if MEMBERS.contains(&f.kind()) {
                    let h = self.halves(f);
                    name = h.map(|(_, b)| self.leaf(b)).unwrap_or_default();
                    h.and_then(|(a, _)| a)
                } else if p.is_some() {
                    name = p.clone().unwrap_or_default();
                    None
                } else {
                    name = String::new();
                    Some(f)
                };
                callee = p.unwrap_or_else(|| format!(".{name}"));
            } else {
                // A block called with `.()`
                obj = None;
                name = String::new();
                callee = String::new();
            }
            if let Some(o) = obj {
                recv = self.lower(o, d + 1);
                if let Ir::Call(c) = &recv
                    && c.site as usize >= before
                {
                    self.calls[site as usize].on = Some(c.site);
                }
            }
            if let Some(a) = field(n, &["arguments"]).or_else(|| {
                kids(n)
                    .into_iter()
                    .find(|c| matches!(c.kind(), "arguments" | "argument_list" | "token_tree"))
            }) {
                args = if self.is_string(a) { vec![a] } else { kids(a) };
            }
            args.extend(field(n, &["block"]));
        }
        let name = name.rsplit('.').next().unwrap_or("").to_string();
        self.calls[site as usize].callee = callee.clone();
        self.calls[site as usize].name = name.clone();
        let outer = self.within.replace(site);
        let mut irs = Vec::new();
        for a in args {
            if a.kind() == "comment" {
                continue;
            }
            let ir = self.lower(a, d + 1);
            let info = self.arg(a, &ir);
            self.calls[site as usize].args.push(info);
            irs.push(ir);
        }
        self.within = outer;
        if name == "require"
            && let Some(m) = self.calls[site as usize]
                .args
                .first()
                .and_then(|a| a.lit.clone())
            && let Some(to) = self.calls[site as usize].assigned.clone()
        {
            self.imports.insert(
                to,
                Import {
                    module: m,
                    name: None,
                },
            );
        }
        Ir::Call(Box::new(CallIr {
            site,
            recv,
            args: irs,
        }))
    }

    fn assign(&mut self, n: Node<'_>, d: usize) -> Ir {
        let all = kids(n);
        let left = field(n, &["left", "name", "pattern", "declarator", "property"])
            .or(all.first().copied());
        let right = field(n, &["right", "value", "default_value"])
            .or((n.kind() == "variable_declarator" && all.len() > 1).then(|| all[all.len() - 1]))
            .filter(|r| left.is_none_or(|l| l.id() != r.id()));
        let Some(left) = left else {
            return self.children(n, d);
        };
        let mut to = Vec::new();
        self.bound(left, &mut to, 0);
        let add = n.kind().contains("augmented")
            || n.kind().contains("operator_")
            || n.kind().contains("compound")
            || field(n, &["operator"]).is_some_and(|o| !matches!(self.text(o), "=" | ":="));
        // Declared with a type, as in Java: it stands next to the declarator.
        let kind = field(n, &["type"])
            .or_else(|| n.parent().and_then(|p| field(p, &["type"])))
            .map(|t| type_name(self.text(t)));
        if let (Some(t), [v]) = (kind, &to[..]) {
            self.typed(v, t);
        }
        let Some(right) = right else {
            return Ir::Nothing;
        };
        if let [v] = &to[..] {
            self.hint = Some(v.clone());
        }
        // `const {id} = require('./x')` and `const {id} = req.query`
        let pattern = left.kind().contains("object_pattern");
        let from = self.calls.len();
        let value = self.lower(right, d + 1);
        self.hint = None;
        if let Some(c) = self.calls.get(from) {
            let (name, lit) = (c.name.clone(), c.args.first().and_then(|a| a.lit.clone()));
            if pattern && name == "require" {
                if let Some(m) = lit {
                    for v in &to {
                        let import = Import {
                            module: m.clone(),
                            name: Some(v.clone()),
                        };
                        self.imports.insert(v.clone(), import);
                    }
                }
            } else if let ([v], Ir::Call(_)) = (&to[..], &value)
                && name.starts_with(|c: char| c.is_ascii_uppercase())
            {
                self.typed(&v.clone(), name);
            }
        }
        if pattern && let Ir::Path(p, _) = &value {
            // Each name is a field of what stands on the right.
            let l = line(n);
            let all = to
                .iter()
                .map(|v| Ir::Assign {
                    to: vec![v.clone()],
                    value: Box::new(Ir::Path(format!("{p}.{v}"), l)),
                    add: false,
                    line: l,
                })
                .collect();
            return join(all);
        }
        if matches!(&value, Ir::Lambda(f) if !self.funcs[*f as usize].anon) {
            return Ir::Nothing;
        }
        Ir::Assign {
            to,
            value: Box::new(value),
            add,
            line: line(n),
        }
    }

    fn typed(&mut self, var: &str, kind: String) {
        if !kind.starts_with(|c: char| c.is_ascii_uppercase()) {
            return;
        }
        if let (Some(v), Some(c)) = (var.strip_prefix("this."), self.class) {
            self.classes[c as usize].types.insert(v.to_string(), kind);
        } else if self.func_mut().module || self.class.is_none() || self.func != 0 {
            if self.func == 0
                && let Some(c) = self.class
            {
                self.classes[c as usize].types.insert(var.to_string(), kind);
                return;
            }
            self.func_mut().types.insert(var.to_string(), kind);
        }
    }

    fn each(&mut self, n: Node<'_>, d: usize) -> Ir {
        let all = kids(n);
        let (left, right) = (
            field(n, &["left", "name", "pattern", "declarator"]),
            field(n, &["right", "value"]),
        );
        let (left, right) = match (left, right) {
            (Some(l), Some(r)) => (l, r),
            // PHP names neither.
            _ if all.len() >= 2 => (all[1], all[0]),
            _ => return self.children(n, d),
        };
        let mut to = Vec::new();
        self.bound(left, &mut to, 0);
        let value = Box::new(self.lower(right, d + 1));
        let mut out = vec![Ir::Assign {
            to,
            value,
            add: false,
            line: line(n),
        }];
        for c in all {
            if c.id() != left.id() && c.id() != right.id() {
                out.push(Ir::Branch(Box::new(self.lower(c, d + 1))));
            }
        }
        join(out)
    }

    fn params(&self, n: Node<'_>) -> Vec<Param> {
        let mut list = field(n, &["parameters", "parameter"]);
        if list.is_none()
            && let Some(mut x) = field(n, &["declarator"])
        {
            // C: the parameters hang on a declarator, perhaps behind a pointer.
            while let Some(i) = field(x, &["declarator"]) {
                if field(x, &["parameters"]).is_some() {
                    break;
                }
                x = i;
            }
            list = field(x, &["parameters"]);
        }
        let Some(list) = list else {
            return Vec::new();
        };
        if self.path(list).is_some() {
            return vec![Param {
                names: vec![self.leaf(list)],
                ..Default::default()
            }];
        }
        let mut out = Vec::new();
        for p in kids(list) {
            if p.kind().contains("comment") || p.kind().contains("separator") {
                continue;
            }
            let kind = field(p, &["type"])
                .map(|t| type_name(self.text(t)))
                .unwrap_or_default();
            let text = short(self.text(p), 160);
            let mut c = p.walk();
            let names: Vec<Node<'_>> = p.children_by_field_name("name", &mut c).collect();
            if self.lang == Lang::Go && names.len() > 1 {
                for x in names {
                    let names = vec![self.leaf(x)];
                    out.push(Param {
                        names,
                        kind: kind.clone(),
                        text: text.clone(),
                    });
                }
                continue;
            }
            let mut bound = Vec::new();
            match names
                .first()
                .copied()
                .or(field(p, &["pattern", "declarator"]))
            {
                Some(x) => self.bound(x, &mut bound, 0),
                None => self.bound(p, &mut bound, 0),
            }
            out.push(Param {
                names: bound,
                kind,
                text,
            });
        }
        // The object itself is no argument.
        if matches!(self.lang, Lang::Python | Lang::Rust)
            && self.class.is_some()
            && out.first().is_some_and(|p| {
                let t = p.text.trim_start_matches(['&', '\'', ' ']);
                t.starts_with("self") || t.starts_with("cls") || t.starts_with("mut self")
            })
        {
            out.remove(0);
        }
        out
    }

    fn function(&mut self, n: Node<'_>, hint: Option<String>, d: usize) -> Ir {
        let mut name = field(n, &["name"]).map(|x| self.leaf(x)).or(hint);
        if name.is_none() && field(n, &["declarator"]).is_some() {
            let mut x = n;
            while let Some(i) = field(x, &["declarator"]) {
                x = i;
            }
            name = self
                .path(x)
                .map(|p| p.rsplit('.').next().unwrap_or(&p).to_string());
        }
        let notes = self.take_notes(n);
        let params = self.params(n);
        let (old_func, old_class, old_me) = (self.func, self.class, self.me.take());
        if let Some(r) = field(n, &["receiver"]).filter(|_| self.lang == Lang::Go) {
            // func (s *Store) Get()
            if let Some(p) = kids(r).first() {
                let t = field(*p, &["type"]).map(|t| type_name(self.text(t)));
                self.me = field(*p, &["name"]).map(|x| self.text(x).to_string());
                if let Some(t) = t {
                    self.class = Some(self.class_named(&t, line(n)));
                }
            }
        } else if self.func != 0 {
            self.me = old_me.clone();
        }
        let id = self.funcs.len() as u32;
        let mut types = HashMap::new();
        for p in &params {
            if let [v] = &p.names[..]
                && p.kind.starts_with(|c: char| c.is_ascii_uppercase())
            {
                types.insert(v.clone(), p.kind.clone());
                // constructor(private orders: Orders)
                let field = ["private ", "public ", "protected ", "readonly "]
                    .iter()
                    .any(|w| p.text.starts_with(w));
                if let (true, Some(c)) = (field, self.class) {
                    self.classes[c as usize]
                        .types
                        .insert(v.clone(), p.kind.clone());
                }
            }
        }
        let text = self.text(n);
        let mut h = DefaultHasher::new();
        for w in text.split_whitespace() {
            w.hash(&mut h);
        }
        let anon = name.is_none();
        self.funcs.push(Func {
            name: name
                .map(|n| n.rsplit('.').next().unwrap_or(&n).to_string())
                .unwrap_or_else(|| "(anonymous)".into()),
            class: self.class,
            line: line(n),
            end: n.end_position().row as u32 + 1,
            params,
            anon,
            notes,
            types,
            hash: h.finish(),
            ..Default::default()
        });
        self.func = id;
        let outer = if anon {
            self.within
        } else {
            self.within.take()
        };
        let body = match field(n, &["body"]) {
            Some(b) => {
                let ir = self.lower_body(b, d + 1);
                // A body that is an expression is what comes back.
                let last = matches!(self.lang, Lang::Ruby | Lang::Rust);
                let block = b.kind().contains("block") || b.kind() == "compound_statement";
                if last {
                    give_last(ir)
                } else if !block && b.kind() != "body_statement" {
                    Ir::Return(Box::new(ir), line(b))
                } else {
                    ir
                }
            }
            None => {
                let used = field(n, &["parameters", "name", "type", "return_type"]).map(|x| x.id());
                let mut all = Vec::new();
                for c in kids(n) {
                    if Some(c.id()) != used && !c.kind().contains("param") {
                        all.push(self.lower(c, d + 1));
                    }
                }
                let ir = join(all);
                if self.lang == Lang::Ruby {
                    give_last(ir)
                } else {
                    ir
                }
            }
        };
        self.within = outer;
        self.funcs[id as usize].body = body;
        (self.func, self.class, self.me) = (old_func, old_class, old_me);
        Ir::Lambda(id)
    }

    fn lower_body(&mut self, b: Node<'_>, d: usize) -> Ir {
        // In Ruby the body of a block is itself called a block.
        if b.kind().contains("block") || b.kind().contains("body") {
            self.children(b, d)
        } else {
            self.lower(b, d)
        }
    }

    fn class_named(&mut self, name: &str, line: u32) -> u32 {
        if let Some(i) = self.classes.iter().position(|c| c.name == name) {
            return i as u32;
        }
        self.classes.push(Class {
            name: name.into(),
            line,
            ..Default::default()
        });
        self.classes.len() as u32 - 1
    }

    fn class(&mut self, n: Node<'_>, d: usize) {
        let notes = self.take_notes(n);
        let named = field(n, &["name", "type"]);
        let name = named.map(|x| type_name(self.text(x))).unwrap_or_default();
        let id = if self.lang == Lang::Rust {
            self.class_named(&name, line(n))
        } else {
            self.classes.push(Class {
                name,
                line: line(n),
                ..Default::default()
            });
            self.classes.len() as u32 - 1
        };
        self.classes[id as usize].notes.extend(notes);
        let body = field(n, &["body"]);
        for c in kids(n) {
            if Some(c.id()) == body.map(|b| b.id()) || Some(c.id()) == named.map(|x| x.id()) {
                continue;
            }
            let k = c.kind();
            if k.contains("super")
                || k.contains("heritage")
                || k.contains("base")
                || k.contains("interfaces")
                || k == "argument_list"
            {
                let all = self
                    .text(c)
                    .split(|c: char| !(c.is_alphanumeric() || "_.\\".contains(c)));
                let all: Vec<String> = all
                    .filter(|w| !w.is_empty() && !matches!(*w, "extends" | "implements"))
                    .map(|w| w.rsplit(['.', '\\']).next().unwrap_or(w).to_string())
                    .collect();
                self.classes[id as usize].bases.extend(all);
            }
        }
        let (old, func) = (self.class.replace(id), self.func);
        if let Some(b) = body {
            // What stands in the class itself counts as code of the file.
            let ir = self.children(b, d + 1);
            self.notes.clear();
            if !matches!(ir, Ir::Nothing) {
                let held = std::mem::take(&mut self.funcs[func as usize].body);
                self.funcs[func as usize].body = join(vec![held, ir]);
            }
        }
        self.class = old;
    }

    /// The notes of a definition: those read before it and those inside it.
    fn take_notes(&mut self, n: Node<'_>) -> Vec<Note> {
        for c in kids(n) {
            match c.kind() {
                "modifiers" | "attribute_list" | "attribute_group" => {
                    let mut stack = vec![c];
                    while let Some(x) = stack.pop() {
                        if matches!(x.kind(), "annotation" | "marker_annotation" | "attribute") {
                            self.note(x);
                        } else {
                            stack.extend(kids(x).into_iter().rev());
                        }
                    }
                }
                "decorator" => self.note(c),
                _ => {}
            }
        }
        std::mem::take(&mut self.notes)
    }

    fn note(&mut self, n: Node<'_>) {
        let text = self.text(n);
        let mut x = n;
        if matches!(n.kind(), "decorator" | "attribute_item")
            && let Some(c) = kids(n).first()
        {
            x = *c;
        }
        let name = field(x, &["function", "name"])
            .or(kids(x).first().copied())
            .unwrap_or(x);
        let name = self
            .path(name)
            .or(self.path(x))
            .unwrap_or_else(|| short(self.text(name), 60));
        let args = field(x, &["arguments", "parameters"])
            .or_else(|| kids(x).into_iter().find(|c| c.kind().contains("argument")));
        let mut list = Vec::new();
        for a in args.map(kids).unwrap_or_default() {
            list.push(self.arg(a, &Ir::Nothing));
        }
        self.notes.push(Note {
            name,
            args: list,
            line: line(n),
            text: short(text, 160),
        });
    }

    fn import(&mut self, n: Node<'_>) {
        let text = self.text(n);
        match self.lang {
            Lang::Python => {
                let module = field(n, &["module_name"]).map(|m| self.text(m).to_string());
                let mut c = n.walk();
                let names: Vec<Node<'_>> = n.children_by_field_name("name", &mut c).collect();
                for x in names {
                    let (from, to) = match field(x, &["alias"]) {
                        Some(a) => (field(x, &["name"]).unwrap_or(x), a),
                        None => (x, x),
                    };
                    let (from, to) = (self.text(from).to_string(), self.text(to).to_string());
                    let i = match &module {
                        Some(m) => Import {
                            module: m.clone(),
                            name: Some(from),
                        },
                        None => Import {
                            module: from,
                            name: None,
                        },
                    };
                    self.imports.insert(to, i);
                }
            }
            Lang::JavaScript | Lang::TypeScript => {
                let Some(m) = field(n, &["source"]).and_then(|s| self.literal(s)) else {
                    return;
                };
                let mut stack = kids(n);
                while let Some(x) = stack.pop() {
                    match x.kind() {
                        "identifier" => {
                            let i = Import {
                                module: m.clone(),
                                name: None,
                            };
                            self.imports.insert(self.text(x).to_string(), i);
                        }
                        "import_specifier" => {
                            let Some(name) = field(x, &["name"]) else {
                                continue;
                            };
                            let to = field(x, &["alias"]).unwrap_or(name);
                            let i = Import {
                                module: m.clone(),
                                name: Some(self.text(name).to_string()),
                            };
                            self.imports.insert(self.text(to).to_string(), i);
                        }
                        _ => stack.extend(kids(x)),
                    }
                }
            }
            Lang::Go => {
                let mut stack = kids(n);
                while let Some(x) = stack.pop() {
                    if x.kind() == "import_spec" {
                        let Some(p) = field(x, &["path"]).and_then(|p| self.literal(p)) else {
                            continue;
                        };
                        let to = match field(x, &["name"]) {
                            Some(a) => self.text(a).to_string(),
                            None => p.rsplit('/').next().unwrap_or(&p).to_string(),
                        };
                        self.imports.insert(
                            to,
                            Import {
                                module: p,
                                name: None,
                            },
                        );
                    } else {
                        stack.extend(kids(x));
                    }
                }
            }
            _ => {
                let t = text
                    .trim_start_matches("import ")
                    .trim_start_matches("static ")
                    .trim_start_matches("use ")
                    .trim_end_matches(';');
                let name = t.rsplit(['.', '\\', ' ']).next().unwrap_or(t).to_string();
                let i = Import {
                    module: t.replace('\\', "."),
                    name: None,
                };
                self.imports.insert(name, i);
            }
        }
    }
}

/// The last statement's value is what a function gives back.
fn give_last(ir: Ir) -> Ir {
    match ir {
        Ir::Many(mut all) => {
            if let Some(last) = all.pop() {
                all.push(give_last(last));
            }
            Ir::Many(all)
        }
        Ir::Branch(x) => Ir::Branch(Box::new(give_last(*x))),
        v @ (Ir::Nothing | Ir::Return(..) | Ir::Check { .. }) => v,
        v => Ir::Return(Box::new(v), 0),
    }
}

fn type_name(t: &str) -> String {
    let t = t.trim_start_matches([':', '*', '&', ' ', '?', '[', ']']);
    let t = t.split(['<', '[', '(', '|', ' ', '{']).next().unwrap_or(t);
    t.rsplit(['.', '\\', ':']).next().unwrap_or(t).to_string()
}
