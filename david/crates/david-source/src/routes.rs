//! Which requests reach which function, and what stands in front of it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::calls::Names;
use crate::model::*;
use crate::tree::Index;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardKind {
    Login,
    Role,
    Tenant,
    /// The handler looks at who asks.
    Owner,
    Csrf,
    Limit,
    Other,
}

impl GuardKind {
    pub fn what(self) -> &'static str {
        match self {
            Self::Login => "login check",
            Self::Role => "role or permission check",
            Self::Tenant => "tenant check",
            Self::Owner => "use of the caller's identity",
            Self::Csrf => "CSRF check",
            Self::Limit => "rate limit",
            Self::Other => "step",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Guard {
    pub kind: GuardKind,
    pub name: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Route {
    /// `ANY` when the code does not say.
    pub method: String,
    pub path: String,
    pub at: String,
    #[serde(skip)]
    pub handler: Option<Fid>,
    pub handler_name: String,
    pub guards: Vec<Guard>,
    /// Said to be open to everyone.
    pub open: bool,
    pub params: BTreeSet<String>,
    /// Its router is not seen to be mounted, so the start of the path may lack.
    pub loose: bool,
    #[serde(skip)]
    pub file: u32,
    #[serde(skip)]
    pub class: Option<u32>,
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid pattern")
}

static ROLE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)role|admin|permission|permit|authoriz|allowed|scope|polic|ability|\bcan\b|can_|is_?staff|superuser|privilege|\bacl|rbac|secured|access_?control|entitle",
    )
});
static LOGIN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)auth|log_?in|logged|signed_?in|session_?(?:required|check)|jwt|current_?(?:\w+_)?user|require_?user|get_?user\b|verify_?token|api_?key|passport|protect|ensure_?user|is_?user|bearer|identity",
    )
});
static TENANT: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)tenant|organi[sz]ation|workspace|same_?org|require_?org|membership|is_?member|owner|belongs",
    )
});
static NO_GUARD: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)allow_?any|permit_?all|allow_?anonymous|\bpublic\b|\banonymous\b|csrf_exempt|skip_?auth|no_?auth|optional",
    )
});
static CSRF: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)csrf|xsrf|antiforgery"));
static LIMIT: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)rate_?limit|throttle|limiter"));
/// What ends a request for lack of a login or a right.
static REFUSES: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\b40[13]\b|(?i:unauthori[sz]ed|forbidden|permissiondenied|accessdenied|notauthenticated)")
});
static IDENTITY: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)\b(?:req|request|ctx|c|self\.request|context|res\.locals|this\.request)\.(?:state\.)?(?:user|auth|session|account|principal|userid|currentuser)\b|current_?user|getprincipal|principal\b|auth::(?:user|id)|auth\(\)->|\$_SESSION|User\.(?:Identity|FindFirst|Claims)|userfromcontext|getuserid|user_id_from|request\.user|g\.user|@authenticationprincipal|ctx\.value|\bsession\[|claims"#,
    )
});
static REQUIRED: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?:require|import)\(\s*['"]([^'"]+)['"]\s*\)"#));
static WORDS: LazyLock<Regex> =
    LazyLock::new(|| re(r"[A-Za-z_$][\w$]*(?:(?:\.|::|->)[A-Za-z_]\w*)*"));
static FIELD: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?:\b(?:req|request|ctx\.request|ctx)\.(?:query|body|params)\.(\w+))|(?:\b(?:request|req)\.(?:args|form|json|values|GET|POST|data|query_params|files)(?:\.get\(\s*|\[\s*)['"]([\w.\-]+)['"])|(?:(?:getParameter|FormValue|PostFormValue|Query|DefaultQuery|PostForm|input|getlist)\(\s*['"]([\w.\-]+)['"])|(?:\$_(?:GET|POST|REQUEST)\[\s*['"]([\w.\-]+)['"])|(?:\bparams\[\s*:(\w+))"#,
    )
});
static TAKEN: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\{([^{}]*)\}\s*=\s*(?:await\s+)?(?:req|request|ctx\.request|ctx)\.(?:query|body|params)\b")
});

pub fn kind_of(name: &str) -> GuardKind {
    if CSRF.is_match(name) {
        GuardKind::Csrf
    } else if LIMIT.is_match(name) {
        GuardKind::Limit
    } else if TENANT.is_match(name) {
        GuardKind::Tenant
    } else if ROLE.is_match(name) {
        GuardKind::Role
    } else if LOGIN.is_match(name) {
        GuardKind::Login
    } else {
        GuardKind::Other
    }
}

/// Whether a name says that someone is asked who they are or what they may do.
pub fn names_a_check(name: &str) -> bool {
    !NO_GUARD.is_match(name)
        && matches!(
            kind_of(name),
            GuardKind::Login | GuardKind::Role | GuardKind::Tenant | GuardKind::Csrf
        )
}

const VERBS: &[&str] = &["get", "post", "put", "patch", "delete", "head", "options"];

fn verb(name: &str) -> Option<String> {
    let low = name.to_ascii_lowercase();
    let low = low
        .strip_prefix("map")
        .filter(|r| VERBS.contains(r))
        .unwrap_or(&low);
    match low {
        "all" | "any" | "match" | "handle" | "handlefunc" => Some("ANY".into()),
        "del" => Some("DELETE".into()),
        v if VERBS.contains(&v) => Some(v.to_uppercase()),
        _ => None,
    }
}

/// `/a/` and `b` as `/a/b`, and every way to write a parameter as `{name}`.
pub fn path_of(base: &str, rest: &str) -> String {
    static PARAM: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"\(\?P<(\w+)>(?:[^()]|\([^()]*\))*\)|<(?:[^<>:]+:)?(\w+)>|\{\*?(\w+)[^{}]*\}|:([A-Za-z_]\w*)(?:\([^()]*\))?\??",
        )
    });
    let rest = rest.trim_start_matches('^').trim_end_matches('$');
    let all = format!(
        "{}/{}",
        base.trim_end_matches('/'),
        rest.trim_start_matches('/')
    );
    let all = PARAM.replace_all(&all, |c: &regex::Captures<'_>| {
        let n = (1..=4).find_map(|i| c.get(i)).map_or("", |m| m.as_str());
        format!("{{{n}}}")
    });
    let mut out = String::new();
    for p in all.split('/').filter(|p| !p.is_empty()) {
        out.push('/');
        out.push_str(p);
    }
    if out.is_empty() { "/".into() } else { out }
}

type RouterKey = (u32, String);

#[derive(Default, Clone)]
struct Router {
    prefix: String,
    /// With the line they stand at, since order counts in some frameworks.
    guards: Vec<(u32, Guard)>,
    /// (parent, path, guards)
    mounts: Vec<(RouterKey, String, Vec<Guard>)>,
    made: bool,
}

struct Finder<'x> {
    x: &'x Index,
    names: Names,
    routers: HashMap<RouterKey, Router>,
    /// Route, and the router it is registered on with the line.
    out: Vec<(Route, Option<(RouterKey, u32)>)>,
    /// Patterns that a central list protects, or leaves open.
    central: Vec<(String, Option<Guard>)>,
    /// Functions that end a request with 401 or 403.
    refuses: HashMap<Fid, bool>,
}

pub(crate) fn find(x: &Index) -> Vec<Route> {
    let mut f = Finder {
        x,
        names: x.names(),
        routers: HashMap::new(),
        out: Vec::new(),
        central: Vec::new(),
        refuses: HashMap::new(),
    };
    for i in 0..x.files.len() as u32 {
        if x.files[i as usize].test {
            continue;
        }
        f.routers_of(i);
    }
    for i in 0..x.files.len() as u32 {
        let file = &x.files[i as usize];
        if file.test {
            continue;
        }
        match file.lang {
            Lang::JavaScript | Lang::TypeScript => {
                f.by_calls(i);
                f.by_notes(i);
            }
            Lang::Python => {
                f.by_notes(i);
                f.django(i);
            }
            Lang::Java => {
                f.by_notes(i);
                f.central_rules(i);
            }
            Lang::CSharp | Lang::Rust | Lang::Php => {
                f.by_notes(i);
                f.by_calls(i);
                f.plain_php(i);
            }
            Lang::Go => f.by_calls(i),
            Lang::Ruby => f.ruby(i),
            Lang::C | Lang::Cpp => {}
        }
    }
    f.finish()
}

impl<'x> Finder<'x> {
    fn guard(&self, name: &str, at: String) -> Guard {
        Guard {
            kind: kind_of(name),
            name: short(name, 80),
            at,
        }
    }

    /// Guards that an argument stands for: `auth`, `[auth, admin]`,
    /// `requireRole("admin")`, `Depends(get_current_user)`.
    fn guards_in(&self, a: &Arg, at: &str, out: &mut Vec<Guard>) {
        if !a.list.is_empty() {
            for a in &a.list {
                self.guards_in(a, at, out);
            }
            return;
        }
        if a.func.is_some() {
            return;
        }
        let text = a.lit.as_deref().unwrap_or(&a.text);
        let text = ["Depends(", "Security("]
            .iter()
            .find_map(|d| text.split_once(d))
            .map_or(text, |(_, r)| r.trim_end_matches(')'));
        if text.is_empty() || NO_GUARD.is_match(text) {
            return;
        }
        out.push(self.guard(text, at.to_string()));
    }

    fn routers_of(&mut self, i: u32) {
        let f = &self.x.files[i as usize];
        for s in &f.calls {
            let at = format!("{}:{}", f.path, s.line);
            let Some(to) = &s.assigned else { continue };
            let key = (i, to.clone());
            let first = s.args.first().and_then(|a| a.lit.clone());
            let kwarg = |n: &[&str]| {
                s.args
                    .iter()
                    .flat_map(|a| std::iter::once(a).chain(&a.list))
                    .find(|a| a.name.as_deref().is_some_and(|k| n.contains(&k)))
            };
            match s.name.as_str() {
                "express" | "Router" | "fastify" | "Fastify" | "Koa" | "Hono" | "Flask"
                | "FastAPI" | "Blueprint" | "APIRouter" | "NewRouter" | "NewServeMux"
                | "Default" | "New" | "Elysia" | "Application" | "Starlette" | "Quart"
                | "APIBlueprint" => {
                    let web = s.name != "New"
                        || ["gin", "echo", "fiber"]
                            .iter()
                            .any(|g| s.callee.starts_with(g));
                    if !web || (s.name == "Default" && !s.callee.starts_with("gin")) {
                        continue;
                    }
                    let mut guards = Vec::new();
                    if let Some(a) = kwarg(&["dependencies"]) {
                        self.guards_in(a, &at, &mut guards);
                    }
                    let prefix = kwarg(&["url_prefix", "prefix"]).and_then(|a| a.lit.clone());
                    let r = self.routers.entry(key).or_default();
                    r.made = true;
                    r.prefix = prefix.unwrap_or_default();
                    r.guards.extend(guards.into_iter().map(|g| (0, g)));
                }
                // g := r.Group("/api", auth)
                "Group" | "Subrouter" | "With" | "MapGroup" => {
                    let mut guards = Vec::new();
                    let mut prefix = first.unwrap_or_default();
                    for a in s.args.iter().filter(|a| a.lit.is_none()) {
                        self.guards_in(a, &at, &mut guards);
                    }
                    let mut root = s;
                    while let Some(o) = root.on {
                        root = &f.calls[o as usize];
                        if root.name == "PathPrefix"
                            && let Some(l) = root.args.first().and_then(|a| a.lit.as_ref())
                        {
                            prefix = l.clone();
                        }
                    }
                    let Some((on, _)) = root.callee.rsplit_once('.') else {
                        continue;
                    };
                    let parent = (i, on.to_string());
                    let r = self.routers.entry(key).or_default();
                    r.made = true;
                    r.mounts.push((parent, prefix, guards));
                }
                _ => {}
            }
        }
    }

    /// The routers an argument names.
    fn routers_named(&self, i: u32, a: &Arg) -> Vec<RouterKey> {
        let f = &self.x.files[i as usize];
        let all_of = |file: u32| -> Vec<RouterKey> {
            let mut v: Vec<RouterKey> = self
                .routers
                .iter()
                .filter(|((f, _), r)| *f == file && r.made)
                .map(|(k, _)| k.clone())
                .collect();
            v.sort();
            if v.is_empty() {
                // A plugin that gets the application as its parameter.
                for g in &self.x.files[file as usize].funcs {
                    if let Some(n) = g.params.first().and_then(|p| p.names.first())
                        && matches!(n.as_str(), "app" | "fastify" | "router" | "server" | "api")
                    {
                        v.push((file, n.clone()));
                    }
                }
                v.dedup();
            }
            v
        };
        if let Some(m) = REQUIRED.captures(&a.text).map(|c| c[1].to_string()) {
            return self
                .names
                .module(self.x, i, &m)
                .into_iter()
                .flat_map(all_of)
                .collect();
        }
        let path = match &a.path {
            Some(p) => p.clone(),
            // usersRouter.routes()
            None => match a.text.split_once(".routes") {
                Some((p, _)) => p.to_string(),
                None => return Vec::new(),
            },
        };
        let key = (i, path.clone());
        if self.routers.get(&key).is_some_and(|r| r.made) {
            return vec![key];
        }
        let (head, rest) = path.split_once('.').unwrap_or((&path, ""));
        let Some(im) = f.imports.get(head) else {
            return Vec::new();
        };
        let mut files = self.names.module(self.x, i, &im.module);
        let mut want = rest.to_string();
        if let Some(n) = &im.name {
            if want.is_empty() {
                want.clone_from(n);
            }
            if f.lang == Lang::Python {
                let dot = if im.module.ends_with('.') { "" } else { "." };
                let sub = self
                    .names
                    .module(self.x, i, &format!("{}{dot}{n}", im.module));
                if !sub.is_empty() {
                    files = sub;
                }
            }
        }
        let all: Vec<RouterKey> = files.into_iter().flat_map(all_of).collect();
        let named: Vec<RouterKey> = all.iter().filter(|k| k.1 == want).cloned().collect();
        if named.is_empty() { all } else { named }
    }

    /// What encloses a call: paths and guards of groups, outermost first.
    fn groups(&self, i: u32, s: &Site) -> (String, Vec<Guard>, Option<u32>) {
        let f = &self.x.files[i as usize];
        let (mut paths, mut guards) = (Vec::new(), Vec::new());
        let mut up = s.within;
        let mut outer = None;
        while let Some(w) = up {
            let g = &f.calls[w as usize];
            up = g.within;
            if !matches!(
                g.name.as_str(),
                "group"
                    | "Group"
                    | "Route"
                    | "route"
                    | "scope"
                    | "namespace"
                    | "prefix"
                    | "path"
                    | "register"
                    | "resources"
                    | "resource"
                    | "constraints"
                    | "authenticate"
                    | "authenticated"
            ) {
                continue;
            }
            outer = Some(w);
            let (p, mut gs) = self.chain(i, g);
            let p = match g.name.as_str() {
                "namespace" => g
                    .args
                    .first()
                    .and_then(|a| a.lit.clone())
                    .unwrap_or_default(),
                "resources" => {
                    let n = g
                        .args
                        .first()
                        .and_then(|a| a.lit.clone())
                        .unwrap_or_default();
                    format!("{n}/{{{}_id}}", n.trim_end_matches('s'))
                }
                _ => p,
            };
            paths.insert(0, p);
            gs.append(&mut guards);
            guards = gs;
        }
        (paths.join("/"), guards, outer)
    }

    /// Path and guards along `Route::prefix("x")->middleware("auth")->...`.
    fn chain(&self, i: u32, s: &Site) -> (String, Vec<Guard>) {
        let f = &self.x.files[i as usize];
        let (mut path, mut guards) = (String::new(), Vec::new());
        let mut at = Some(s);
        while let Some(s) = at {
            let place = format!("{}:{}", f.path, s.line);
            match s.name.as_str() {
                "prefix" | "group" | "Group" | "Route" | "scope" | "namespace" | "path"
                | "register" => {
                    for a in &s.args {
                        if let (None | Some("path"), Some(l)) = (a.name.as_deref(), &a.lit) {
                            path = path_of(l, &path);
                        }
                        for o in &a.list {
                            match o.name.as_deref() {
                                Some("prefix") => {
                                    path = path_of(o.lit.as_deref().unwrap_or(""), &path);
                                }
                                Some("middleware" | "preHandler" | "onRequest") => {
                                    self.guards_in(o, &place, &mut guards);
                                }
                                _ => {}
                            }
                        }
                        if matches!(s.name.as_str(), "Group")
                            && a.lit.is_none()
                            && a.list.is_empty()
                        {
                            self.guards_in(a, &place, &mut guards);
                        }
                    }
                }
                "middleware" | "With" | "authenticate" => {
                    if s.args.is_empty() {
                        guards.push(self.guard(&s.name, place.clone()));
                    }
                    for a in &s.args {
                        self.guards_in(a, &place, &mut guards);
                    }
                }
                _ => {}
            }
            at = s.on.map(|o| &f.calls[o as usize]);
        }
        (if path == "/" { String::new() } else { path }, guards)
    }

    /// What is called on the result: `.middleware("auth")`, `.Methods("POST")`.
    fn after(&self, i: u32, site: u32) -> Vec<&'x Site> {
        let f = &self.x.files[i as usize];
        let mut out = Vec::new();
        let mut at = site;
        // A call on a result stands before it in the list, as it is around it.
        for j in (0..site).rev() {
            if f.calls[j as usize].on == Some(at) {
                out.push(&f.calls[j as usize]);
                at = j;
            }
        }
        out
    }

    /// The handler an argument names, and the guards it is wrapped in.
    fn handler(&self, i: u32, s: &Site, a: &Arg) -> (Option<Fid>, String, Vec<Guard>) {
        let f = &self.x.files[i as usize];
        if let Some(l) = a.func {
            return (
                Some(Fid(i, l)),
                format!("function at line {}", f.funcs[l as usize].line),
                Vec::new(),
            );
        }
        let at = Fid(i, s.func);
        let place = format!("{}:{}", f.path, s.line);
        // [OrderController::class, 'show']
        if let [c, m] = &a.list[..]
            && let Some(m) = &m.lit
        {
            let c = c
                .text
                .trim_end_matches("::class")
                .rsplit('\\')
                .next()
                .unwrap_or("")
                .to_string();
            return (self.action(i, &c, m), format!("{c}.{m}"), Vec::new());
        }
        if let Some(l) = &a.lit {
            // 'OrderController@show'
            if let Some((c, m)) = l.split_once('@') {
                let c = c.rsplit('\\').next().unwrap_or(c);
                return (self.action(i, c, m), format!("{c}.{m}"), Vec::new());
            }
            return (None, l.clone(), Vec::new());
        }
        if let Some(p) = &a.path {
            let t = self.names.resolve(self.x, at, s.class, p);
            if let Some(h) = t.to.first() {
                return (Some(*h), self.x.name(*h), Vec::new());
            }
            // const show = wrap(async (req, res) => ...)
            let made = f.calls.iter().find(|c| c.assigned.as_deref() == Some(p));
            if let Some(l) = made.and_then(|c| c.args.iter().find_map(|a| a.func)) {
                return (Some(Fid(i, l)), p.clone(), Vec::new());
            }
            return (None, p.clone(), Vec::new());
        }
        // auth(admin(h.show)): the last name is the handler, the others stand in front.
        let words: Vec<&str> = WORDS.find_iter(&a.text).map(|m| m.as_str()).collect();
        let mut guards = Vec::new();
        for (n, w) in words.iter().enumerate().rev() {
            let t = self.names.resolve(
                self.x,
                at,
                s.class,
                &w.replace("->", ".").replace("::", "."),
            );
            if let Some(h) = t.to.first() {
                for g in words[..n].iter().filter(|g| names_a_check(g)) {
                    guards.push(self.guard(g, place.clone()));
                }
                return (Some(*h), self.x.name(*h), guards);
            }
        }
        // catchAsync(async (req, res) => ...)
        let inner = f.calls.iter().find(|c| {
            c.line == s.line
                && a.text.starts_with(&c.callee)
                && !c.callee.is_empty()
                && c.args.iter().any(|a| a.func.is_some())
        });
        if let Some(l) = inner.and_then(|c| c.args.iter().find_map(|a| a.func)) {
            return (
                Some(Fid(i, l)),
                format!("function at line {}", f.funcs[l as usize].line),
                guards,
            );
        }
        (None, short(&a.text, 60), guards)
    }

    fn action(&self, i: u32, class: &str, method: &str) -> Option<Fid> {
        let c = self.names.class(self.x, i, class)?;
        self.names.method(self.x, c, method).first().copied()
    }

    fn by_calls(&mut self, i: u32) {
        let x = self.x;
        let f = &x.files[i as usize];
        let php = f.lang == Lang::Php;
        for (j, s) in f.calls.iter().enumerate() {
            let j = j as u32;
            let at = format!("{}:{}", f.path, s.line);
            let recv = s.callee.rsplit_once('.').map_or("", |(r, _)| r).to_string();
            let known = self.routers.get(&(i, recv.clone())).is_some_and(|r| r.made);
            let last = recv.rsplit('.').next().unwrap_or("").to_string();
            let router = known || looks_like_router(&last) || (php && self.laravel(f, s));
            let lit = s.args.first().and_then(|a| a.lit.clone());
            // router.use(auth), app.use('/api', auth, users)
            if matches!(
                s.name.as_str(),
                "use" | "Use" | "register" | "Mount" | "nest" | "mount" | "addHook"
            ) && router
            {
                let path = lit
                    .clone()
                    .filter(|_| s.name != "addHook")
                    .unwrap_or_default();
                let mut guards = Vec::new();
                let mut children = Vec::new();
                let mut path_in = None;
                for a in s.args.iter().skip(usize::from(lit.is_some())) {
                    let c = self.routers_named(i, a);
                    if let Some(p) = a.list.iter().find(|a| a.name.as_deref() == Some("prefix")) {
                        path_in.clone_from(&p.lit);
                    } else if !c.is_empty() {
                        children.extend(c);
                    } else if a.func.is_none() && a.list.is_empty() {
                        self.guards_in(a, &at, &mut guards);
                    } else if let Some(l) = a.func
                        && self.ends_requests(Fid(i, l))
                    {
                        guards.push(Guard {
                            kind: GuardKind::Login,
                            name: format!("function at line {}", s.line),
                            at: at.clone(),
                        });
                    }
                }
                let (outer, more, _) = self.groups(i, s);
                let path = path_of(&outer, &path_in.unwrap_or(path));
                if children.is_empty() {
                    guards.retain(|g| g.kind != GuardKind::Other);
                    if path == "/" {
                        let r = self.routers.entry((i, recv.clone())).or_default();
                        r.guards.extend(guards.into_iter().map(|g| (s.line, g)));
                    } else {
                        for g in guards {
                            self.central.push((format!("{path}/**"), Some(g)));
                        }
                    }
                    continue;
                }
                guards.extend(more);
                for c in children {
                    let on = (i, recv.clone());
                    if c != on {
                        self.routers.entry(c).or_default().mounts.push((
                            on,
                            path.clone(),
                            guards.clone(),
                        ));
                    }
                }
                continue;
            }
            if f.lang == Lang::Rust {
                self.axum(i, s, &at);
                continue;
            }
            // fastify.route({method, url, handler})
            if s.name == "route"
                && router
                && let Some(o) = s.args.first().filter(|a| !a.list.is_empty())
            {
                let get = |k: &str| o.list.iter().find(|a| a.name.as_deref() == Some(k));
                let (Some(url), Some(h)) = (
                    get("url").or(get("path")).and_then(|a| a.lit.clone()),
                    get("handler"),
                ) else {
                    continue;
                };
                let m = get("method")
                    .and_then(|a| a.lit.clone())
                    .unwrap_or("ANY".into());
                let (fid, name, mut guards) = self.handler(i, s, h);
                for k in ["preHandler", "onRequest", "preValidation"] {
                    if let Some(a) = get(k) {
                        self.guards_in(a, &at, &mut guards);
                    }
                }
                self.push(
                    i,
                    &m.to_uppercase(),
                    &url,
                    at,
                    fid,
                    name,
                    guards,
                    Some((recv, s.line)),
                    None,
                );
                continue;
            }
            let laravel = php && self.laravel(f, s);
            if laravel && matches!(s.name.as_str(), "resource" | "apiResource") {
                let (Some(p), Some(c)) = (lit, s.args.get(1)) else {
                    continue;
                };
                let c = c
                    .text
                    .trim_end_matches("::class")
                    .trim_matches(['\'', '"'])
                    .rsplit('\\')
                    .next()
                    .unwrap_or("")
                    .to_string();
                let (prefix, guards) = self.around_php(i, j, s);
                let one = p
                    .rsplit(['/', '.'])
                    .next()
                    .unwrap_or(&p)
                    .trim_end_matches('s')
                    .to_string();
                for (m, a, id) in RESOURCE {
                    if let Some(h) = self.action(i, &c, a) {
                        let p = if *id {
                            format!("{p}/{{{one}}}")
                        } else {
                            p.clone()
                        };
                        self.push(
                            i,
                            m,
                            &path_of(&prefix, &p),
                            at.clone(),
                            Some(h),
                            format!("{c}.{a}"),
                            guards.clone(),
                            None,
                            None,
                        );
                    }
                }
                continue;
            }
            let Some(mut method) = verb(&s.name) else {
                continue;
            };
            let (path, skip) = match &lit {
                Some(l) => (l.clone(), 1),
                // router.route('/x').get(show)
                None => {
                    let mut o = s.on;
                    let mut found = None;
                    while let Some(k) = o {
                        let r = &f.calls[k as usize];
                        if matches!(r.name.as_str(), "route" | "Route")
                            && let Some(l) = r.args.first().and_then(|a| a.lit.clone())
                        {
                            found = Some((
                                l,
                                r.callee.rsplit_once('.').map_or("", |(r, _)| r).to_string(),
                            ));
                        }
                        o = r.on;
                    }
                    let Some((l, on)) = found else { continue };
                    let Some(h) = s.args.last() else { continue };
                    let (fid, name, mut guards) = self.handler(i, s, h);
                    for a in &s.args[..s.args.len() - 1] {
                        self.guards_in(a, &at, &mut guards);
                    }
                    self.push(
                        i,
                        &method,
                        &l,
                        at,
                        fid,
                        name,
                        guards,
                        Some((on, s.line)),
                        None,
                    );
                    continue;
                }
            };
            if s.args.len() < 2 {
                continue;
            }
            let h = s.args.last().expect("two");
            let (fid, name, mut guards) = self.handler(i, s, h);
            // `axios.post('/x', data)` looks the same.
            let two = fid.is_some_and(|h| !x.func(h).params.is_empty());
            let go = f.lang == Lang::Go;
            let fits = if CLIENTS.contains(&last.to_ascii_lowercase().as_str()) {
                false
            } else if go {
                fid.is_some()
                    || known
                    || matches!(
                        s.name.as_str(),
                        "HandleFunc" | "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
                    )
            } else if php {
                laravel
                    || (fid.is_some()
                        && matches!(last.as_str(), "app" | "group" | "router" | "route"))
            } else if f.lang == Lang::CSharp {
                s.name.starts_with("Map")
            } else {
                let two = two && fid.is_some_and(|h| x.func(h).params.len() > 1);
                (router && fid.is_some())
                    || (known && (h.path.is_some() || h.text.contains('(')))
                    || (two && !recv.is_empty())
            };
            let address = path
                .split_once(' ')
                .filter(|_| go)
                .map_or(path.as_str(), |(_, p)| p);
            if !fits
                || address.contains(['"', ' ', ','])
                || !(path.starts_with(['/', '*', '^', '{'])
                    || path.is_empty()
                    || php
                    || go
                    || f.lang == Lang::CSharp)
            {
                continue;
            }
            let mut path = path;
            if go
                && let Some((m, p)) = path.clone().split_once(' ')
                && VERBS.contains(&m.to_ascii_lowercase().as_str())
            {
                method = m.to_string();
                path = p.trim().to_string();
            }
            for a in &s.args[skip..s.args.len() - 1] {
                self.guards_in(a, &at, &mut guards);
            }
            let mut open = false;
            let mut on = Some((recv.clone(), s.line));
            for n in self.after(i, j) {
                match n.name.as_str() {
                    "Methods" => {
                        if let Some(m) = n.args.first() {
                            method = m
                                .lit
                                .clone()
                                .or(m.path.clone().map(|p| {
                                    p.rsplit("Method").next().unwrap_or("ANY").to_uppercase()
                                }))
                                .unwrap_or(method);
                        }
                    }
                    "middleware" | "RequireAuthorization" | "can" => {
                        if n.args.is_empty() || n.name == "can" {
                            guards.push(self.guard(&n.name, at.clone()));
                        }
                        for a in &n.args {
                            self.guards_in(a, &at, &mut guards);
                        }
                    }
                    "AllowAnonymous" | "withoutMiddleware" => open = true,
                    _ => {}
                }
            }
            if laravel {
                let (prefix, more) = self.around_php(i, j, s);
                path = path_of(&prefix, &path);
                guards.extend(more);
                on = None;
            } else {
                let (prefix, more) = self.chain(i, s);
                let (outer, groups, last) = self.groups(i, s);
                path = path_of(&outer, &path_of(&prefix, &path));
                guards.extend(more);
                guards.extend(groups);
                // r.Route("/x", func(r chi.Router) {...}): r is the one outside.
                if let Some(w) = last {
                    let w = &f.calls[w as usize];
                    let base = w.callee.rsplit_once('.').map_or("", |(r, _)| r);
                    on = Some((base.to_string(), w.line));
                }
            }
            self.push(i, &method, &path, at, fid, name, guards, on, None);
            if open && let Some((r, _)) = self.out.last_mut() {
                r.open = true;
            }
        }
    }

    fn laravel(&self, f: &File, s: &Site) -> bool {
        let mut s = s;
        while let Some(o) = s.on {
            s = &f.calls[o as usize];
        }
        s.callee.starts_with("Route.")
    }

    fn around_php(&self, i: u32, j: u32, s: &Site) -> (String, Vec<Guard>) {
        let f = &self.x.files[i as usize];
        let _ = j;
        let (own, mut guards) = self.chain(i, s);
        let (outer, more, _) = self.groups(i, s);
        guards.extend(more);
        let api = if f.path.ends_with("routes/api.php") {
            "/api"
        } else {
            ""
        };
        (path_of(&path_of(api, &outer), &own), guards)
    }

    /// `.route("/x", get(show).post(add))`
    fn axum(&mut self, i: u32, s: &Site, at: &str) {
        static PAIR: LazyLock<Regex> =
            LazyLock::new(|| re(r"\b(get|post|put|patch|delete|head|any)\(\s*([\w:]+)"));
        let x = self.x;
        let f = &x.files[i as usize];
        let (Some(p), Some(h)) = (s.args.first().and_then(|a| a.lit.clone()), s.args.get(1)) else {
            return;
        };
        if s.name != "route" || !p.starts_with('/') {
            return;
        }
        let guards: Vec<Guard> = self
            .after(
                i,
                f.calls.iter().position(|c| std::ptr::eq(c, s)).unwrap_or(0) as u32,
            )
            .iter()
            .filter(|n| matches!(n.name.as_str(), "layer" | "route_layer"))
            .flat_map(|n| {
                n.args
                    .iter()
                    .filter(|a| names_a_check(&a.text))
                    .map(|a| self.guard(&a.text, at.to_string()))
                    .collect::<Vec<_>>()
            })
            .collect();
        for c in PAIR.captures_iter(&h.text) {
            let t = self
                .names
                .resolve(x, Fid(i, s.func), s.class, &c[2].replace("::", "."));
            let m = if &c[1] == "any" {
                "ANY".into()
            } else {
                c[1].to_uppercase()
            };
            self.push(
                i,
                &m,
                &p,
                at.to_string(),
                t.to.first().copied(),
                c[2].to_string(),
                guards.clone(),
                None,
                None,
            );
        }
    }

    /// Decorators, annotations and attributes.
    fn by_notes(&mut self, i: u32) {
        let x = self.x;
        let f = &x.files[i as usize];
        for (j, g) in f.funcs.iter().enumerate() {
            if g.notes.is_empty() {
                continue;
            }
            let class = g.class.map(|c| &f.classes[c as usize]);
            let mut guards = Vec::new();
            let open = std::cell::Cell::new(false);
            let take = |n: &Note, guards: &mut Vec<Guard>| {
                if NO_GUARD.is_match(&n.name) {
                    open.set(open.get() || !CSRF.is_match(&n.name));
                    return;
                }
                let text = n
                    .text
                    .trim_start_matches(['@', '#', '['])
                    .trim_end_matches(']');
                let last = n.name.rsplit('.').next().unwrap_or(&n.name);
                let wraps = matches!(
                    last,
                    "UseGuards" | "use_middleware" | "Roles" | "middleware" | "IsGranted"
                );
                if names_a_check(&n.name)
                    || (wraps && names_a_check(text))
                    || LIMIT.is_match(&n.name)
                {
                    guards.push(self.guard(text, format!("{}:{}", f.path, n.line)));
                }
            };
            for n in &g.notes {
                take(n, &mut guards);
            }
            let own_open = open.get();
            for n in class.into_iter().flat_map(|c| &c.notes) {
                take(n, &mut guards);
            }
            let open = own_open || (open.get() && guards.is_empty());
            for p in &g.params {
                // def show(user = Depends(current_user))
                for part in ["Depends(", "Security("] {
                    if let Some((_, r)) = p.text.split_once(part) {
                        let name = r.split([')', ',']).next().unwrap_or("");
                        if !name.is_empty() && self.is_check(Fid(i, j as u32), name) {
                            guards.push(self.guard(name, format!("{}:{}", f.path, g.line)));
                        }
                    }
                }
            }
            for n in &g.notes {
                let last = n.name.rsplit('.').next().unwrap_or(&n.name);
                let on = n.name.rsplit_once('.').map(|(r, _)| r.to_string());
                let positional = n.args.iter().find(|a| a.name.is_none());
                let named = |k: &[&str]| {
                    n.args
                        .iter()
                        .find(|a| a.name.as_deref().is_some_and(|x| k.contains(&x)))
                };
                let path = positional.or(named(&["path", "value", "rule", "Template"]));
                let path =
                    path.and_then(|a| a.lit.clone().or(a.list.first().and_then(|a| a.lit.clone())));
                let mut methods: Vec<String> = Vec::new();
                let (mut base, mut key) = (String::new(), None);
                match f.lang {
                    Lang::Python => {
                        let Some(on) = on else { continue };
                        if matches!(last, "route" | "api_route" | "websocket") {
                            let Some(m) = named(&["methods"]) else {
                                methods.push("GET".into());
                                self.push(
                                    i,
                                    "GET",
                                    &path.unwrap_or_default(),
                                    format!("{}:{}", f.path, g.line),
                                    Some(Fid(i, j as u32)),
                                    x.name(Fid(i, j as u32)),
                                    guards.clone(),
                                    Some((on, g.line)),
                                    g.class,
                                );
                                continue;
                            };
                            methods.extend(m.list.iter().filter_map(|a| a.lit.clone()));
                        } else if VERBS.contains(&last) && path.is_some() {
                            methods.push(last.to_uppercase());
                            if let Some(d) = named(&["dependencies"]) {
                                self.guards_in(d, &format!("{}:{}", f.path, n.line), &mut guards);
                            }
                        } else {
                            continue;
                        }
                        key = Some((on, g.line));
                    }
                    Lang::Java => {
                        let m = last.strip_suffix("Mapping");
                        match m {
                            Some("Request") => {
                                let m = named(&["method"]);
                                let text =
                                    m.map_or("ANY", |m| m.text.rsplit('.').next().unwrap_or("ANY"));
                                methods.push(text.trim_end_matches('}').trim().to_string());
                            }
                            Some(v) if VERBS.contains(&v.to_ascii_lowercase().as_str()) => {
                                methods.push(v.to_uppercase())
                            }
                            _ if VERBS.contains(&last.to_ascii_lowercase().as_str())
                                && last == last.to_uppercase() =>
                            {
                                methods.push(last.into())
                            }
                            _ => continue,
                        }
                    }
                    Lang::CSharp => {
                        let Some(v) = last.strip_prefix("Http") else {
                            continue;
                        };
                        methods.push(v.to_uppercase());
                    }
                    Lang::JavaScript | Lang::TypeScript => {
                        let v = last.to_ascii_lowercase();
                        if class.is_none()
                            || !(VERBS.contains(&v.as_str()) || v == "all")
                            || v == last
                        {
                            continue;
                        }
                        methods.push(verb(&v).expect("a verb"));
                    }
                    Lang::Php => {
                        if last != "Route" {
                            continue;
                        }
                        let m = named(&["methods"]).map(|m| {
                            m.list
                                .iter()
                                .filter_map(|a| a.lit.clone())
                                .collect::<Vec<_>>()
                        });
                        methods.extend(m.filter(|m| !m.is_empty()).unwrap_or(vec!["ANY".into()]));
                    }
                    Lang::Rust => {
                        if !VERBS.contains(&last) || path.is_none() {
                            continue;
                        }
                        methods.push(last.to_uppercase());
                    }
                    _ => continue,
                }
                let mut path = path.unwrap_or_default();
                // What the class says about all its methods.
                for c in class.into_iter().flat_map(|c| &c.notes) {
                    let l = c.name.rsplit('.').next().unwrap_or("");
                    if matches!(
                        l,
                        "RequestMapping" | "Path" | "Controller" | "RestController" | "Route"
                    ) && !(f.lang == Lang::Java && l.ends_with("Controller"))
                    {
                        let a = c.args.iter().find(|a| {
                            !matches!(a.name.as_deref(), Some("produces" | "consumes" | "name"))
                        });
                        let lit = a.and_then(|a| {
                            a.lit.clone().or(a
                                .list
                                .iter()
                                .find(|a| matches!(a.name.as_deref(), None | Some("path")))
                                .and_then(|a| a.lit.clone()))
                        });
                        base = lit.unwrap_or_default();
                    }
                }
                if f.lang == Lang::Java
                    && matches!(last, "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD")
                {
                    let p = g
                        .notes
                        .iter()
                        .find(|n| n.name.ends_with("Path"))
                        .and_then(|n| n.args.first())
                        .and_then(|a| a.lit.clone());
                    path = p.unwrap_or_default();
                }
                if f.lang == Lang::CSharp {
                    let c = class.map_or("", |c| c.name.as_str());
                    let fill = |s: &str| {
                        s.replace("[controller]", c.trim_end_matches("Controller"))
                            .replace("[action]", &g.name)
                    };
                    let own = g
                        .notes
                        .iter()
                        .find(|n| n.name == "Route")
                        .and_then(|n| n.args.first())
                        .and_then(|a| a.lit.clone());
                    path = fill(&if path.is_empty() {
                        own.unwrap_or_default()
                    } else {
                        path
                    });
                    base = if path.starts_with(['/', '~']) {
                        String::new()
                    } else {
                        fill(&base)
                    };
                    path = path.trim_start_matches('~').to_string();
                }
                for m in methods {
                    let id = Fid(i, j as u32);
                    self.push(
                        i,
                        &m.to_uppercase(),
                        &path_of(&base, &path),
                        format!("{}:{}", f.path, g.line),
                        Some(id),
                        x.name(id),
                        guards.clone(),
                        key.clone(),
                        g.class,
                    );
                    if open && let Some((r, _)) = self.out.last_mut() {
                        r.open = true;
                    }
                }
            }
        }
        if f.lang != Lang::Python {
            return;
        }
        // @bp.before_request, and where blueprints and routers are mounted.
        for g in &f.funcs {
            for n in &g.notes {
                if let Some(on) = n.name.strip_suffix(".before_request") {
                    let guard = Guard {
                        kind: GuardKind::Login,
                        name: g.name.clone(),
                        at: format!("{}:{}", f.path, g.line),
                    };
                    if names_a_check(&g.name) || REFUSES.is_match(&f.lines(g.line, g.end)) {
                        self.routers
                            .entry((i, on.into()))
                            .or_default()
                            .guards
                            .push((0, guard));
                    }
                }
            }
        }
        for s in &f.calls {
            if matches!(
                s.name.as_str(),
                "register_blueprint" | "include_router" | "mount"
            ) {
                let at = format!("{}:{}", f.path, s.line);
                let named = |k: &[&str]| {
                    s.args
                        .iter()
                        .find(|a| a.name.as_deref().is_some_and(|x| k.contains(&x)))
                };
                let prefix = named(&["url_prefix", "prefix"]).map(|a| {
                    a.lit
                        .clone()
                        .unwrap_or_else(|| self.constant(i, a.path.as_deref().unwrap_or("")))
                });
                let mut guards = Vec::new();
                if let Some(d) = named(&["dependencies"]) {
                    self.guards_in(d, &at, &mut guards);
                }
                let recv = s.callee.rsplit_once('.').map_or("", |(r, _)| r).to_string();
                let Some(a) = s.args.iter().find(|a| a.path.is_some()) else {
                    continue;
                };
                for c in self.routers_named(i, a) {
                    let on = (i, recv.clone());
                    if c != on {
                        let r = self.routers.entry(c).or_default();
                        // Flask: what is said here replaces what the blueprint says.
                        if s.name == "register_blueprint" && prefix.is_some() {
                            r.prefix.clear();
                        }
                        r.mounts
                            .push((on, prefix.clone().unwrap_or_default(), guards.clone()));
                    }
                }
            }
        }
    }

    /// The text a name such as `settings.API_PREFIX` stands for, if one place says so.
    fn constant(&self, i: u32, path: &str) -> String {
        let name = path.rsplit('.').next().unwrap_or("");
        if name.len() < 3 {
            return String::new();
        }
        let Ok(r) = Regex::new(&format!(
            r#"(?m)^\s*(?:const\s+)?{}\s*(?::\s*\w+\s*)?=\s*["']([^"'\s]*)["']"#,
            regex::escape(name)
        )) else {
            return String::new();
        };
        let own = &self.x.files[i as usize];
        let mut all: BTreeSet<String> = r
            .captures_iter(&own.text)
            .map(|c| c[1].to_string())
            .collect();
        if all.is_empty() {
            let same = self
                .x
                .files
                .iter()
                .filter(|f| f.lang == own.lang && !f.test);
            all = same
                .flat_map(|f| r.captures_iter(&f.text).map(|c| c[1].to_string()))
                .collect();
        }
        if all.len() == 1 {
            all.pop_first().expect("one")
        } else {
            String::new()
        }
    }

    fn django(&mut self, i: u32) {
        static INCLUDE: LazyLock<Regex> =
            LazyLock::new(|| re(r#"include\(\s*\(?\s*['"]([\w.]+)['"]"#));
        static ROUTER: LazyLock<Regex> = LazyLock::new(|| re(r"include\(\s*(\w+)\.urls"));
        let x = self.x;
        let f = &x.files[i as usize];
        let root = (i, "urlpatterns".to_string());
        for s in &f.calls {
            let at = format!("{}:{}", f.path, s.line);
            let Some(p) = s.args.first().and_then(|a| a.lit.clone()) else {
                continue;
            };
            let Some(v) = s.args.get(1) else { continue };
            let here = Fid(i, s.func);
            if s.name == "register" && s.callee.contains("outer") {
                let path = v.path.clone().unwrap_or_default();
                let on = s.callee.rsplit_once('.').map_or("", |(r, _)| r).to_string();
                self.views(
                    i,
                    here,
                    &path,
                    &path_of("", &p),
                    &at,
                    &Vec::new(),
                    (i, on),
                    true,
                );
                continue;
            }
            if !matches!(s.name.as_str(), "path" | "re_path" | "url") {
                continue;
            }
            self.routers.entry(root.clone()).or_default().made = true;
            if let Some(c) = INCLUDE.captures(&v.text) {
                for m in self.names.module(x, i, &c[1]) {
                    self.routers
                        .entry((m, "urlpatterns".into()))
                        .or_default()
                        .mounts
                        .push((root.clone(), path_of("", &p), Vec::new()));
                }
                continue;
            }
            if let Some(c) = ROUTER.captures(&v.text) {
                self.routers
                    .entry((i, c[1].to_string()))
                    .or_default()
                    .mounts
                    .push((root.clone(), path_of("", &p), Vec::new()));
                continue;
            }
            // login_required(views.Show.as_view())
            let words: Vec<&str> = WORDS.find_iter(&v.text).map(|m| m.as_str()).collect();
            let Some(name) = words
                .iter()
                .find(|w| w.ends_with(".as_view"))
                .or(words.last())
            else {
                continue;
            };
            let guards: Vec<Guard> = words
                .iter()
                .take_while(|w| w != &name)
                .filter(|w| names_a_check(w))
                .map(|w| self.guard(w, at.clone()))
                .collect();
            let name = name.trim_end_matches(".as_view").to_string();
            self.views(
                i,
                here,
                &name,
                &path_of("", &p),
                &at,
                &guards,
                root.clone(),
                false,
            );
        }
    }

    /// The methods of a view class, or a view function.
    #[expect(
        clippy::too_many_arguments,
        reason = "one caller's loop, in two places"
    )]
    fn views(
        &mut self,
        i: u32,
        here: Fid,
        name: &str,
        path: &str,
        at: &str,
        guards: &[Guard],
        on: RouterKey,
        set: bool,
    ) {
        let x = self.x;
        let last = name.rsplit('.').next().unwrap_or(name);
        let f = &x.files[i as usize];
        // Only a class the file can see.
        let class = self
            .names
            .class(x, i, last)
            .filter(|_| last.starts_with(|c: char| c.is_ascii_uppercase()));
        let Some(c) = class else {
            let t = self.names.resolve(x, here, None, name);
            let h = t.to.first().copied();
            let mut guards = guards.to_vec();
            for n in h.into_iter().flat_map(|h| &x.func(h).notes) {
                if names_a_check(&n.name) {
                    guards.push(self.guard(
                        n.text.trim_start_matches('@'),
                        format!("{}:{}", x.file(h.expect("some")).path, n.line),
                    ));
                }
            }
            self.push(
                i,
                "ANY",
                path,
                at.into(),
                h,
                name.into(),
                guards,
                Some((on.1, 0)),
                None,
            );
            return;
        };
        static PERMS: LazyLock<Regex> =
            LazyLock::new(|| re(r"permission_classes\s*=\s*[\[(]([^\])]*)"));
        let cf = &x.files[c.0 as usize];
        let class = &cf.classes[c.1 as usize];
        let end = cf
            .funcs
            .iter()
            .filter(|g| g.class == Some(c.1))
            .map(|g| g.end)
            .max()
            .unwrap_or(class.line + 30);
        let text = cf.lines(class.line, end);
        let mut all = guards.to_vec();
        let mut open = false;
        if let Some(p) = PERMS.captures(&text) {
            open = NO_GUARD.is_match(&p[1]);
            if !open && !p[1].trim().is_empty() {
                all.push(self.guard(
                    p[1].trim().trim_end_matches(','),
                    format!("{}:{}", cf.path, class.line),
                ));
            }
        }
        for b in class
            .bases
            .iter()
            .filter(|b| b.contains("Required") || b.contains("PassesTest"))
        {
            all.push(self.guard(b, format!("{}:{}", cf.path, class.line)));
        }
        let actions: &[(&str, &str, bool)] = if set {
            &[
                ("GET", "list", false),
                ("POST", "create", false),
                ("GET", "retrieve", true),
                ("PUT", "update", true),
                ("DELETE", "destroy", true),
            ]
        } else {
            &[
                ("GET", "get", false),
                ("POST", "post", false),
                ("PUT", "put", false),
                ("PATCH", "patch", false),
                ("DELETE", "delete", false),
            ]
        };
        let mut any = false;
        for (m, a, id) in actions {
            let h = self.names.method(x, c, a).first().copied();
            // A view set inherits what it does not write.
            if h.is_none() && !(set && class.bases.iter().any(|b| b.contains("ModelViewSet"))) {
                continue;
            }
            any = true;
            let p = if *id {
                path_of(path, "{pk}")
            } else {
                path.to_string()
            };
            self.push(
                i,
                m,
                &p,
                at.into(),
                h,
                format!("{last}.{a}"),
                all.clone(),
                Some((on.1.clone(), 0)),
                None,
            );
            if open && let Some((r, _)) = self.out.last_mut() {
                r.open = true;
            }
        }
        if !any {
            let _ = f;
            self.push(
                i,
                "ANY",
                path,
                at.into(),
                None,
                last.into(),
                all,
                Some((on.1, 0)),
                None,
            );
        }
    }

    /// `requestMatchers("/admin/**").hasRole("ADMIN")`
    fn central_rules(&mut self, i: u32) {
        let f = &self.x.files[i as usize];
        for s in &f.calls {
            let Some(on) = s.on.map(|o| &f.calls[o as usize]) else {
                continue;
            };
            let all = on.name == "anyRequest";
            if !all
                && !matches!(
                    on.name.as_str(),
                    "requestMatchers" | "antMatchers" | "mvcMatchers"
                )
            {
                continue;
            }
            let at = format!("{}:{}", f.path, s.line);
            let name = match s.args.first() {
                Some(a) => format!("{}({})", s.name, a.text),
                None => s.name.clone(),
            };
            let open = matches!(s.name.as_str(), "permitAll" | "anonymous");
            let mut g = self.guard(&name, at);
            g.kind = if s.name.contains("authenticated") {
                GuardKind::Login
            } else {
                GuardKind::Role
            };
            let paths: Vec<String> = on.args.iter().filter_map(|a| a.lit.clone()).collect();
            for p in if all { vec!["/**".to_string()] } else { paths } {
                self.central.push((p, (!open).then(|| g.clone())));
            }
        }
    }

    /// A script that reads the request is itself a page.
    fn plain_php(&mut self, i: u32) {
        static ASKED: LazyLock<Regex> =
            LazyLock::new(|| re(r"\$_(GET|POST|REQUEST|FILES|COOKIE)\b"));
        let f = &self.x.files[i as usize];
        if f.lang != Lang::Php || !f.path.ends_with(".php") {
            return;
        }
        // Only what stands outside functions runs when the file is asked for.
        let inside = |n: u32| {
            f.funcs
                .iter()
                .any(|g| !g.module && g.line <= n && n <= g.end)
        };
        let mut post = false;
        let mut any = false;
        for (n, l) in f.text.lines().enumerate() {
            if let Some(c) = ASKED.captures(l)
                && !inside(n as u32 + 1)
            {
                any = true;
                post |= matches!(&c[1], "POST" | "FILES");
            }
        }
        if any {
            let m = if post { "POST" } else { "GET" };
            let p = ["public/", "htdocs/", "www/", "html/", "web/"]
                .iter()
                .find_map(|d| f.path.strip_prefix(d))
                .unwrap_or(&f.path);
            let mut guards = Vec::new();
            for s in f.calls.iter().filter(|s| s.func == 0) {
                let name = match s
                    .args
                    .first()
                    .and_then(|a| a.lit.as_ref())
                    .filter(|_| s.name == "include")
                {
                    Some(l) => l.clone(),
                    None => s.callee.clone(),
                };
                if names_a_check(&name) {
                    guards.push(self.guard(&name, format!("{}:{}", f.path, s.line)));
                }
            }
            self.push(
                i,
                m,
                &path_of("", p),
                format!("{}:1", f.path),
                Some(Fid(i, 0)),
                f.path.clone(),
                guards,
                None,
                None,
            );
        }
    }

    fn ruby(&mut self, i: u32) {
        let x = self.x;
        let f = &x.files[i as usize];
        let rails = f.path.ends_with("routes.rb") || f.path.contains("config/routes/");
        for s in &f.calls {
            let at = format!("{}:{}", f.path, s.line);
            let plain = s.callee.trim_start_matches('.') == s.name;
            let lit = s.args.first().and_then(|a| a.lit.clone());
            if !plain {
                continue;
            }
            if !rails {
                // Sinatra: get '/x' do ... end
                let Some(b) = s.args.last().and_then(|a| a.func) else {
                    continue;
                };
                if let (Some(p), true) = (
                    lit.filter(|l| l.starts_with('/')),
                    VERBS.contains(&s.name.as_str()),
                ) {
                    self.push(
                        i,
                        &s.name.to_uppercase(),
                        &p,
                        at,
                        Some(Fid(i, b)),
                        format!("block at line {}", s.line),
                        Vec::new(),
                        None,
                        None,
                    );
                }
                continue;
            }
            let (outer, _, _) = self.groups(i, s);
            let space = self.ruby_space(f, s);
            if matches!(s.name.as_str(), "resources" | "resource") {
                let only = |k: &str| {
                    let a = s.args.iter().find(|a| a.name.as_deref() == Some(k))?;
                    let t = a
                        .text
                        .trim_start_matches("%i")
                        .trim_matches(['[', ']', ':'])
                        .replace([':', ','], " ");
                    Some(t.split_whitespace().map(str::to_string).collect::<Vec<_>>())
                };
                let (some, not) = (only("only"), only("except").unwrap_or_default());
                for a in s
                    .args
                    .iter()
                    .filter(|a| a.name.is_none() && a.func.is_none())
                {
                    let Some(n) = &a.lit else { continue };
                    for (m, act, id) in RAILS {
                        if some.as_ref().is_some_and(|o| !o.iter().any(|o| o == act))
                            || not.iter().any(|n| n == act)
                        {
                            continue;
                        }
                        let p = if *id && s.name == "resources" {
                            format!("{n}/{{id}}")
                        } else {
                            n.clone()
                        };
                        self.rails(i, m, &path_of(&outer, &p), &at, &format!("{space}{n}"), act);
                    }
                }
                continue;
            }
            let Some(m) = verb(&s.name).filter(|_| s.name != "all") else {
                continue;
            };
            let Some(p) = lit else { continue };
            let to = s
                .args
                .iter()
                .find(|a| a.name.as_deref() == Some("to") || a.name.as_deref() == Some(&p))
                .and_then(|a| a.lit.clone());
            let to = to.unwrap_or_else(|| p.trim_matches('/').replace('/', "#"));
            if let Some((c, a)) = to.rsplit_once('#') {
                self.rails(i, &m, &path_of(&outer, &p), &at, &format!("{space}{c}"), a);
            }
        }
    }

    fn ruby_space(&self, f: &File, s: &Site) -> String {
        let mut out = String::new();
        let mut up = s.within;
        while let Some(w) = up {
            let g = &f.calls[w as usize];
            if g.name == "namespace"
                && let Some(l) = g.args.first().and_then(|a| a.lit.as_ref())
            {
                out = format!("{l}/{out}");
            }
            up = g.within;
        }
        out
    }

    fn rails(&mut self, i: u32, m: &str, path: &str, at: &str, controller: &str, action: &str) {
        let x = self.x;
        let file = x.find_file(&format!("controllers/{controller}_controller.rb"));
        let mut guards = Vec::new();
        let mut h = None;
        if let Some(c) = file {
            let f = &x.files[c as usize];
            h = f
                .funcs
                .iter()
                .position(|g| g.name == action && !g.module)
                .map(|j| Fid(c, j as u32));
            // The class and those it comes from.
            let mut class = f
                .classes
                .iter()
                .position(|k| k.name.ends_with("Controller"))
                .map(|k| (c, k as u32));
            let mut skipped: Vec<String> = Vec::new();
            for _ in 0..5 {
                let Some((cf, k)) = class else { break };
                let f = &x.files[cf as usize];
                for s in f.calls.iter().filter(|s| s.class == Some(k) && s.func == 0) {
                    let skip = s.name.starts_with("skip_before");
                    if !(s.name.starts_with("before_action")
                        || s.name.starts_with("before_filter")
                        || skip)
                    {
                        continue;
                    }
                    let of = |k: &str| {
                        s.args
                            .iter()
                            .find(|a| a.name.as_deref() == Some(k))
                            .map(|a| a.text.clone())
                    };
                    let word = |t: &String| {
                        t.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                            .any(|w| w == action)
                    };
                    if of("only").is_some_and(|t| !word(&t))
                        || of("except").is_some_and(|t| word(&t))
                    {
                        continue;
                    }
                    for n in s
                        .args
                        .iter()
                        .filter(|a| a.name.is_none())
                        .filter_map(|a| a.lit.clone())
                    {
                        if skip {
                            skipped.push(n);
                        } else if !skipped.contains(&n) && kind_of(&n) != GuardKind::Other {
                            guards.push(self.guard(&n, format!("{}:{}", f.path, s.line)));
                        }
                    }
                }
                class = f.classes[k as usize]
                    .bases
                    .iter()
                    .find_map(|b| self.names.class(x, cf, b))
                    .filter(|n| Some(*n) != class);
            }
        }
        self.push(
            i,
            m,
            path,
            at.into(),
            h,
            format!("{controller}#{action}"),
            guards,
            None,
            None,
        );
    }

    #[expect(clippy::too_many_arguments, reason = "the parts of a route")]
    fn push(
        &mut self,
        i: u32,
        m: &str,
        path: &str,
        at: String,
        h: Option<Fid>,
        name: String,
        guards: Vec<Guard>,
        on: Option<(String, u32)>,
        class: Option<u32>,
    ) {
        let r = Route {
            method: m.to_string(),
            path: path_of("", path),
            at,
            handler: h,
            handler_name: name,
            guards,
            open: false,
            params: BTreeSet::new(),
            loose: false,
            file: i,
            class,
        };
        self.out.push((r, on.map(|(r, l)| ((i, r), l))));
    }

    /// Whether a function is one that lets only some through.
    fn is_check(&mut self, at: Fid, name: &str) -> bool {
        if NO_GUARD.is_match(name) {
            return false;
        }
        if names_a_check(name) {
            return true;
        }
        let t = self.names.resolve(self.x, at, None, name);
        t.exact && t.to.first().is_some_and(|f| self.ends_requests(*f))
    }

    fn ends_requests(&mut self, f: Fid) -> bool {
        if let Some(r) = self.refuses.get(&f) {
            return *r;
        }
        let func = self.x.func(f);
        let r = !func.module
            && func.end - func.line < 120
            && REFUSES.is_match(&self.x.file(f).lines(func.line, func.end));
        self.refuses.insert(f, r);
        r
    }

    /// Prefixes and guards on all ways from the application to a router.
    fn ways(
        &self,
        key: &RouterKey,
        line: u32,
        seen: &mut HashSet<RouterKey>,
    ) -> Vec<(String, Vec<Guard>, bool)> {
        let Some(r) = self.routers.get(key) else {
            return vec![(String::new(), Vec::new(), false)];
        };
        // In Express what is registered later does not stand in front.
        let ordered = matches!(
            self.x.files[key.0 as usize].lang,
            Lang::JavaScript | Lang::TypeScript
        );
        let own: Vec<Guard> = r
            .guards
            .iter()
            .filter(|(l, _)| !ordered || *l <= line)
            .map(|(_, g)| g.clone())
            .collect();
        if r.mounts.is_empty() || !seen.insert(key.clone()) {
            return vec![(r.prefix.clone(), own, r.made && !is_app(self.x, key))];
        }
        let mut out = Vec::new();
        for (parent, path, guards) in r.mounts.iter().take(6) {
            let l = if parent.0 == key.0 { line } else { u32::MAX };
            for (p, g, loose) in self.ways(parent, l, seen) {
                let mut all = g;
                all.extend(guards.iter().cloned());
                all.extend(own.iter().cloned());
                out.push((path_of(&path_of(&p, path), &r.prefix), all, loose));
            }
        }
        seen.remove(key);
        out.truncate(12);
        out
    }

    fn finish(mut self) -> Vec<Route> {
        let mut done: BTreeMap<(String, String, String), Route> = BTreeMap::new();
        for (r, on) in std::mem::take(&mut self.out) {
            let ways = match &on {
                Some((k, l)) => self.ways(k, *l, &mut HashSet::new()),
                None => vec![(String::new(), Vec::new(), false)],
            };
            for (prefix, mut guards, loose) in ways {
                let mut r = r.clone();
                r.path = path_of(&prefix, &r.path);
                guards.append(&mut r.guards);
                r.guards = guards;
                r.loose = loose && prefix.is_empty();
                self.inside(&mut r);
                // The first rule that fits decides.
                if let Some((_, g)) = self.central.iter().find(|(p, _)| fits(p, &r.path)) {
                    match g {
                        Some(g) => r.guards.push(g.clone()),
                        None => r.open = true,
                    }
                }
                r.guards.sort();
                r.guards.dedup();
                done.entry((r.path.clone(), r.method.clone(), r.at.clone()))
                    .or_insert(r);
            }
        }
        done.into_values().collect()
    }

    /// Checks that the handler makes itself, and the parameters it reads.
    fn inside(&mut self, r: &mut Route) {
        let x = self.x;
        for c in r.path.split(['{', '}']).skip(1).step_by(2) {
            r.params.insert(c.to_string());
        }
        let Some(h) = r.handler else { return };
        let (file, func) = (x.file(h), x.func(h));
        let text = file.lines(func.line, func.end);
        for c in FIELD.captures_iter(&text) {
            r.params.extend(
                (1..=5)
                    .filter_map(|i| c.get(i))
                    .map(|m| m.as_str().to_string()),
            );
        }
        for c in TAKEN.captures_iter(&text) {
            let names = c[1]
                .split(',')
                .filter_map(|n| n.split([':', '=']).next())
                .map(str::trim);
            r.params.extend(
                names
                    .filter(|n| !n.is_empty() && !n.starts_with(".."))
                    .map(str::to_string),
            );
        }
        for p in &func.params {
            let bound = [
                "@RequestParam",
                "@PathVariable",
                "FromQuery",
                "FromRoute",
                "FromForm",
                "Query(",
                "Form(",
                "@Query",
                "@Param",
            ];
            if bound.iter().any(|b| p.text.contains(b)) {
                r.params.extend(p.names.iter().cloned());
            }
        }
        let inner =
            |s: &Site| s.func == h.1 || (!func.module && func.line <= s.line && s.line <= func.end);
        let calls: Vec<(u32, String, u32)> = file
            .calls
            .iter()
            .enumerate()
            .filter(|(_, s)| inner(s))
            .map(|(j, s)| (j as u32, s.callee.clone(), s.line))
            .collect();
        for (j, callee, line) in calls {
            let name = callee.rsplit('.').next().unwrap_or("").to_string();
            let to = x
                .targets
                .get(&(h.0, j))
                .filter(|t| t.exact)
                .and_then(|t| t.to.first().copied());
            let refuses = to.is_some_and(|t| t != h && self.ends_requests(t));
            // By the name alone only what reads as an order to check.
            let orders = [
                "require",
                "ensure",
                "authorize",
                "check",
                "assert",
                "verify",
                "enforce",
            ]
            .iter()
            .any(|w| name.to_ascii_lowercase().starts_with(w));
            if names_a_check(&name) && (refuses || (orders && to.is_none())) {
                r.guards
                    .push(self.guard(&name, format!("{}:{line}", file.path)));
            }
        }
        if let Some(l) = own_refusal(file, func) {
            r.guards.push(Guard {
                kind: if r.guards.iter().any(|g| g.kind == GuardKind::Login) {
                    GuardKind::Role
                } else {
                    GuardKind::Login
                },
                name: "answers 401 or 403 itself".into(),
                at: format!("{}:{l}", file.path),
            });
        }
        // user = Depends(require_admin) is the caller by any name.
        let caller = |p: &Param| {
            IDENTITY.is_match(&p.text)
                || p.text
                    .split_once("Depends(")
                    .is_some_and(|(_, d)| names_a_check(d))
        };
        let given = func.params.iter().any(caller);
        if given || IDENTITY.is_match(&text) {
            // A parameter that is only asked for, as with Depends, is used if named again.
            let used = !given
                || func
                    .params
                    .iter()
                    .filter(|p| caller(p))
                    .flat_map(|p| &p.names)
                    .any(|n| {
                        let body = text
                            .split_once(&func.params.last().expect("one").text)
                            .map_or(text.as_str(), |(_, b)| b);
                        Regex::new(&format!(r"\b{}\b", regex::escape(n)))
                            .is_ok_and(|r| r.is_match(body))
                    });
            if used {
                r.guards.push(Guard {
                    kind: GuardKind::Owner,
                    name: "caller".into(),
                    at: format!("{}:{}", file.path, func.line),
                });
            }
        }
    }
}

/// The line where a handler itself says no for lack of a right.
fn own_refusal(f: &File, g: &Func) -> Option<u32> {
    if g.module {
        return None;
    }
    let text = f.lines(g.line, g.end);
    let n = text
        .lines()
        .skip(1)
        .position(|l| REFUSES.is_match(l) && !l.trim_start().starts_with(['#', '/', '*', '@']))?;
    Some(g.line + n as u32 + 1)
}

fn is_app(x: &Index, k: &RouterKey) -> bool {
    let f = &x.files[k.0 as usize];
    let made = f.calls.iter().find(|s| s.assigned.as_deref() == Some(&k.1));
    k.1 == "app"
        || k.1 == "urlpatterns"
        || made.is_none_or(|s| !matches!(s.name.as_str(), "Router" | "APIRouter" | "Blueprint"))
}

fn looks_like_router(n: &str) -> bool {
    let low = n.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "app" | "server" | "fastify" | "r" | "mux" | "e" | "g" | "api" | "web" | "http"
    ) || low.ends_with("router")
        || low.ends_with("routes")
}

const CLIENTS: &[&str] = &[
    "axios",
    "$",
    "jquery",
    "client",
    "$http",
    "httpclient",
    "superagent",
    "cy",
    "agent",
    "got",
    "ky",
    "apiclient",
    "requests",
    "session",
    "instance",
    "supertest",
];

const RESOURCE: &[(&str, &str, bool)] = &[
    ("GET", "index", false),
    ("POST", "store", false),
    ("GET", "show", true),
    ("PUT", "update", true),
    ("DELETE", "destroy", true),
];

const RAILS: &[(&str, &str, bool)] = &[
    ("GET", "index", false),
    ("POST", "create", false),
    ("GET", "show", true),
    ("PUT", "update", true),
    ("DELETE", "destroy", true),
];

/// `/admin/**`, `/a/*/b`.
fn fits(pattern: &str, path: &str) -> bool {
    let (p, r): (Vec<&str>, Vec<&str>) = (
        pattern.split('/').filter(|s| !s.is_empty()).collect(),
        path.split('/').filter(|s| !s.is_empty()).collect(),
    );
    for (i, s) in p.iter().enumerate() {
        if *s == "**" {
            return true;
        }
        match r.get(i) {
            Some(x) if *s == "*" || s == x || s.starts_with('{') => {}
            _ => return false,
        }
    }
    p.len() == r.len()
}
