//! On which ways a value from a request gets to a dangerous call.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use regex::Regex;
use serde::Serialize;

use crate::model::*;
use crate::tree::Index;

#[derive(Debug, Default, Clone)]
pub struct Ask {
    /// Names, `re:` patterns or `file:line`. Empty: what requests carry.
    pub sources: Vec<String>,
    /// Empty: every dangerous call that is known.
    pub sinks: Vec<String>,
    /// Calls that make a value harmless, besides those that are known.
    pub sanitizers: Vec<String>,
    /// Only sources below this folder or file.
    pub under: String,
    pub time: Option<Duration>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Flow {
    /// `sql`, `command`, ...; `asked` for a sink that was named.
    pub class: String,
    pub source: String,
    pub sink: String,
    pub at: String,
    pub steps: Vec<String>,
    /// Conditions on the value that were passed.
    pub checks: Vec<String>,
    /// Every call on the way is certain.
    pub exact: bool,
    /// What makes the value harmless on this way.
    pub blocked: Option<String>,
    /// The request that gets there, if it is known.
    pub route: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Flows {
    pub flows: Vec<Flow>,
    /// Patterns found nowhere.
    pub unmatched: Vec<String>,
    pub truncated: bool,
}

/// A dangerous call with something in it that is no constant.
#[derive(Debug, Clone, Serialize)]
pub struct Risky {
    pub class: &'static str,
    pub at: String,
    pub callee: String,
    pub func: String,
    pub code: String,
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid pattern")
}

struct Sink {
    class: &'static str,
    callee: Regex,
    /// Which arguments matter; empty for all.
    args: &'static [usize],
}

/// Names as the code writes them, with `.` for every kind of member.
static SINKS: LazyLock<Vec<Sink>> = LazyLock::new(|| {
    let s = |class, r: &str, args| Sink {
        class,
        callee: re(&format!("^(?:{r})$")),
        args,
    };
    vec![
        s(
            "command",
            r"(?:.*\.)?(?:os\.system|os\.popen|commands\.getoutput|child_process\.exec(?:Sync)?|execSync|cp\.exec)|exec|system|passthru|shell_exec|popen|proc_open|pcntl_exec|(?:.*\.)?getRuntime\.exec|.*[rR]untime\.exec|Process\.Start|IO\.popen|Open3\.\w+|Kernel\.system|.*\.?ProcessBuilder",
            &[],
        ),
        s(
            "command",
            r"subprocess\.\w+|(?:child_process\.)?spawn(?:Sync)?|(?:child_process\.)?execFile(?:Sync)?|exec\.Command(?:Context)?|Command\.new|asyncio\.create_subprocess_\w+",
            &[],
        ),
        s(
            "code",
            r"eval|(?:vm\.)?runIn\w*Context|new Function|Function|assert|create_function|(?:this\.)?instance_eval|class_eval|.*\.evaluate_script|ScriptEngine\.eval|.*[eE]ngine\.eval|.*[pP]arser\.parseExpression",
            &[0],
        ),
        s(
            "sql",
            r"(?:.*\.)?(?:raw|rawQuery|\$queryRawUnsafe|\$executeRawUnsafe|executeQuery|executeUpdate|createNativeQuery|createQuery|prepareStatement|FromSqlRaw|ExecuteSqlRaw|ExecuteSqlCommand|QueryRow|QueryRowContext|find_by_sql|whereRaw|orderByRaw|selectRaw|havingRaw|mysqli_query|mysql_query|pg_query|text|executescript|executemany)|mysqli_query|mysql_query|pg_query|sqlite_query|(?:.*\.)?(?:SqlCommand|MySqlCommand)",
            &[],
        ),
        s(
            "sql",
            r"(?i:(?:.*[._])?(?:db|conn|connection|cursor|cur|pool|client|sequelize|knex|pdo|stmt|statement|session|engine|database|mysqli|tx|c|jdbcTemplate|entityManager|em|sql|pg|mysql|link))\.(?:query|execute|exec|Query|Exec|QueryContext|ExecContext|queryForObject|queryForList|update|prepare|select_all|multi_query|unprepared)|\.(?:query|execute)",
            &[0],
        ),
        s(
            "nosql",
            r"(?:.*\.)?(?:\$where|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|aggregate)",
            &[0],
        ),
        s(
            "file",
            r"(?:fs(?:Promises|\.promises)?\.)?(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|unlink|unlinkSync|appendFile|readdir|rm|rmSync)|(?:.*\.)?(?:sendFile|send_file|send_from_directory|download)|open|include|file_get_contents|file_put_contents|fopen|readfile|unlink|file|os\.(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll|remove|unlink)|ioutil\.(?:ReadFile|WriteFile)|http\.ServeFile|FileInputStream|FileOutputStream|FileReader|FileWriter|Files\.\w+|Paths\.get|File\.(?:read|open|write|delete|new|ReadAll\w+|WriteAll\w+|Open\w*|Delete)|IO\.read|(?:std\.)?fs\.(?:read|write|read_to_string|remove_file)|File\.open|shutil\.\w+|FileResponse|PhysicalFile|move_uploaded_file",
            &[],
        ),
        s(
            "request",
            r"fetch|axios(?:\.\w+)?|got(?:\.\w+)?|needle(?:\.\w+)?|superagent\.\w+|https?\.(?:get|request|Get|Post|Head|NewRequest|NewRequestWithContext)|(?:requests|httpx)\.(?:get|post|put|patch|delete|head|options|request|stream)|urllib\.request\.\w+|urlopen|curl_init|curl_setopt|URI\.open|Net\.HTTP\.\w+|HTTParty\.\w+|URL|(?:.*\.)?(?:getForObject|getForEntity|postForObject)|(?i:.*http_?client)\.\w+|reqwest\.\w+|WebRequest\.Create",
            &[],
        ),
        s(
            "redirect",
            r"(?:.*\.)?(?:redirect|sendRedirect|redirect_to|Redirect|HttpResponseRedirect|RedirectResponse|http\.Redirect)",
            &[],
        ),
        s(
            "template",
            r"(?:.*\.)?(?:render_template_string|from_string|compile|renderString)|Template|(?:jinja2|ejs|pug|handlebars|Handlebars|nunjucks|ERB)\.(?:Template|render|compile|renderString|new)|ERB",
            &[0],
        ),
        s(
            "html",
            r"(?:res|response|reply|ctx|w|out|writer)\.(?:send|write|end|Write|html)|echo|print|(?:.*\.)?(?:html_safe|raw|mark_safe|dangerouslySetInnerHTML|insertAdjacentHTML)|document\.write(?:ln)?|mark_safe|Markup|template\.HTML|fmt\.Fprintf?|Html\.Raw|HttpResponse|HTMLResponse|.*getWriter\.\w+|\$",
            &[],
        ),
        s(
            "deserialize",
            r"(?:c?[pP]ickle|dill|marshal|shelve|jsonpickle)\.\w+|yaml\.(?:load|unsafe_load|full_load|load_all)|unserialize|(?:node_)?serialize\.unserialize|.*\.readObject|ObjectInputStream|Marshal\.load|YAML\.(?:load|unsafe_load)|BinaryFormatter\.Deserialize|.*[fF]ormatter\.Deserialize|XMLDecoder",
            &[],
        ),
        s(
            "xml",
            r"(?:etree|ET|lxml\.etree)\.(?:parse|fromstring|XML)|.*[bB]uilder\.parse|simplexml_load_string|.*\.loadXML|libxml\.parseXml(?:String)?|SAXParser\.parse|.*[rR]eader\.parse",
            &[],
        ),
        s(
            "ldap",
            r"ldap_search|(?:.*\.)?(?:search_s|search_ext_s)|(?i:.*ldap.*)\.search|DirContext\.search",
            &[],
        ),
        s(
            "assign",
            r"Object\.assign|_\.merge|_\.defaultsDeep|(?:lodash\.)?merge|deepmerge|extend|\$\.extend|.*\.update_attributes|.*\.permit!",
            &[1],
        ),
    ]
});

static HTML_TO: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:^|\.)(?:innerHTML|outerHTML|srcdoc|dangerouslySetInnerHTML)$"));

/// Variables that hold what a request carries.
static SOURCE_PATH: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(?:(?:this\.)?(?:req|request|ctx\.request|ctx\.req|event)\.(?:query|body|params|headers|cookies|args|form|json|values|GET|POST|data|files|file|FILES|COOKIES|META|query_params|path_params|QueryString|Form|Query|queryStringParameters|pathParameters|rawBody|url|originalUrl|rawQuery|view_args|URL|Body|Header)|ctx\.(?:query|params)|(?:this\.)?params|cookies|\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)|(?:window\.|document\.)?location\.(?:hash|search|href)|document\.(?:URL|referrer|cookie)|window\.name)(?:\.|$)",
    )
});
static SOURCE_CALL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^(?:.*\.)?(?:getParameter|getParameterValues|getHeader|getQueryString|getCookies|getPathInfo|FormValue|PostFormValue|FormFile|PathValue|DefaultQuery|PostForm|GetRawData|QueryParam|get_json|get_data)$|^(?:c|ctx|r\.URL|req\.URL)\.(?:Query|Param|Params|Cookie|GetHeader|QueryParam|FormValue|Body|BodyParser|Bind|ShouldBind|ShouldBindJSON|BindJSON)$|^(?:chi\.URLParam|mux\.Vars)$|^(?:this\.)?request\.(?:input|all|post|query|header|cookie|json|form|body|get|formData|text)$|^(?:req|request)\.(?:param|header|get)$|^sys\.stdin\.\w+$|^input$",
    )
});

/// Bits for the classes a call makes a value harmless for.
const ALL: u32 = u32::MAX;

fn class_bit(c: &str) -> u32 {
    const ORDER: &[&str] = &[
        "command",
        "code",
        "sql",
        "nosql",
        "file",
        "request",
        "redirect",
        "template",
        "html",
        "deserialize",
        "xml",
        "ldap",
        "assign",
        "argument",
    ];
    ORDER.iter().position(|x| *x == c).map_or(0, |i| 1 << i)
}

fn cleans(callee: &str) -> u32 {
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?i)^(?:parseInt|parseFloat|Number|int|float|bool|intval|floatval|Boolean|ObjectId|mongoose\.Types\.ObjectId|uuid\.UUID|UUID\.fromString|uuid\.Parse|uuid\.FromString|Guid\.Parse|Integer\.(?:parseInt|valueOf)|Long\.(?:parseLong|valueOf)|strconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)|int\.Parse|Convert\.ToInt\d+|len|count|.*\.(?:to_i|to_f|length|size|isdigit)|crypto\..*|hashlib\..*|md5|sha1|bcrypt\..*|password_hash|Math\.\w+|typeof|isset|empty|is_numeric|Array\.isArray|.*\.(?:hash|digest|hexdigest|test|includes|startsWith|endsWith|indexOf))$",
        )
    });
    static HTML: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?i)(?:^|\.)(?:escape|escapeHtml|escape_html|htmlspecialchars|htmlentities|strip_tags|sanitize\w*|bleach\.clean|encodeURIComponent|urlencode|EscapeString|HTMLEscapeString|HtmlEncode|h|json|dumps|stringify|jsonify|json_encode|quote_plus|QueryEscape|e)$",
        )
    });
    static URL: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?:^|\.)(?:encodeURIComponent|urlencode|rawurlencode|QueryEscape|PathEscape|quote|quote_plus|UrlEncode)$",
        )
    });
    static FILE: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?:^|\.)(?:basename|secure_filename|Base|GetFileName|getName)$"));
    static SHELL: LazyLock<Regex> = LazyLock::new(|| {
        re(r"(?:^|\.)(?:shlex\.quote|escapeshellarg|escapeshellcmd|shellescape|quote)$")
    });
    static SQL: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?:^|\.)(?:mysqli_real_escape_string|real_escape_string|quote|escape|escapeId|pg_escape_\w+|sanitize_sql\w*|quote_ident|Identifier)$",
        )
    });
    if NUMBER.is_match(callee) {
        return ALL;
    }
    let mut b = 0;
    for (r, cs) in [
        (&*HTML, &["html"][..]),
        (&*URL, &["request", "redirect", "file", "html"]),
        (&*FILE, &["file"]),
        (&*SHELL, &["command"]),
        (&*SQL, &["sql"]),
    ] {
        if r.is_match(callee) {
            b |= cs.iter().map(|c| class_bit(c)).sum::<u32>();
        }
    }
    b
}

/// Calls whose result is not made of what they were given.
static OTHER_DATA: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?:^|\.)(?:query|execute|exec|find|findOne|findAll|findById|findByPk|findUnique|findFirst|find_by|filter_by|first|one|one_or_none|scalar|scalars|fetch|fetchone|fetchall|Query|QueryRow|Exec|save|create|insert|insertOne|update|updateOne|delete|deleteOne|count|aggregate|executeQuery|executeUpdate|system|request|urlopen|commit|add|log|info|debug|warn|error|findOneBy|getOne|getMany|Errorf|Error|\w*Exception|HTTPException|errors\.New|create_task|gather)$",
    )
});

enum Want {
    Name(String),
    Pattern(Regex),
    Line(u32, u32),
}

fn wants(x: &Index, all: &[String]) -> Result<Vec<Want>> {
    all.iter()
        .map(|s| {
            let s = s.trim();
            if s.is_empty() {
                bail!("a pattern is empty");
            }
            if let Some(r) = s.strip_prefix("re:") {
                return Ok(Want::Pattern(
                    regex::RegexBuilder::new(r).size_limit(1 << 20).build()?,
                ));
            }
            if let Some((f, l)) = s.rsplit_once(':')
                && let Ok(l) = l.parse()
            {
                let Some(f) = x.find_file(f) else {
                    bail!("no file {f}, or several")
                };
                return Ok(Want::Line(f, l));
            }
            Ok(Want::Name(s.replace("::", ".").replace("->", ".")))
        })
        .collect()
}

fn name_fits(want: &str, got: &str) -> bool {
    got == want
        || got.strip_suffix(want).is_some_and(|b| b.ends_with('.'))
        || got.strip_prefix(want).is_some_and(|r| r.starts_with('.'))
}

struct Step {
    at: (u32, u32),
    what: String,
    before: Option<Arc<Step>>,
    len: usize,
}

#[derive(Clone)]
struct Taint {
    /// Where it came in. Two with the same one are the same value.
    from: Arc<(String, u32, u32)>,
    step: Arc<Step>,
    clean: u32,
    cleaned_by: Option<Arc<str>>,
    exact: bool,
}

type Value = Vec<Taint>;
type Env = HashMap<String, Value>;
/// A function, the arguments that matter, and where their values came from.
type Seen = (Fid, Vec<(usize, String, u32, u32, u32)>);

/// Where a flow starts, where it ends, and its class.
type Ends = (String, u32, u32, String, String);

const VALUES_MAX: usize = 4;
const STEPS_MAX: usize = 24;
const DEPTH_MAX: usize = 9;
const EVALS_MAX: usize = 60_000;
const FLOWS_MAX: usize = 400;

fn merge(a: &mut Value, b: Value) {
    for t in b {
        match a.iter().position(|o| o.from == t.from) {
            // The way on which less was made harmless says more.
            Some(i) if t.clean.count_ones() < a[i].clean.count_ones() => a[i] = t,
            Some(_) => {}
            None if a.len() < VALUES_MAX => a.push(t),
            None => {}
        }
    }
}

struct Frame {
    f: Fid,
    env: Env,
    checks: Vec<(String, u32)>,
    out: Value,
    depth: usize,
    branch: bool,
}

struct Walk<'x> {
    x: &'x Index,
    sources: Vec<Want>,
    sinks: Vec<Want>,
    sanitizers: Vec<Want>,
    source_hit: Vec<bool>,
    sink_hit: Vec<bool>,
    under: String,
    found: BTreeMap<Ends, (Flow, usize)>,
    seen: HashMap<Seen, Value>,
    fields: HashMap<(u32, u32, String), Value>,
    entries: HashMap<Fid, String>,
    params: HashMap<Fid, BTreeSet<String>>,
    evals: usize,
    end: Instant,
    full: bool,
    testing: bool,
}

pub fn flows(x: &Index, ask: &Ask) -> Result<Flows> {
    let mut w = Walk {
        x,
        sources: wants(x, &ask.sources)?,
        sinks: wants(x, &ask.sinks)?,
        sanitizers: wants(x, &ask.sanitizers)?,
        source_hit: vec![false; ask.sources.len()],
        sink_hit: vec![false; ask.sinks.len()],
        under: ask.under.trim_start_matches("./").to_string(),
        found: BTreeMap::new(),
        seen: HashMap::new(),
        fields: HashMap::new(),
        entries: HashMap::new(),
        params: HashMap::new(),
        evals: 0,
        end: Instant::now() + ask.time.unwrap_or(Duration::from_secs(40)),
        full: false,
        testing: false,
    };
    for r in &x.routes {
        if let Some(h) = r.handler {
            w.entries
                .entry(h)
                .or_insert_with(|| format!("{} {}", r.method, r.path));
            let bound: BTreeSet<String> = x
                .func(h)
                .params
                .iter()
                .filter(|p| comes_from_request(x.file(h).lang, r, p))
                .flat_map(|p| p.names.clone())
                .collect();
            w.params.entry(h).or_default().extend(bound);
        }
    }
    // Twice: what a method keeps in its object, another one reads.
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(256 * 1024 * 1024)
            .spawn_scoped(s, || {
                let mut w = w;
                for round in 0..2 {
                    if round == 1 && w.fields.is_empty() {
                        break;
                    }
                    w.seen.clear();
                    for f in x.fids().collect::<Vec<_>>() {
                        if !x.func(f).anon && !x.file(f).test {
                            w.root(f);
                        }
                    }
                }
                w.done(ask)
            })
            .expect("a thread")
            .join()
            .map_err(|_| anyhow::anyhow!("the flows could not be followed"))
    })
}

/// Frameworks that put the request into the parameters of a handler.
fn comes_from_request(lang: Lang, r: &crate::routes::Route, p: &Param) -> bool {
    let named = p.names.iter().any(|n| r.path.contains(&format!("{{{n}}}")));
    let t = &p.text;
    // What can only be a number or an id carries nothing else.
    const TIGHT: &[&str] = &[
        "int", "float", "bool", "UUID", "long", "Long", "Integer", "Boolean", "Guid", "number",
        "boolean", "date", "datetime", "i32", "i64", "u32", "u64", "Uuid",
    ];
    if TIGHT.contains(&p.kind.as_str()) {
        return false;
    }
    match lang {
        Lang::Python => {
            named
                || (!t.contains("Depends(")
                    && !t.contains("Security(")
                    && !matches!(
                        p.names.first().map_or("", |n| n.as_str()),
                        "request" | "req" | "self" | "db" | "session" | "response"
                    )
                    && !p.kind.ends_with("Session")
                    && !p.kind.ends_with("Request")
                    && !p.kind.ends_with("Response")
                    && !p.kind.ends_with("Tasks"))
        }
        Lang::Java => [
            "@RequestParam",
            "@PathVariable",
            "@RequestBody",
            "@RequestHeader",
            "@ModelAttribute",
            "@CookieValue",
            "@QueryParam",
            "@PathParam",
            "@FormParam",
        ]
        .iter()
        .any(|a| t.contains(a)),
        Lang::CSharp => {
            !t.contains("FromServices") && !p.kind.starts_with('I') && p.kind != "CancellationToken"
        }
        Lang::TypeScript | Lang::JavaScript => ["@Query", "@Param", "@Body", "@Headers"]
            .iter()
            .any(|a| t.contains(a)),
        Lang::Rust => ["Query", "Path", "Json", "Form"]
            .iter()
            .any(|a| t.contains(a)),
        Lang::Php => named || p.kind.ends_with("Request"),
        _ => false,
    }
}

impl Walk<'_> {
    fn root(&mut self, f: Fid) {
        if self.spent() {
            return;
        }
        let mut env = Env::new();
        let func = self.x.func(f);
        if self.sources.is_empty()
            && let Some(bound) = self.params.get(&f).cloned()
        {
            for n in bound {
                let v = self.fresh(f, &format!("parameter {n}"), func.line);
                env.insert(n, v);
            }
        }
        self.run(f, env, 0);
    }

    fn spent(&mut self) -> bool {
        self.full |=
            self.evals > EVALS_MAX || self.found.len() >= FLOWS_MAX || Instant::now() > self.end;
        self.full
    }

    fn fresh(&self, f: Fid, what: &str, line: u32) -> Value {
        if !self.x.file(f).path.starts_with(&self.under) {
            return Vec::new();
        }
        let from = Arc::new((what.to_string(), f.0, line));
        let step = Arc::new(Step {
            at: (f.0, line),
            what: format!("{what} comes in"),
            before: None,
            len: 1,
        });
        vec![Taint {
            from,
            step,
            clean: 0,
            cleaned_by: None,
            exact: true,
        }]
    }

    fn run(&mut self, f: Fid, env: Env, depth: usize) -> Value {
        self.evals += 1;
        let x = self.x;
        let mut fr = Frame {
            f,
            env,
            checks: Vec::new(),
            out: Vec::new(),
            depth,
            branch: false,
        };
        self.eval(&mut fr, &x.func(f).body);
        fr.out
    }

    fn step(&self, v: Value, at: (u32, u32), what: &str) -> Value {
        v.into_iter()
            .map(|mut t| {
                if t.step.len < STEPS_MAX && !(t.step.at == at && t.step.what == what) {
                    let len = t.step.len + 1;
                    t.step = Arc::new(Step {
                        at,
                        what: what.to_string(),
                        before: Some(t.step),
                        len,
                    });
                }
                t
            })
            .collect()
    }

    fn hit(&mut self, source: bool, name: &str, file: u32, line: u32) -> bool {
        let (list, hits) = if source {
            (&self.sources, &mut self.source_hit)
        } else {
            (&self.sinks, &mut self.sink_hit)
        };
        let mut any = false;
        for (w, h) in list.iter().zip(hits) {
            let fits = match w {
                Want::Name(n) => name_fits(n, name),
                Want::Pattern(r) => r.is_match(name),
                Want::Line(f, l) => *f == file && *l == line,
            };
            *h |= fits;
            any |= fits;
        }
        any
    }

    fn read(&mut self, fr: &mut Frame, p: &str, line: u32) -> Value {
        let mut out = Value::new();
        let source = if self.sources.is_empty() {
            SOURCE_PATH.is_match(p)
        } else {
            self.hit(true, p, fr.f.0, line)
        };
        if source {
            // A variable may be called `params` and hold something of its own.
            let own = fr.env.contains_key(p.split('.').next().unwrap_or(p));
            if !own || p.contains('.') {
                out = self.fresh(fr.f, p, line);
            }
        }
        // The variable itself, or the nearest thing it is a part of.
        let mut at = p;
        loop {
            if let Some(v) = fr.env.get(at) {
                merge(&mut out, v.clone());
                break;
            }
            match at.rsplit_once('.') {
                Some((a, _)) => at = a,
                None => break,
            }
        }
        // Or something that is a part of it.
        let inside = format!("{p}.");
        let mut parts: Vec<(&String, &Value)> = fr
            .env
            .iter()
            .filter(|(k, v)| !v.is_empty() && k.starts_with(&inside))
            .collect();
        parts.sort_by_key(|(k, _)| *k);
        for (_, v) in parts {
            merge(&mut out, v.clone());
        }
        if let (Some(name), Some(c)) = (p.strip_prefix("this."), self.x.func(fr.f).class) {
            let name = name.split('.').next().unwrap_or(name);
            if !fr.env.contains_key(&format!("this.{name}"))
                && let Some(v) = self.fields.get(&(fr.f.0, c, name.to_string()))
            {
                merge(&mut out, v.clone());
            }
        }
        out
    }

    fn eval(&mut self, fr: &mut Frame, ir: &Ir) -> Value {
        match ir {
            Ir::Nothing => Value::new(),
            Ir::Path(p, line) => self.read(fr, p, *line),
            Ir::Many(all) => {
                let mut out = Value::new();
                for i in all {
                    let v = self.eval(fr, i);
                    merge(&mut out, v);
                }
                out
            }
            Ir::Drop(i) => {
                let v = self.eval(fr, i);
                if self.testing { v } else { Value::new() }
            }
            Ir::Lambda(l) => {
                let func = &self.x.files[fr.f.0 as usize].funcs[*l as usize];
                if func.anon && !std::ptr::eq(func, self.x.func(fr.f)) {
                    self.inline(fr, *l, &Value::new());
                }
                Value::new()
            }
            Ir::Assign {
                to,
                value,
                add,
                line,
            } => {
                let v = self.eval(fr, value);
                for name in to {
                    if HTML_TO.is_match(name) {
                        let name = name.trim_start_matches("jsx.").to_string();
                        self.arrive(fr, "html", &name, &v, *line);
                    }
                    if !v.is_empty()
                        && name.starts_with("this.")
                        && let Some(c) = self.x.func(fr.f).class
                    {
                        let key = name[5..].split('.').next().unwrap_or("").to_string();
                        let at = (fr.f.0, *line);
                        let kept = self.step(v.clone(), at, &format!("kept in {name}"));
                        merge(self.fields.entry((fr.f.0, c, key)).or_default(), kept);
                    }
                    let v = self.step(v.clone(), (fr.f.0, *line), &format!("goes into {name}"));
                    let weak = *add || name.ends_with("[]");
                    let parts = format!("{name}.");
                    if weak {
                        merge(fr.env.entry(name.clone()).or_default(), v);
                    } else {
                        fr.env.retain(|k, _| !k.starts_with(&parts));
                        fr.env.insert(name.clone(), v);
                    }
                }
                v
            }
            Ir::Check { test, text, line } => {
                let held = std::mem::replace(&mut self.testing, true);
                let v = self.eval(fr, test);
                self.testing = held;
                if !v.is_empty() && fr.checks.len() < 12 {
                    fr.checks.push((text.clone(), *line));
                }
                Value::new()
            }
            Ir::Branch(i) => {
                let before = fr.env.clone();
                let held = std::mem::replace(&mut fr.branch, true);
                let v = self.eval(fr, i);
                fr.branch = held;
                for (k, old) in before {
                    merge(fr.env.entry(k).or_default(), old);
                }
                v
            }
            Ir::Return(i, line) => {
                let v = self.eval(fr, i);
                let v = self.step(v, (fr.f.0, *line), "is given back");
                merge(&mut fr.out, v.clone());
                v
            }
            Ir::Call(c) => self.call(fr, c),
        }
    }

    /// A function without a name, read where it stands.
    fn inline(&mut self, fr: &mut Frame, l: u32, given: &Value) -> Value {
        if fr.depth > DEPTH_MAX * 3 || self.spent() {
            return Value::new();
        }
        let x = self.x;
        let func = &x.files[fr.f.0 as usize].funcs[l as usize];
        let mut env = fr.env.clone();
        let bound = if self.sources.is_empty() {
            self.params.get(&Fid(fr.f.0, l)).cloned()
        } else {
            None
        };
        for (i, p) in func.params.iter().enumerate() {
            for n in &p.names {
                let mut v = if i == 0 { given.clone() } else { Value::new() };
                if bound.as_ref().is_some_and(|b| b.contains(n)) {
                    v = self.fresh(Fid(fr.f.0, l), &format!("parameter {n}"), func.line);
                }
                env.insert(n.clone(), v);
            }
        }
        let mut inner = Frame {
            f: Fid(fr.f.0, l),
            env,
            checks: fr.checks.clone(),
            out: Value::new(),
            depth: fr.depth + 1,
            branch: false,
        };
        self.evals += 1;
        self.eval(&mut inner, &func.body);
        // What it changed outside stays changed.
        let own: HashSet<&String> = func.params.iter().flat_map(|p| &p.names).collect();
        for (k, v) in inner.env {
            if !own.contains(&k) && (fr.env.contains_key(&k) || k.starts_with("this.")) {
                merge(fr.env.entry(k).or_default(), v);
            }
        }
        inner.out
    }

    fn call(&mut self, fr: &mut Frame, c: &CallIr) -> Value {
        let x = self.x;
        let site = &x.files[fr.f.0 as usize].calls[c.site as usize];
        let at = (fr.f.0, site.line);
        let mut recv = self.eval(fr, &c.recv);
        let mut args: Vec<Value> = Vec::new();
        let mut given_back = Value::new();
        for a in &c.args {
            args.push(match a {
                Ir::Lambda(l) if x.files[fr.f.0 as usize].funcs[*l as usize].anon => {
                    let got = self.inline(fr, *l, &recv);
                    merge(&mut given_back, got);
                    Value::new()
                }
                a => self.eval(fr, a),
            });
        }
        let source = if self.sources.is_empty() {
            // request()->input('x')
            let helper = site.callee.starts_with('.')
                && matches!(
                    site.name.as_str(),
                    "input" | "get" | "all" | "query" | "post" | "json"
                )
                && site.on.is_some_and(|o| {
                    x.files[fr.f.0 as usize].calls[o as usize].callee == "request"
                });
            (helper || SOURCE_CALL.is_match(&site.callee))
                && !self.x.targets.contains_key(&(fr.f.0, c.site))
        } else {
            self.hit(true, &site.callee, fr.f.0, site.line)
        };
        let named = if self.sinks.is_empty() {
            let keep: Vec<(&'static str, Vec<usize>)> = self.sinks_at(fr.f.0, c.site);
            for (class, which) in keep {
                for i in which {
                    if let Some(v) = args.get(i).cloned() {
                        self.arrive(fr, class, &site.callee, &v, site.line);
                    }
                }
            }
            false
        } else {
            self.hit(false, &site.callee, fr.f.0, site.line)
        };
        if named {
            let mut all = recv.clone();
            args.iter().for_each(|a| merge(&mut all, a.clone()));
            self.arrive(fr, "asked", &site.callee, &all, site.line);
        }
        if source {
            let lit = site.args.iter().find_map(|a| a.lit.clone());
            let what = match lit {
                Some(l) => format!("{}(\"{l}\")", site.callee),
                None => format!("{}()", site.callee),
            };
            let got = self.fresh(fr.f, &what, site.line);
            // c.Bind(&form)
            for a in &site.args {
                if let Some(p) = &a.path
                    && (site.name.contains("ind") || site.name == "BodyParser")
                {
                    fr.env.insert(p.clone(), got.clone());
                }
            }
            return got;
        }
        let own = self.sanitizers.iter().any(|w| match w {
            Want::Name(n) => name_fits(n, &site.callee),
            Want::Pattern(r) => r.is_match(&site.callee),
            Want::Line(f, l) => (*f, *l) == at,
        });
        let clean = if own { ALL } else { cleans(&site.callee) };
        if let Some(t) = x
            .targets
            .get(&(fr.f.0, c.site))
            .filter(|t| !t.to.is_empty())
            && !own
        {
            let mut out = Value::new();
            for to in t.to.clone() {
                let v = self.enter(fr, to, &args, t.exact, at);
                merge(&mut out, v);
            }
            // json.loads(body) keeps what is in it, if the function was not understood.
            return if clean == ALL {
                Value::new()
            } else {
                self.washed(out, clean, &site.callee)
            };
        }
        // In C the first argument is where the result goes.
        if matches!(
            site.callee.as_str(),
            "sprintf"
                | "snprintf"
                | "strcpy"
                | "strncpy"
                | "strcat"
                | "strncat"
                | "memcpy"
                | "memmove"
        ) && let Some(Some(to)) = site.args.first().map(|a| a.path.clone())
        {
            let mut v = Value::new();
            args.iter().skip(1).for_each(|a| merge(&mut v, a.clone()));
            if site.name.ends_with("cat") {
                merge(&mut v, args[0].clone());
            }
            let v = self.step(v, at, &format!("is written into {to}"));
            fr.env.insert(to, v);
            return Value::new();
        }
        let mut out = Value::new();
        if !OTHER_DATA.is_match(&site.callee) {
            merge(&mut out, std::mem::take(&mut recv));
            // A look-up gives what is in the table, and not its key.
            let looks_up = matches!(
                site.name.as_str(),
                "get" | "getOrDefault" | "Load" | "has" | "fetch"
            ) && site.callee.contains('.');
            for a in args.into_iter().skip(usize::from(looks_up)) {
                merge(&mut out, a);
            }
        } else if matches!(site.name.as_str(), "first" | "find" | "one") {
            merge(&mut out, recv);
        }
        merge(&mut out, given_back);
        // list.append(x) changes the list.
        if let Some((
            obj,
            "push" | "append" | "add" | "put" | "set" | "extend" | "unshift" | "WriteString",
        )) = site.callee.rsplit_once('.')
            && !obj.is_empty()
        {
            merge(fr.env.entry(obj.to_string()).or_default(), out.clone());
        }
        if clean == ALL && !own {
            return Value::new();
        }
        let out = self.washed(out, clean, &site.callee);
        if out.is_empty() {
            out
        } else {
            self.step(out, at, &format!("goes through {}", show(&site.callee)))
        }
    }

    fn washed(&self, mut v: Value, clean: u32, by: &str) -> Value {
        if clean != 0 {
            for t in &mut v {
                t.clean |= clean;
                t.cleaned_by.get_or_insert_with(|| Arc::from(show(by)));
            }
        }
        v
    }

    fn enter(&mut self, fr: &Frame, to: Fid, args: &[Value], exact: bool, at: (u32, u32)) -> Value {
        if fr.depth >= DEPTH_MAX || to == fr.f || args.iter().all(Vec::is_empty) || self.spent() {
            return Value::new();
        }
        let func = self.x.func(to);
        let mut env = Env::new();
        let mut key = Vec::new();
        for (i, (p, v)) in func.params.iter().zip(args).enumerate() {
            let name = self.x.name(to);
            let mut v = self.step(v.clone(), at, &format!("is given to {name}"));
            for t in &mut v {
                t.exact &= exact;
                key.push((i, t.from.0.clone(), t.from.1, t.from.2, t.clean));
            }
            for n in &p.names {
                env.insert(n.clone(), v.clone());
            }
        }
        if key.is_empty() {
            return Value::new();
        }
        key.sort();
        if let Some(v) = self.seen.get(&(to, key.clone())) {
            return v.clone();
        }
        self.seen.insert((to, key.clone()), Value::new());
        let v = self.run(to, env, fr.depth + 1);
        self.seen.insert((to, key), v.clone());
        v
    }

    fn sinks_at(&self, file: u32, site: u32) -> Vec<(&'static str, Vec<usize>)> {
        // A function of the tree is read instead.
        if self
            .x
            .targets
            .get(&(file, site))
            .is_some_and(|t| t.exact && !t.to.is_empty())
        {
            return Vec::new();
        }
        sinks_of(&self.x.files[file as usize], site)
    }

    fn arrive(&mut self, fr: &Frame, class: &str, callee: &str, v: &Value, line: u32) {
        for t in v {
            let blocked = (t.clean & class_bit(class) != 0) || (class == "asked" && t.clean != 0);
            if t.clean == ALL && self.sanitizers.is_empty() {
                continue;
            }
            let x = self.x;
            let mut steps = Vec::new();
            let mut at = Some(&t.step);
            let mut first = fr.f;
            while let Some(s) = at {
                let f = &x.files[s.at.0 as usize];
                if s.at.1 > 0 {
                    steps.push(format!("{}:{} {}", f.path, s.at.1, s.what));
                }
                if s.before.is_none() {
                    first = x.around(s.at.0, s.at.1);
                }
                at = s.before.as_ref();
            }
            steps.reverse();
            steps.dedup();
            let file = &x.files[fr.f.0 as usize];
            steps.push(format!(
                "{}:{line} reaches {}",
                file.path,
                short(file.line(line), 140)
            ));
            let route = self.route_of(first).or_else(|| self.route_of(fr.f));
            let flow = Flow {
                class: class.to_string(),
                source: format!(
                    "{} at {}:{}",
                    t.from.0, x.files[t.from.1 as usize].path, t.from.2
                ),
                sink: show(callee).to_string(),
                at: format!("{}:{line}", file.path),
                checks: fr
                    .checks
                    .iter()
                    .map(|(c, l)| format!("{}:{l} {c}", file.path))
                    .collect(),
                exact: t.exact,
                blocked: blocked.then(|| {
                    t.cleaned_by
                        .as_deref()
                        .unwrap_or("a conversion")
                        .to_string()
                }),
                route,
                steps,
            };
            let key = (
                t.from.0.clone(),
                t.from.1,
                t.from.2,
                flow.at.clone(),
                class.to_string(),
            );
            let len = t.step.len;
            match self.found.get(&key) {
                Some((old, l))
                    if old.blocked.is_none() && (flow.blocked.is_some() || *l <= len) => {}
                _ => {
                    self.found.insert(key, (flow, len));
                }
            }
        }
    }

    fn route_of(&self, f: Fid) -> Option<String> {
        if let Some(r) = self.entries.get(&f) {
            return Some(r.clone());
        }
        let g = self.x.func(f);
        self.entries
            .iter()
            .filter(|(h, _)| h.0 == f.0)
            .filter(|(h, _)| {
                let h = self.x.func(**h);
                !h.module && h.line <= g.line && g.end <= h.end
            })
            .map(|(_, r)| r.clone())
            .min()
    }

    fn done(self, ask: &Ask) -> Flows {
        let mut flows: Vec<Flow> = self.found.into_values().map(|(f, _)| f).collect();
        let rank = |c: &str| {
            [
                "command",
                "code",
                "deserialize",
                "sql",
                "template",
                "file",
                "request",
                "nosql",
                "xml",
                "ldap",
                "argument",
                "html",
                "redirect",
            ]
            .iter()
            .position(|x| *x == c)
            .unwrap_or(20)
        };
        flows.sort_by_key(|f| {
            (
                f.blocked.is_some(),
                f.route.is_none(),
                !f.exact,
                rank(&f.class),
                f.at.clone(),
            )
        });
        let missed = |all: &[String], hit: &[bool]| -> Vec<String> {
            all.iter()
                .zip(hit)
                .filter(|(_, h)| !**h)
                .map(|(s, _)| s.clone())
                .collect()
        };
        let mut unmatched = missed(&ask.sources, &self.source_hit);
        unmatched.extend(missed(&ask.sinks, &self.sink_hit));
        Flows {
            flows,
            unmatched,
            truncated: self.full,
        }
    }
}

fn show(callee: &str) -> &str {
    callee.trim_start_matches('.')
}

/// The classes a call belongs to, with the arguments that count.
fn sinks_of(f: &File, site: u32) -> Vec<(&'static str, Vec<usize>)> {
    let s = &f.calls[site as usize];
    let mut out: Vec<(&'static str, Vec<usize>)> = Vec::new();
    if s.callee.is_empty() {
        return out;
    }
    let js = matches!(f.lang, Lang::JavaScript | Lang::TypeScript);
    for k in SINKS.iter() {
        if out.iter().any(|(c, _)| *c == k.class) || !k.callee.is_match(&s.callee) {
            continue;
        }
        // The same name means something else in another language.
        let fits = match (k.class, s.callee.as_str()) {
            ("command", "exec") => f.lang != Lang::Python,
            ("code", "assert") => f.lang == Lang::Php,
            ("code", "Function") => js,
            ("command", "system" | "popen") => !js && f.lang != Lang::Python,
            ("html", "print" | "echo") => f.lang == Lang::Php,
            ("html", "$") => js,
            ("html", c) if c.ends_with(".raw") => f.lang == Lang::Ruby,
            ("file", "open") => matches!(f.lang, Lang::Python | Lang::Ruby | Lang::C | Lang::Cpp),
            ("file", "file" | "include" | "unlink") => matches!(f.lang, Lang::Php | Lang::C),
            ("request", "URL") => f.lang == Lang::Java,
            ("sql", c) if c == "text" || c.ends_with(".text") => {
                c == "text" || c == "sqlalchemy.text"
            }
            ("sql", c) if c.ends_with(".raw") => f.lang != Lang::Ruby && c != "String.raw",
            ("template", c) if c.ends_with(".compile") => {
                !c.starts_with("re.") && !c.contains("egex") && !c.contains("attern")
            }
            ("template", "Template") => f.lang == Lang::Python,
            ("assign", "extend" | "merge") => js,
            ("nosql", _) => js,
            // An ORM is given classes there, and no text.
            ("sql", c) if f.lang == Lang::Python && c.ends_with(".query") => {
                s.args.first().is_none_or(|a| a.path.is_none())
            }
            ("html", "out.write" | "writer.write") => f.lang == Lang::Java,
            ("xml", c) if c.ends_with("uilder.parse") => f.lang == Lang::Java,
            _ => true,
        };
        if !fits {
            continue;
        }
        // A program with its arguments in a list: only the program matters,
        // unless a shell reads it.
        let mut args: Vec<usize> = if k.args.is_empty() {
            (0..s.args.len()).collect()
        } else {
            k.args.to_vec()
        };
        let listed = [
            "subprocess.",
            "spawn",
            "execFile",
            "exec.Command",
            "create_subprocess",
        ]
        .iter()
        .any(|p| s.callee.contains(p));
        if k.class == "command" && listed {
            let text: String = s
                .args
                .iter()
                .map(|a| format!("{}={} ", a.name.as_deref().unwrap_or(""), a.text))
                .collect();
            static SHELL: LazyLock<Regex> = LazyLock::new(|| {
                re(
                    r#"shell=(?:True|")|shell: *true|["'](?:/bin/|/usr/bin/)?(?:sh|bash|zsh|dash|cmd|cmd\.exe|powershell|pwsh)["']"#,
                )
            });
            let shell = SHELL.is_match(&text);
            if !shell && !s.callee.ends_with("_shell") {
                // No shell reads it, but a value can still be taken for an option.
                out.push(("argument", args));
                continue;
            }
        }
        // http.Redirect(w, r, url, code): the writer and the request are no address.
        if s.callee == "http.Redirect" || s.callee == "http.ServeFile" {
            args = vec![2];
        }
        if k.class == "html" && s.callee.starts_with("fmt.F") {
            args.retain(|i| *i > 0);
        }
        // The text of the statement, and not the values bound to it.
        if k.class == "sql" {
            args = vec![usize::from(
                s.callee.contains("Context")
                    || matches!(s.name.as_str(), "mysqli_query" | "pg_query"),
            )];
        }
        if k.class == "request" {
            // Where it goes, and not what is sent there.
            let to = match s.callee.as_str() {
                c if c.contains("NewRequestWithContext") => 2,
                c if c.contains("NewRequest")
                    || matches!(s.name.as_str(), "request" | "stream") =>
                {
                    1
                }
                _ => 0,
            };
            let named = s.args.iter().position(|a| a.name.as_deref() == Some("url"));
            args = vec![named.unwrap_or(if s.args.len() > to { to } else { 0 })];
        }
        out.push((k.class, args));
    }
    out
}

fn is_constant(ir: &Ir) -> bool {
    matches!(ir, Ir::Nothing | Ir::Lambda(_) | Ir::Drop(_))
}

/// Every dangerous call that is given something that is no constant.
pub fn risky(x: &Index) -> Vec<Risky> {
    let mut out = Vec::new();
    for (i, f) in x.files.iter().enumerate().filter(|(_, f)| !f.test) {
        let mut stack: Vec<&Ir> = f.funcs.iter().map(|g| &g.body).collect();
        while let Some(ir) = stack.pop() {
            match ir {
                Ir::Many(all) => stack.extend(all),
                Ir::Drop(i) | Ir::Branch(i) | Ir::Return(i, _) => stack.push(i),
                Ir::Assign { value, .. } => stack.push(value),
                Ir::Check { test, .. } => stack.push(test),
                Ir::Call(c) => {
                    stack.push(&c.recv);
                    stack.extend(&c.args);
                    if x.targets
                        .get(&(i as u32, c.site))
                        .is_some_and(|t| t.exact && !t.to.is_empty())
                    {
                        continue;
                    }
                    let s = &f.calls[c.site as usize];
                    for (class, args) in sinks_of(f, c.site) {
                        if matches!(class, "html" | "redirect" | "assign") {
                            continue;
                        }
                        if args
                            .iter()
                            .any(|a| c.args.get(*a).is_some_and(|a| !is_constant(a)))
                        {
                            out.push(Risky {
                                class,
                                at: format!("{}:{}", f.path, s.line),
                                callee: show(&s.callee).to_string(),
                                func: x.name(x.named(Fid(i as u32, s.func))),
                                code: short(f.line(s.line), 140),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out.sort_by(|a, b| (a.class, &a.at).cmp(&(b.class, &b.at)));
    out.dedup_by(|a, b| a.class == b.class && a.at == b.at);
    out
}
