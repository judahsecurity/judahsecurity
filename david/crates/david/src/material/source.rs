//! Reads source code by pattern: the routes it declares and the places where
//! input may reach something dangerous. The patterns cover how common
//! frameworks are written; they do not follow data, so a worker has to read
//! the place before it means anything.

use std::sync::LazyLock;

use regex::Regex;

use super::{Content, Route, clip, re, redacted};

const ROUTES_MAX: usize = 3_000;
/// Marked places kept per file, so one generated file cannot fill the list.
const PER_FILE: usize = 25;
/// Lines after a route in which an access check is looked for.
const NEAR: usize = 14;

/// Languages, by file ending.
const CODE: &[&str] = &[
    "js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte", "py", "java", "kt", "scala", "groovy",
    "cs", "php", "rb", "erb", "go", "rs", "ejs", "html", "jsp", "twig", "swift",
];

struct Pattern {
    re: Regex,
    /// Which group holds the method, and which the path.
    method: Option<usize>,
    path: usize,
    /// Endings it applies to.
    files: &'static [&'static str],
}

const JS: &[&str] = &["js", "jsx", "ts", "tsx", "mjs", "cjs"];
const JVM: &[&str] = &["java", "kt", "scala", "groovy"];

static ROUTES: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let p = |s: &str, method, path, files| Pattern {
        re: re(s),
        method,
        path,
        files,
    };
    vec![
        p(
            r#"(?i)\b(?:app|server|fastify|api|\w*router|\w*routes?)\.(get|post|put|patch|delete|all)\(\s*["'`](/[^"'`]*)["'`]"#,
            Some(1),
            2,
            JS,
        ),
        // NestJS and Spring write the same thing in two cases.
        p(
            r#"@(Get|Post|Put|Patch|Delete|All)\(\s*["'`]([^"'`]*)["'`]"#,
            Some(1),
            2,
            JS,
        ),
        p(
            r#"@\w+\.(get|post|put|patch|delete)\(\s*["'](/[^"']*)["']"#,
            Some(1),
            2,
            &["py"],
        ),
        p(
            r#"@\w+\.route\(\s*["'](/[^"']*)["'](?:[^)]*methods\s*=\s*[\[(]\s*["'](\w+)["'])?"#,
            Some(2),
            1,
            &["py"],
        ),
        p(
            r#"\b(?:re_)?path\(\s*r?["']\^?([^"']*)["']\s*,"#,
            None,
            1,
            &["py"],
        ),
        p(
            r#"@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*"([^"]*)""#,
            Some(1),
            2,
            JVM,
        ),
        p(r#"@Path\(\s*"([^"]*)""#, None, 1, JVM),
        p(
            r#"\[Http(Get|Post|Put|Patch|Delete)\(\s*"([^"]*)""#,
            Some(1),
            2,
            &["cs"],
        ),
        p(r#"\[Route\(\s*"([^"]*)""#, None, 1, &["cs"]),
        p(
            r#"\bMap(Get|Post|Put|Patch|Delete)\(\s*"([^"]*)""#,
            Some(1),
            2,
            &["cs"],
        ),
        p(
            r#"Route::(get|post|put|patch|delete|any)\(\s*["']([^"']*)["']"#,
            Some(1),
            2,
            &["php"],
        ),
        p(
            r#"^\s*(get|post|put|patch|delete)\s+["']([^"']+)["']"#,
            Some(1),
            2,
            &["rb"],
        ),
        p(r#"^\s*resources?\s+:(\w+)"#, None, 1, &["rb"]),
        p(
            r#"\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete)\(\s*"(/[^"]*)""#,
            Some(1),
            2,
            &["go"],
        ),
        p(
            r#"\bHandle(?:Func)?\(\s*"(?:(GET|POST|PUT|PATCH|DELETE) )?(/[^"]*)""#,
            Some(1),
            2,
            &["go"],
        ),
        p(
            r#"\.route\(\s*"(/[^"]*)"\s*,\s*(?:\w+::)*(get|post|put|patch|delete)\b"#,
            Some(2),
            1,
            &["rs"],
        ),
    ]
});

/// A prefix that a class puts before the routes in it.
static PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?:@RequestMapping\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*"([^"]*)"|@Path\(\s*"([^"]*)"|@Controller\(\s*["'`]([^"'`]*)["'`]|\[Route\(\s*"([^"]*)")"#,
    )
});
static MOUNT: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"\.use\(\s*["'`](/[^"'`]+)["'`]\s*,|\b(?:include_router|register_blueprint|mount)\(.*(?:prefix\s*=\s*|\(\s*)["'](/[^"']+)["']|\b(?:include_router|register_blueprint)\(.*prefix\s*=\s*([\w.]+)"#,
    )
});
static CLASS: LazyLock<Regex> = LazyLock::new(|| re(r"\b(?:class|interface)\s+(\w+)"));
static PY_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?:APIRouter|Blueprint)\([^)]*(?:url_)?prefix\s*=\s*["']([^"']+)["']"#));
static CHECK: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)auth(?:$|[^o]|ori)|login|permission|\broles?\b|guard|jwt|session|current_?user|is_?admin|depends\(|policy|middleware|before_action|\bacl\b|protect",
    )
});
static PARAM: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\[\[?(?:\.\.\.)?\w+\]?\]|\{[^}/]*\}|<[^>/]*>|:\w+\??|\(\?P<\w+>[^)]*\)|\*\w*")
});
static VERB_EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    re(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b")
});

struct Sink {
    rank: u8,
    class: &'static str,
    what: &'static str,
    re: Regex,
}

/// Input as the request objects of common frameworks name it.
const INPUT: &str = r"(?:\breq(?:uest)?\b[.\[]|\bparams\s*[.\[(]|\$_(?:GET|POST|REQUEST|COOKIE)|\bctx\.(?:query|request|params)|getParameter\()";

static SINKS: LazyLock<Vec<Sink>> = LazyLock::new(|| {
    let s = |rank, class, what, pattern: &str| Sink {
        rank,
        class,
        what,
        re: re(&pattern.replace("INPUT", INPUT)),
    };
    vec![
        s(
            0,
            "sqli",
            "a query put together from text",
            r#"(?i)\b(?:query|execute|executeQuery|executeUpdate|raw|rawQuery|createQuery|createNativeQuery|FromSqlRaw|QueryRow|Exec|where|find_by_sql)\s*\(\s*(?:f["']|[^\n]*\b(?:select|insert|update|delete|from|where|like)\b[^\n]*(?:["'`]\s*(?:\+|%|\.)\s*[$\w(]|\$\{|#\{|\.format\())"#,
        ),
        s(
            0,
            "sqli",
            "SQL text joined with a value",
            r#"(?i)["'`]\s*(?:select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from)\s[^\n]*(?:["']\s*(?:\+|\.)\s*[$\w]|\$\{|\{\$)"#,
        ),
        s(
            0,
            "command-injection",
            "a shell command",
            r#"(?:\bexec(?:Sync)?\([^\n]*(?:\$\{|["'`]\s*\+)|os\.(?:system|popen)\(|shell\s*=\s*True|Runtime\.getRuntime\(\)\.exec|\b(?:shell_exec|passthru|proc_open|popen)\(|\bsystem\(\s*["']?[^\n]*\$|exec\.Command\(\s*"(?:sh|bash|cmd)")"#,
        ),
        s(
            0,
            "deserialization",
            "data turned into objects",
            r"(?:pickle\.loads?\(|\byaml\.(?:load|unsafe_load)\(|ObjectInputStream|\bunserialize\(|BinaryFormatter|Marshal\.load|XMLDecoder|TypeNameHandling\.(?:All|Auto|Objects))",
        ),
        s(
            0,
            "ssti",
            "a template made from text",
            r"(?:render_template_string\(|\bTemplate\(\s*INPUT|from_string\(|ERB\.new\(\s*(?:params|INPUT))",
        ),
        s(
            0,
            "code-injection",
            "text run as code",
            r"(?:\beval\(\s*[^)'\x22]*INPUT|new Function\(|\bvm\.runIn|assert\(\s*\$_|create_function\()",
        ),
        s(
            0,
            "ssrf",
            "a request to an address from input",
            r"(?i)(?:requests\.\w+|axios(?:\.\w+)?|\bfetch|urlopen|http\.Get|curl_init|file_get_contents|HttpClient[^\n]*Async|RestTemplate[^\n]*)\(\s*[^\n]*INPUT",
        ),
        s(
            0,
            "path-traversal",
            "a file name from input",
            r"(?:(?i:\b(?:sendFile|readFile(?:Sync)?|createReadStream|open|FileInputStream|send_file|send_from_directory|readfile|unlink|File|path\.join)\s*\()|\b(?:include|require)(?:_once)?\b\s*\(?\s*[^\n]*\$_)[^\n]*(?:INPUT|\$)",
        ),
        s(
            0,
            "jwt",
            "a token read without checking it",
            r#"(?i)(?:verify_signature["']?\s*[:=]\s*False|jwt\.decode\([^\n]*verify\s*=\s*False|algorithms?["']?\s*[:=]\s*\[?\s*["']none|ignoreExpiration\s*:\s*true|jwt_decode\([^\n]*false)"#,
        ),
        s(
            1,
            "xss",
            "HTML that is not escaped",
            r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=\s*[^'\x22\s]|\bv-html\s*=|\|\s*safe\b|Html\.Raw\(|bypassSecurityTrust|<%-|\{!!|mark_safe\(|\.html_safe\b|\{\{\{)",
        ),
        s(
            1,
            "open-redirect",
            "a redirect to an address from input",
            r"(?i)\b(?:redirect(?:_to)?|sendRedirect)\b\s*[( ][^\n]*INPUT",
        ),
        s(
            1,
            "mass-assignment",
            "a record filled from the whole request",
            r"(?:(?:create|update|updateOne|findByIdAndUpdate|build|assign|fill)\([^\n]*\breq(?:uest)?\.body\s*[,)}]|params\.permit!|\*\*request\.(?:json|data|form)|\$request->all\(\))",
        ),
        s(
            1,
            "xxe",
            "an XML parser that may load entities",
            r"(?:resolve_entities\s*=\s*True|noent\s*:\s*true|LIBXML_NOENT|DocumentBuilderFactory\.newInstance\(\)|XmlResolver\s*=\s*new)",
        ),
        s(
            1,
            "misconfig",
            "a debug mode or an open CORS rule",
            r#"(?:\bDEBUG\s*=\s*True\b|\bdebug\s*=\s*True\b|csrf_exempt|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|Access-Control-Allow-Origin["'\s,:]+\*|csrf\(\)\.disable|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)"#,
        ),
        s(
            2,
            "weak-crypto",
            "a fast hash or a guessable number near a secret",
            r"(?i)(?:(?:md5|sha1)\W[^\n]*passw|passw[^\n]*\W(?:md5|sha1)\W|(?:token|secret|otp|reset)\w*\s*=\s*[^\n]*(?:Math\.random|random\.(?:random|randint|choice)|\brand\())",
        ),
    ]
});

static SECRET: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (re(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), "AWS access key id"),
        (
            re(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)"),
            "private key",
        ),
        (re(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), "GitHub token"),
        (re(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})"), "Slack token"),
        (re(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), "Google API key"),
        (re(r"\b(sk_live_[0-9A-Za-z]{16,})\b"), "Stripe key"),
        (
            re(
                r#"(?i)\w*(?:passw(?:or)?d|secret|api_?key|access_?key|auth_?token|private_?key)\w*["']?\s*(?:=>|[:=])\s*["']([^"'\s$<{]{8,})["']"#,
            ),
            "value named like a secret",
        ),
    ]
});

pub fn ending(name: &str) -> &str {
    let file = name.rsplit('/').next().unwrap_or(name);
    file.rsplit_once('.').map_or("", |(_, e)| e)
}

/// Tests and samples: what they do is not what the application does.
fn is_test(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.split('/').any(|p| {
        matches!(
            p,
            "test" | "tests" | "__tests__" | "spec" | "specs" | "fixtures" | "cypress" | "e2e"
        )
    }) || n.contains(".test.")
        || n.contains(".spec.")
        || n.contains("_test.")
}

/// A route as the endpoint map writes it.
fn tidy(prefix: &str, path: &str) -> String {
    let joined = format!(
        "/{}/{}",
        prefix.trim_matches('/'),
        path.trim_end_matches('$').trim_matches('/')
    );
    let path = PARAM.replace_all(&joined, crate::endpoints::HOLE);
    let mut out = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        out.push('/');
        out.push_str(part);
    }
    if out.is_empty() { "/".into() } else { out }
}

/// Routes that the place of the file declares, as in Next.js.
fn by_place(c: &mut Content, name: &str, text: &str) {
    let guarded = CHECK.is_match(text);
    let mut add = |method: Option<String>, path: &str| {
        c.routes.push(Route {
            method,
            path: tidy("", path),
            place: name.to_string(),
            guarded,
        });
    };
    if !JS.contains(&ending(name)) {
        return;
    }
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    if let Some(at) = stem.find("pages/api/") {
        add(None, stem[at + 5..].trim_end_matches("/index"));
    } else if let (Some(at), Some(dir)) = (stem.find("app/"), stem.strip_suffix("/route")) {
        let dir = dir.get(at + 4..).unwrap_or("");
        // `(group)` folders are not part of the address.
        let path: Vec<&str> = dir.split('/').filter(|p| !p.starts_with('(')).collect();
        for m in VERB_EXPORT.captures_iter(text) {
            add(Some(m[1].to_string()), &path.join("/"));
        }
    }
}

fn routes(c: &mut Content, name: &str, text: &str) {
    by_place(c, name, text);
    let lines: Vec<&str> = text.lines().collect();
    let ending = ending(name);
    let py = PY_PREFIX.captures(text).map(|p| p[1].to_string());
    let mut prefix = String::new();
    for (k, line) in lines.iter().enumerate() {
        if c.routes.len() >= ROUTES_MAX {
            return;
        }
        // Such an annotation belongs to the class below it, not to a route.
        if let Some(p) = PREFIX.captures(line) {
            let class = lines[k..lines.len().min(k + 8)]
                .iter()
                .skip(1)
                .take_while(|l| l.trim().starts_with(['@', '[']) || CLASS.is_match(l))
                .find_map(|l| CLASS.captures(l));
            if let Some(class) = class {
                prefix = (1..5)
                    .find_map(|g| p.get(g))
                    .map_or(String::new(), |m| m.as_str().to_string())
                    .replace("[controller]", class[1].trim_end_matches("Controller"));
                continue;
            }
        }
        // A router that another file fills: its routes lack this part.
        if let Some(m) = MOUNT.captures(line) {
            let at = (1..4).find_map(|g| m.get(g)).map_or("", |g| g.as_str());
            // Hundreds of routers are often put under one path.
            if !c.mounts.iter().any(|x| x.starts_with(&format!("{at} "))) {
                c.mounts.push(format!("{at} ({name}:{})", k + 1));
            }
            continue;
        }
        for p in ROUTES.iter().filter(|p| p.files.contains(&ending)) {
            let Some(m) = p.re.captures(line) else {
                continue;
            };
            let path = m.get(p.path).map_or("", |g| g.as_str());
            let method = p
                .method
                .and_then(|g| m.get(g))
                .map(|g| g.as_str().to_ascii_uppercase())
                .filter(|v| !matches!(v.as_str(), "ALL" | "ANY" | "REQUEST"));
            // The handler, up to the next route.
            let end = lines.len().min(k + NEAR);
            let next = (k + 1..end)
                .find(|j| {
                    ROUTES
                        .iter()
                        .any(|p| p.files.contains(&ending) && p.re.is_match(lines[*j]))
                })
                .unwrap_or(end);
            let guarded = lines[k.saturating_sub(2)..next]
                .iter()
                .any(|l| CHECK.is_match(l));
            c.routes.push(Route {
                method,
                path: tidy(py.as_deref().unwrap_or(&prefix), path),
                place: format!("{name}:{}", k + 1),
                guarded,
            });
            break;
        }
    }
}

pub fn read(c: &mut Content, name: &str, text: &str) {
    let ending = ending(name);
    let code = CODE.contains(&ending);
    if is_test(name) {
        return;
    }
    if code {
        routes(c, name, text);
    }
    let mut marked = 0;
    for (k, line) in text.lines().enumerate() {
        if marked >= PER_FILE {
            return;
        }
        let t = line.trim_start();
        // A bundled file has lines no person can read.
        if line.len() > 2_000 || t.starts_with("//") || t.starts_with('#') || t.starts_with("* ") {
            continue;
        }
        let place = || format!("{name}:{}", k + 1);
        if code && let Some(s) = SINKS.iter().find(|s| s.re.is_match(line)) {
            // The safe form of the same call.
            if !line.contains("SafeLoader") {
                c.note(
                    s.rank,
                    s.class,
                    place(),
                    format!("{}: {}", s.what, clip(t, 160)),
                );
                marked += 1;
                continue;
            }
        }
        if let Some(what) = secret(line) {
            c.note(1, "secret", place(), what);
            marked += 1;
        }
    }
}

/// What secret a line seems to hold, without showing it.
pub fn secret(line: &str) -> Option<String> {
    SECRET.iter().find_map(|(re, what)| {
        let m = re.captures(line)?;
        let v = m[1].to_ascii_lowercase();
        let sample = [
            "example",
            "changeme",
            "your",
            "xxxx",
            "placeholder",
            "process.env",
        ];
        // A word such as `token_missing` names something; it is no secret.
        let word = m[1]
            .bytes()
            .all(|b| b.is_ascii_lowercase() || matches!(b, b'_' | b'-' | b'.'));
        (!word && !sample.iter().any(|w| v.contains(w)))
            .then(|| format!("{what}: {}", redacted(&m[1])))
    })
}
