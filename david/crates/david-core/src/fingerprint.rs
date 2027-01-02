//! Works out what an API is built with from traffic that was already recorded:
//! products and versions, API styles, how it answers errors and strangers, and
//! which parts of one host may be different backends.
//!
//! Nothing is sent. Every conclusion names the request that shows it. A
//! server can put anything in its answers, so these are leads.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::dedup::is_id_segment;
use crate::evidence::Exchange;

/// Bytes of a body that are searched for signs of a product.
const SCAN: usize = 32 * 1024;
/// Answers of one kind (host, status, headers) whose bodies are searched.
const SAME_KIND: usize = 40;
const MAX_ENDPOINTS: usize = 2_000;
const MAX_OPERATIONS: usize = 1_000;

/// How far a sign can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trust {
    /// Other products do this too.
    Hint,
    /// Only this product normally does it.
    Typical,
    /// The answer names the product.
    Named,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sign {
    pub trust: Trust,
    /// What in the answer shows it, without session values.
    pub shown_by: String,
    pub request: String,
    /// Path prefixes whose answers show it.
    pub at: BTreeSet<String>,
}

/// What was seen of one method on one path.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Endpoint {
    /// Status codes by who asked; `anonymous` without an account.
    pub answers: BTreeMap<String, BTreeSet<u16>>,
    pub params: BTreeSet<String>,
    pub kinds: BTreeSet<String>,
    /// The first request.
    pub request: String,
}

/// An OpenAPI or Swagger document found in a response.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Spec {
    pub request: String,
    pub path: String,
    pub title: String,
    pub version: String,
    /// `GET /pets/{petId}`
    pub operations: Vec<String>,
    /// The recorded copy is cut off, so its operations are not known.
    pub cut: bool,
}

#[derive(Debug, Default)]
pub struct Service {
    pub requests: usize,
    pub products: BTreeMap<String, Sign>,
    /// Such as GraphQL or SOAP, with the request that shows each.
    pub styles: BTreeMap<String, String>,
    /// API versions in paths and headers.
    pub versions: BTreeMap<String, String>,
    /// Schemes the server asks for, token issuers, CSRF protection.
    pub auth: BTreeMap<String, String>,
    pub limits: BTreeMap<String, String>,
    pub cors: BTreeMap<String, String>,
    /// Keys of JSON error bodies: (request, paths that answer this way).
    pub errors: BTreeMap<String, (String, BTreeSet<String>)>,
    pub endpoints: BTreeMap<(String, String), Endpoint>,
    /// Paths that never answered with anything but 404.
    pub missing: usize,
    pub specs: Vec<Spec>,
    /// Sets of headers that only some answers have: which path prefixes give
    /// them, and a request for each set.
    pub stacks: BTreeMap<String, (String, BTreeSet<String>)>,
    /// Every path prefix that was asked for.
    pub prefixes: BTreeSet<String>,
    paths: BTreeSet<String>,
    asked_options: bool,
    /// The prefix of the exchange being read.
    now: String,
}

// ---------- signs ----------

use Trust::{Hint, Named, Typical};

/// Text in the value of a header that says what is behind it.
const IN_HEADER: &[(&str, &str, &str)] = &[
    ("server", "kestrel", "ASP.NET Core"),
    ("server", "microsoft-httpapi", ".NET on Windows (HTTP.sys)"),
    ("server", "microsoft-iis", "Windows"),
    ("server", "werkzeug", "Flask development server"),
    ("server", "gunicorn", "Python"),
    (
        "server",
        "uvicorn",
        "Python (ASGI, often FastAPI or Starlette)",
    ),
    ("server", "hypercorn", "Python (ASGI)"),
    ("server", "daphne", "Django Channels"),
    ("server", "waitress", "Python"),
    ("server", "tornado", "Python"),
    ("server", "aiohttp", "Python"),
    ("server", "wsgiserver", "Django development server"),
    ("server", "jetty", "Java"),
    ("server", "coyote", "Java (Apache Tomcat)"),
    ("server", "wildfly", "Java"),
    ("server", "weblogic", "Java"),
    ("server", "websphere", "Java"),
    ("server", "passenger", "Phusion Passenger (often Ruby)"),
    ("server", "puma", "Ruby"),
    ("server", "webrick", "Ruby"),
    ("server", "cowboy", "Erlang or Elixir"),
    ("server", "php/", "PHP"),
    ("server", "openssl/", "OpenSSL"),
    ("server", "akamai", "Akamai"),
    ("server", "awselb", "AWS load balancer"),
    ("server", "amazons3", "Amazon S3"),
    ("server", "envoy", "Envoy"),
    ("x-powered-by", "express", "Node.js"),
    ("x-powered-by", "next.js", "Node.js"),
    ("x-powered-by", "servlet", "Java"),
    ("x-powered-by", "asp.net", ".NET"),
    ("via", "varnish", "Varnish"),
    ("via", "cloudfront", "Amazon CloudFront"),
    ("via", "google", "Google Cloud load balancer"),
    ("via", "kong", "Kong"),
    ("via", "vegur", "Heroku"),
    ("cache-status", "netlify", "Netlify"),
];

/// Headers whose presence is a sign; `*` at the end matches any ending.
const HAS_HEADER: &[(&str, &str, Trust)] = &[
    ("cf-ray", "Cloudflare", Typical),
    ("x-amz-cf-id", "Amazon CloudFront", Typical),
    ("x-amz-apigw-id", "AWS API Gateway", Typical),
    ("x-amzn-errortype", "AWS API service", Typical),
    ("x-amzn-requestid", "AWS API service", Typical),
    (
        "x-amz-request-id",
        "Amazon S3 or a compatible store",
        Typical,
    ),
    ("x-kong-*", "Kong", Typical),
    ("x-envoy-*", "Envoy", Typical),
    ("x-varnish", "Varnish", Typical),
    ("x-timer", "Fastly", Hint),
    ("fastly-*", "Fastly", Typical),
    ("x-vercel-*", "Vercel", Typical),
    ("x-nf-request-id", "Netlify", Typical),
    ("x-azure-ref", "Azure Front Door", Typical),
    ("apim-request-id", "Azure API Management", Typical),
    ("ocp-apim-*", "Azure API Management", Typical),
    ("x-ms-request-id", "Azure service", Typical),
    ("x-akamai-*", "Akamai", Typical),
    ("x-iinfo", "Imperva", Typical),
    ("x-sucuri-id", "Sucuri", Typical),
    ("x-tyk-*", "Tyk", Typical),
    ("x-apigee-*", "Apigee", Typical),
    ("fly-request-id", "Fly.io", Typical),
    ("x-render-origin-server", "Render", Typical),
    ("x-railway-*", "Railway", Typical),
    ("x-firebase-*", "Firebase", Typical),
    ("x-cloud-trace-context", "Google Cloud", Typical),
    ("sb-*", "Supabase", Hint),
    ("x-aspnet-version", "ASP.NET", Named),
    ("x-aspnetmvc-version", "ASP.NET MVC", Named),
    ("x-application-context", "Spring Boot", Typical),
    ("x-runtime", "Ruby on Rails", Hint),
    ("x-drupal-*", "Drupal", Named),
    ("x-nextjs-*", "Next.js", Named),
    ("x-inertia", "Inertia.js", Named),
    ("x-pingback", "WordPress", Hint),
    ("x-debug-token", "Symfony with its profiler on", Typical),
    ("x-debugbar-*", "PHP Debug Bar", Typical),
    ("x-jenkins", "Jenkins", Named),
    ("x-influxdb-*", "InfluxDB", Named),
    ("x-elastic-product", "Elasticsearch", Named),
    ("odata-version", "OData service", Typical),
];

/// Cookie names; `*` as above, and at the start too.
const COOKIES: &[(&str, &str, Trust)] = &[
    ("phpsessid", "PHP", Typical),
    ("jsessionid", "Java servlets", Typical),
    ("asp.net_sessionid", "ASP.NET", Typical),
    (".aspnetcore.*", "ASP.NET Core", Typical),
    (".aspxauth", "ASP.NET", Typical),
    ("aspsessionid*", "Classic ASP", Typical),
    ("laravel_session", "Laravel", Typical),
    ("xsrf-token", "Laravel, Angular or Spring Security", Hint),
    ("connect.sid", "Express", Typical),
    ("csrftoken", "Django", Hint),
    ("cfid", "ColdFusion", Typical),
    ("cftoken", "ColdFusion", Typical),
    ("ci_session", "CodeIgniter", Typical),
    ("cakephp", "CakePHP", Typical),
    ("symfony", "Symfony", Typical),
    ("next-auth.*", "NextAuth (Next.js)", Typical),
    ("__secure-next-auth.*", "NextAuth (Next.js)", Typical),
    ("__host-next-auth.*", "NextAuth (Next.js)", Typical),
    ("wordpress_*", "WordPress", Typical),
    ("wp-settings-*", "WordPress", Typical),
    ("keycloak_*", "Keycloak", Typical),
    ("auth_session_id", "Keycloak", Hint),
    ("grafana_session", "Grafana", Typical),
    ("_gitlab_session", "GitLab", Typical),
    ("*_session_id", "Ruby on Rails", Hint),
    ("awsalb*", "AWS load balancer", Typical),
    ("awselb*", "AWS load balancer", Typical),
    ("__cf_bm", "Cloudflare", Typical),
    ("cf_clearance", "Cloudflare", Typical),
    ("bigipserver*", "F5 BIG-IP", Typical),
    ("incap_ses_*", "Imperva", Typical),
    ("visid_incap_*", "Imperva", Typical),
    ("ak_bmsc", "Akamai", Typical),
    ("_abck", "Akamai", Typical),
    ("arraffinity*", "Azure App Service", Typical),
];

/// Text of error answers. More than one part must all be there.
const IN_ERROR: &[(&[&str], &str, Trust)] = &[
    (&["<center>nginx"], "nginx", Named),
    (&["<center>openresty"], "OpenResty", Named),
    (&["<address>apache"], "Apache httpd", Named),
    (&["apache tomcat"], "Apache Tomcat", Named),
    (&["whitelabel error page"], "Spring Boot", Typical),
    (
        &["\"timestamp\"", "\"status\"", "\"error\"", "\"path\""],
        "Spring Boot",
        Typical,
    ),
    (&["org.springframework"], "Spring", Named),
    (&["jakarta.servlet"], "Java servlets", Named),
    (&["server error in '/"], "ASP.NET", Typical),
    (
        &["\"traceid\"", "\"title\"", "\"status\""],
        "ASP.NET Core",
        Typical,
    ),
    (
        &["\"statuscode\"", "\"message\":\"cannot "],
        "NestJS",
        Typical,
    ),
    (
        &["\"message\":\"route ", "\"statuscode\":404"],
        "Fastify",
        Typical,
    ),
    (&["<pre>cannot "], "Express", Typical),
    (&["\"detail\":[{", "\"loc\":["], "FastAPI", Typical),
    (
        &["{\"detail\":\"not found\"}"],
        "FastAPI or Starlette",
        Hint,
    ),
    (
        &["\"detail\":\"authentication credentials were not provided"],
        "Django REST framework",
        Typical,
    ),
    (
        &["seeing this error because you have", "debug = true"],
        "Django in debug mode",
        Named,
    ),
    (&["csrf verification failed"], "Django", Typical),
    (
        &["the requested url was not found on the server. if you entered"],
        "Flask or Werkzeug",
        Typical,
    ),
    (&["werkzeug debugger"], "Flask in debug mode", Named),
    (&["traceback (most recent call last)"], "Python", Named),
    (
        &["the page you were looking for doesn't exist"],
        "Ruby on Rails",
        Typical,
    ),
    (&["actioncontroller::"], "Ruby on Rails", Named),
    (&["illuminate\\\\"], "Laravel in debug mode", Named),
    (&["symfony\\\\component"], "Symfony", Named),
    (&["fatal error</b>:", " on line <b>"], "PHP", Named),
    (&["404 page not found"], "Go net/http or Gin", Typical),
    (&["phoenix.router.noroute"], "Phoenix (Elixir)", Named),
    (&["no route matched with those values"], "Kong", Typical),
    (
        &["\"message\":\"missing authentication token\""],
        "AWS API Gateway",
        Typical,
    ),
    (
        &["upstream connect error or disconnect/reset before headers"],
        "Envoy",
        Typical,
    ),
    (
        &["default backend - 404"],
        "Kubernetes ingress-nginx",
        Typical,
    ),
    (&["cloudflare ray id"], "Cloudflare", Named),
    (
        &["the request could not be satisfied", "cloudfront"],
        "Amazon CloudFront",
        Named,
    ),
    (
        &["<code>nosuchkey</code>"],
        "Amazon S3 or a compatible store",
        Typical,
    ),
    (
        &["<code>accessdenied</code>", "<requestid>"],
        "Amazon S3 or a compatible store",
        Typical,
    ),
    (
        &["there isn't a github pages site here"],
        "GitHub Pages",
        Named,
    ),
    (&["\"code\":\"pgrst"], "PostgREST (often Supabase)", Typical),
    (&["the incident id is:"], "Imperva", Hint),
    (&["support id is:"], "F5 BIG-IP", Hint),
];

/// Text of pages and other answers.
const IN_BODY: &[(&[&str], &str, Trust)] = &[
    (&["/wp-content/"], "WordPress", Typical),
    (&["/_next/static/"], "Next.js", Typical),
    (&["/_nuxt/"], "Nuxt", Typical),
    (&["ng-version=\""], "Angular", Typical),
    (&["csrfmiddlewaretoken"], "Django", Typical),
    (&["name=\"__viewstate\""], "ASP.NET Web Forms", Typical),
    (&["name=\"authenticity_token\""], "Ruby on Rails", Typical),
    (&["data-page=\"{&quot;component"], "Inertia.js", Typical),
    (&["wire:initial-data"], "Laravel Livewire", Typical),
    (&["swagger-ui"], "Swagger UI", Typical),
    (&["graphiql"], "GraphiQL", Typical),
    (&["you know, for search"], "Elasticsearch", Typical),
    (&["\"@odata.context\""], "OData service", Typical),
    (
        &["\"gitversion\":\"v", "\"platform\":\""],
        "Kubernetes API",
        Typical,
    ),
];

const EXTENSIONS: &[(&str, &str)] = &[
    ("php", "PHP"),
    ("aspx", "ASP.NET Web Forms"),
    ("ashx", "ASP.NET"),
    ("asmx", "ASP.NET SOAP service"),
    ("svc", "WCF service"),
    ("jsp", "Java (JSP)"),
    ("do", "Java (Struts or Spring)"),
    ("action", "Java (Struts)"),
    ("cfm", "ColdFusion"),
];

/// Headers whose presence says nothing about what sent the answer.
const COMMON: &[&str] = &[
    "accept-ranges",
    "age",
    "allow",
    "alt-svc",
    "cache-control",
    "connection",
    "x-content-type-options",
    "x-frame-options",
    "x-xss-protection",
    "strict-transport-security",
    "content-security-policy",
    "content-security-policy-report-only",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-location",
    "content-range",
    "content-type",
    "date",
    "etag",
    "expires",
    "keep-alive",
    "last-modified",
    "link",
    "location",
    "pragma",
    "retry-after",
    "set-cookie",
    "sourcemap",
    "trailer",
    "transfer-encoding",
    "vary",
    "via",
    "warning",
    "www-authenticate",
];

fn fits(name: &str, pattern: &str) -> bool {
    if let Some(end) = pattern.strip_prefix('*') {
        name.len() > end.len() && name.ends_with(end)
    } else if let Some(start) = pattern.strip_suffix('*') {
        name.starts_with(start)
    } else {
        name == pattern
    }
}

/// The text that was matched, with a version that follows it, as in
/// `Apache Tomcat/10.1.30`.
fn with_version(text: &str, parts: &[&str]) -> String {
    let after = |p: &str| {
        let rest = text.split_once(p)?.1.strip_prefix('/')?;
        let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || ".-_".contains(c)));
        Some(&rest[..end.unwrap_or(rest.len()).min(30)])
    };
    let one = |p: &&str| match after(p) {
        Some(v) if v.starts_with(|c: char| c.is_ascii_digit()) => format!("{p}/{v}"),
        _ => p.to_string(),
    };
    parts.iter().map(one).collect::<Vec<_>>().join(" + ")
}

fn clip(s: &str, max: usize) -> String {
    let one: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let end = one.floor_char_boundary(max);
    if end < one.len() {
        format!("{}...", &one[..end])
    } else {
        one
    }
}

// ---------- reading ----------

/// Builds the picture one exchange at a time, so the ledger need not be copied.
#[derive(Debug, Default)]
pub struct Collector {
    /// By host, with the port if it is not the scheme's own.
    pub services: BTreeMap<String, Service>,
    kinds: BTreeMap<String, usize>,
}

/// Path with ids collapsed and case kept.
pub fn template(path: &str) -> String {
    let parts = path
        .split('/')
        .filter(|p| !p.is_empty())
        .map(|p| if is_id_segment(p) { "{id}" } else { p });
    format!("/{}", parts.collect::<Vec<_>>().join("/"))
}

/// The first part of a path, or two when the first is `api` or a version.
fn prefix(path: &str) -> String {
    let mut out = String::new();
    for p in path.split('/').filter(|p| !p.is_empty()) {
        out.push('/');
        out.push_str(p);
        if p != "api" && p != "rest" && !is_version(p) {
            break;
        }
    }
    if out.is_empty() { "/".into() } else { out }
}

fn is_version(p: &str) -> bool {
    p.strip_prefix(['v', 'V']).is_some_and(|n| {
        !n.is_empty() && n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    })
}

impl Collector {
    pub fn add(&mut self, ex: &Exchange) {
        if ex.is_raw() {
            return;
        }
        let Ok(url) = url::Url::parse(&ex.url) else {
            return;
        };
        let Some(status) = ex.status else {
            return;
        };
        let host = match url.port() {
            Some(p) => format!("{}:{p}", ex.host),
            None => ex.host.clone(),
        };
        let id = ex.id.as_str();
        let headers: Vec<(String, &str)> = ex
            .response_head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim()))
            .collect();
        let get = |name: &str| headers.iter().find(|h| h.0 == name).map(|h| h.1);
        let kind = get("content-type")
            .and_then(|c| c.split(';').next())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let path = template(url.path());
        let s = self.services.entry(host.clone()).or_default();
        s.requests += 1;
        s.paths.insert(url.path().to_ascii_lowercase());
        s.asked_options |= ex.method == "OPTIONS";

        s.now = prefix(&path);
        if s.prefixes.len() < 200 {
            s.prefixes.insert(s.now.clone());
        }
        s.headers(&headers, id);
        s.cookies(&headers, id);
        let own: BTreeSet<&str> = headers
            .iter()
            .map(|h| h.0.as_str())
            .filter(|h| {
                !COMMON.contains(h) && !h.contains("ratelimit") && !h.starts_with("access-control")
            })
            .collect();
        let mut stack: Vec<String> = own.iter().map(|h| h.to_string()).collect();
        if let Some(server) = get("server") {
            stack.retain(|h| h != "server");
            stack.insert(0, format!("server: {}", clip(server, 40)));
        }
        let stack = stack.join(", ");
        // Errors are often answered by whatever is in front.
        if status < 400 && s.stacks.len() < 50 {
            let e = s.stacks.entry(stack.clone());
            e.or_insert_with(|| (id.into(), BTreeSet::new()))
                .1
                .insert(prefix(&path));
        }

        // A refusal can be the same for any path, whatever is behind it.
        if status < 400 {
            s.path(&path, id);
        }
        let ep_key = (ex.method.clone(), path.clone());
        if s.endpoints.len() < MAX_ENDPOINTS || s.endpoints.contains_key(&ep_key) {
            let ep = s.endpoints.entry(ep_key).or_default();
            if ep.request.is_empty() {
                ep.request = id.into();
            }
            let who = ex.identity.clone().unwrap_or_else(|| "anonymous".into());
            ep.answers.entry(who).or_default().insert(status);
            if status < 400 && !kind.is_empty() {
                ep.kinds.insert(clip(&kind, 40));
            }
            for (k, _) in url.query_pairs() {
                if ep.params.len() < 30 && !k.is_empty() {
                    ep.params.insert(clip(&k, 40));
                }
            }
        }

        let same = self
            .kinds
            .entry(format!("{host} {status} {kind} {stack}"))
            .or_default();
        *same += 1;
        let first = &ex.response_body[..ex.response_body.floor_char_boundary(2048)];
        let spec =
            status == 200 && (first.contains("\"openapi\"") || first.contains("\"swagger\""));
        if spec && s.specs.len() < 10 && !s.specs.iter().any(|x| x.path == path) {
            s.specs.extend(read_spec(ex, &path));
        }
        if *same <= SAME_KIND {
            s.body(ex, status, &kind, &path);
        }
    }

    pub fn finish(mut self) -> BTreeMap<String, Service> {
        for s in self.services.values_mut() {
            let before = s.endpoints.len();
            s.endpoints
                .retain(|_, e| e.answers.values().flatten().any(|c| *c != 404));
            s.missing = before - s.endpoints.len();
            // `nginx` says nothing more where `nginx/1.24.0` is known.
            let names: Vec<String> = s.products.keys().map(|k| k.to_ascii_lowercase()).collect();
            s.products.retain(|p, _| {
                let versioned = format!("{}/", p.to_ascii_lowercase());
                !names.iter().any(|n| n.starts_with(&versioned))
            });
        }
        self.services
    }
}

impl Service {
    fn sign(&mut self, product: &str, trust: Trust, shown_by: String, request: &str) {
        let mut new = Sign {
            trust,
            shown_by,
            request: request.into(),
            at: [self.now.clone()].into(),
        };
        let room = self.products.len() < 80;
        match self.products.get_mut(product) {
            Some(old) => {
                if old.at.len() < 10 {
                    old.at.append(&mut new.at);
                }
                if old.trust < trust {
                    new.at = std::mem::take(&mut old.at);
                    *old = new;
                }
            }
            None if room => {
                self.products.insert(product.into(), new);
            }
            None => {}
        }
    }

    fn note(map: &mut BTreeMap<String, String>, what: String, request: &str) {
        if map.len() < 30 {
            map.entry(what).or_insert_with(|| request.into());
        }
    }

    fn headers(&mut self, headers: &[(String, &str)], id: &str) {
        for (k, v) in headers {
            let low = v.to_ascii_lowercase();
            let shown = || format!("{k}: {}", clip(v, 80));
            // These say themselves what they are, versions included.
            if matches!(k.as_str(), "server" | "x-powered-by" | "x-generator") && !v.is_empty() {
                self.sign(&clip(v, 60), Named, shown(), id);
            }
            for (name, part, product) in IN_HEADER {
                if k == name && low.contains(part) {
                    self.sign(product, Named, shown(), id);
                }
            }
            for (name, product, trust) in HAS_HEADER {
                if fits(k, name) {
                    // Versions are worth showing; request ids are not.
                    let shown = if *trust == Named {
                        shown()
                    } else {
                        format!("header {k}")
                    };
                    self.sign(product, *trust, shown, id);
                }
            }
            match k.as_str() {
                "www-authenticate" => {
                    Self::note(&mut self.auth, format!("asks for {}", clip(v, 100)), id);
                }
                "api-version" | "x-api-version" | "api-supported-versions" => {
                    Self::note(&mut self.versions, format!("{k}: {}", clip(v, 60)), id);
                }
                "access-control-allow-origin" => {
                    let with = headers
                        .iter()
                        .any(|h| h.0 == "access-control-allow-credentials" && h.1 == "true");
                    let with = if with { ", with credentials" } else { "" };
                    Self::note(&mut self.cors, format!("allows {}{with}", clip(v, 80)), id);
                }
                _ if k.contains("ratelimit") && k.ends_with("limit") => {
                    Self::note(&mut self.limits, shown(), id);
                }
                _ => {}
            }
        }
    }

    fn cookies(&mut self, headers: &[(String, &str)], id: &str) {
        for (_, v) in headers.iter().filter(|h| h.0 == "set-cookie") {
            let Some((name, _)) = v.split_once('=') else {
                continue;
            };
            let low = name.trim().to_ascii_lowercase();
            for (pattern, product, trust) in COOKIES {
                if fits(&low, pattern) {
                    self.sign(
                        product,
                        *trust,
                        format!("cookie {}", clip(name.trim(), 40)),
                        id,
                    );
                }
            }
            if low.contains("csrf") || low.contains("xsrf") {
                let what = format!("CSRF cookie {}", clip(name.trim(), 40));
                Self::note(&mut self.auth, what, id);
            }
        }
    }

    fn path(&mut self, path: &str, id: &str) {
        let last = path
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if let Some((_, ext)) = last.rsplit_once('.') {
            for (e, product) in EXTENSIONS {
                if ext == *e {
                    self.sign(product, Hint, format!("path {}", clip(path, 80)), id);
                }
            }
        }
        for p in path.split('/').filter(|p| is_version(p)) {
            Self::note(&mut self.versions, p.to_string(), id);
        }
    }

    fn body(&mut self, ex: &Exchange, status: u16, kind: &str, path: &str) {
        let id = ex.id.as_str();
        // Debug pages name their framework at the very end.
        let whole = &ex.response_body;
        let head = whole.floor_char_boundary(SCAN);
        let tail = whole.floor_char_boundary(whole.len().saturating_sub(SCAN / 4).max(head));
        let mut low = whole[..head].to_ascii_lowercase();
        low.push('\n');
        low.push_str(&whole[tail..].to_ascii_lowercase());
        let tight = low.replace("\": ", "\":");
        let sent = ex.request_raw.to_ascii_lowercase();
        let tables = [(status >= 400).then_some(IN_ERROR), Some(IN_BODY)];
        for (parts, product, trust) in tables.into_iter().flatten().flatten() {
            // Text that was sent and came back says nothing about the server.
            let there = |p: &&str| (low.contains(*p) || tight.contains(*p)) && !sent.contains(*p);
            if parts.iter().all(there) {
                let what = if status >= 400 { "error text" } else { "text" };
                let shown = format!("{what} {}", clip(&with_version(&low, parts), 90));
                self.sign(product, *trust, shown, id);
            }
        }

        let json = kind.contains("json") && !ex.body_truncated;
        let v: Value = json
            .then(|| serde_json::from_str(&ex.response_body).ok())
            .flatten()
            .unwrap_or(Value::Null);
        let mut style = |name: &str| Self::note(&mut self.styles, name.into(), id);
        let graphql = v["errors"][0]["message"].is_string()
            && v["errors"][0].get("locations").is_some()
            || v["data"]["__schema"].is_object()
            || v["data"]["__typename"].is_string();
        if graphql {
            style("GraphQL");
        }
        if v["errors"][0]["extensions"]["code"].is_string() && graphql {
            style("GraphQL with error codes in extensions, as Apollo Server does");
        }
        if v["data"]["__schema"].is_object() {
            style("GraphQL with introspection on");
        }
        if v["jsonrpc"].is_string() {
            style("JSON-RPC");
        }
        match kind {
            "application/vnd.api+json" => style("JSON:API"),
            "application/hal+json" => style("HAL"),
            "application/problem+json" => style("problem+json errors (RFC 9457)"),
            "text/event-stream" => style("server-sent events"),
            "application/json" if status < 400 => style("JSON over HTTP"),
            k if k.starts_with("application/grpc") => style("gRPC"),
            k if k.contains("protobuf") => style("Protocol Buffers"),
            k if k.contains("xml") && low.contains("schemas.xmlsoap.org") => style("SOAP"),
            _ => {}
        }
        if let (Some(issuer), true) = (v["issuer"].as_str(), v.get("token_endpoint").is_some()) {
            let what = format!("OpenID Connect issuer {}", clip(issuer, 100));
            Self::note(&mut self.auth, what, id);
        }
        if status >= 400
            && let Some(o) = v.as_object()
            && self.errors.len() < 30
        {
            let mut keys: Vec<String> = o.keys().take(12).map(|k| clip(k, 30)).collect();
            keys.sort();
            let e = self
                .errors
                .entry(format!("{{{}}}", keys.join(", ")))
                .or_insert_with(|| (id.into(), BTreeSet::new()));
            e.1.insert(prefix(path));
        }
    }

    /// Path prefixes that answer with different headers, if there are any:
    /// what each set has beyond what all have.
    pub fn backends(&self) -> Vec<(String, &BTreeSet<String>, &str)> {
        let sets: Vec<BTreeSet<&str>> = self
            .stacks
            .keys()
            .map(|k| k.split(", ").collect())
            .collect();
        let shared: BTreeSet<&str> = match sets.split_first() {
            Some((first, rest)) => first
                .iter()
                .filter(|h| rest.iter().all(|s| s.contains(*h)))
                .copied()
                .collect(),
            None => BTreeSet::new(),
        };
        let mut out: Vec<(String, &BTreeSet<String>, &str)> = Vec::new();
        for ((_, (id, prefixes)), set) in self.stacks.iter().zip(&sets) {
            let own: Vec<&str> = set
                .difference(&shared)
                .filter(|h| !h.is_empty())
                .copied()
                .collect();
            let own = if own.is_empty() {
                "none of these".into()
            } else {
                own.join(", ")
            };
            out.push((own, prefixes, id));
        }
        // One path that answers both ways is one service with optional headers.
        let differ = out.len() > 1
            && out
                .iter()
                .enumerate()
                .any(|(n, a)| out[n + 1..].iter().any(|b| a.1.is_disjoint(b.1)));
        if differ { out } else { Vec::new() }
    }

    /// Operations a document declares that no request has tried.
    pub fn untried(&self, spec: &Spec) -> Vec<String> {
        let plain = |p: &str| {
            let parts = p.split('/').filter(|s| !s.is_empty()).map(|s| {
                if s.starts_with('{') || is_id_segment(s) {
                    "{}".into()
                } else {
                    s.to_ascii_lowercase()
                }
            });
            parts.collect::<Vec<String>>()
        };
        let tried: Vec<(&str, Vec<String>)> = self
            .endpoints
            .keys()
            .map(|(m, p)| (m.as_str(), plain(p)))
            .collect();
        let is_tried = |op: &&String| {
            let (method, path) = op.split_once(' ').unwrap_or_default();
            let want = plain(path);
            // A server's base path can come first; a name can fill `{}`.
            tried.iter().any(|(m, have)| {
                *m == method
                    && have.len() >= want.len()
                    && have[have.len() - want.len()..]
                        .iter()
                        .zip(&want)
                        .all(|(h, w)| h == w || w == "{}")
            })
        };
        spec.operations
            .iter()
            .filter(|o| !is_tried(o))
            .cloned()
            .collect()
    }

    /// Requests worth making because nothing recorded answers the question yet.
    pub fn gaps(&self, accounts: bool) -> Vec<String> {
        let mut out = Vec::new();
        let has = |p: &str| self.products.keys().any(|k| k.contains(p));
        let codes = || {
            self.endpoints
                .values()
                .flat_map(|e| e.answers.values().flatten())
        };
        if self.missing == 0 && !codes().any(|c| *c >= 400) {
            out.push("No error seen yet. A path that does not exist under each API prefix often names the framework.".into());
        }
        let api = self.styles.keys().any(|s| s.contains("JSON"));
        if api && !codes().any(|c| matches!(c, 400 | 415 | 422)) {
            out.push("No validation error seen. A wrong type in one known parameter shows how input is checked.".into());
        }
        if api && !self.asked_options {
            out.push(
                "OPTIONS not tried: Allow and CORS headers show methods and trusted origins."
                    .into(),
            );
        }
        let anonymous = |e: &Endpoint| e.answers.contains_key("anonymous");
        let only = self
            .endpoints
            .iter()
            .filter(|(_, e)| !anonymous(e) && e.answers.values().flatten().any(|c| *c < 300))
            .count();
        if accounts && only > 0 {
            out.push(format!(
                "{only} endpoints answered an account but were never asked anonymously."
            ));
        }
        if self.specs.is_empty() {
            let mut at: Vec<&str> = Vec::new();
            for (product, paths) in [
                ("Spring", &["/v3/api-docs", "/actuator"][..]),
                ("FastAPI", &["/openapi.json", "/docs"]),
                ("Python", &["/openapi.json"]),
                ("ASP.NET", &["/swagger/v1/swagger.json"]),
                ("NestJS", &["/api-json", "/api-docs"]),
                ("Django", &["/api/schema/"]),
                ("Laravel", &["/docs/api.json"]),
                ("WordPress", &["/wp-json/"]),
                ("PostgREST", &["/rest/v1/"]),
            ] {
                if has(product) {
                    at.extend(paths);
                }
            }
            at.extend([
                "/openapi.json",
                "/swagger.json",
                "/.well-known/openid-configuration",
            ]);
            let mut seen = BTreeSet::new();
            at.retain(|p| !self.paths.contains(*p) && seen.insert(*p));
            if !at.is_empty() {
                out.push(format!(
                    "No API description found. Not requested yet: {}",
                    at.join(", ")
                ));
            }
        }
        out
    }
}

fn read_spec(ex: &Exchange, path: &str) -> Option<Spec> {
    let mut spec = Spec {
        request: ex.id.clone(),
        path: path.into(),
        ..Spec::default()
    };
    let Ok(v) = serde_json::from_str::<Value>(&ex.response_body) else {
        spec.cut = ex.body_truncated;
        return ex.body_truncated.then_some(spec);
    };
    let paths = v["paths"].as_object()?;
    v.get("openapi").or(v.get("swagger"))?;
    spec.title = clip(v["info"]["title"].as_str().unwrap_or("untitled"), 80);
    spec.version = clip(v["info"]["version"].as_str().unwrap_or(""), 30);
    for (p, item) in paths {
        for m in ["get", "post", "put", "patch", "delete"] {
            if item.get(m).is_some() && spec.operations.len() < MAX_OPERATIONS {
                spec.operations
                    .push(format!("{} {}", m.to_ascii_uppercase(), clip(p, 200)));
            }
        }
    }
    spec.operations.sort_by(|a, b| {
        a.split_once(' ')
            .map(|x| (x.1, x.0))
            .cmp(&b.split_once(' ').map(|x| (x.1, x.0)))
    });
    Some(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ex(n: usize, req: &str, status: u16, head: &str, body: &str) -> Exchange {
        let (method, url) = req.split_once(' ').unwrap();
        let host = url::Url::parse(url)
            .unwrap()
            .host_str()
            .unwrap()
            .to_string();
        Exchange {
            id: format!("r{n}"),
            intent: None,
            method: method.into(),
            url: url.into(),
            host,
            request_raw: format!("{method} {url} HTTP/1.1\n"),
            status: Some(status),
            response_head: format!("HTTP/1.1 {status}\n{head}\n"),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: None,
            replay: None,
            visit: None,
            callback: None,
            timed: None,
            probe: None,
            desync: None,
            race: None,
            received: None,
            at: chrono::Utc::now(),
        }
    }

    fn read(list: &[Exchange]) -> BTreeMap<String, Service> {
        let mut c = Collector::default();
        list.iter().for_each(|e| c.add(e));
        c.finish()
    }

    const JSON: &str = "content-type: application/json; charset=utf-8";

    #[test]
    fn products_are_named_with_what_shows_them() {
        let all = read(&[
            ex(
                1,
                "GET https://a.com/",
                200,
                "Server: nginx/1.18.0\nCF-RAY: 88f-AMS\nset-cookie: JSESSIONID=topsecret; Path=/",
                "",
            ),
            ex(
                2,
                "GET https://a.com/api/x",
                404,
                JSON,
                r#"{"timestamp": "t","status": 404,"error": "Not Found","path": "/api/x"}"#,
            ),
        ]);
        let s = &all["a.com"];
        assert_eq!(s.products["nginx/1.18.0"].trust, Named);
        assert_eq!(s.products["Cloudflare"].shown_by, "header cf-ray");
        assert_eq!(s.products["Java servlets"].shown_by, "cookie JSESSIONID");
        assert_eq!(s.products["Spring Boot"].request, "r2");
        assert!(!format!("{s:?}").contains("topsecret"));
        let (id, at) = &s.errors["{error, path, status, timestamp}"];
        assert_eq!((id.as_str(), at.len()), ("r2", 1));
        assert!(
            s.gaps(false)
                .iter()
                .any(|g| g.contains("/v3/api-docs, /actuator"))
        );
    }

    #[test]
    fn what_was_sent_is_not_a_sign() {
        let mut e = ex(1, "GET https://a.com/?q=x", 400, "", "bad: <center>nginx");
        assert!(read(&[e.clone()])["a.com"].products.contains_key("nginx"));
        e.request_raw = "GET /?q=<center>nginx HTTP/1.1".into();
        assert!(read(&[e])["a.com"].products.is_empty());
        // Nor is a path that is refused, as any path might be.
        let e = ex(1, "GET https://a.com/admin.php", 403, "", "");
        assert!(read(&[e])["a.com"].products.is_empty());
        // Nor is one that is not there.
        let e = ex(1, "GET https://a.com/admin.php", 404, "", "");
        let s = &read(&[e])["a.com"];
        assert!(s.products.is_empty() && s.endpoints.is_empty() && s.missing == 1);
    }

    #[test]
    fn products_keep_their_place_and_version() {
        let all = read(&[
            ex(
                1,
                "GET https://a.com/x",
                403,
                "server: nginx/1.24.0",
                "<center>nginx/1.24.0</center>",
            ),
            ex(
                2,
                "GET https://a.com/api/orders/7",
                404,
                "server: nginx/1.24.0\nx-powered-by: Express",
                "",
            ),
            ex(
                3,
                "GET https://a.com/y",
                500,
                "",
                &format!(
                    "{}You\u{2019}re seeing this error because you have <code>DEBUG = True</code>",
                    "\u{e9}".repeat(60_000)
                ),
            ),
        ]);
        let p = &all["a.com"].products;
        assert!(p.contains_key("nginx/1.24.0") && !p.contains_key("nginx"));
        assert_eq!(p["Express"].at, ["/api/orders".into()].into());
        let e = ex(
            1,
            "GET https://a.com/x",
            404,
            "",
            "<h3>Apache Tomcat/10.1.30</h3>",
        );
        let shown = &read(&[e])["a.com"].products["Apache Tomcat"].shown_by;
        assert_eq!(shown, "error text apache tomcat/10.1.30");
        assert_eq!(p["Django in debug mode"].at, ["/y".into()].into());
    }

    #[test]
    fn endpoints_show_who_gets_what() {
        let mut alice = ex(
            2,
            "GET https://a.com/api/Orders/8?expand=1",
            200,
            JSON,
            "{}",
        );
        alice.identity = Some("alice".into());
        let all = read(&[
            ex(1, "GET https://a.com/api/Orders/7", 401, JSON, "{}"),
            alice,
        ]);
        let e = &all["a.com"].endpoints[&("GET".into(), "/api/Orders/{id}".into())];
        assert_eq!(e.answers["anonymous"], [401].into());
        assert_eq!(e.answers["alice"], [200].into());
        assert_eq!(e.params, ["expand".into()].into());
        assert_eq!(e.request, "r1");
    }

    #[test]
    fn different_backends_behind_one_host() {
        let a = "server: envoy\nx-powered-by: Express";
        let b = "server: envoy\nx-runtime: 0.02";
        let all = read(&[
            ex(1, "GET https://a.com/api/v1/users/1", 200, a, ""),
            ex(2, "GET https://a.com/api/v1/billing", 200, b, ""),
        ]);
        let b = all["a.com"].backends();
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].0, "x-powered-by");
        assert!(b[0].1.contains("/api/v1/users"));
        // One path that answers both ways is one backend.
        let all = read(&[
            ex(1, "GET https://a.com/api/users", 200, a, ""),
            ex(2, "GET https://a.com/api/users", 200, "server: envoy", ""),
        ]);
        assert!(all["a.com"].backends().is_empty());
        // Ports are different services.
        let all = read(&[
            ex(1, "GET https://a.com/", 200, "", ""),
            ex(2, "GET https://a.com:8443/", 200, "", ""),
        ]);
        assert_eq!(all.keys().collect::<Vec<_>>(), ["a.com", "a.com:8443"]);
    }

    #[test]
    fn a_description_is_compared_with_what_was_tried() {
        let doc = json!({"openapi": "3.1.0", "info": {"title": "Shop", "version": "2"}, "paths": {
            "/orders/{orderId}": {"get": {}, "delete": {}}, "/admin/users": {"get": {}}}});
        let all = read(&[
            ex(
                1,
                "GET https://a.com/openapi.json",
                200,
                JSON,
                &doc.to_string(),
            ),
            ex(2, "GET https://a.com/api/v2/orders/7", 200, JSON, "{}"),
        ]);
        let s = &all["a.com"];
        assert_eq!(s.specs[0].title, "Shop");
        assert_eq!(
            s.untried(&s.specs[0]),
            ["GET /admin/users", "DELETE /orders/{orderId}"]
        );
        let mut cut = ex(
            1,
            "GET https://a.com/openapi.json",
            200,
            JSON,
            "{\"openapi\":\"3",
        );
        cut.body_truncated = true;
        assert!(read(&[cut])["a.com"].specs[0].cut);
    }

    #[test]
    fn styles_and_sign_in() {
        let all = read(&[
            ex(
                1,
                "POST https://a.com/graphql",
                400,
                JSON,
                r#"{"errors":[{"message":"m","locations":[],"extensions":{"code":"X"}}]}"#,
            ),
            ex(
                2,
                "GET https://a.com/v2/me",
                401,
                "WWW-Authenticate: Bearer realm=\"api\"\nX-RateLimit-Limit: 60",
                "",
            ),
            ex(
                3,
                "GET https://a.com/.well-known/openid-configuration",
                200,
                JSON,
                r#"{"issuer":"https://id.a.com","token_endpoint":"https://id.a.com/t"}"#,
            ),
            ex(4, "GET https://a.com/api/v3/me", 200, "", ""),
        ]);
        let s = &all["a.com"];
        assert!(s.styles.contains_key("GraphQL") && !s.styles.contains_key("JSON-RPC"));
        assert!(s.auth.contains_key("asks for Bearer realm=\"api\""));
        assert!(
            s.auth
                .contains_key("OpenID Connect issuer https://id.a.com")
        );
        assert_eq!(s.versions["v3"], "r4");
        assert!(
            !s.versions.contains_key("v2"),
            "refused, so not known to exist"
        );
        assert!(s.limits.contains_key("x-ratelimit-limit: 60"));
    }
}
