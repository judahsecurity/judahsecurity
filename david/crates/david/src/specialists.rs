//! Specialist workers.
//!
//! A specialist is a worker with a lane: short guidance for the vulnerability
//! classes it covers, only the tools that serve them, and for some lanes no
//! right to change anything. The guidance says how to test and, above all,
//! what proves or refutes the class with the tools and proof checks David has.
//!
//! The planner names a specialist for an intent; code decides when it does not
//! or when the class belongs to another one. An intent that fits no lane goes
//! to the generalist, which has every tool and no extra guidance.
//!
//! The limits hold in code, not only in the prompt: a tool that is not
//! offered is refused if it is called, and a read-only specialist gets no
//! host's mutation lease, which every state-changing request needs.

use david_core::Target;
use david_core::dedup::normalize_class;
use schemars::JsonSchema;
use serde::Deserialize;

/// Tools every worker has. The others are named by each specialist.
const CORE_TOOLS: &[&str] = &[
    "http_request",
    "read_response",
    "search_traffic",
    "dns_lookup",
    "search_graph",
    "graph_detail",
    "record_fact",
    "record_finding",
    "record_dead_end",
    "finish_intent",
];

/// What the planner can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Lane {
    Recon,
    Injection,
    ServerSide,
    ClientSide,
    AccessControl,
    Authentication,
    BusinessLogic,
    Exposure,
    HttpProtocol,
    General,
}

pub struct Specialist {
    pub lane: Lane,
    pub name: &'static str,
    /// What the planner is told it is for.
    pub about: &'static str,
    /// Canonical class names (`david_core::dedup::normalize_class`).
    classes: &'static [&'static str],
    /// Tools besides `CORE_TOOLS`.
    tools: &'static [&'static str],
    /// Never sends a request that could change data, whatever the run allows.
    pub read_only: bool,
    pub guide: &'static str,
}

impl Specialist {
    pub fn allows(&self, tool: &str) -> bool {
        self.lane == Lane::General || CORE_TOOLS.contains(&tool) || self.tools.contains(&tool)
    }
}

/// The generalist is last: `find` falls back to it.
pub const ALL: &[Specialist] = &[
    Specialist {
        lane: Lane::Recon,
        name: "recon",
        about: "maps hosts, pages, API endpoints, parameters and technologies; read-only",
        classes: &[],
        tools: &["browse", "run_command"],
        read_only: true,
        guide: "Your job is the map that later workers test from, not vulnerabilities.
- Start with what the application gives away: its pages and links, robots.txt, sitemap.xml, an \
OpenAPI or Swagger file, and the endpoints named in its JavaScript files. Guess paths only after \
that, with a short list.
- An unknown path may still answer 200. Request one that cannot exist first, and compare with it \
before you call anything an endpoint.
- Record one fact per area, not per URL: the endpoints with their methods and parameters, which \
of them name an object by id, what needs a login, where input comes back in the page, and \
technologies with the version and where you saw it.
- Say in the summary which two or three endpoints look most worth testing, for what and why.",
    },
    Specialist {
        lane: Lane::Injection,
        name: "injection",
        about: "SQL, NoSQL, command and template injection, XXE, deserialization",
        classes: &["sqli", "nosqli", "rce", "ssti", "xxe", "deserialization"],
        tools: &["blind_test", "run_command"],
        read_only: false,
        guide: "Input that reaches an interpreter. Find a difference first, exploit second.
- Take a normal baseline, then change one parameter at a time. Try values in every place the \
request has: query, JSON fields, headers and cookies the application reads, and path parts.
- SQL: a quote that breaks the query and a doubled quote that repairs it; then a true and a false \
condition of the same length. Read something harmless, such as the database version, as proof. \
sqlmap on the one parameter you found is a good second step.
- NoSQL: an operator in place of a value, as JSON ({\"$ne\": null}) or as param[$ne]=.
- Templates: an expression whose result is not in your input, such as a product of two large \
numbers, in the syntax of the engine you suspect. The input echoed back is not evaluation.
- Commands: output that only execution gives, such as the result of expr on two numbers. \
Never run anything that writes, deletes or opens a connection.
- XXE: an entity you define yourself that comes back expanded; then a harmless file.
- Deserialization: recognise the format and version, and change a plain value in it. Do not send \
gadget chains that run commands.
- When nothing of the result is shown, use blind_test: with a condition first, with a delay only \
if no condition changes the answer. One slow answer means nothing by itself.",
    },
    Specialist {
        lane: Lane::ServerSide,
        name: "server-side",
        about: "SSRF, path traversal and file inclusion, file upload",
        classes: &["ssrf", "lfi", "file-upload"],
        tools: &["run_command"],
        read_only: false,
        guide: "Making the server read, fetch or keep something it should not.
- SSRF: look for parameters that take a URL, host or path, and for import, preview, webhook and \
PDF features. Proof is content that only the server could have fetched, or a clear difference \
between a port that is open and one that is closed on the server itself. Only hosts in scope and \
the server's own loopback may be named; do not ask a cloud metadata service for credentials. You \
have no listener outside, so a blind request stays a lead: record it as a fact.
- Path traversal: read a harmless, well-known file, such as /etc/hostname or win.ini. Vary \
encoding, nesting (....//) and absolute paths one at a time. Never read keys, password hashes or \
other users' files.
- File upload: upload a small text file with a unique marker and find where it is served and with \
which content type. Then see which extensions and types are accepted. Show that active content \
would run with a harmless marker, never with a shell, and say which files you left behind.",
    },
    Specialist {
        lane: Lane::ClientSide,
        name: "client-side",
        about: "XSS, open redirect, CSRF, CORS, prototype pollution",
        classes: &["xss", "open-redirect", "csrf", "cors", "prototype-pollution"],
        tools: &["browse"],
        read_only: false,
        guide: "What an attacker can make a victim's browser do.
- XSS: send a unique harmless word first and find each place it comes back: HTML text, an \
attribute, a script, a URL. Build the payload for that place, and see which characters survive. \
Scripts that read the address or stored data need a browser to test. Stored input needs a second \
request to the page that shows it.
- Open redirect: a Location header, or a script's navigation, that leaves the site for a host \
you chose. Use example.com and do not follow it. The control is a redirect within the site.
- CSRF: it matters only for a request that changes something, is accepted with the session \
cookie alone, and can be sent by another site's form. Check the token, the Origin check, the \
cookie's SameSite and whether a JSON body is required, and say which of them is missing.
- CORS: it matters only if a response with private data allows an origin you invented together \
with credentials. A wildcard without credentials on public data is no finding.
- Prototype pollution: set a harmless property through __proto__ or constructor.prototype in the \
query or JSON, and show that it changes how something else behaves. Do not leave a server in a \
changed state: stop at the first sign on the server side.",
    },
    Specialist {
        lane: Lane::AccessControl,
        name: "access-control",
        about: "IDOR, horizontal and vertical privilege escalation, GraphQL authorization",
        classes: &["idor", "access-control", "graphql"],
        tools: &["compare_identities", "browse"],
        read_only: false,
        guide: "Whether one account can reach what belongs to another, or to a higher role.
- For each endpoint that names an object, find an id that one account owns, then ask for it as \
the others and as anonymous. Ids also hide in bodies, headers, file names and nested objects.
- A 200 is not access: the page may be the caller's own, or an error with status 200. What counts \
is data that belongs to the owner.
- Test each method and version of an endpoint by itself: reading may be checked where changing, \
listing or exporting is not. Test a change only on objects your own test accounts own.
- For a higher role, call what the admin pages call, as a normal user. Look also for fields that \
a user should not be able to set, such as role or owner_id, on their own profile.
- GraphQL: introspection alone is information. Ask for objects by id, and through the fields of \
other objects, as another account; the check is often missing on one path only.
- Data that is meant to be public is not a finding. Say how you know that it is not.",
    },
    Specialist {
        lane: Lane::Authentication,
        name: "authentication",
        about: "login, session, token (JWT), password reset and sign-up flaws",
        classes: &["auth-bypass", "jwt"],
        tools: &["compare_identities", "browse", "run_command"],
        read_only: false,
        guide: "Whether a login can be avoided, forged or kept too long.
- Never guess passwords in number and never lock an account: a few attempts against your own test \
accounts is the limit. Do not send reset mails to addresses that are not test accounts.
- Bypass: ask for a protected page as anonymous, then vary one thing at a time: method, path \
form, trailing characters, and headers a proxy might add. Compare the content with what a logged-in \
account sees, not the status.
- Tokens: you never see the test accounts' own. Build one yourself in the form the application \
uses, and test whether it is accepted unsigned, with a changed algorithm, with a common weak key, \
or expired. Accepted means private data came back, and the control is the same request with a \
nonsense token.
- Sessions: whether a session works after logout, and whether it changes at login.
- Reset and sign-up: whether an answer reveals which users exist, whether a reset link follows a \
Host header you set, and whether steps can be skipped or repeated.",
    },
    Specialist {
        lane: Lane::BusinessLogic,
        name: "business-logic",
        about: "races, limits, prices, quantities and workflow steps",
        classes: &["race", "business-logic"],
        tools: &["race_requests", "race_test", "compare_identities", "browse"],
        read_only: false,
        guide: "Rules the application should keep and does not.
- Go through the flow once as intended and write down the rule at each step: one use per coupon, \
a price set by the server, a limit, an order of steps.
- Then break one rule at a time: a negative or fractional amount, a changed price or currency, a \
step skipped or done twice, an id swapped between two steps, a value set that the page does not \
offer.
- Race: only where the server checks and then acts. Send a few copies at once with race_requests, \
then read the resulting state: two answers that both say OK may still have counted once. If more \
counted than the rule allows, prove it with race_test, which needs a new object for each trial \
and a page where the effect can be counted.
- Use small amounts and your own test accounts, and never complete a real payment. Say in the \
summary what you left changed.
- State the rule and the loss in the finding. A result that surprises you but costs nobody \
anything is a fact, not a finding.",
    },
    Specialist {
        lane: Lane::Exposure,
        name: "exposure",
        about: "exposed files, debug pages, secrets, misconfiguration, outdated software; read-only",
        classes: &["info-disclosure", "misconfig"],
        tools: &["browse", "run_command"],
        read_only: true,
        guide: "What the target shows that it should not.
- Request a path that cannot exist first: many sites answer 200 to everything. Compare each hit \
with it, and check that the content is what the name promises.
- Try the few paths that fit the technologies already found (version control, backups, \
environment and configuration files, debug and metrics pages, API documentation) rather than a \
long list.
- Read only enough of an exposed file to show what it is. If you find a credential, do not use \
it, and quote only the name of the setting, never the value.
- An outdated version is a lead. It is a finding only if this version has a known flaw that you \
can show is reachable here.
- Missing headers and version banners are info at most. Record them together as one fact unless \
you can show an attack that they allow.",
    },
    Specialist {
        lane: Lane::HttpProtocol,
        name: "http-protocol",
        about: "cache poisoning and request smuggling, as leads",
        classes: &["cache-poisoning", "smuggling"],
        tools: &["run_command"],
        read_only: false,
        guide: "Disagreement between the servers that handle one request. A careless test here \
hits real visitors, so the limits come first.
- Every request that could be cached carries a query parameter of its own with a random value, so \
that nobody else is served your answer. Never leave it out, even to prove the point.
- Cache poisoning: find out what is cached and which part of the request is the key; then look \
for a header that changes the answer and is not in the key. The proof is that the same address, \
asked again without the header, still gives the changed answer. The control is another random \
value that was never sent with the header.
- Smuggling: look only for signs, such as front and back servers of different kinds and how each \
treats a malformed length. Never send a request that could be joined to another visitor's. Your \
tools send well-formed requests, so record what you see as a fact for a person to follow up, not \
as a finding.",
    },
    Specialist {
        lane: Lane::General,
        name: "general",
        about: "anything that fits no other; every tool, no special guidance",
        classes: &[],
        tools: &[],
        read_only: false,
        guide: "",
    },
];

fn get(lane: Lane) -> &'static Specialist {
    ALL.iter()
        .find(|s| s.lane == lane)
        .expect("every lane has a specialist")
}

/// The specialist saved with an intent. Runs saved before there were any, and
/// names this version does not know, get the generalist.
pub fn find(name: Option<&str>) -> &'static Specialist {
    ALL.iter()
        .find(|s| Some(s.name) == name)
        .unwrap_or_else(|| get(Lane::General))
}

/// Chooses for an intent. A class the planner states decides over the lane it
/// asked for, unless that is the generalist. A class only read from the title
/// counts when no lane was asked for: "map the GraphQL API" is still recon.
pub fn choose(asked: Option<Lane>, stated: Option<&str>, target: &Target) -> &'static Specialist {
    let class = match (asked, stated.and_then(normalize_class)) {
        (_, Some(class)) => class,
        (None, None) => target.class.clone().unwrap_or_default(),
        (Some(lane), None) => return get(lane),
    };
    let owner = ALL.iter().find(|s| s.classes.contains(&class.as_str()));
    match (asked, owner) {
        (Some(Lane::General), _) | (None, None) => get(asked.unwrap_or(Lane::General)),
        (_, Some(owner)) => owner,
        (Some(lane), None) => get(lane),
    }
}

/// One line each, for the planner.
pub fn describe() -> String {
    ALL.iter()
        .map(|s| format!("- {}: {}\n", s.name, s.about))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use david_core::dedup::known_classes;

    #[test]
    fn every_known_class_has_exactly_one_lane() {
        for class in known_classes() {
            let n = ALL.iter().filter(|s| s.classes.contains(&class)).count();
            assert_eq!(n, 1, "{class}");
        }
        for s in ALL {
            for c in s.classes {
                assert_eq!(normalize_class(c).as_deref(), Some(*c), "{}", s.name);
            }
        }
    }

    #[test]
    fn tools_exist_and_guides_do_not_name_others() {
        let all = crate::tools::worker_tools(true, true, true);
        let names: Vec<&str> = all.iter().map(|t| t.name.as_str()).collect();
        for s in ALL {
            for t in CORE_TOOLS.iter().chain(s.tools) {
                assert!(names.contains(t), "{t}");
            }
            for t in names.iter().filter(|t| s.guide.contains(*t)) {
                assert!(s.allows(t), "{} is told about {t}", s.name);
            }
            // Names in the schema the planner sees and in the saved graph.
            let lane: Lane = serde_json::from_value(s.name.into()).unwrap();
            assert_eq!(lane, s.lane);
            assert!(std::ptr::eq(find(Some(s.name)), get(lane)));
        }
    }

    #[test]
    fn the_class_decides_the_lane() {
        let titled = |asked, class, title| {
            let t = Target::new(class, Some("a.com"), Some("/x"), None, title);
            choose(asked, class, &t).name
        };
        let name = |asked, class| titled(asked, class, "");
        let map = "Map the GraphQL API";
        assert_eq!(titled(Some(Lane::Recon), None, map), "recon");
        assert_eq!(titled(None, None, map), "access-control");
        assert_eq!(name(None, Some("BOLA")), "access-control");
        assert_eq!(name(Some(Lane::Recon), Some("SQL injection")), "injection");
        assert_eq!(name(Some(Lane::General), Some("sqli")), "general");
        assert_eq!(name(Some(Lane::Recon), None), "recon");
        assert_eq!(name(Some(Lane::Exposure), Some("odd-class")), "exposure");
        assert_eq!(name(None, None), "general");
        assert_eq!(find(None).name, "general");
        assert_eq!(find(Some("from-a-newer-version")).name, "general");
    }
}
