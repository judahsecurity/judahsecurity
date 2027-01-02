//! Tool inputs. Doc comments become the descriptions the model sees.

use anthropic::types::beta::messages::BetaTool;
use schemars::JsonSchema;
use serde::Deserialize;

// ---------- worker tools ----------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HeaderInput {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HttpRequestInput {
    /// HTTP method, such as GET or POST.
    pub method: String,
    /// Absolute http or https URL on an in-scope host.
    pub url: String,
    /// Extra request headers. Host cannot be overridden.
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    /// Request body, sent exactly as typed: `\r\n` inside it is not turned into a line end.
    #[serde(default)]
    pub body: Option<String>,
    /// Parts of a multipart/form-data body, instead of body: use this for every file upload. The
    /// body and its Content-Type header are built for you.
    #[serde(default)]
    pub form: Vec<FormPartInput>,
    /// Send as this test account (its session is added for you), or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct FormPartInput {
    /// Name of the form field, such as "file".
    pub name: String,
    /// The field's text, or the file's content as text.
    #[serde(default)]
    pub value: Option<String>,
    /// The content as base64 instead of value, for a file that is not text.
    #[serde(default)]
    pub base64: Option<String>,
    /// Entries of a zip archive to send as the content, instead of value.
    #[serde(default)]
    pub zip: Vec<ZipEntryInput>,
    /// Pads the content with spaces to this many bytes, at most 1048576, to test a size limit.
    #[serde(default)]
    pub pad_to: Option<usize>,
    /// Makes this part a file with this name. Sent as given, so "../x" or "x.php.png" work.
    #[serde(default)]
    pub filename: Option<String>,
    /// Content type claimed for this part. A file without one is application/octet-stream.
    #[serde(default)]
    pub content_type: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ZipEntryInput {
    /// Path inside the archive, stored as given. To test whether "../" escapes the upload
    /// folder, use a new harmless file name: extracting may overwrite an existing file.
    pub name: String,
    /// Content as text.
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SaveIdentityInput {
    /// Short name for the account, such as "buyer-a": a-z, 0-9, - or _.
    pub name: String,
    /// Email or user name of the account that logged in.
    pub account: String,
    /// Id of the login or registration request whose response issued the session.
    pub request_id: String,
    /// The token exactly as the response shows it. Leave out unless David could not find it.
    #[serde(default)]
    pub token: Option<String>,
    /// Header that carries the token, if not `Authorization: Bearer <token>`.
    #[serde(default)]
    pub header_name: Option<String>,
    /// Cookie that must carry the token as well, if the application reads it from one it does
    /// not set itself. Cookies the response sets are always kept.
    #[serde(default)]
    pub cookie_name: Option<String>,
    /// Role, what it owns, and how to log in again if you created it.
    #[serde(default)]
    pub notes: Option<String>,
    /// Text that belongs only to this account, such as an order number. Its email or user name is
    /// added for you.
    #[serde(default)]
    pub markers: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CompareIdentitiesInput {
    /// HTTP method; GET unless writes are allowed.
    pub method: String,
    /// Absolute URL on an in-scope host, usually one naming an object (an order id, a user id).
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// Parts of a multipart/form-data body, instead of body, as in http_request.
    #[serde(default)]
    pub form: Vec<FormPartInput>,
    /// Identities to send it as, 2 to 6, such as ["alice", "bob", "anonymous"].
    pub identities: Vec<String>,
    /// The identity that owns the object; its response and markers are the
    /// reference. Defaults to the first identity.
    #[serde(default)]
    pub owner: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RaceRequestsInput {
    /// HTTP method, usually the state-changing one under test, such as POST.
    pub method: String,
    /// Absolute http or https URL on an in-scope host.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// Parts of a multipart/form-data body, instead of body, as in http_request.
    #[serde(default)]
    pub form: Vec<FormPartInput>,
    /// Copies to send at the same moment, 2 to 20.
    pub copies: usize,
    /// Send every copy as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
    /// auto (HTTP/2 if the server offers it), http1 or http2. Default auto. Trying both can be
    /// worth it: a server may queue the requests of one connection.
    #[serde(default)]
    pub protocol: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PlainRequestInput {
    pub method: String,
    /// Absolute http or https URL on an in-scope host.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckBlindInput {
    pub method: String,
    /// Absolute URL on an in-scope host. Put the marker where your payload needs it, here, in a
    /// header or in the body, such as `?id=7%20AND%20{{condition}}` or
    /// `?id=7%3BSELECT%20pg_sleep({{delay}})`. Encode the rest of the payload yourself.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    /// Set the Content-Type header too, so that the marker's value is encoded for it.
    #[serde(default)]
    pub body: Option<String>,
    /// How the injected language writes "equals" in {{condition}}: `=` (SQL, XPath; the default)
    /// or `==` (JavaScript and most template and script languages).
    #[serde(default)]
    pub equals: Option<String>,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ConfirmRaceInput {
    /// The request to race, as in race_requests. {{fresh}} in the url, a header or the body is
    /// replaced with something unused in every round.
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// Requests per round, 2 to 10. More than the limit allows.
    pub copies: usize,
    /// Text that the answer holds only when the request took effect, such as "coupon applied".
    pub success: String,
    /// Requests sent before every round that reset what the race uses up or make a new one, such
    /// as creating a cart or removing your own vote.
    #[serde(default)]
    pub prepare: Vec<PlainRequestInput>,
    /// JSON field in the answer to the last prepare request that {{fresh}} takes, such as "code".
    #[serde(default)]
    pub take: Option<String>,
    /// Instead of prepare: at least 4 unused values for {{fresh}}, such as coupon codes. Each
    /// round uses one up; 8 allow all the races.
    #[serde(default)]
    pub values: Vec<String>,
    /// Send everything as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
    /// auto, http1 or http2, as in race_requests.
    #[serde(default)]
    pub protocol: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunCommandInput {
    /// Shell command for the sandbox, such as `sqlmap -u 'https://host/item?id=1' --batch`.
    /// Tools: curl, wget, jq, sqlmap, ffuf, httpx, katana, python3, nmap (TCP connect scans via
    /// `proxychains4 nmap -sT -Pn`), nc. For a nuclei run use scan_known_issues, and for content
    /// discovery discover_paths, rather than calling those tools by hand. Files persist between
    /// your commands.
    pub command: String,
    /// Seconds before the command is killed, 3 to 120. Default 60.
    #[serde(default)]
    pub timeout_sec: Option<f64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadResponseInput {
    /// Request id, such as r12. Any worker's requests can be read.
    pub request_id: String,
    /// Case-insensitive text to find in the response headers and body. Returns each match with
    /// some context instead of a slice.
    #[serde(default)]
    pub find: Option<String>,
    /// Byte offset into the body to read from. Default 0.
    #[serde(default)]
    pub offset: Option<usize>,
    /// Bytes to read, at most 12000. Default 4000.
    #[serde(default)]
    pub length: Option<usize>,
    /// Also show the request as it was sent.
    #[serde(default)]
    pub include_request: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GraphDetailInput {
    /// Node numbers to read in full, such as [12, 40]. At most 10.
    pub node_ids: Vec<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchGraphInput {
    /// Words that must all appear in a node's title, detail, outcome or host.
    pub query: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListEndpointsInput {
    /// Only lines that contain this text, such as "/api/users" or "POST".
    #[serde(default)]
    pub filter: Option<String>,
    /// Only endpoints no request has gone to yet.
    #[serde(default)]
    pub never_requested: bool,
}

const LIST_ENDPOINTS: &str = "List the endpoints named in the site's pages, scripts and API \
    description, with methods, parameters and whether they were ever requested. David reads the \
    scripts itself, in full, when a page is requested.";

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SweepEndpointsInput {
    /// Who to send each request as, 1 to 3: saved accounts and "anonymous". Default: anonymous.
    #[serde(default)]
    pub identities: Vec<String>,
    /// Only endpoints whose path contains this text.
    #[serde(default)]
    pub filter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckCallbacksInput {
    /// The request that carried the callback address, such as "r14".
    pub request_id: String,
    /// Seconds to wait for a callback that has not come yet. Default 10, at most 60.
    #[serde(default)]
    pub wait_seconds: Option<u64>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct OpenInBrowserInput {
    /// Page to open, with its #fragment if it has one.
    pub url: String,
    /// Test account to open it as: its cookies and headers are added.
    #[serde(default)]
    pub as_identity: Option<String>,
    /// What to do on the page, in order, at most 12 steps.
    #[serde(default)]
    pub steps: Vec<BrowserStepInput>,
    /// localStorage entries set before the page loads. {token} in a value becomes the
    /// account's token, for apps that keep their session there.
    #[serde(default)]
    pub local_storage: Vec<HeaderInput>,
    /// Text to look for in the page as the browser built it; shows the HTML around it.
    #[serde(default)]
    pub find: Option<String>,
    /// Milliseconds to wait at the end, for slow scripts. Default 1500, at most 10000.
    #[serde(default)]
    pub wait_ms: Option<u64>,
    /// Lets the page send requests that change data, such as submitting a form. Otherwise
    /// only GET and HEAD leave the browser.
    #[serde(default)]
    pub changes_data: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct BrowserStepInput {
    /// "fill", "click", "press", "select", "goto" or "wait".
    pub action: String,
    /// Element for fill, click, press and select: a CSS selector or text=Label.
    #[serde(default)]
    pub selector: Option<String>,
    /// Text for fill, key for press (Enter), option for select, URL for goto, milliseconds
    /// for wait.
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DnsLookupInput {
    /// In-scope host name to resolve.
    pub host: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordFactInput {
    /// Short, specific title, such as "Login at /api/auth/login returns a JWT".
    pub title: String,
    /// What was observed and where, with request ids if relevant.
    pub detail: String,
    /// The host this fact is about, if any.
    #[serde(default)]
    pub host: Option<String>,
    /// Set only when the fact puts something into an attacker's hands, which opens a next step:
    /// one of credential, signing-key, source-code, internal-address. Leave out otherwise.
    #[serde(default)]
    pub gives: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordFindingInput {
    pub title: String,
    /// One of: info, low, medium, high, critical.
    pub severity: String,
    /// Vulnerability class, such as sqli, xss, idor, ssrf, auth-bypass, misconfig, info-disclosure.
    pub vuln_type: String,
    /// CWE id such as CWE-89, if one fits.
    #[serde(default)]
    pub cwe_id: Option<String>,
    pub host: String,
    #[serde(default)]
    pub url: Option<String>,
    /// What the vulnerability is and what an attacker gains.
    pub description: String,
    /// Steps to reproduce, referencing request ids.
    pub reproduction: String,
    #[serde(default)]
    pub remediation: Option<String>,
    /// For a blind injection or a race: the id that check_blind or confirm_race gave, such as
    /// "m1". It replaces request_ids, quotes and control_request_id.
    #[serde(default)]
    pub measurement_id: Option<String>,
    /// Ids of the requests whose responses prove the finding, such as ["r4", "r5"].
    #[serde(default)]
    pub request_ids: Vec<String>,
    /// Short strings (8+ characters) copied exactly from the cited responses that show the
    /// vulnerability. Choose text that will be the same next time, not a timestamp or token.
    #[serde(default)]
    pub quotes: Vec<String>,
    /// Id of a harmless version of the request, sent to the same endpoint as the same account,
    /// whose normal response does not contain the quotes. Not HEAD or OPTIONS: they never return
    /// the content. For something exposed to everyone, a path next to it that does not exist.
    /// Without it a finding stays unverified.
    #[serde(default)]
    pub control_request_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordDeadEndInput {
    /// What was disproved, such as "id on /api/orders/{id} is not injectable: values are bound".
    pub claim: String,
    /// Vulnerability class that was ruled out.
    pub vuln_class: String,
    pub host: String,
    /// Path or URL that was tested.
    pub endpoint: String,
    /// Parameter that was tested, if one.
    #[serde(default)]
    pub parameter: Option<String>,
    /// Ids of the requests that tested it (r3, r4). They must have gone to this host.
    pub request_ids: Vec<String>,
    /// Why the evidence rules it out.
    pub reason: String,
    /// The test account it was disproved as, if one: other accounts stay open.
    #[serde(default)]
    pub identity: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct NoteInput {
    /// One specific sentence.
    pub text: String,
    /// Request ids that show it, such as ["r12"]. Ids that do not exist are dropped.
    #[serde(default)]
    pub request_ids: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FinishIntentInput {
    /// What was tried, what was learned, what was proved, and what is left open.
    pub summary: String,
    /// done if the intent was carried out (whatever the result), failed if it could not be.
    pub status: String,
    /// What your testing speaks against without the certainty of a dead end: a lead you chased
    /// that did not hold, so a later worker need not chase it the same way.
    #[serde(default)]
    pub ruled_out: Vec<NoteInput>,
    /// Behaviour you saw that may matter later but that was outside this intent: an odd header, a
    /// parameter that reflects input, a second endpoint the response named.
    #[serde(default)]
    pub noticed: Vec<NoteInput>,
    /// Follow-up testing worth a separate intent that you did not do here. Each becomes an idea
    /// the planner can pick up.
    #[serde(default)]
    pub next: Vec<NoteInput>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LoadSkillInput {
    /// Name of the skill from the index at the end of your instructions, such as access-control.
    pub name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckJwtInput {
    /// A JWT to study, or the request id whose response issued one. Give one of the two.
    #[serde(default)]
    pub token: Option<String>,
    /// Request id (r12) whose response carries a JWT, as an alternative to token.
    #[serde(default)]
    pub request_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckGraphqlInput {
    /// Absolute URL of the GraphQL endpoint on an in-scope host.
    pub url: String,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckFieldsInput {
    /// HTTP method that writes, such as POST or PATCH.
    pub method: String,
    /// Absolute URL on an in-scope host.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    /// A JSON object body the endpoint accepts. Extra fields are tried against a random-named
    /// control, to tell a field the server reads from one it ignores.
    pub body: String,
    /// Field names to try adding, such as ["role","is_admin","verified"].
    pub fields: Vec<String>,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LookupCveInput {
    /// One CVE number, such as CVE-2021-41773, and nothing else.
    pub id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckOidcInput {
    /// The issuer, such as https://id.host/realms/main, or its metadata address.
    pub url: String,
    /// An authorization request that works, in full, as the application sends the browser to it
    /// (with client_id, redirect_uri, response_type, scope). Without it only metadata and keys
    /// are read.
    #[serde(default)]
    pub authorization_url: Option<String>,
    /// Also exchange codes at the token endpoint: reuse, missing and wrong PKCE verifier, another
    /// redirect_uri. Sends POST requests, and needs an account that gets a code at once.
    #[serde(default)]
    pub redeem: bool,
    /// Send the authorization requests as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DiscoverPathsInput {
    /// Absolute base URL on an in-scope host, such as https://host/ or https://host/api/.
    pub base_url: String,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
    /// Extra names to try beyond the built-in list, without a leading slash.
    #[serde(default)]
    pub extra: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScanKnownIssuesInput {
    /// Absolute URL to scan on an in-scope host.
    pub url: String,
    /// nuclei tags to run, such as a product name ("wordpress", "jenkins") or "config". The scan
    /// keeps to the run's request rate, so a specific set finishes and a broad one ("exposure",
    /// "misconfig", "cve": hundreds of templates) may be cut off, which the result then says.
    /// Default: config, for exposed settings files.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Seconds before the scan is stopped, 30 to 300. Default 300.
    #[serde(default)]
    pub timeout_sec: Option<f64>,
}

const LOOKUP_CVE: &str = "Read the public record of one CVE by its number: what it is, affected \
                          versions, severity, whether it is exploited in the wild, references. \
                          Takes no product, version or host. Says nothing about the target.";

pub fn worker_tools(sandbox: bool, accounts: bool, callbacks: bool) -> Vec<BetaTool> {
    let mut tools = vec![
        BetaTool::for_type::<HttpRequestInput>("http_request").description(
            "Send one HTTP request to an in-scope host. Redirects are not followed. Returns the \
             request id, status, headers and the first 4,000 bytes of the body; read_response \
             reads or searches the rest.",
        ),
        BetaTool::for_type::<RaceRequestsInput>("race_requests").description(
            "Test a race condition: send identical copies of one request so they reach the server \
             at the same moment (in one packet over HTTP/2 where the server speaks it, or else \
             last-byte synchronisation over HTTP/1.1). Each copy is recorded \
             with its own request id. Use it where a server checks then acts (single-use codes, \
             balances, limits, one-time votes); compare the copies' outcomes against what a \
             correct server allows.",
        ),
        BetaTool::for_type::<CheckBlindInput>("check_blind").description(
            "Prove or rule out a blind injection, where the response shows no error and no data. \
             Give a request with {{condition}} or {{delay}} inside your payload. {{condition}}: \
             code sends conditions it makes up, half true and half false, in random order, and \
             checks that the response follows them. {{delay}}: code sends 0 to 6 seconds in \
             random order and checks that the response is as late as asked. Returns an id for \
             record_finding. Find a payload that seems to work with http_request first.",
        ),
        BetaTool::for_type::<ConfirmRaceInput>("confirm_race").description(
            "Confirm a race that race_requests suggests. Code sends the copies one after another, \
             which shows the limit, and then at the same moment, starting from something unused \
             each time, until two races have let more through than the limit or four have been \
             tried. Returns an id for record_finding.",
        ),
        BetaTool::for_type::<ReadResponseInput>("read_response").description(
            "Read more of a recorded response: a byte range of the body, or every match of some \
             text with context. Use it instead of repeating a request to see the rest.",
        ),
        BetaTool::for_type::<SearchGraphInput>("search_graph").description(
            "Find intents, facts and findings by words, including history the overview collapsed.",
        ),
        BetaTool::for_type::<GraphDetailInput>("graph_detail")
            .description("Read nodes in full: detail, outcome, fingerprint and lineage."),
        BetaTool::for_type::<ListEndpointsInput>("list_endpoints").description(LIST_ENDPOINTS),
        BetaTool::for_type::<SweepEndpointsInput>("sweep_endpoints").description(
            "Send one GET to each known read endpoint that nobody has tried, as each identity \
             given, and return a table of status, type, size and the start of the answer. One \
             call replaces dozens of requests. Ids in paths are sent as 1. Paths that sound as if \
             they change something are left out and listed.",
        ),
        BetaTool::for_type::<DnsLookupInput>("dns_lookup")
            .description("Resolve an in-scope host name to its IP addresses."),
        BetaTool::for_type::<RecordFactInput>("record_fact")
            .description("Record something learned that later intents can build on."),
        BetaTool::for_type::<RecordFindingInput>("record_finding").description(
            "Record a vulnerability you demonstrated, citing the requests that prove it and a \
             harmless control request. Both are sent again to check it. Returns whether the \
             finding is confirmed, and if not, why.",
        ),
        BetaTool::for_type::<RecordDeadEndInput>("record_dead_end").description(
            "Record an idea you disproved by testing, so no worker repeats it. Name the class, \
             host and endpoint exactly, and cite the requests that tested it. Only what those \
             requests covered is closed: other parameters, methods and accounts stay open.",
        ),
        BetaTool::for_type::<LoadSkillInput>("load_skill").description(
            "Read one skill in full: a short playbook for a kind of testing, with what to try, \
             how to prove it, and what not to mistake for a finding. The index at the end of your \
             instructions lists the names.",
        ),
        BetaTool::for_type::<CheckJwtInput>("check_jwt").description(
            "Study a JSON Web Token without sending anything: its header and claims, the \
             algorithm, and whether an obvious weakness is worth testing (alg none, a guessable \
             HS256 secret, a key or kid an attacker controls). It tells you what to try with \
             http_request; it proves nothing by itself.",
        ),
        BetaTool::for_type::<CheckGraphqlInput>("check_graphql").description(
            "Probe a GraphQL endpoint in a few requests: whether introspection answers, whether it \
             accepts GET, and whether it runs batched or aliased queries in one request (which \
             multiplies a brute force). Each request is recorded and citable.",
        ),
        BetaTool::for_type::<LookupCveInput>("lookup_cve").description(LOOKUP_CVE),
        BetaTool::for_type::<CheckOidcInput>("check_oidc").description(
            "Check an OpenID Connect or OAuth provider: reads its metadata and keys, then changes \
             one thing at a time in a working authorization request (redirect_uri, PKCE, response \
             type) and reports what is still accepted, against a control. Reports leads, not \
             findings.",
        ),
        BetaTool::for_type::<CheckFieldsInput>("check_fields").description(
            "Test mass assignment: send the write once with each extra field added, and once with \
             a random-named field as control, then compare the responses. A field that changes \
             the response where the control does not is one the server reads. Follows the write \
             policy; each request is recorded.",
        ),
        BetaTool::for_type::<DiscoverPathsInput>("discover_paths").description(
            "Look for paths that the site's own pages do not name, by requesting a built-in list \
             of common ones under a base URL. It calibrates against a path that cannot exist, so a \
             site that answers 200 to everything is not mistaken for a hit, and adds what it finds \
             to the endpoint map. Read-only; each hit is recorded. Use it once per area.",
        ),
        BetaTool::for_type::<FinishIntentInput>("finish_intent")
            .description("End this intent with a summary for the planner."),
    ];
    if accounts {
        tools.push(BetaTool::for_type::<SaveIdentityInput>("save_identity").description(
            "Keep the session a login or registration response issued, under a name that you and \
             every later worker can act as (as_identity). Give the request id; the token and \
             cookies are taken from the response. Saving an account that is already known \
             replaces its session.",
        ));
        tools.push(BetaTool::for_type::<CompareIdentitiesInput>("compare_identities").description(
            "Test access control: send the same request as several test accounts (and anonymous), \
             record each response with its own request id, and compare them with the owner's: \
             status, similarity, and whether the owner's markers appear in another account's \
             response. Use it on any endpoint that names an object.",
        ));
    }
    if callbacks {
        tools.push(
            BetaTool::for_type::<CheckCallbacksInput>("check_callbacks").description(
                "Wait for, or look up, what contacted the callback address that a request of yours \
             carried. http_request already waits 2 seconds; use this where the target may act \
             later, such as a queue or a scheduled job, or once you did what triggers it.",
            ),
        );
    }
    if sandbox {
        tools.push(
            BetaTool::for_type::<ScanKnownIssuesInput>("scan_known_issues").description(
                "Run nuclei's offline templates against one URL in the sandbox, with \
             denial-of-service, brute-force and fuzzing templates excluded. \
             Every request is recorded. A match is a lead, not a finding: reproduce it with \
             http_request and record_finding before you report it.",
            ),
        );
        tools.push(BetaTool::for_type::<RunCommandInput>("run_command").description(
            "Run a shell command in the isolated sandbox. Its network reaches only in-scope hosts \
             through a recording proxy; with writes denied, only GET and HEAD get out. Every HTTP \
             exchange it makes is recorded with its own request id, citable in findings. Returns \
             the exit code, output, and the recorded requests.",
        ));
        tools.push(
            BetaTool::for_type::<OpenInBrowserInput>("open_in_browser").description(
                "Open a page in a real browser, do steps on it, and see what a visitor sees: text, \
             fields and links, alerts, script errors, and whether script you injected ran. Use it \
             for DOM XSS, stored XSS in a JavaScript app, and anything only the page's own script \
             does. The visit has its own id, citable in a finding; its requests are recorded too. \
             Slower than http_request, so do not use it to read plain responses.",
            ),
        );
    }
    tools
}

// ---------- planner tools ----------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DispatchIntentInput {
    /// Node that motivates this intent: 0 for the goal, or the number of a fact or a
    /// finding.
    pub from_node: usize,
    /// One concrete line of testing for one worker.
    pub title: String,
    /// Why now, and what the worker should start from.
    pub rationale: String,
    /// The in-scope host the intent is about, if one.
    #[serde(default)]
    pub host: Option<String>,
    /// Vulnerability class being tested, such as sqli, xss, idor, ssrf, auth-bypass. Give it
    /// whenever the intent tests one class: with host and endpoint it identifies the intent, so
    /// duplicates and disproved ideas are caught.
    #[serde(default)]
    pub vuln_class: Option<String>,
    /// Path or URL being tested, such as /api/orders/{id}.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Parameter being tested, if one.
    #[serde(default)]
    pub parameter: Option<String>,
    /// The test account the worker should act as, if the intent is about one.
    #[serde(default)]
    pub identity: Option<String>,
    /// Only to retry a dead end: what changed since it was disproved.
    #[serde(default)]
    pub reopen_reason: Option<String>,
    /// Only to retry a dead end: request ids (r12) or fact ids (n7) the dead end did not cite.
    #[serde(default)]
    pub new_evidence: Vec<String>,
    /// A lead you are acting on, such as l3. It is then marked as followed and not offered again.
    #[serde(default)]
    pub lead: Option<String>,
    /// A skill to put in the worker's brief, by name from the skills index, such as access-control.
    #[serde(default)]
    pub skill: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdatePlanInput {
    /// Your full notes; they replace the previous ones.
    pub notes: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProveGoalInput {
    /// The goal that is met, such as g1.
    pub goal: String,
    /// The confirmed findings or the facts that meet it, such as n7.
    pub evidence: Vec<String>,
    /// How they meet it.
    pub reason: String,
    /// Only when the evidence is facts: the requests whose responses show it, such as r12.
    #[serde(default)]
    pub request_ids: Vec<String>,
    /// Only when the evidence is facts: text copied exactly from those responses.
    #[serde(default)]
    pub quotes: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LeftOutInput {
    /// Items as they were listed, such as u3.
    pub items: Vec<String>,
    /// Why these are not tested.
    pub reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ConcludeInput {
    /// What the engagement established, and what remains untested.
    pub summary: String,
    /// Untouched items you were shown and leave out, with the reason.
    #[serde(default)]
    pub left_out: Vec<LeftOutInput>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GoalInput {
    /// The end result, with the concrete host or object it is about.
    pub text: String,
    /// True when no single result would settle it, such as "look for vulnerabilities".
    #[serde(default)]
    pub open_ended: bool,
    /// Only when the goal is to show one kind of vulnerability: its class, such as sqli or idor.
    #[serde(default)]
    pub vuln_class: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RuleInput {
    /// The rule as one sentence that is clear on its own: "do not test payment.example.com".
    pub text: String,
    /// The operator's words that say so, copied exactly.
    pub quote: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetGoalsInput {
    pub goals: Vec<GoalInput>,
    /// What the operator said may or may not be done. Empty if nothing.
    #[serde(default)]
    pub rules: Vec<RuleInput>,
}

pub fn goal_tools() -> Vec<BetaTool> {
    vec![
        BetaTool::for_type::<SetGoalsInput>("set_goals")
            .description("Set the goals and rules of this engagement."),
    ]
}

/// All that is left to do once the budget is in its reserve.
pub fn concluding_tools() -> Vec<BetaTool> {
    let mut tools = planner_tools();
    tools.retain(|t| t.name == "conclude" || t.name == "prove_goal");
    tools
}

pub fn planner_tools() -> Vec<BetaTool> {
    vec![
        BetaTool::for_type::<LookupCveInput>("lookup_cve").description(LOOKUP_CVE),
        BetaTool::for_type::<DispatchIntentInput>("dispatch_intent").description(
            "Queue one intent for a worker. Refused if the same work is already queued or \
             running, or if it repeats a dead end without new evidence.",
        ),
        BetaTool::for_type::<SearchGraphInput>("search_graph").description(
            "Find intents, facts and findings by words, including history the overview collapsed.",
        ),
        BetaTool::for_type::<GraphDetailInput>("graph_detail")
            .description("Read nodes in full: detail, outcome, fingerprint and lineage."),
        BetaTool::for_type::<ListEndpointsInput>("list_endpoints").description(LIST_ENDPOINTS),
        BetaTool::for_type::<UpdatePlanInput>("update_plan")
            .description("Replace your plan notes, which you will see again next round."),
        BetaTool::for_type::<ProveGoalInput>("prove_goal").description(
            "Mark one listed goal as met. Code checks the evidence and refuses what does not \
             prove it: a finding has to be confirmed, a fact needs quotes from recorded responses.",
        ),
        BetaTool::for_type::<ConcludeInput>("conclude").description(
            "End the engagement with a final summary. If something known was never touched, you \
             get a list of it instead and the engagement goes on.",
        ),
    ]
}
