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
    /// true for HTTP/2, false for HTTP/1.1. Default: what the server speaks.
    #[serde(default)]
    pub http2: Option<bool>,
    /// Send every copy as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunCommandInput {
    /// Shell command for the sandbox, such as `sqlmap -u 'https://host/item?id=1' --batch`.
    /// Tools: curl, wget, jq, sqlmap, ffuf, python3, nmap (TCP connect scans via
    /// `proxychains4 nmap -sT -Pn`), nc. Files persist between your commands.
    pub command: String,
    /// Seconds before the command is killed, 3 to 120. Default 60.
    #[serde(default)]
    pub timeout_sec: Option<f64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ShellOpenInput {
    /// Program to start, such as `proxychains4 nc app.example.com 25`. Default: an interactive bash.
    #[serde(default)]
    pub command: Option<String>,
    /// How long it may stay open, 0.5 to 9.5. Default 5.
    #[serde(default)]
    pub minutes: Option<f64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ShellSendInput {
    /// What to type; a line end is added. Empty or left out: only read what came since.
    #[serde(default)]
    pub input: Option<String>,
    /// Add no line end. For single keys, such as \u0003 for Ctrl-C.
    #[serde(default)]
    pub raw: Option<bool>,
    /// Longest wait for output, 1 to 60 seconds. Default 10. Returns sooner when output pauses.
    #[serde(default)]
    pub wait_sec: Option<f64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ShellCloseInput {}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadSkillInput {
    pub name: String,
    /// Another file of the skill that its text names. Default SKILL.md.
    #[serde(default)]
    pub file: Option<String>,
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
pub struct BatchProbeInput {
    /// A recorded request to repeat, such as "r12". Its account is kept.
    pub request_id: String,
    /// Parameter to change. In a JSON body, a nested one is a.b.0.
    pub param: String,
    /// Where it is: "query", "form", "json", "path" (param is then the path segment as it
    /// stands) or "header". Default: looked for in the query, then the body.
    #[serde(default, rename = "in")]
    pub place: Option<String>,
    /// 1 to 20 values to try, as plain text: they are encoded for you.
    pub values: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct VerifySqliInput {
    /// A recorded request to repeat, with a normal value in the parameter.
    pub request_id: String,
    /// Parameter to test, as in batch_probe.
    pub param: String,
    /// Where it is, as in batch_probe.
    #[serde(default, rename = "in")]
    pub place: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct VerifyTimingInput {
    /// A recorded request to repeat.
    pub request_id: String,
    /// Parameter that gets the payload, as in batch_probe.
    pub param: String,
    /// Where it is, as in batch_probe.
    #[serde(default, rename = "in")]
    pub place: Option<String>,
    /// The whole value to send, with {delay} where the seconds go, such as
    /// "1 AND SLEEP({delay})" or "x; sleep {delay}".
    pub payload: String,
    /// Seconds of the shorter delay, 1 to 5. Default 2.
    #[serde(default)]
    pub delay_seconds: Option<u8>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MineParametersInput {
    /// A recorded request to repeat with names added.
    pub request_id: String,
    /// Where to add them: "query", "form", "json" or "header". Default: the body's kind, else the
    /// query.
    #[serde(default, rename = "in")]
    pub place: Option<String>,
    /// Up to 64 names to try. Leave out for a list of common ones.
    #[serde(default)]
    pub names: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProbeBodyInput {
    /// A recorded request with a JSON body that works. Use an object of your own.
    pub request_id: String,
    /// Object inside the body to look at, as a.b. Default: the body itself.
    #[serde(default)]
    pub object: Option<String>,
    /// Up to 12 names to add, such as role. Leave out for common ones.
    #[serde(default)]
    pub names: Vec<String>,
    /// Fields that must be new in each request, such as email when it registers an account.
    #[serde(default)]
    pub unique: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProbeFilterInput {
    /// A recorded request that works, with a normal value in the parameter.
    pub request_id: String,
    /// Parameter that carries the payload, as in batch_probe.
    pub param: String,
    /// Where it is, as in batch_probe.
    #[serde(default, rename = "in")]
    pub place: Option<String>,
    /// The harmless payload that is refused.
    pub payload: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct AccessMatrixInput {
    /// 2 to 4 accounts, "anonymous" included. Default: the first three and anonymous.
    #[serde(default)]
    pub identities: Vec<String>,
    /// Only URLs that contain this text.
    #[serde(default)]
    pub filter: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct VerifyJwtInput {
    /// A recorded request that carries a JWT and only works when logged in.
    pub request_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct VerifyGraphqlInput {
    /// URL of the GraphQL endpoint.
    pub url: String,
    /// Test account to ask as, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RawRequestInput {
    /// Where to connect, such as "https://app.example.com/".
    pub url: String,
    /// 1 to 4 complete requests, sent exactly as written: put \r\n at the end of each header line,
    /// a Host header, and lengths, yourself. They go over one connection, each after the answer to
    /// the one before. A line {{session}} is replaced by the headers of as_identity.
    pub requests: Vec<String>,
    /// Send each over a connection of its own. Needed to show smuggling: a second answer on the
    /// same connection can be plain pipelining, while a changed answer on another one cannot.
    #[serde(default)]
    pub separate_connections: bool,
    /// Test account whose session replaces {{session}}.
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WebsocketInput {
    /// ws, wss, http or https URL of the endpoint.
    pub url: String,
    /// Extra headers of the handshake, such as an Origin of another site to test whether it is
    /// checked.
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    /// Up to 20 text messages, each sent after the server went quiet. None: only listen.
    #[serde(default)]
    pub messages: Vec<String>,
    /// Seconds to listen after the last message, 1 to 30. Default 3.
    #[serde(default)]
    pub listen_seconds: Option<u64>,
    /// Connect as this test account.
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct VerifyRaceInput {
    /// The recorded request to race, such as redeeming a code.
    pub request_id: String,
    /// Text in the answer of a copy that worked, and of no other.
    pub success: String,
    /// A recorded request that makes it possible again, such as creating a new code. It is sent
    /// before each round, so the race can be repeated.
    #[serde(default)]
    pub setup_request_id: Option<String>,
    /// Pattern with one group that finds in the setup's answer the value request_id carries, such
    /// as "code\":\"([A-Z0-9]+)\"". The new value replaces the old one.
    #[serde(default)]
    pub take: Option<String>,
    /// Copies, 2 to 10.
    pub copies: usize,
    /// true for HTTP/2, false for HTTP/1.1. Default: what the server speaks.
    #[serde(default)]
    pub http2: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DirectWorkerInput {
    /// Node id of a running or queued intent.
    pub intent: usize,
    /// "tell" gives the worker a message with its next tool results; "stop" ends the intent.
    pub action: String,
    /// What the worker should know or do differently, or why it is stopped.
    pub message: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct TrafficLeadsInput {
    /// Only this kind: secret, cross_account, database_error, cors, redirect, reflection,
    /// object_flow, access_gap, stack_trace, source_map, listing, api_description, ai_surface, url_parameter,
    /// weak_token, message_handler, cookie, workflow, mass_assignment or race.
    #[serde(default)]
    pub kind: Option<String>,
    /// Only leads that contain this text, such as a path.
    #[serde(default)]
    pub filter: Option<String>,
}

const TRAFFIC_LEADS: &str = "List what code found in all recorded traffic without sending anything: \
    ids that one endpoint gives and another takes, routes only one account tried, reflected input, \
    errors, exposed keys, source maps, states that objects go through, fields only the server \
    sets, actions that should work once, and language-model endpoints; also what the application's \
    source suggests, if it was given. Leads to test, not findings.";

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CompareRecordedInput {
    /// Two or more answers to the normal request.
    #[serde(default)]
    pub baseline_ids: Vec<String>,
    /// Requests with the payload: a true condition, a delay, or the marker.
    pub probe_ids: Vec<String>,
    /// The same with a false condition.
    #[serde(default)]
    pub false_ids: Vec<String>,
    /// Marker the probes carried: letters and digits first, then the special characters, such
    /// as david7'"<>.
    #[serde(default)]
    pub canary: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ReadSourceInput {
    /// Name of a source file, or part of it.
    #[serde(default)]
    pub file: Option<String>,
    /// Text to find, in all files or in those file names.
    #[serde(default)]
    pub find: Option<String>,
    /// Line to read the file from.
    #[serde(default)]
    pub line: Option<usize>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SearchTrafficInput {
    /// Text to find in requests and responses, whatever its case.
    #[serde(default)]
    pub contains: Option<String>,
    /// Text the URL contains.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub status: Option<u16>,
    /// Account it was sent as, or "anonymous".
    #[serde(default)]
    pub identity: Option<String>,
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
    /// Ids of the requests whose responses prove the finding, such as ["r4", "r5"].
    pub request_ids: Vec<String>,
    /// Short strings (8+ characters) copied exactly from the cited responses that show the
    /// vulnerability. Choose text that will be the same next time, not a timestamp or token.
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

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FinishIntentInput {
    /// What was tried, what was learned, what was proved, and what is left open.
    pub summary: String,
    /// done if the intent was carried out (whatever the result), failed if it could not be.
    pub status: String,
}

pub fn worker_tools(sandbox: bool, accounts: bool, callbacks: bool) -> Vec<BetaTool> {
    let mut tools = vec![
        BetaTool::for_type::<HttpRequestInput>("http_request").description(
            "Send one HTTP request to an in-scope host. Redirects are not followed. Returns the \
             request id, status, headers and the first 4,000 bytes of the body; read_response \
             reads or searches the rest.",
        ),
        BetaTool::for_type::<RaceRequestsInput>("race_requests").description(
            "Test a race condition: send identical copies of one request so they reach the server \
             at the same moment (one packet over HTTP/2, else last-byte synchronisation). Each copy is recorded \
             with its own request id. Use it where a server checks then acts (single-use codes, \
             balances, limits, one-time votes); compare the copies' outcomes against what a \
             correct server allows.",
        ),
        BetaTool::for_type::<VerifyRaceInput>("verify_race").description(
            "Show a race condition in a way that can be confirmed: count how many copies succeed one \
             after another, then at the same moment, each time after a setup request that resets \
             the state. Use it once race_requests or your understanding suggests a race.",
        ),
        BetaTool::for_type::<WebsocketInput>("websocket").description(
            "Open a WebSocket, send messages and read what comes back. Sending needs leave to write; \
             listening does not.",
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
        BetaTool::for_type::<BatchProbeInput>("batch_probe").description(
            "Send a recorded request again with up to 20 values for one parameter, and get one row \
             per different answer: status, database error, redirect, reflection, new and missing \
             words. What the page changes by itself is left out. Use it instead of many \
             http_request calls that differ in one value.",
        ),
        BetaTool::for_type::<VerifySqliInput>("verify_sqli").description(
            "Test one parameter for SQL injection with harmless values, decided by code: an \
             unbalanced quote against a balanced one, each twice, then true against false conditions. At most about 40 requests. The \
             verdict names the requests to cite.",
        ),
        BetaTool::for_type::<VerifyTimingInput>("verify_timing").description(
            "Test whether a delay payload runs (blind SQL or command injection), decided by code: \
             delays alternate with controls, and twice the delay must take twice as long. 12 \
             requests.",
        ),
        BetaTool::for_type::<MineParametersInput>("mine_parameters").description(
            "Find parameters the target reads although no page shows them, by adding names in \
             groups and narrowing down to those that change the answer. At most 30 requests.",
        ),
        BetaTool::for_type::<ProbeBodyInput>("probe_body").description(
            "Learn what a JSON endpoint checks: which fields it needs, which other types it takes, \
             and which added names (mass assignment) it knows. At most 60 requests, and an endpoint \
             that creates something does so each time.",
        ),
        BetaTool::for_type::<ProbeFilterInput>("probe_filter").description(
            "When a payload gets 403, 406 or a block page: find which part a filter refuses and \
             which spellings or framings of the same payload reach the application. Stops when the \
             filter starts to block everything.",
        ),
        BetaTool::for_type::<VerifyJwtInput>("verify_jwt").description(
            "Test whether the server checks the signature of a JWT, by repeating a request with \
             the same claims and a forged signature (none, random, empty key, a key of our own, the provider's published key as HS256 secret), and whether its key \
             is a well-known one. Use it once per application, instead of forging tokens by hand.",
        ),
        BetaTool::for_type::<VerifyGraphqlInput>("verify_graphql").description(
            "Learn what a GraphQL endpoint tells: its operations with arguments if introspection is \
             open, name suggestions, and limits on aliases, batches and nesting. Sends queries only.",
        ),
        BetaTool::for_type::<RawRequestInput>("raw_request").description(
            "Send bytes exactly as written over one connection, for what http_request would \
             correct: conflicting Content-Length and Transfer-Encoding, doubled headers, odd paths. \
             Shows when each answer began and whether more answers came than requests went. Needs \
             leave to write, since a smuggled request can reach another visitor: use a harmless \
             prefix, and send your own follow-up request right after it.",
        ),
        BetaTool::for_type::<TrafficLeadsInput>("traffic_leads").description(TRAFFIC_LEADS),
        BetaTool::for_type::<SearchTrafficInput>("search_traffic").description(
            "Find recorded requests of any worker by text, URL, method, status or account. Use it \
             before sending something again.",
        ),
        BetaTool::for_type::<CompareRecordedInput>("compare_recorded").description(
            "Decide by code what recorded answers show together, without sending anything: whether \
             a true and a false condition change the answer, whether probes were late, and where \
             a marker came back in a page and which of its characters were not escaped.",
        ),
        BetaTool::for_type::<ReadSourceInput>("read_source").description(
            "Read the site's original source files, which David took from its source maps: no \
             input lists them, find searches them, file reads one.",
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
        BetaTool::for_type::<AskOperatorInput>("ask_operator").description(ASK_OPERATOR),
        BetaTool::for_type::<RecordCoverageInput>("record_coverage").description(
            "Record that you examined endpoints for one weakness and found nothing, that it does \
             not apply to them, or that it stays open. Only what the cited requests reached is \
             settled. For one idea disproved on one parameter, use record_dead_end.",
        ),
        BetaTool::for_type::<SettleHypothesisInput>("settle_hypothesis")
            .description(SETTLE_HYPOTHESIS),
        BetaTool::for_type::<SearchTranscriptsInput>("search_transcripts")
            .description(SEARCH_TRANSCRIPTS),
        BetaTool::for_type::<CveLookupInput>("cve_lookup").description(CVE_LOOKUP),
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
        tools.push(
            BetaTool::for_type::<AccessMatrixInput>("access_matrix").description(
                "Show every recorded GET route against every account: what worked for one account \
                 is sent as the others that never tried it, 80 requests at most. Marks answers \
                 that hold another account's marker or the same content.",
            ),
        );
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
        tools.push(BetaTool::for_type::<RunCommandInput>("run_command").description(
            "Run a shell command in the isolated sandbox. Its network reaches only in-scope hosts \
             through a recording proxy; with writes denied, only GET and HEAD get out. Every HTTP \
             exchange it makes is recorded with its own request id, citable in findings. Returns \
             the exit code, output, and the recorded requests.",
        ));
        tools.push(
            BetaTool::for_type::<ShellOpenInput>("shell_open").description(
                "Start a program in the sandbox that keeps running between your turns and has a \
             terminal: a shell, a protocol client, an interactive interpreter. You may have one \
             open, for up to 9.5 minutes, held to scope and write policy like run_command. For a \
             single command, use run_command.",
            ),
        );
        tools.push(
            BetaTool::for_type::<ShellSendInput>("shell_send").description(
                "Type into your open shell, or read what it printed since. Returns the new output.",
            ),
        );
        tools.push(BetaTool::for_type::<ShellCloseInput>("shell_close").description(
            "End your shell. Returns the requests it made with their ids: only then can you cite \
             them.",
        ));
        tools.push(BetaTool::for_type::<IngestScanInput>("ingest_scan").description(
            "Read the output file of a scan you ran in the sandbox: nmap -oX, nuclei -jsonl, httpx \
             -json, ffuf -of json or bbot json. Its URLs go to list_endpoints, services and \
             reported problems become facts, without you reading it.",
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
    /// Node that motivates this intent: 0 for the goal, or a fact's number.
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
    /// The hypothesis this follows, such as h1. Up to 3 intents may follow one at once, each from
    /// another angle; settling it ends the others.
    #[serde(default)]
    pub hypothesis: Option<String>,
    /// Names of the operator's skills the worker should read first, if there are any.
    #[serde(default)]
    pub skills: Vec<String>,
    /// Only to retry a dead end: request ids (r12) or fact ids (n7) the dead end did not cite.
    #[serde(default)]
    pub new_evidence: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdatePlanInput {
    /// Your full notes; they replace the previous ones.
    pub notes: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordCoverageInput {
    /// One weakness, such as sqli, xss, idor, access-control, ssrf, open-redirect or lfi.
    pub vuln_class: String,
    /// clean (tested, nothing found), not_applicable, or open (looked at, not decided).
    pub result: String,
    /// The requests that examined it. They may have gone to several endpoints: each one they
    /// reached is settled.
    pub request_ids: Vec<String>,
    /// What was tried, or why it does not apply.
    pub note: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchTranscriptsInput {
    /// Words as they stood in what a worker said, sent or got back.
    #[serde(default)]
    pub query: Option<String>,
    /// Only the worker of this intent. Without query: a list of what it said and did.
    #[serde(default)]
    pub intent: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CveLookupInput {
    /// One id, such as CVE-2021-41773.
    pub cve_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OpenHypothesisInput {
    /// A statement that can turn out wrong, such as "the export job fetches the logo URL itself".
    pub statement: String,
    /// The observation that would decide it.
    pub test: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SettleHypothesisInput {
    /// Such as h1.
    pub hypothesis: String,
    /// supported, refuted, or dropped (given up without being decided).
    pub verdict: String,
    /// Requests (r12) or confirmed findings (n7) that decide it. Not needed for dropped.
    #[serde(default)]
    pub evidence: Vec<String>,
    pub why: String,
}

const SEARCH_TRANSCRIPTS: &str = "Search what all workers of this run said, sent and got back, \
    also those that ended. For details nobody recorded as a fact. search_graph is the first place \
    to look.";
const CVE_LOOKUP: &str = "Read one record of the public CVE list: affected versions, severity, \
    whether it is exploited, references. Only the id is sent. A matching version is a lead and no \
    finding.";
const SETTLE_HYPOTHESIS: &str = "Settle a hypothesis with the requests or findings that decide it. \
    Other intents on it end.";

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SettleObjectiveInput {
    /// Number of the objective, from 1.
    pub objective: usize,
    /// true if it was shown, false if testing it did not show it.
    pub met: bool,
    /// For met: confirmed findings (n12) or requests (r34) that show it.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// What shows it, or what was tried and why it was not met.
    pub why: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AskOperatorInput {
    /// One short question that can be answered without reading anything else.
    pub question: String,
    /// Workers only: seconds to wait for the answer, up to 600. Without it you go on at once.
    #[serde(default)]
    pub wait_seconds: Option<u64>,
}

const ASK_OPERATOR: &str = "Ask the person responsible for this engagement something only they can \
    know or decide: whether a test may go further, which of two meanings a rule has, a code sent to \
    their phone. Not for what testing can answer, never for a password, and not to widen the scope.";

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IngestScanInput {
    /// The file your command wrote in the sandbox, such as scan.xml.
    pub file: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProveGoalInput {
    /// What the engagement established, and what remains untested.
    pub summary: String,
    /// Why what code lists as open may stay open. Only after that list was shown.
    #[serde(default)]
    pub left_open: Option<String>,
}

/// A tool with its input described by a type.
pub fn describe<T: JsonSchema>(name: &str, what: &str) -> BetaTool {
    BetaTool::for_type::<T>(name).description(what)
}

/// All that is left to do once the budget is in its reserve.
pub fn concluding_tools(objectives: bool) -> Vec<BetaTool> {
    let mut tools = planner_tools(objectives);
    tools.retain(|t| matches!(t.name.as_str(), "prove_goal" | "settle_objective"));
    tools
}

pub fn planner_tools(objectives: bool) -> Vec<BetaTool> {
    let mut tools = vec![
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
        BetaTool::for_type::<TrafficLeadsInput>("traffic_leads").description(TRAFFIC_LEADS),
        BetaTool::for_type::<DirectWorkerInput>("direct_worker").description(
            "Tell a running worker something it should know, such as a fact another worker found, or \
             stop an intent that is no longer worth its cost.",
        ),
        BetaTool::for_type::<UpdatePlanInput>("update_plan")
            .description("Replace your plan notes, which you will see again next round."),
        BetaTool::for_type::<ProveGoalInput>("prove_goal")
            .description(
            "End the engagement with a final summary. Code first says what it sees untested; then \
             test it, or give the reason in left_open.",
        ),
        BetaTool::for_type::<AskOperatorInput>("ask_operator").description(ASK_OPERATOR),
        BetaTool::for_type::<OpenHypothesisInput>("open_hypothesis").description(
            "Write down an idea worth deciding, and what would decide it. It stays in every round \
             until it is settled.",
        ),
        BetaTool::for_type::<SettleHypothesisInput>("settle_hypothesis")
            .description(SETTLE_HYPOTHESIS),
        BetaTool::for_type::<SearchTranscriptsInput>("search_transcripts")
            .description(SEARCH_TRANSCRIPTS),
        BetaTool::for_type::<CveLookupInput>("cve_lookup").description(CVE_LOOKUP),
    ];
    if objectives {
        tools.push(
            BetaTool::for_type::<SettleObjectiveInput>("settle_objective").description(
                "Settle one of the operator's objectives: met, with the evidence that shows it, or \
                 not met, with what was tried.",
            ),
        );
    }
    tools
}
