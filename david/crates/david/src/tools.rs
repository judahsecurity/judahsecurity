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
    /// Copies to send at the same moment. All requests together: 2 to 20.
    pub copies: usize,
    /// Other requests released at the same moment, once each, for a race between two different
    /// actions, such as paying a cart while adding to it.
    #[serde(default)]
    pub also: Vec<RequestInput>,
    /// Send every copy as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RequestInput {
    /// HTTP method, such as GET or POST.
    pub method: String,
    /// Absolute http or https URL on an in-scope host.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckDelayInput {
    /// The request, with {{payload}} in place of the value under test, in the url, a header or
    /// the body.
    pub request: RequestInput,
    /// What goes there, with {{delay}} where the seconds go (or {{delay_ms}}), such as
    /// "1' AND SLEEP({{delay}})-- ". Written plainly: David encodes it for its place.
    pub payload: String,
    /// Shortest delay to try, 1 to 5 seconds. Default 2.
    #[serde(default)]
    pub delay_seconds: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckConditionInput {
    /// The request, with {{payload}} in place of the value under test, in the url, a header or
    /// the body.
    pub request: RequestInput,
    /// The ordinary value of the parameter, such as "lamp" or "7". Choose one with a result.
    pub normal: String,
    /// What to try, with {{a}} and {{b}} compared in it, such as "lamp' AND {{a}}={{b}}-- ".
    /// David sends equal numbers and different ones. Written plainly: David encodes it.
    pub payload: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckTokenInput {
    /// A request that only a logged-in user may make, such as reading the own profile, as an
    /// account whose session is a JWT.
    pub request: RequestInput,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckRaceInput {
    /// The request that must not succeed too often. {{nonce}} in it, and in setup, becomes a new
    /// short text for every part of the check.
    pub request: RequestInput,
    /// Requests sent in order before every part, that make a new chance to succeed, such as
    /// creating the coupon {{nonce}} or emptying the cart. At most 3. Without them a one-time
    /// action is used up by the first part, and nothing can be shown.
    #[serde(default)]
    pub setup: Vec<RequestInput>,
    /// Copies to send together, up to 20. Default 10.
    #[serde(default)]
    pub copies: Option<usize>,
    /// How many copies a correct server lets succeed. Default 1.
    #[serde(default)]
    pub allowed: Option<usize>,
    /// Text that only the response to a copy that succeeded has.
    #[serde(default)]
    pub success_text: Option<String>,
    /// Status that only such a response has.
    #[serde(default)]
    pub success_status: Option<u16>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckSmugglingInput {
    /// A URL behind a proxy, load balancer or CDN; one that accepts POST works best.
    pub url: String,
    /// Default POST.
    #[serde(default)]
    pub method: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GraphqlSchemaInput {
    /// The GraphQL endpoint, such as https://app.example.com/graphql.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunCommandInput {
    /// Shell command for the sandbox, such as `sqlmap -u 'https://host/item?id=1' --batch`.
    /// Tools: curl, wget, jq, sqlmap, ffuf, python3, nmap (TCP connect scans via
    /// `proxychains4 nmap -sT -Pn`), nc, and these, which need the proxy flag shown:
    /// `httpx -u URL -td -title -sc -http-proxy "$HTTPS_PROXY"` (technologies),
    /// `katana -u URL -d 2 -proxy "$HTTPS_PROXY"` (crawl),
    /// `nuclei -u URL -duc -ni -ud /opt/nuclei-templates -tags TAG -proxy "$HTTPS_PROXY"` (known
    /// issues; name the product's tag, never run all templates). ffuf takes `-x "$HTTPS_PROXY"`.
    /// Word lists are in /opt/wordlists. One command may send 300 requests. What a scanner
    /// reports is a lead: check it yourself. Files persist between your commands.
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
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RawRequestInput {
    /// Where to connect, such as https://app.example.com. Path and query are not used.
    pub url: String,
    /// The bytes to send. Write line ends yourself, normally \r\n, and the empty line that ends
    /// the headers. Hosts named in it must be in scope, or belong to nobody (x.invalid).
    pub raw: String,
    /// Act as this account; write {{session}} on a line of its own where its headers go.
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListMaterialInput {
    /// One of: files, routes, leads.
    pub what: String,
    /// Only lines that contain this text, such as a folder, a class or a path.
    #[serde(default)]
    pub filter: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchMaterialInput {
    /// A regular expression, matched against one line at a time.
    pub pattern: String,
    /// Only in files whose name contains this.
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadMaterialInput {
    /// Name as list_material shows it, or its end if only one file ends so.
    pub path: String,
    #[serde(default)]
    pub first_line: Option<usize>,
    /// At most 200.
    #[serde(default)]
    pub lines: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnalyzeProgramInput {
    /// Name of the program as list_material shows it.
    pub path: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AskToSignInInput {
    /// The sign-in page.
    pub url: String,
    /// What the person has to do and why you cannot, in one sentence.
    pub reason: String,
    /// Name for the account, such as alice: a-z, 0-9, - and _.
    pub name: String,
    /// Which account to use, such as an email or "any ordinary user".
    pub account: String,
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
    /// Ids of the requests whose responses prove the finding, such as ["r4", "r5"], or of the one
    /// probe that does.
    pub request_ids: Vec<String>,
    /// Short strings (8+ characters) copied exactly from the cited responses that show the
    /// vulnerability. Choose text that will be the same next time, not a timestamp or token.
    /// Empty for a probe.
    #[serde(default)]
    pub quotes: Vec<String>,
    /// Id of a harmless version of the request, sent to the same endpoint as the same account,
    /// whose normal response does not contain the quotes. Not HEAD or OPTIONS: they never return
    /// the content. For something exposed to everyone, a path next to it that does not exist.
    /// Without it a finding stays unverified. Not needed for a probe.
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

/// What a run has, which decides the tools its workers get.
#[derive(Clone, Copy, Default)]
pub struct Has {
    pub sandbox: bool,
    pub accounts: bool,
    pub callbacks: bool,
    /// The operator supplied files.
    pub material: bool,
    /// Ghidra can be asked about a program in them.
    pub ghidra: bool,
    /// A person watches who can sign in.
    pub operator: bool,
}

pub fn worker_tools(has: Has) -> Vec<BetaTool> {
    let Has {
        sandbox,
        accounts,
        callbacks,
        ..
    } = has;
    let mut tools = vec![
        BetaTool::for_type::<HttpRequestInput>("http_request").description(
            "Send one HTTP request to an in-scope host. Redirects are not followed. Returns the \
             request id, status, headers and the first 4,000 bytes of the body; read_response \
             reads or searches the rest.",
        ),
        BetaTool::for_type::<RaceRequestsInput>("race_requests").description(
            "Test a race condition: send identical copies of one request so they reach the server \
             at the same moment (in one packet over HTTP/2, or by their last bytes over HTTP/1.1), \
             with other requests among them if you give any. Each is recorded with its own request \
             id. Use it to explore where a server checks then acts (single-use codes, balances, \
             limits, one-time votes); check_race then proves what you found.",
        ),
        BetaTool::for_type::<CheckRaceInput>("check_race").description(
            "Decide a race condition in one call: sends the copies one after another, then \
             together, each after your setup requests, and counts those that succeeded. Confirmed \
             if more succeed together than a correct server allows, while in turn they do not. \
             The result is a probe that a finding can cite.",
        ),
        BetaTool::for_type::<CheckDelayInput>("check_delay").description(
            "Decide blind injection by time in one call: sends your payload with no delay, a delay \
             and twice the delay in turn, up to 11 requests, and compares the times. Confirmed \
             only if every delay ran and the time grew with it. For SQL, command, template or \
             NoSQL injection where the page shows nothing. The result is a probe that a finding \
             can cite. Measuring by hand with http_request does not count as proof.",
        ),
        BetaTool::for_type::<CheckConditionInput>("check_condition").description(
            "Decide blind injection by content in one call: sends the ordinary value and your \
             payload with a true and with a false condition, up to 9 requests, and compares the \
             pages, leaving out what was sent and what changes by itself. Confirmed only if the \
             page follows the condition. Faster than check_delay, so try it first. The result is a \
             probe that a finding can cite.",
        ),
        BetaTool::for_type::<CheckTokenInput>("check_token").description(
            "Decide in one call whether an application checks the signature of its JWTs: sends the \
             request with the account's token, without one, and with tokens that have a wrong \
             signature, none, the algorithm none, or one made with a common secret. The result is \
             a probe that a finding (jwt or auth-bypass) can cite.",
        ),
        BetaTool::for_type::<CheckSmugglingInput>("check_smuggling").description(
            "Decide whether two servers in a row disagree about where a request ends (HTTP request \
             smuggling), from requests whose two lengths differ by one digit and how long the \
             answer takes. It smuggles nothing to other users. Once per host with a proxy in front \
             is enough. The result is a probe that a finding can cite.",
        ),
        BetaTool::for_type::<RawRequestInput>("raw_request").description(
            "Send bytes exactly as you write them, over a connection of their own, to an in-scope \
             host: for what http_request cannot send, such as doubled or odd headers, two lengths, \
             a bare line feed, or two requests in one go. Returns everything that came back. \
             Anything but one plain read counts as changing data. Try check_smuggling first.",
        ),
        BetaTool::for_type::<GraphqlSchemaInput>("graphql_schema").description(
            "Ask a GraphQL endpoint for its schema and list its queries, mutations and types with \
             their arguments. That it answers is minor by itself; use the list to test access \
             control and injection on what it names.",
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
    if has.material {
        tools.push(
            BetaTool::for_type::<ListMaterialInput>("list_material").description(
                "List what the operator supplied: files, the routes the source declares, or leads \
             (places and settings marked by pattern, not checked).",
            ),
        );
        tools.push(
            BetaTool::for_type::<SearchMaterialInput>("search_material")
                .description("Find lines in the supplied files with a regular expression."),
        );
        tools.push(
            BetaTool::for_type::<ReadMaterialInput>("read_material").description(
                "Read lines of a supplied file. What you read gets an id that a finding can cite \
             next to the requests that prove it. Packages and programs are unpacked: their parts \
             are files such as app.apk!/AndroidManifest.xml and tool!/report.txt.",
            ),
        );
    }
    if has.ghidra {
        tools.push(
            BetaTool::for_type::<AnalyzeProgramInput>("analyze_program").description(
                "Have Ghidra analyse one supplied program (minutes). Its functions with sizes, \
             imports, exports and strings with addresses become a file you can read.",
            ),
        );
    }
    if has.operator {
        tools.push(BetaTool::for_type::<AskToSignInInput>("ask_to_sign_in").description(
            "Ask the person watching this run to sign in by hand in the browser, and wait up to \
             10 minutes. Only for what you cannot do yourself: a second factor, a CAPTCHA, a \
             sign-in service, or an account you were not given. You then act as the account by \
             name. Never try to get around a CAPTCHA.",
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
pub struct ProveGoalInput {
    /// What the engagement established, and what remains untested.
    pub summary: String,
    /// Why the endpoints and areas still open need no test, if David held a conclusion back.
    #[serde(default)]
    pub left_open: Option<String>,
}

/// All that is left to do once the budget is in its reserve.
pub fn concluding_tools() -> Vec<BetaTool> {
    let mut tools = planner_tools();
    tools.retain(|t| t.name == "prove_goal");
    tools
}

pub fn planner_tools() -> Vec<BetaTool> {
    vec![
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
        BetaTool::for_type::<ProveGoalInput>("prove_goal")
            .description("End the engagement with a final summary."),
    ]
}
