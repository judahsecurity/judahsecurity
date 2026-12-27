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
    /// Request body, sent as is.
    #[serde(default)]
    pub body: Option<String>,
    /// Send as this test account (its session is added for you), or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MapJavascriptInput {
    /// 1 to 10 absolute URLs on in-scope hosts: pages of the app, or scripts.
    pub urls: Vec<String>,
    /// Fetch them as this test account. Only the hosts in `urls` get its session.
    #[serde(default)]
    pub as_identity: Option<String>,
    /// Show only entries that contain this text, such as admin or /api/. Without it a large
    /// map is shown in part.
    #[serde(default)]
    pub find: Option<String>,
    /// Files to read at most, 1 to 100. Default 40.
    #[serde(default)]
    pub max_files: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FingerprintApiInput {
    /// Host to describe, such as api.example.com or api.example.com:8443. Without it, every host
    /// in the recorded traffic gets one line.
    #[serde(default)]
    pub host: Option<String>,
    /// Show only lines that contain this text, such as /admin or DELETE.
    #[serde(default)]
    pub find: Option<String>,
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
    /// Copies to send at the same moment, 2 to 20.
    pub copies: usize,
    /// Send every copy as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TestDelayInput {
    /// HTTP method, such as GET or POST.
    pub method: String,
    /// Absolute http or https URL on an in-scope host. Put {{SECONDS}} in the URL, a header or
    /// the body, inside the payload, such as 1' AND SLEEP({{SECONDS}})-- - (URL-encoded).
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
pub struct CheckCallbacksInput {
    /// Only the host this request carried, such as r5. Without it, every host of this intent.
    #[serde(default)]
    pub request_id: Option<String>,
    /// How long to wait for a new contact, 0 to 60. Default 10.
    #[serde(default)]
    pub wait_seconds: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct NewCallbackHostInput {
    /// What it will be used for, such as "display name saved in the browser". Shown with its
    /// contacts.
    pub purpose: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunCommandInput {
    /// Shell command for the sandbox, such as `sqlmap -u 'https://host/item?id=1' --batch`.
    /// The tool's description lists what is installed. Files persist between your commands.
    pub command: String,
    /// Seconds before the command is killed, 3 to 120. Default 60.
    #[serde(default)]
    pub timeout_sec: Option<f64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunBrowserInput {
    /// Steps to run in order, at most 40, starting with open. The run stops at the first that
    /// fails.
    pub steps: Vec<david_browser::Step>,
    /// Browse signed in as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
    /// Seconds for the whole run, 10 to 120. Default 90.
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
    /// Empty for a blind vulnerability shown by a callback or a delay.
    #[serde(default)]
    pub quotes: Vec<String>,
    /// Id of a harmless version of the request, sent to the same endpoint as the same account,
    /// whose normal response does not contain the quotes. Without it a finding stays unverified.
    /// For a callback, it carries {{CALLBACK}} too but where it takes no effect; for a delay, it
    /// is the request of test_delay that asked for 0 seconds.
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

pub fn worker_tools(sandbox: bool, identities: bool, callbacks: bool) -> Vec<BetaTool> {
    let mut tools = vec![
        BetaTool::for_type::<HttpRequestInput>("http_request").description(
            "Send one HTTP request to an in-scope host. Redirects are not followed. Returns the \
             request id, status, headers and the first 4,000 bytes of the body; read_response \
             reads or searches the rest.",
        ),
        BetaTool::for_type::<RaceRequestsInput>("race_requests").description(
            "Test a race condition: send identical copies of one request so they reach the server \
             at the same moment (last-byte synchronisation over HTTP/1.1). Each copy is recorded \
             with its own request id. Use it where a server checks then acts (single-use codes, \
             balances, limits, one-time votes); compare the copies' outcomes against what a \
             correct server allows.",
        ),
        BetaTool::for_type::<MapJavascriptInput>("map_javascript").description(
            "Read a web app's JavaScript and list what it talks to: API requests with their \
             methods and parameters, GraphQL operations, WebSockets, client-side routes, base \
             URLs and exposed source maps. It follows the page's scripts to the ones loaded only \
             later (webpack, Vite and Next.js chunks), which often hold admin and account \
             features the first page never calls. Downloads only: nothing it lists is requested. \
             Use it early on any app built in JavaScript, and again as a test account if the \
             signed-in app is a different page.",
        ),
        BetaTool::for_type::<FingerprintApiInput>("fingerprint_api").description(
            "Describe an API from the traffic every worker has recorded so far, sending nothing: \
             products and versions with what shows them, API styles, sign-in, error shapes, paths \
             that may be different backends, every endpoint seen with the status each account \
             got, operations an OpenAPI document declares that nobody has requested, and what is \
             still unknown. Use it after some traffic exists, to choose tests that fit the \
             technology, and again when more has been recorded.",
        ),
        BetaTool::for_type::<TestDelayInput>("test_delay").description(
            "Test a blind injection by time. Write the request once with {{SECONDS}} where the \
             payload has its delay; it is sent up to 8 times with 0, 2 and 5 seconds in turn, and \
             the answer says whether the time follows the number. That rules out a slow page. Use \
             it where a payload changes nothing visible: SLEEP (MySQL), pg_sleep (PostgreSQL), \
             WAITFOR DELAY '0:0:{{SECONDS}}' (SQL Server), sleep in a shell or template. The \
             payload must sleep once, not once per row: use (SELECT 1 FROM (SELECT \
             SLEEP({{SECONDS}}))x), not OR SLEEP({{SECONDS}}).",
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
    if callbacks {
        tools.push(
            BetaTool::for_type::<CheckCallbacksInput>("check_callbacks").description(
                "Wait for and list contacts with the hosts that {{CALLBACK}} stood for in this \
             intent's http_request calls: DNS lookups, HTTP requests, mail. Shows which request's \
             host was contacted, from where, and what was received.",
            ),
        );
        tools.push(
            BetaTool::for_type::<NewCallbackHostInput>("new_callback_host").description(
                "Get one callback host for a place where {{CALLBACK}} cannot be written: a browser \
             step, or a payload you encode yourself. A contact with it is a lead: only a request \
             sent by http_request with {{CALLBACK}} can be confirmed.",
            ),
        );
    }
    if identities {
        tools.push(BetaTool::for_type::<CompareIdentitiesInput>("compare_identities").description(
            "Test access control: send the same request as several test accounts (and anonymous), \
             record each response with its own request id, and compare them with the owner's: \
             status, similarity, and whether the owner's markers appear in another account's \
             response. Use it on any endpoint that names an object.",
        ));
    }
    if sandbox {
        tools.push(BetaTool::for_type::<RunCommandInput>("run_command").description(
            "Run a shell command in the isolated sandbox. Its network reaches only in-scope hosts \
             through a recording proxy; with writes denied, only GET and HEAD get out. Every HTTP \
             exchange it makes is recorded with its own request id, citable in findings. Returns \
             the exit code, output, and the recorded requests. One job may send 300 requests.\n\
             Installed: curl, wget, jq, python3 and nc, plus the tools below. Those shown with \
             $HTTPS_PROXY need it: without it they reach nothing.\n\
             - sqlmap -u URL --batch --proxy \"$HTTPS_PROXY\"\n\
             - ffuf -u https://host/FUZZ -w /opt/wordlists/app-dirs-common.txt -x \"$HTTPS_PROXY\" -s \
             (about 200 high-value paths; write your own list for anything else)\n\
             - katana -u URL -proxy \"$HTTPS_PROXY\" -duc -silent -jc -d 2 (crawls links and \
             JavaScript)\n\
             - httpx -u URL -http-proxy \"$HTTPS_PROXY\" -duc -silent -nfs -sc -title -td \
             (technology fingerprint)\n\
             - nuclei -u URL -ud /opt/nuclei-templates -t http/exposures/configs/git-config.yaml \
             -etags dos,fuzz,bruteforce,intrusive -proxy \"$HTTPS_PROXY\" -duc -ni -nc -silent \
             (known CVEs, exposures, misconfigurations; -etags is required). Find templates with \
             ls or grep in /opt/nuclei-templates and choose the few that fit the technology you \
             saw: a whole directory usually passes the request limit.\n\
             - proxychains4 nmap -sT -Pn -p PORTS host (only when writes are allowed; common web ports are refused, use HTTP for those)",
        ));
        tools.push(BetaTool::for_type::<RunBrowserInput>("run_browser").description(
            "Drive headless Chromium in the same sandbox, under the same scope, write policy and \
             recording. Use it when the page's own JavaScript matters: DOM XSS, client-side \
             routes, a single-page app's API calls. Give a list of steps: open, click, fill, \
             press, wait, read, elements (lists fields and links with their selectors) and eval. \
             Returns each step's result, the final URL, every alert, confirm and prompt that \
             fired with the page that opened it, console and CSP errors, and the recorded \
             requests. Each run is a new browser: signed out, or signed in as the test account \
             named in as_identity. Put the steps that depend on \
             each other in one run. For an XSS test, use alert(document.domain). What the \
             browser only rendered is not in any recorded response, so a DOM-only finding stays \
             unverified: quote the vulnerable script from its response and put the dialog that \
             fired in the reproduction.",
        ));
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
        BetaTool::for_type::<UpdatePlanInput>("update_plan")
            .description("Replace your plan notes, which you will see again next round."),
        BetaTool::for_type::<ProveGoalInput>("prove_goal")
            .description("End the engagement with a final summary."),
    ]
}
