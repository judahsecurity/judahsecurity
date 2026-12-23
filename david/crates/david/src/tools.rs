//! Tool inputs. Doc comments become the descriptions the model sees.

use anthropic::types::beta::messages::BetaTool;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

// ---------- worker tools ----------

#[derive(Clone, Debug, Deserialize, JsonSchema)]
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

/// One request sent byte for byte.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct RawRequestInput {
    /// Default GET.
    #[serde(default)]
    pub method: String,
    /// Absolute URL on an in-scope host. It decides where the connection goes, whatever the
    /// request's Host header says.
    pub url: String,
    /// Sent in this order, with this case and with duplicates. Host, and Content-Length for a
    /// body, are added only if missing.
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// The whole HTTP/1.1 request as exact bytes, with its own \r\n line ends, in place of
    /// method, headers and body.
    #[serde(default)]
    pub raw_wire: Option<String>,
    /// Refuse conflicting Content-Length and Transfer-Encoding and odd header bytes instead of
    /// sending them.
    #[serde(default)]
    pub strict: bool,
    /// Send as this test account. Not with raw_wire.
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DesyncProbe {
    /// Request whose body hides the smuggled one, as method, url and headers. Default POST.
    pub carrier: RawRequestInput,
    /// Request hidden in the carrier. Give a complete, harmless request.
    pub smuggled: RawRequestInput,
    /// Normal request sent next on the same connection. If its answer differs from the one it
    /// gets on a clean connection, the smuggled request was processed.
    pub follower: RawRequestInput,
    /// Host header for the smuggled request, such as an internal virtual host.
    #[serde(default)]
    pub smuggled_host: Option<String>,
    /// Any of cl_te, te_cl, te_obf_vtab, te_obf_tab, te_obf_space_colon, dual_cl. Default all.
    #[serde(default)]
    pub variants: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WafDifferential {
    /// The request with a harmless value, which gets through.
    pub benign_baseline: RawRequestInput,
    /// The same request with the value the filter blocks.
    pub blocked_probe: RawRequestInput,
    /// Names of variants to send. Default all that apply.
    #[serde(default)]
    pub variants: Vec<String>,
}

/// Give exactly one of requests, desync_probe and waf_differential.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RawHttpInput {
    /// 1 to 4 requests to one origin, sent back to back on one connection.
    #[serde(default)]
    pub requests: Vec<RawRequestInput>,
    #[serde(default)]
    pub desync_probe: Option<DesyncProbe>,
    #[serde(default)]
    pub waf_differential: Option<WafDifferential>,
    /// TLS server name, if not the URL's host. Must be in scope.
    #[serde(default)]
    pub tls_server_name: Option<String>,
    /// Milliseconds to wait for each response. Default 5000, at most 30000.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Give either requests, or method and url with copies.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct RaceRequestsInput {
    /// 2 to 32 different requests to release together.
    #[serde(default)]
    pub requests: Vec<RawRequestInput>,
    /// HTTP method, usually the state-changing one under test, such as POST.
    #[serde(default)]
    pub method: String,
    /// Absolute http or https URL on an in-scope host.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// Copies of the one request to send at the same moment, 2 to 32.
    #[serde(default)]
    pub copies: usize,
    /// Send every copy as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
    /// last_byte_h1 (default) or h2_single_packet, which is tighter but needs a server that
    /// speaks HTTP/2 and one origin.
    #[serde(default)]
    pub mode: Option<String>,
    /// Times to repeat the race, 1 to 25. At most 256 requests in all.
    #[serde(default)]
    pub rounds: Option<usize>,
    /// Request sent alone between rounds, such as one that resets the state.
    #[serde(default)]
    pub between_rounds: Option<RawRequestInput>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OobProbeInput {
    /// Short name for the probe, such as "ssrf webhook url".
    pub label: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct OobCheckInput {
    /// The probe's token.
    pub token: String,
    /// Seconds to wait for a callback, at most 60. Default 10.
    #[serde(default)]
    pub wait_secs: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnalyzeTrafficInput {
    /// signals: leads such as reflected input, error messages, leaked keys, weak tokens and
    /// CORS, and routes no other account tried. surface: routes with parameters and statuses.
    /// object_flow: ids shown to one account and used in other requests. ai_surface: endpoints
    /// backed by a language model. blind_diff: compare recorded responses for a blind bug.
    pub kind: String,
    /// Host to look at. Not used by blind_diff.
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    /// blind_diff: ids of normal requests, 2 or more.
    #[serde(default)]
    pub baseline_ids: Vec<String>,
    /// blind_diff: ids of requests with a true condition, a delay, or a canary.
    #[serde(default)]
    pub probe_ids: Vec<String>,
    /// blind_diff: ids of requests with a false condition.
    #[serde(default)]
    pub false_ids: Vec<String>,
    /// blind_diff: text to look for in the probes' responses: 4 or more letters or digits, then
    /// special characters, such as dvd7'"<>.
    #[serde(default)]
    pub canary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct BrowserStep {
    /// goto, click, fill, press, select, check, hover, text, wait, evaluate or back.
    pub action: String,
    /// Playwright selector, such as #login, input[name="q"] or text=Sign in.
    #[serde(default)]
    pub selector: Option<String>,
    /// Text to fill, key to press, option to select, JavaScript to evaluate, or milliseconds
    /// to wait.
    #[serde(default)]
    pub value: Option<String>,
    /// Absolute URL on an in-scope host, for goto.
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BrowserInput {
    /// 1 to 20 steps, run in order until one fails.
    pub steps: Vec<BrowserStep>,
    /// Browse as this test account. Each account has its own browser state.
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RunCommandInput {
    /// Shell command for the sandbox, such as `sqlmap -u 'https://host/item?id=1' --batch`.
    /// Tools: curl, wget, jq, sqlmap, ffuf, python3, nmap (TCP connect scans via
    /// `proxychains4 nmap -sT -Pn`), nc, and
    /// `nuclei -duc -ni -ud /opt/nuclei-templates -proxy "$HTTPS_PROXY"`,
    /// `httpx -duc -http-proxy "$HTTPS_PROXY"`, `katana -duc -proxy "$HTTPS_PROXY"`.
    /// Files persist between your commands.
    pub command: String,
    /// Seconds before the command is killed, 3 to 120, or to 600 for nuclei, httpx and katana.
    /// Default 60.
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
    #[serde(default)]
    pub quotes: Vec<String>,
    /// Id of a harmless version of the request, sent to the same endpoint as the same account,
    /// whose normal response does not contain the quotes. Without it a finding stays unverified.
    #[serde(default)]
    pub control_request_id: Option<String>,
    /// For a blind vulnerability proved by a callback: the oob_probe token that was called.
    /// Quotes and a control are then not needed.
    #[serde(default)]
    pub callback_token: Option<String>,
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

fn analyze_traffic() -> BetaTool {
    BetaTool::for_type::<AnalyzeTrafficInput>("analyze_traffic").description(
        "Analyse every worker's recorded traffic without sending anything. The results are leads \
         with request ids, not proof.",
    )
}

pub fn worker_tools(sandbox: bool, identities: bool, oob: bool) -> Vec<BetaTool> {
    let mut tools = vec![
        BetaTool::for_type::<HttpRequestInput>("http_request").description(
            "Send one HTTP request to an in-scope host. Redirects are not followed. Returns the \
             request id, status, headers and the first 4,000 bytes of the body; read_response \
             reads or searches the rest.",
        ),
        BetaTool::for_type::<RaceRequestsInput>("race_requests").description(
            "Test a race condition: release copies of one request, or different requests, so they \
             reach the server at the same moment. Each is recorded with its own request id, and \
             the outcomes are grouped, the rarest first. Use it where a server checks then acts \
             (single-use codes, balances, limits, one-time votes); compare the outcomes against \
             what a correct server allows.",
        ),
        BetaTool::for_type::<RawHttpInput>("raw_http").description(
            "Send HTTP/1.1 byte for byte, for what http_request normalises: header order, case and \
             duplicates, conflicting framing, another Host. desync_probe tests request smuggling: \
             it builds the framing variants itself and compares the follower's answer with a \
             clean one. waf_differential sends equivalent encodings of a blocked request and says \
             which get past the filter. Redirects are not followed.",
        ),
        analyze_traffic(),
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
    if identities {
        tools.push(BetaTool::for_type::<CompareIdentitiesInput>("compare_identities").description(
            "Test access control: send the same request as several test accounts (and anonymous), \
             record each response with its own request id, and compare them with the owner's: \
             status, similarity, and whether the owner's markers appear in another account's \
             response. Use it on any endpoint that names an object.",
        ));
    }
    if oob {
        tools.push(
            BetaTool::for_type::<OobProbeInput>("oob_probe").description(
                "Get a callback URL for a blind vulnerability (SSRF, XXE, command or template \
             injection). A request to it shows that the target processed your payload.",
            ),
        );
        tools.push(
            BetaTool::for_type::<OobCheckInput>("oob_check")
                .description("See whether a callback URL was requested, waiting for it if needed."),
        );
    }
    if sandbox {
        tools.push(BetaTool::for_type::<BrowserInput>("browser").description(
            "Drive a headless browser: pages built by scripts, logins, script injection. Returns \
             each step's result, dialogs, console messages, the page's text and its elements with \
             selectors. Cookies, storage and the page's address carry over to your next call. Its \
             requests are recorded and citable.",
        ));
        tools.push(BetaTool::for_type::<RunCommandInput>("run_command").description(
            "Run a shell command in the isolated sandbox. Its network reaches only in-scope hosts \
             through a recording proxy; with writes denied, only GET and HEAD get out. Every HTTP \
             exchange it makes is recorded with its own request id, citable in findings. Returns \
             the exit code, output, and the recorded requests.",
        ));
    }
    tools
}

// ---------- planner tools ----------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DispatchIntentInput {
    /// Node that motivates this intent: 0 for the goal, a fact's number, or a
    /// confirmed finding's number to chain its capability into a next step.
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

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ChainStepInput {
    /// The number of a fact or finding node already in the graph that shows
    /// this step is possible.
    pub node: usize,
    /// What the attacker does at this step.
    pub does: String,
    /// What this step hands to the next: a token, an id, reachability, access.
    pub yields: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordChainInput {
    /// Short name for the chain, such as "Account takeover via SSRF to metadata".
    /// Reusing a title updates that chain in place.
    pub title: String,
    /// The combined impact when every step is used together.
    pub impact: String,
    /// Overall severity: info, low, medium, high or critical.
    pub severity: String,
    /// The ordered steps, 2 or more. Each cites a fact or finding node, in the
    /// order the attacker would use them.
    pub steps: Vec<ChainStepInput>,
    /// Once a worker has demonstrated the whole chain end to end, the number of
    /// the finding node that did. The chain is confirmed only when that finding
    /// is itself confirmed.
    #[serde(default)]
    pub demonstrated_by: Option<usize>,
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
        analyze_traffic(),
        BetaTool::for_type::<UpdatePlanInput>("update_plan")
            .description("Replace your plan notes, which you will see again next round."),
        BetaTool::for_type::<RecordChainInput>("record_chain").description(
            "Compose two or more capabilities you have already proved (facts and findings in the \
             graph) into a multi-step attack chain and record its combined impact, which is \
             usually higher than any single step. Call it again with the same title to extend or \
             update the chain, and set demonstrated_by once a worker has shown the whole chain \
             end to end. Each step must cite a fact or finding node.",
        ),
        BetaTool::for_type::<ProveGoalInput>("prove_goal")
            .description("End the engagement with a final summary."),
    ]
}
