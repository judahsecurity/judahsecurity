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
pub struct SetupInput {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// Field of the JSON answer whose value fills {made} in the request, such as "coupon_id".
    #[serde(default)]
    pub capture: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RaceTestInput {
    /// The request that may count only once, such as redeeming a code. {canary} is a word that is
    /// new for each trial; {made} is what the setup created.
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// Copies in each trial, 2 to 10. More than the limit allows.
    pub copies: usize,
    /// A request sent before each trial to create the object that is used up. May contain {canary}.
    #[serde(default)]
    pub setup: Option<SetupInput>,
    /// Where the effect can be counted afterwards. Give it whenever there is such a page: answers
    /// that all say OK may have counted once.
    #[serde(default)]
    pub readback: Option<crate::race_proof::Readback>,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BlindTestInput {
    /// condition: the answer should depend on a condition. delay: the answer should take longer.
    pub kind: crate::blind::Kind,
    pub method: String,
    /// Absolute URL. Put {a} and {b}, or {delay}, where the input goes here, in a header value or
    /// in the body, already encoded for that place.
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
pub struct RunCommandInput {
    /// Shell command for the sandbox, such as `sqlmap -u 'https://host/item?id=1' --batch`.
    /// Tools: curl, wget, jq, sqlmap, ffuf (with -x $PROBE_PROXY), nuclei (pick
    /// templates with -id or -tags), httpx, python3, nmap (TCP connect scans via
    /// `proxychains4 nmap -sT -Pn`), nc. Files persist between your commands.
    pub command: String,
    /// Seconds before the command is killed, 3 to 120. Default 60.
    #[serde(default)]
    pub timeout_sec: Option<f64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BrowseInput {
    /// Absolute http or https URL on an in-scope host to open. May have a #fragment.
    pub url: String,
    /// What to do on the page, in order, at most 20 steps. Empty just opens it.
    #[serde(default)]
    pub steps: Vec<crate::browser::Step>,
    /// Browse as this test account (its session is added for you), or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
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
    pub quotes: Vec<String>,
    /// Id of a harmless version of the request, sent to the same endpoint as the same account,
    /// whose normal response does not contain the quotes. Without it a finding stays unverified.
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

pub fn worker_tools(sandbox: bool, browser: bool, identities: bool) -> Vec<BetaTool> {
    let mut tools = vec![
        BetaTool::for_type::<HttpRequestInput>("http_request").description(
            "Send one HTTP request to an in-scope host. Redirects are not followed. Returns the \
             request id, status, headers and the first 4,000 bytes of the body; read_response \
             reads or searches the rest.",
        ),
        BetaTool::for_type::<RaceRequestsInput>("race_requests").description(
            "Test a race condition: send identical copies of one request so they reach the server \
             at the same moment (in one packet over HTTP/2 where the server speaks it, else by \
             last-byte synchronisation). Each copy is recorded \
             with its own request id. Use it where a server checks then acts (single-use codes, \
             balances, limits, one-time votes); compare the copies' outcomes against what a \
             correct server allows.",
        ),
        BetaTool::for_type::<RaceTestInput>("race_test").description(
            "Prove a race condition. David runs trials, each on a new object: the copies one by \
             one, which shows the limit, then at once, and counts how often they took effect. \
             Sends up to 7 trials of up to 10 copies, so use race_requests first to see whether \
             it is worth it. Every trial leaves its objects behind. The result can be cited in a \
             finding.",
        ),
        BetaTool::for_type::<BlindTestInput>("blind_test").description(
            "Test for a blind injection, where the response never shows the result. For kind \
             condition, write the input so that it holds when {a} is greater than {b}, such as \
             1 AND {a}>{b} (in a URL: 1%20AND%20{a}%3E{b}). For kind delay, use {delay} for the \
             seconds, such as SLEEP({delay}). David fills in numbers of its own, sends up to 16 \
             variants in random order and says whether the answer follows them. The result can be \
             cited in a finding.",
        ),
        BetaTool::for_type::<ReadResponseInput>("read_response").description(
            "Read more of a recorded response: a byte range of the body, or every match of some \
             text with context. Use it instead of repeating a request to see the rest.",
        ),
        BetaTool::for_type::<crate::recall::SearchTrafficInput>("search_traffic").description(
            "Find recorded requests of the whole run, by any worker, by text in the request or \
             response, host, URL, method or status. Use it before sending something, to see \
             whether it was sent already, and to find where a value or an error came up.",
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
    if browser {
        tools.push(BetaTool::for_type::<BrowseInput>("browse").description(
            "Open a page in a real browser (Chromium), run its scripts, and carry out steps such \
             as filling and clicking. Returns the page's text, the elements you can act on with \
             selectors, the dialogs it opened (alert, confirm, prompt) and console messages, and \
             records the visit and every request the page made with request ids. Use it for \
             pages built by script, flows a form needs, and to show that script runs. Each call \
             starts a new browser. The visit's own id can be cited and used as a control.",
        ));
    }
    if sandbox {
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
    /// The kind of worker to send. Left out, it follows from vuln_class.
    #[serde(default)]
    pub specialist: Option<crate::specialists::Lane>,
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
    /// Why the listed untested surface is left as it is. Needed when some is left.
    #[serde(default)]
    pub untested_reason: Option<String>,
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
        BetaTool::for_type::<ProveGoalInput>("prove_goal").description(
            "End the engagement with a final summary. Refused once, with a list, while the target \
             offers input that nobody has tried and there is budget to try it.",
        ),
    ]
}
