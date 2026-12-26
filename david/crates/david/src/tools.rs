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
    /// last_byte (default): HTTP/1.1, one connection per copy, final bytes
    /// released together. single_packet: HTTP/2, every copy on one
    /// connection and all their final frames in one TCP packet (a tighter
    /// window; https servers that offer HTTP/2 only).
    #[serde(default)]
    pub mode: Option<String>,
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
    /// Run as this test account: the sandbox's proxy puts its session on
    /// every request the command sends, so do not pass cookies or tokens
    /// yourself. "anonymous" or empty for none.
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RaceProbeInput {
    /// The state-changing method under test, such as POST.
    pub method: String,
    /// In-scope URL. Put {{canary}} in the URL, a header or the body where the
    /// request leaves a value of your choosing (a note, a name, a reference).
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub as_identity: Option<String>,
    /// Copies to race, 2 to 20.
    pub copies: usize,
    /// A read-only request on the same host whose response shows the state
    /// this request changes (the list of notes, redemptions, transfers).
    pub readback_url: String,
    /// GET (default), HEAD or OPTIONS.
    #[serde(default)]
    pub readback_method: Option<String>,
    /// How many times a correct app lets this take effect. Default 1.
    #[serde(default)]
    pub allowed: Option<u32>,
    /// last_byte (default) or single_packet (HTTP/2).
    #[serde(default)]
    pub mode: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BlindDiffInput {
    /// HTTP method; GET unless writes are allowed.
    pub method: String,
    /// In-scope URL; put {{p}} where the payload goes (URL-encode payloads yourself).
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    /// Request body; may hold {{p}} instead of the URL.
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub as_identity: Option<String>,
    /// The payload for the baseline, such as `1` or `1 AND 1=1`.
    pub baseline: String,
    /// One to six payloads to compare with it.
    pub variants: Vec<BlindVariant>,
    /// Sends per variant, 1 to 3 (default 2). The baseline gets one more.
    #[serde(default)]
    pub repeat: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BlindVariant {
    /// A short name, such as false or sleep5.
    pub label: String,
    pub payload: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReloginInput {
    /// The test account whose session expired.
    pub identity: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BrowseInput {
    /// In-scope page to open.
    pub url: String,
    /// Steps after the page loads, at most 15, in order.
    #[serde(default)]
    pub actions: Vec<BrowseAction>,
    /// Test account to browse as: its session is set in the browser.
    #[serde(default)]
    pub as_identity: Option<String>,
    /// Seconds before the browser is stopped, 10 to 120. Default 60.
    #[serde(default)]
    pub timeout_sec: Option<f64>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct BrowseAction {
    /// goto, click, fill, press or wait.
    pub action: String,
    /// CSS or Playwright selector, for click, fill and press.
    #[serde(default)]
    pub selector: Option<String>,
    /// Text for fill; a key such as Enter for press.
    #[serde(default)]
    pub value: Option<String>,
    /// In-scope URL, for goto.
    #[serde(default)]
    pub url: Option<String>,
    /// Milliseconds, for wait (at most 5000).
    #[serde(default)]
    pub ms: Option<u64>,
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
pub struct SearchTranscriptsInput {
    /// Words that must all appear in an entry: a payload, a path, an error message.
    pub query: String,
    /// Search only this intent's transcript (its node id). Without it, every other worker's.
    #[serde(default)]
    pub intent: Option<usize>,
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
    /// For a bug no quote shows (blind injection, timing): ids of at least two harmless
    /// requests to the same endpoint. `request_ids` are then at least two requests that show
    /// the bug, and the proof is that the two groups answer differently; quotes may be empty.
    #[serde(default)]
    pub baseline_request_ids: Vec<String>,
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

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListUploadsInput {}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnalyzeApkInput {
    /// The file's upload_id, from list_uploads.
    pub upload_id: String,
    /// One section to show in full, such as hosts, endpoints, secrets or risks. Omit it for an
    /// overview of all of them.
    #[serde(default)]
    pub section: Option<String>,
    /// First item of a long section to show; the answer says where to go on.
    #[serde(default)]
    pub from: Option<usize>,
    /// Add in-scope hosts, API paths, credentials and settings to the graph. Default true.
    #[serde(default)]
    pub ingest: Option<bool>,
    /// Also add the in-scope hosts to Judah's asset inventory. Default false.
    #[serde(default)]
    pub register_assets: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AnalyzeBinaryInput {
    /// The file's upload_id, from list_uploads.
    pub upload_id: String,
    /// For a library inside an uploaded APK: its path, such as lib/arm64-v8a/libapp.so.
    #[serde(default)]
    pub member: Option<String>,
    /// One section to show in full, such as urls or ranked_functions. Omit it for an overview.
    #[serde(default)]
    pub section: Option<String>,
    /// First item of a long section to show; the answer says where to go on.
    #[serde(default)]
    pub from: Option<usize>,
    /// Seconds the analysis may take, 60 to 3600. Default 900.
    #[serde(default)]
    pub timeout_sec: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InspectBinaryInput {
    /// The file's upload_id, from list_uploads. analyze_binary has to have read it.
    pub upload_id: String,
    /// For a library inside an uploaded APK: the same path analyze_binary was given.
    #[serde(default)]
    pub member: Option<String>,
    /// attack_surface (functions by how much they deserve reading), functions, strings, imports,
    /// exports, or decompile.
    pub list: String,
    /// decompile only: 1 to 5 addresses such as 0x401000. An address of data gives the functions
    /// that use it.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Only entries with this text in the name or value, or at this address.
    #[serde(default)]
    pub search: Option<String>,
    /// attack_surface only: critical, high, medium or low.
    #[serde(default)]
    pub band: Option<String>,
    /// attack_surface only: command, memory, input, network, tls_checks, crypto, loading, files,
    /// format, parser, jni_entry, security_check or indirect_calls.
    #[serde(default)]
    pub category: Option<String>,
    /// attack_surface only: least score.
    #[serde(default)]
    pub min_score: Option<u32>,
    /// strings only: shortest string.
    #[serde(default)]
    pub min_length: Option<u32>,
    /// First entry to show; the answer says where to go on.
    #[serde(default)]
    pub from: Option<u32>,
    /// Entries to show, up to 200. Default 50.
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordAppCheckInput {
    /// Checks this settles, such as ["c3", "c4"]: those the same evidence answers.
    pub check_ids: Vec<String>,
    /// clean (looked at, nothing wrong), finding (a finding was recorded), not_applicable (the app
    /// has nothing of the kind) or follow_up (not settled; the check stays open).
    pub result: String,
    /// Ids that show it: requests (r12), facts or findings (n7). Needed for clean and finding.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// What was looked at and what it showed, or what is missing.
    pub note: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BbotReconInput {
    /// In-scope hosts: up to 50 for a passive scan, 10 for one that contacts them. Passive scans
    /// also take the domain under a wildcard in the scope (example.com for *.example.com), and
    /// ip-info takes in-scope IP addresses.
    pub targets: Vec<String>,
    /// Passive, public sources only: subdomain-enum (default), archived-urls, ip-info, emails.
    /// Active, contacts the targets: web-basic, takeover, host-details. Loud: parameters (guesses
    /// names), default-passwords (tries well-known default credentials; allowed only when the run
    /// permits it).
    #[serde(default)]
    pub preset: Option<String>,
    /// Instead of a preset, single bbot modules by name. Passive ones run on their own.
    #[serde(default)]
    pub modules: Vec<String>,
    /// Needed with modules: passive, active or loud, whichever is the most intrusive of them.
    #[serde(default)]
    pub mode: Option<String>,
    /// Active scans only: also contact subdomains of the targets that a wildcard in the scope
    /// covers. Sends GET and HEAD only.
    #[serde(default)]
    pub include_subdomains: Option<bool>,
    /// Active scans only: follow links this many levels deep, 1 to 4. Default 0. Logout links are
    /// never followed.
    #[serde(default)]
    pub spider_depth: Option<u32>,
    /// Hosts or URLs to leave alone; a URL covers everything under it.
    #[serde(default)]
    pub avoid: Vec<String>,
    /// Seconds the scan may take, 60 to 3600. Default 900.
    #[serde(default)]
    pub timeout_sec: Option<u64>,
    /// Add what is in scope to the graph. Default true.
    #[serde(default)]
    pub ingest: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindSubdomainsInput {
    /// An in-scope host, or the domain under a wildcard in the scope.
    pub domain: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordAppRiskInput {
    /// The app's upload_id, from list_uploads.
    pub upload_id: String,
    /// The risk's kind in the analysis, such as debuggable, cleartext, cleartext_domain or
    /// user_ca_trust. Only kinds with requires_device false can be reported.
    pub kind: String,
    /// Part of the risk's detail, when several have the same kind.
    #[serde(default)]
    pub detail: Option<String>,
    /// The in-scope host the app talks to that this concerns.
    pub host: String,
    /// info, low, medium, high or critical. Omit it to use the analysis's own estimate.
    #[serde(default)]
    pub severity: Option<String>,
    /// What an attacker gains from it.
    pub description: String,
    #[serde(default)]
    pub remediation: Option<String>,
}

pub fn worker_tools(sandbox: bool, identities: bool, logins: bool, backend: bool) -> Vec<BetaTool> {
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
             correct server allows. mode single_packet uses HTTP/2 and one packet for an even \
             tighter window.",
        ),
        BetaTool::for_type::<RaceProbeInput>("race_probe").description(
            "Measure a race instead of reading its responses: read the state, race copies of a \
             state-changing request that each carry their own canary ({{canary}}), read the state \
             again, and count the canaries that landed against how many times a correct app \
             allows the action. Landed canaries are quotable evidence in the readback.",
        ),
        BetaTool::for_type::<BlindDiffInput>("blind_diff").description(
            "Test for blind injection: send one request with payloads in place of {{p}}: a \
             baseline several times (to measure the page's own variation), then each variant. \
             Code reports which variants differ from the baseline in status, content beyond its \
             noise, or time, and whether in every send. Use true/false or sleep(0)/sleep(N) \
             pairs; every send is recorded and citable.",
        ),
        BetaTool::for_type::<ReadResponseInput>("read_response").description(
            "Read more of a recorded response: a byte range of the body, or every match of some \
             text with context. Use it instead of repeating a request to see the rest.",
        ),
        BetaTool::for_type::<SearchGraphInput>("search_graph").description(
            "Find intents, facts and findings by words, including history the overview collapsed.",
        ),
        BetaTool::for_type::<SearchTranscriptsInput>("search_transcripts").description(
            "Search what other workers sent, saw and said, not only what they recorded: \
             payloads tried, responses, errors, reasoning. Search before repeating work.",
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
    if logins {
        tools.push(BetaTool::for_type::<ReloginInput>("relogin").description(
            "Log a test account in again with its username and password, when its session \
             expired (401s, a login page where data was before). You never see the password. \
             A few logins per account per run.",
        ));
    }
    if sandbox {
        tools.push(BetaTool::for_type::<RunCommandInput>("run_command").description(
            "Run a shell command in the isolated sandbox. Its network reaches only in-scope hosts \
             through a recording proxy; with writes denied, only GET and HEAD get out. Every HTTP \
             exchange it makes is recorded with its own request id, citable in findings. With \
             as_identity, every request it sends carries that test account's session (added by \
             the proxy; you never see it). Returns the exit code, output, and the recorded \
             requests.",
        ));
        tools.push(BetaTool::for_type::<BrowseInput>("browse").description(
            "Open an in-scope page in a real browser (headless Chromium in the sandbox), \
             optionally click, type and navigate, and record every request the page makes, \
             including the API calls a JavaScript app sends. Returns the final page (title, \
             text, links, forms, console errors) and the recorded requests with their ids. Use \
             it to map single-page apps, find the API behind a UI, and reach what plain \
             requests cannot. With writes denied, clicks that submit are refused at the proxy.",
        ));
    }
    if backend {
        tools.push(
            BetaTool::for_type::<ListUploadsInput>(crate::backend::LIST).description(
                "List the Android apps and compiled programs the operator uploaded to this \
                 session, with the upload_id the analysis tools take.",
            ),
        );
        tools.push(
            BetaTool::for_type::<AnalyzeApkInput>(crate::backend::APK).description(
                "Read an uploaded Android app without running it: manifest, exported components, \
                 deep links, network security settings, hosts, API paths, embedded secrets \
                 (redacted) and native libraries. Sends no traffic.",
            ),
        );
        tools.push(
            BetaTool::for_type::<AnalyzeBinaryInput>(crate::backend::BINARY).description(
                "Summarise an uploaded compiled program, or a library inside an uploaded APK, \
                 with Ghidra: imports, functions worth reading, URLs and secrets (redacted) in \
                 its strings. Runs nothing and sends no traffic; may take minutes.",
            ),
        );
        tools.push(
            BetaTool::for_type::<InspectBinaryInput>(crate::backend::INSPECT).description(
                "Look inside a program analyze_binary has read: search its functions, strings, \
                 imports and exports, rank functions by risk, or decompile functions to C-like \
                 code with their callers, callees and disassembly.",
            ),
        );
        tools.push(
            BetaTool::for_type::<RecordAppCheckInput>(crate::backend::APP_CHECK).description(
                "Settle checks of an uploaded app (c1, c2, ...). They are listed by analyze_apk \
                 with section checks. A check that needs a device can only be left as follow_up \
                 or, if the app has nothing of the kind, not_applicable.",
            ),
        );
        tools.push(
            BetaTool::for_type::<BbotReconInput>(crate::backend::BBOT).description(
                "Broad discovery with bbot: passive scans of public sources, active checks of \
                 in-scope hosts at this run's rate and under its write policy, and loud ones \
                 where this run allows them. In-scope results go into the graph. May take minutes.",
            ),
        );
        tools.push(
            BetaTool::for_type::<FindSubdomainsInput>(crate::backend::SUBDOMAINS).description(
                "Find subdomains with subfinder and crt.sh, without contacting the target. For \
                 when bbot is not installed.",
            ),
        );
        tools.push(
            BetaTool::for_type::<RecordAppRiskInput>(crate::backend::APP_RISK).description(
                "Report a weakness an uploaded Android app itself shows, such as a debuggable \
                 release or allowed cleartext traffic. It is checked against the analysis and \
                 stays unverified. Everything a server does goes through record_finding.",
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
    /// The specialist to work it (see the list); omit to pick by vuln_class, or
    /// "general" for the general worker.
    #[serde(default)]
    pub specialist: Option<String>,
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
    /// Only when hosts or endpoints are still untested: why they need no
    /// testing. It is recorded in the conclusion.
    #[serde(default)]
    pub override_reason: Option<String>,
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
