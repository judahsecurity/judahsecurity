//! Tool inputs. Doc comments become the descriptions the model sees.

use anthropic::types::beta::messages::BetaTool;
use schemars::JsonSchema;
use serde::Deserialize;

// ---------- worker tools ----------

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct HeaderInput {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct LogInInput {
    /// Name of the test account.
    pub identity: String,
    /// Page with the sign-in form, or the address of the API that signs in. Leave out to repeat
    /// what worked before.
    #[serde(default)]
    pub url: Option<String>,
    /// For an API: the body, with {{username}} and {{password}} where the values belong, such as
    /// {"email":"{{username}}","password":"{{password}}"}. David puts them in.
    #[serde(default)]
    pub body: Option<String>,
    /// For an API: POST if left out.
    #[serde(default)]
    pub method: Option<String>,
    /// For an API: further headers. Content-Type follows from the body if left out.
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    /// For an API: the field of the answer that holds the token, if David did not find it.
    #[serde(default)]
    pub token_field: Option<String>,
    /// For an API: header that carries the token, if not `Authorization: Bearer <token>`.
    #[serde(default)]
    pub token_header: Option<String>,
    /// For an API: cookie that must carry the token as well.
    #[serde(default)]
    pub token_cookie: Option<String>,
    /// For the browser: steps after opening url, with {{username}} and {{password}} as the text of
    /// fill steps. Only needed where the usual ones fail, such as when the password is asked for on
    /// a second page.
    #[serde(default)]
    pub steps: Vec<david_browser::Step>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AskToSignInInput {
    /// Name of the test account.
    pub identity: String,
    /// The sign-in page, if not the one given with the account.
    #[serde(default)]
    pub url: Option<String>,
    /// Why a person is needed, in one sentence, such as "it asks for a code from an app".
    pub why: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct HttpRequestInput {
    /// HTTP method: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS, TRACE, or any other the test
    /// needs, such as PROPFIND. The write policy decides which are sent.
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
pub struct TestDelayInput {
    /// HTTP method, such as GET or POST.
    pub method: String,
    /// Absolute http or https URL on an in-scope host. Put {{seconds}} in the URL, a header or
    /// the body, inside the payload, such as 1' AND SLEEP({{seconds}})-- - (URL-encoded).
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
pub enum HttpVersion {
    /// HTTP/2 where an https server takes it, else 1.1.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "1.1")]
    One,
    /// Also on an http URL whose server speaks it without TLS.
    #[serde(rename = "2")]
    Two,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TestSmugglingInput {
    /// Absolute http or https URL on an in-scope host. A path that takes POST and answers fast,
    /// such as the start page.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    /// Leave out to test both HTTP/2 and HTTP/1.1 on https, and HTTP/1.1 on http.
    #[serde(default)]
    pub http: HttpVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum InjectionKind {
    Sql,
    Template,
    Command,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TestInjectionInput {
    /// HTTP method, such as GET or POST.
    pub method: String,
    /// Absolute http or https URL on an in-scope host. Put {{value}} once in the URL, a header or
    /// the body, in place of the whole value to test.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// A value that works there and finds something, such as an id that exists.
    pub normal: String,
    /// What to test for. Default sql only.
    #[serde(default)]
    pub kinds: Vec<InjectionKind>,
    /// Write the request in this way, one that try_variants says works.
    #[serde(default)]
    pub through: Option<String>,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TryValuesInput {
    /// HTTP method, such as GET or POST.
    pub method: String,
    /// Absolute http or https URL on an in-scope host. Put {{value}} once in the URL, a header or
    /// the body.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// A value that works there; the others are compared with its answer.
    pub normal: String,
    /// 1 to 25 values. They are encoded for their place.
    pub values: Vec<String>,
    /// Put the values in exactly as given, when you have encoded them yourself.
    #[serde(default)]
    pub raw: bool,
    /// Write the request in this way, one that try_variants says works.
    #[serde(default)]
    pub through: Option<String>,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TryVariantsInput {
    /// HTTP method, such as GET or POST.
    pub method: String,
    /// Absolute http or https URL on an in-scope host. Put {{value}} once in the URL, a header or
    /// the body, in place of the whole value.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
    /// A harmless value that works there.
    pub normal: String,
    /// Another harmless value that gets a different answer, such as another id.
    pub other: String,
    /// The value that the filter refuses.
    pub refused: String,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RawRequestInput {
    /// Absolute http or https URL on an in-scope host. Only says where to connect.
    pub url: String,
    /// The whole request as text: first line, headers, an empty line, body. The path and the
    /// headers, Host included, are sent as they stand here.
    pub request: String,
    /// Bytes to add to the body, if it is not text.
    #[serde(default)]
    pub body_base64: Option<String>,
    /// Change nothing. Otherwise header lines end with CRLF and a missing Content-Length is added.
    #[serde(default)]
    pub exact: bool,
    /// Add the session of this test account.
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TestHostsInput {
    /// Absolute http or https URL on an in-scope host, such as its start page.
    pub url: String,
    /// Names to ask for besides the inner names seen in answers, such as admin.internal.
    #[serde(default)]
    pub names: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TestRefusedPathInput {
    /// Absolute http or https URL of a page that is refused with GET.
    pub url: String,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProbeBodyInput {
    /// HTTP method, such as POST, PUT or PATCH.
    pub method: String,
    /// Absolute http or https URL on an in-scope host.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    /// A JSON object that the endpoint accepts.
    pub body: String,
    /// Fields the client never sends, to see whether the server takes them, such as role or
    /// is_admin.
    #[serde(default)]
    pub extra: Vec<ExtraField>,
    /// Send as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ExtraField {
    pub name: String,
    /// The value as JSON, such as true, 1 or "admin".
    pub value: String,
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
pub struct LookupCveInput {
    /// A published product, such as Apache httpd, nginx or Confluence Server. Never a name that
    /// belongs to the target: this goes to a public service.
    #[serde(default)]
    pub product: Option<String>,
    /// The version seen, such as 2.4.49. It is compared here and not sent.
    #[serde(default)]
    pub version: Option<String>,
    /// One CVE to read in full, such as CVE-2021-41773, instead of a product.
    #[serde(default)]
    pub cve_id: Option<String>,
    /// Show only CVEs whose text contains this, such as a module name.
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
    /// Leave out to use HTTP/2 where an https server takes it.
    #[serde(default)]
    pub http: HttpVersion,
    /// Send every copy as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PrepareInput {
    pub method: String,
    /// Absolute http or https URL on an in-scope host.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadbackInput {
    /// Absolute URL on an in-scope host, read with GET before and after each round, such as the
    /// account or cart. {{value}} in it is that of the round.
    pub url: String,
    #[serde(default)]
    pub headers: Vec<HeaderInput>,
    /// JSON field with a number that the raced request moves, such as "balance", or with a list
    /// that it adds to.
    #[serde(default)]
    pub field: Option<String>,
    /// Instead of field: text to count in the answer, for a page that is not JSON.
    #[serde(default)]
    pub text: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ConfirmRaceInput {
    /// The request to race, as in race_requests. {{value}} in the url, a header or the body is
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
    pub prepare: Vec<PrepareInput>,
    /// JSON field in the answer to the last prepare request that {{value}} takes, such as "code".
    #[serde(default)]
    pub take: Option<String>,
    /// Instead of prepare: at least 8 unused values for {{value}}, such as coupon codes. Each
    /// round uses one up. Half are for this test, half for the proof when you record the finding.
    #[serde(default)]
    pub values: Vec<String>,
    /// Where the server says how much took effect. Give it whenever there is one: code then
    /// judges by it and not by the answers.
    #[serde(default)]
    pub readback: Option<ReadbackInput>,
    /// Leave out to use HTTP/2 where an https server takes it.
    #[serde(default)]
    pub http: HttpVersion,
    /// Send everything as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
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
    /// A client secret that the operator gave is used by itself.
    #[serde(default)]
    pub redeem: bool,
    /// Send the authorization requests as this test account, or "anonymous".
    #[serde(default)]
    pub as_identity: Option<String>,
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
pub struct ListInputsInput {
    /// Only lines that contain this text, such as "/api/users", "POST" or "sqli untested".
    #[serde(default)]
    pub filter: Option<String>,
    /// Only inputs on which something that fits was not tested.
    #[serde(default)]
    pub open_only: bool,
}

const LIST_INPUTS: &str = "List every input of the target seen so far (query, form, JSON, path, \
    cookie, header, file), with the vulnerability classes that fit it and whether the recorded \
    traffic tests them: found, tested, inconclusive, blocked or untested.";

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SweepInputsInput {
    /// Only inputs whose endpoint path or name contains this text.
    #[serde(default)]
    pub filter: Option<String>,
    /// Send as this test account, or "anonymous". Default: whoever sent the input before.
    #[serde(default)]
    pub as_identity: Option<String>,
    /// Also sweep inputs of requests that change data, such as POST. Each is sent about ten
    /// times or more, so leave it out unless the objects this creates do no harm.
    #[serde(default)]
    pub changes_data: bool,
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
    /// What to do once the page has loaded, in order, at most 39 steps. The visit stops at the
    /// first that fails. The page's text and its fields, with selectors, are always returned.
    #[serde(default)]
    pub steps: Vec<david_browser::Step>,
    /// localStorage entries set before the page loads. {token} in a value becomes the
    /// account's token, for apps that keep their session there. Not needed for accounts
    /// that come with their own.
    #[serde(default)]
    pub local_storage: Vec<HeaderInput>,
    /// Lets the page send requests that change data, such as submitting a form. Otherwise
    /// only GET and HEAD leave the browser.
    #[serde(default)]
    pub changes_data: bool,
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
    /// Empty for what test_delay, test_smuggling, confirm_race or conditions in test_injection showed.
    #[serde(default)]
    pub quotes: Vec<String>,
    /// Id of a harmless version of the request, sent to the same endpoint as the same account,
    /// whose normal response does not contain the quotes. Not HEAD or OPTIONS: they never return
    /// the content. For test_delay, test_injection, test_smuggling and confirm_race, the request they name. For something exposed to everyone, a path next to it that does not exist.
    /// Without it a finding stays unverified.
    #[serde(default)]
    pub control_request_id: Option<String>,
    /// Number of the case this answers, such as 3 for c3. Give it if there is one.
    #[serde(default)]
    pub case_id: Option<usize>,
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
    /// Number of the case this answers, such as 3 for c3. Give it if there is one.
    #[serde(default)]
    pub case_id: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordCaseInput {
    /// What might be wrong and what suggests it, such as "XXE in the stock check: it posts XML".
    pub title: String,
    /// Vulnerability class, such as sqli, xss, xxe, csti, vulnerable-component.
    pub vuln_class: String,
    pub host: String,
    /// Path or URL it is about.
    pub endpoint: String,
    #[serde(default)]
    pub parameter: Option<String>,
    /// Only if it cannot be tested in this run: exactly what is missing, such as "needs a POST,
    /// which this run does not allow" or "needs a valid session to compare forged tokens with".
    #[serde(default)]
    pub blocked_reason: Option<String>,
}

const RECORD_CASE: &str = "Note a possible vulnerability, so that it ends in the coverage report \
    as demonstrated, ruled out or blocked. With blocked_reason, record that this run cannot test \
    it, and why: that is not a dead end, and says nothing about whether the weakness is there.";

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FinishIntentInput {
    /// What was tried, what was learned, what was proved, and what is left open.
    pub summary: String,
    /// done if the intent was carried out (whatever the result), failed if it could not be.
    pub status: String,
    /// What you did not test and somebody should, one line each, such as "the PUT method of
    /// /api/orders/{id}". Empty if nothing.
    #[serde(default)]
    pub left_open: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadPlaybookInput {
    /// A name from the list, or a vulnerability class.
    pub name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckJwtInput {
    /// A recorded request that needs a session and carried a JWT, best a GET sent with
    /// as_identity.
    pub request_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckGraphqlInput {
    /// The GraphQL endpoint.
    pub url: String,
    /// Ask as this test account, or "anonymous".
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

pub fn worker_tools(
    sandbox: bool,
    accounts: bool,
    logins: bool,
    person: bool,
    callbacks: bool,
) -> Vec<BetaTool> {
    let mut tools = vec![
        BetaTool::for_type::<HttpRequestInput>("http_request").description(
            "Send one HTTP request to an in-scope host. Redirects are not followed. Returns the \
             request id, status, headers and the first 4,000 bytes of the body; read_response \
             reads or searches the rest.",
        ),
        BetaTool::for_type::<RaceRequestsInput>("race_requests").description(
            "Test a race condition: send identical copies of one request so they reach the server \
             at the same moment, in one packet over HTTP/2 or else by last-byte synchronisation \
             over HTTP/1.1. Each copy is recorded \
             with its own request id. Use it where a server checks then acts (single-use codes, \
             balances, limits, one-time votes); compare the copies' outcomes against what a \
             correct server allows.",
        ),
        BetaTool::for_type::<ConfirmRaceInput>("confirm_race").description(
            "Prove a race condition in code, once race_requests suggests one. In up to 4 rounds \
             the copies are sent one after another, which shows the limit, and then at the same \
             moment; at least two races must let more through than the limit. Every round needs \
             something unused: requests that prepare it, or values you have. With readback, code \
             compares what the server counted before and after each round. It sends up to 80 \
             copies, and record_finding runs it again.",
        ),
        BetaTool::for_type::<CheckOidcInput>("check_oidc").description(
            "Check an OpenID Connect or OAuth provider: reads its metadata and keys, then changes \
             one thing at a time in a working authorization request (redirect_uri, PKCE, response \
             type) and reports what is still accepted, against a control. Reports leads, not \
             findings.",
        ),
        BetaTool::for_type::<TestSmugglingInput>("test_smuggling").description(
            "Test whether a proxy or CDN and the server behind it disagree about where a request \
             ends (request smuggling): HTTP/2 turned into HTTP/1.1 (H2.CL, H2.TE, line breaks in \
             headers), CL.TE and TE.CL with seven ways to hide Transfer-Encoding. Code decides by \
             which requests are left waiting next to a control that is not. No request is \
             smuggled. Needs write permission. Use it once per host that has something in front \
             of it, and again for paths that go to another backend; it takes up to two minutes.",
        ),
        BetaTool::for_type::<TestDelayInput>("test_delay").description(
            "Test a blind injection by time. Write the request once with {{seconds}} where the \
             payload has its delay; it is sent up to 8 times with 0, 2 and 5 seconds in turn, and \
             the answer says whether the time follows the number. That rules out a slow page. Use \
             it where a payload changes nothing visible: SLEEP (MySQL), pg_sleep (PostgreSQL), \
             WAITFOR DELAY '0:0:{{seconds}}' (SQL Server), sleep in a shell or template. The \
             payload must sleep once, not once per row: use (SELECT 1 FROM (SELECT \
             SLEEP({{seconds}}))x), not OR SLEEP({{seconds}}).",
        ),
        BetaTool::for_type::<TestInjectionInput>("test_injection").description(
            "Test one value of a request for SQL, template or command injection. Write the \
             request once with {{value}}; code sends the payloads and decides. SQL: conditions \
             that are true and false in turn, in eight kinds of context, never with OR; template \
             and command: a calculation whose result must appear. Up to 34 requests for sql and \
             10 for each of the others. Use it on parameters that look up or filter something, \
             before writing payloads by hand. It cannot see second-order or purely blind \
             injection; for those use test_delay.",
        ),
        BetaTool::for_type::<TryValuesInput>("try_values").description(
            "Send one request with up to 25 different values in one place and get a table: \
             status, size, how many words differ from the answer to a normal value, new words, \
             and whether the value came back as sent or escaped. One call replaces 25 turns. Use \
             it to see what a parameter accepts or filters: special characters, file paths, \
             other ids, operators.",
        ),
        BetaTool::for_type::<TryVariantsInput>("try_variants").description(
            "When a filter or firewall refuses a value, find a way of writing the request that it \
             does not read and the application does: other encodings and character sets, the \
             parameter given twice, padding, a form as multipart or JSON, small chunks, headers \
             of an inside address. Code checks both sides with two harmless values, in up to 50 \
             requests. Then give the name of one that works as through to test_injection or \
             try_values.",
        ),
        BetaTool::for_type::<RawRequestInput>("raw_request").description(
            "Send one HTTP/1.1 request exactly as you write it, for what http_request cleans up \
             or refuses: paths such as /a/..;/b, another Host, repeated or odd headers, a whole \
             address in the first line. It connects to the host of url only. The request must end \
             in the same place for every server, and a Host outside the scope must be one nobody \
             has on the internet, such as admin.internal or a made-up name ending in .invalid.",
        ),
        BetaTool::for_type::<TestHostsInput>("test_hosts").description(
            "Ask a server for other sites by the Host header: the inner host names that answers \
             gave away, plus the names you give. Code compares each answer with the usual site \
             and with a made-up name, and says if the server repeats the Host it is given.",
        ),
        BetaTool::for_type::<TestRefusedPathInput>("test_refused_path").description(
            "Ask for a page that answers 401, 403, 404 or a redirect in some 23 other ways: \
             encoded, doubled or added slashes and dots, path parameters, X-Original-URL, headers \
             of an inside address. Code tells a page that opens from one the site shows for any \
             path.",
        ),
        BetaTool::for_type::<ProbeBodyInput>("probe_body").description(
            "Find out what a JSON endpoint checks: each field of a working body is left out, \
             sent as null and sent as another type, and fields the client never sends are added \
             one at a time (mass assignment). Up to 40 requests, any of which the endpoint may \
             carry out, so use objects of your own test account. An extra field that is echoed \
             was not necessarily saved: read the object back.",
        ),
        BetaTool::for_type::<CheckJwtInput>("check_jwt").description(
            "Test whether the target checks the JWT it accepts: no token, a wrong signature, alg \
             none, and a token signed with a well-known secret if the real one uses such a secret. \
             Up to 6 requests; you never see the real token.",
        ),
        BetaTool::for_type::<CheckGraphqlInput>("check_graphql").description(
            "Map a GraphQL endpoint: its operations if introspection is open, field-name hints, \
             several operations in one request, and form posts. Sends only queries, at most 6.",
        ),
        BetaTool::for_type::<DiscoverPathsInput>("discover_paths").description(
            "Look for paths that the site's own pages do not name, by requesting a built-in list \
             of common ones under a base URL. It calibrates against a path that cannot exist, so a \
             site that answers 200 to everything is not mistaken for a hit, and adds what it finds \
             to the endpoint map. Read-only; each hit is recorded. Use it once per area.",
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
        BetaTool::for_type::<LookupCveInput>("lookup_cve").description(
            "List published vulnerabilities (CVEs) of a product and version from NVD, with score, \
             whether they are exploited in attacks, and which versions they affect; or read one CVE \
             in full. Sends nothing to the target. Use it when you see a product with its version, \
             plugins and libraries included.",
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
        BetaTool::for_type::<ListInputsInput>("list_inputs").description(LIST_INPUTS),
        BetaTool::for_type::<SweepEndpointsInput>("sweep_endpoints").description(
            "Send one GET to each known read endpoint that nobody has tried, as each identity \
             given, and return a table of status, type, size and the start of the answer. One \
             call replaces dozens of requests. Ids in paths are sent as 1. Paths that sound as if \
             they change something are left out and listed.",
        ),
        BetaTool::for_type::<SweepInputsInput>("sweep_inputs").description(
            "Test every known input that nobody has tested, in one call, for the classes that fit \
             it: SQL injection, reflected XSS, template and command injection, file inclusion, open \
             redirects and, with a callback server, SSRF. A first pass: it returns what looks like \
             a hit, with request ids, and what gave no sign. Call it again while inputs are left. \
             Business logic, access control, NoSQL and uploads are not in it.",
        ),
        BetaTool::for_type::<DnsLookupInput>("dns_lookup")
            .description("Resolve an in-scope host name to its IP addresses."),
        BetaTool::for_type::<ReadPlaybookInput>("read_playbook").description(
            "Read the short working notes on one vulnerability class or kind of target: where to \
             look, what to try first, what proves it.",
        ),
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
        BetaTool::for_type::<RecordCaseInput>("record_case").description(RECORD_CASE),
        BetaTool::for_type::<FinishIntentInput>("finish_intent")
            .description("End this intent with a summary for the planner."),
    ];
    if logins {
        tools.push(BetaTool::for_type::<LogInInput>("log_in").description(
            "Sign in a test account that has a password, or again once its session has expired. \
             With only url, David fills in the page's sign-in form, in a browser if script builds \
             it. For an API give url and body. You never see the password: write {{password}}. \
             Code decides whether it worked. After three refusals the account is left alone.",
        ));
    }
    if person {
        tools.push(BetaTool::for_type::<AskToSignInInput>("ask_to_sign_in").description(
            "Ask a person to sign a test account in by hand, in a browser on their page, and wait \
             up to some minutes. For a sign-in that log_in cannot do: a second factor, a CAPTCHA, \
             an account without a password. Works once for each account; if nobody comes, go on \
             without it.",
        ));
    }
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
        tools.push(
            BetaTool::for_type::<OpenInBrowserInput>("open_in_browser").description(
                "Open a page in a real browser, do steps on it, and see what a visitor sees: text, \
             fields and links, alerts, script errors, and whether script you injected ran. Use it \
             for DOM XSS, stored XSS in a JavaScript app, and anything only the page's own script \
             does. Steps can open, click, fill, press, wait, read, list elements and eval; put steps \
             that depend on each other in one visit, because each starts a new browser. The visit \
             has its own id, citable in a finding; its requests are recorded too. \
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
    /// Id of the follow-up this intent takes on, such as chain:n7, if it does.
    #[serde(default)]
    pub follow_up: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SetObjectivesInput {
    /// Each a question or result that can be shown, such as "Find out whether one customer can
    /// read another's orders". They are added to the ones there are.
    pub objectives: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CloseObjectiveInput {
    /// Its number in the list.
    pub objective: usize,
    /// True if it was reached.
    pub met: bool,
    /// Facts and findings that show it, such as n7. Needed if met.
    #[serde(default)]
    pub evidence: Vec<String>,
    /// If not met: what was tried and why that is enough.
    #[serde(default)]
    pub note: String,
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
    /// Only if David lists open work: why it is right to end without it.
    #[serde(default)]
    pub leave_open: Option<String>,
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
        BetaTool::for_type::<ListInputsInput>("list_inputs").description(LIST_INPUTS),
        BetaTool::for_type::<SetObjectivesInput>("set_objectives").description(
            "Split the goal into up to 10 objectives the run has to answer. Do it in the first \
             round; add more when a fact opens something new.",
        ),
        BetaTool::for_type::<CloseObjectiveInput>("close_objective").description(
            "Close an objective: met, citing the facts or findings that show it, or not met, with \
             the reason. One that asks for an effect on the target needs a confirmed finding.",
        ),
        BetaTool::for_type::<RecordCaseInput>("record_case").description(RECORD_CASE),
        BetaTool::for_type::<UpdatePlanInput>("update_plan")
            .description("Replace your plan notes, which you will see again next round."),
        BetaTool::for_type::<ProveGoalInput>("prove_goal").description(
            "End the engagement with a final summary. Refused while cases, objectives, \
                 follow-ups or unrequested endpoints are open, unless leave_open says why.",
        ),
    ]
}
