//! Blind vulnerabilities, from the first request to a retest, against targets
//! that really sleep and really contact a callback server.
//!
//! The callback server is a stand-in that speaks Interactsh's protocol. With
//! `DAVID_INTERACTSH_SERVER` set to an interactsh-server binary, the same test
//! runs against that too.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use aws_lc_rs::cipher::{AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PublicEncryptingKey};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use super::proof::{http, one_worker_in, unverified};
use super::resume::{dispatch, dry, finish_worker, fresh_dir, llm, params};
use super::*;
use crate::oast::{Oast, OastConfig, Pace};
use crate::retest::{Request, retest};
use david_core::blind::Callbacks;
use david_core::proof::Verdict;

const DOMAIN: &str = "oast.test";
const TOKEN: &str = "server-token-of-24-characters";

/// A public key, a secret and what waits to be fetched.
type Registered = (String, String, Vec<Value>);

/// A stand-in for Interactsh.
#[derive(Default)]
struct Fake {
    known: Mutex<HashMap<String, Registered>>,
    old_cipher: AtomicBool,
    registrations: std::sync::atomic::AtomicUsize,
}

impl Fake {
    fn contact(&self, host: &str, protocol: &str) {
        let Some(id) = host.strip_suffix(&format!(".{DOMAIN}")) else {
            return;
        };
        let mut known = self.known.lock().unwrap();
        if let Some(k) = known.get_mut(&id[..20]) {
            k.2.push(json!({
                "protocol": protocol, "unique-id": id, "full-id": id,
                "raw-request": format!("contact with {id}"),
                "remote-address": "127.0.0.1", "timestamp": chrono::Utc::now(),
            }));
        }
    }

    fn sealed(&self, public: &str, items: &[Value]) -> Value {
        let pem = String::from_utf8(BASE64.decode(public).unwrap()).unwrap();
        assert!(pem.starts_with("-----BEGIN RSA PUBLIC KEY-----\n"));
        let der: String = pem.lines().filter(|l| !l.starts_with('-')).collect();
        let public = PublicEncryptingKey::from_der(&BASE64.decode(der).unwrap()).unwrap();
        let rsa = OaepPublicEncryptingKey::new(public).unwrap();
        let key = [7u8; 32];
        let mut wrapped = vec![0; rsa.ciphertext_size()];
        rsa.encrypt(&OAEP_SHA256_MGF1SHA256, &key, &mut wrapped, None)
            .unwrap();
        let data: Vec<String> = items
            .iter()
            .map(|i| {
                let bound = UnboundCipherKey::new(&AES_256, &key).unwrap();
                let aes = if self.old_cipher.load(Ordering::SeqCst) {
                    EncryptingKey::cfb128(bound)
                } else {
                    EncryptingKey::ctr(bound)
                };
                let iv = [9u8; 16];
                let mut text = i.to_string().into_bytes();
                aes.unwrap()
                    .less_safe_encrypt(&mut text, EncryptionContext::Iv128(FixedLength::from(iv)))
                    .unwrap();
                BASE64.encode([&iv[..], &text].concat())
            })
            .collect();
        json!({ "data": data, "aes_key": BASE64.encode(wrapped), "extra": null })
    }
}

type Shared = State<Arc<Fake>>;

fn allowed(h: &HeaderMap) -> Result<(), StatusCode> {
    let ok = h.get("authorization").is_some_and(|v| v == TOKEN);
    ok.then_some(()).ok_or(StatusCode::UNAUTHORIZED)
}

async fn spawn(app: Router) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

async fn fake_server() -> (Arc<Fake>, SocketAddr) {
    let register = async |State(f): Shared, h: HeaderMap, Json(b): Json<Value>| {
        allowed(&h)?;
        f.registrations.fetch_add(1, Ordering::SeqCst);
        let s = |k: &str| b[k].as_str().unwrap().to_string();
        let entry = (s("public-key"), s("secret-key"), Vec::new());
        f.known.lock().unwrap().insert(s("correlation-id"), entry);
        Ok::<_, StatusCode>(Json(json!({ "message": "registration successful" })))
    };
    let poll = async |State(f): Shared, h: HeaderMap, q: Query<HashMap<String, String>>| {
        allowed(&h)?;
        let (public, items) = {
            let mut known = f.known.lock().unwrap();
            let k = known.get_mut(&q["id"]).ok_or(StatusCode::BAD_REQUEST)?;
            assert_eq!(k.1, q["secret"]);
            (k.0.clone(), std::mem::take(&mut k.2))
        };
        Ok::<_, StatusCode>(Json(f.sealed(&public, &items)))
    };
    let deregister = async |State(f): Shared, Json(b): Json<Value>| {
        let id = b["correlation-id"].as_str().unwrap();
        f.known.lock().unwrap().remove(id);
    };
    let lookup = async |State(f): Shared, host: String| f.contact(&host, "dns");
    let other = async |State(f): Shared, h: HeaderMap| {
        assert!(!h.contains_key("authorization"), "the token is not leaked");
        f.contact(h["host"].to_str().unwrap(), "http");
        "ok"
    };
    let fake = Arc::new(Fake::default());
    let app = Router::new()
        .route("/register", post(register))
        .route("/poll", get(poll))
        .route("/deregister", post(deregister))
        .route("/fake-lookup", post(lookup))
        .fallback(other)
        .with_state(fake.clone());
    (fake, spawn(app).await)
}

/// How the target reaches the callback server. The names do not resolve in a
/// test, so it connects to the server's address and names the host.
#[derive(Clone, Copy)]
struct Reach {
    http: SocketAddr,
    /// The real server's DNS port.
    dns: Option<SocketAddr>,
}

impl Reach {
    async fn get(self, url: &str) {
        let Ok(url) = url::Url::parse(url) else {
            return;
        };
        let host = url.host_str().unwrap_or_default().to_string();
        let _ = reqwest::Client::new()
            .get(format!("http://{}/", self.http))
            .header("host", host)
            .send()
            .await;
    }

    async fn lookup(self, host: &str) {
        let Some(dns) = self.dns else {
            let url = format!("http://{}/fake-lookup", self.http);
            let sent = reqwest::Client::new().post(url).body(host.to_string());
            sent.send().await.unwrap();
            return;
        };
        let mut q = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in host.split('.') {
            q.push(label.len() as u8);
            q.extend(label.bytes());
        }
        q.extend([0, 0, 1, 0, 1]);
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(&q, dns).await.unwrap();
    }
}

/// `/fetch?u=` requests the URL it is given, `/ping?host=` runs what follows a
/// semicolon, `/item?id=` sleeps when told to by SQL. None of it shows in the
/// response. `fixed` repairs all of them.
async fn blind_target(reach: Reach, fixed: Arc<AtomicBool>) -> String {
    let fetch = {
        let fixed = fixed.clone();
        async move |q: Query<HashMap<String, String>>| {
            if let Some(u) = q.get("u").filter(|_| !fixed.load(Ordering::SeqCst)) {
                let u = u.clone();
                tokio::spawn(async move { reach.get(&u).await });
            }
            "queued"
        }
    };
    let ping = {
        let fixed = fixed.clone();
        async move |q: Query<HashMap<String, String>>| {
            if let Some((_, cmd)) = q["host"].split_once(";nslookup ")
                && !fixed.load(Ordering::SeqCst)
            {
                reach.lookup(cmd.trim()).await;
            }
            "done"
        }
    };
    let item = async move |q: Query<HashMap<String, String>>| {
        let n = q["id"].split("SLEEP(").nth(1).and_then(|r| {
            let n = r.split(')').next()?;
            n.parse::<u64>().ok()
        });
        if let Some(n) = n.filter(|_| !fixed.load(Ordering::SeqCst)) {
            tokio::time::sleep(Duration::from_secs(n)).await;
        }
        "one item"
    };
    let app = Router::new()
        .route("/fetch", get(fetch))
        .route("/ping", get(ping))
        .route("/item", get(item));
    format!("http://{}", spawn(app).await)
}

fn config(server: SocketAddr) -> OastConfig {
    let s = |t: &str| Some(t.to_string());
    let mut c = OastConfig::optional(s(&format!("http://{server}")), s(DOMAIN), s(TOKEN))
        .unwrap()
        .unwrap();
    c.pace = Pace {
        poll: Duration::from_millis(50),
        min_wait: Duration::from_millis(500),
        max_wait: Duration::from_secs(2),
        control: Duration::from_millis(400),
    };
    c
}

fn blind(id: &str, class: &str, proof: &str, control: &str) -> Reply {
    reply(tool_use(
        id,
        "record_finding",
        json!({
            "title": format!("Blind {class}"), "severity": "high", "vuln_type": class,
            "host": "127.0.0.1", "description": "d", "reproduction": "r",
            "request_ids": [proof], "control_request_id": control
        }),
    ))
}

fn check(id: &str, request: &str) -> Reply {
    let input = json!({ "request_id": request, "wait_seconds": 5 });
    reply(tool_use(id, "check_callbacks", input))
}

/// SSRF by an HTTP callback and command injection by a DNS lookup: found,
/// confirmed with new hosts, saved, and told apart from the repaired target.
async fn callbacks_from_start_to_retest(name: &str, server: SocketAddr, reach: Reach) {
    let fixed = Arc::new(AtomicBool::new(false));
    let url = blind_target(reach, fixed.clone()).await;
    let dir = fresh_dir(name);
    let mock = MockHttpClient::new();
    let get = |id, path: &str| http(id, "GET", format!("{url}{path}"));
    script(
        &mock,
        vec![
            dispatch("p1", "Test it", "127.0.0.1"),
            reply(end_turn("p2", "ok")),
            reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
        ],
        vec![
            get("w1", "/fetch?u=http://{{CALLBACK}}/a"),
            check("w2", "r1"),
            get("w3", "/fetch?u=1&unused=http://{{CALLBACK}}/a"),
            blind("w4", "ssrf", "r1", "r2"),
            get("w5", "/ping?host=;nslookup%20{{CALLBACK}}"),
            check("w6", "r5"),
            get("w7", "/ping?host=nslookup%20{{CALLBACK}}"),
            blind("w8", "command injection", "r5", "r6"),
            // A lookup alone does not show request forgery.
            blind("w9", "ssrf", "r5", "r6"),
            finish_worker("w10"),
        ],
    );
    let mut p = params(name, &dir, WritePolicy::Deny);
    p.oast = Some(config(server));
    let none = crate::events::Events::none();
    let run = crate::setup::build_run(p, llm(&mock), None, dry(), none)
        .await
        .unwrap();
    run_to_end(&run).await;

    let told: Vec<String> = requests_of(&mock, "You are a worker")
        .iter()
        .map(Value::to_string)
        .collect();
    assert!(told[0].contains("check_callbacks") && told[0].contains("write {{CALLBACK}}"));
    assert!(told[2].contains("CONTACTED: the host of r1"), "{}", told[2]);
    assert!(told[2].contains("- http from 127.0.0.1"), "{}", told[2]);
    assert!(told[4].contains("caused a callback"), "{}", told[4]);
    assert!(told[6].contains("- dns from 127.0.0.1"), "{}", told[6]);
    assert!(told[8].contains("CONFIRMED"), "{}", told[8]);
    assert!(told[9].contains("only looked up in DNS"), "{}", told[9]);
    {
        let f = run.findings.lock().unwrap();
        assert_eq!(f[0].verification, Verification::Verified);
        assert_eq!(f[1].verification, Verification::Verified);
        let checks = &f[0].proof.as_ref().unwrap().checks;
        assert_eq!(checks.len(), 2);
        let sent = |id: &str| run.ledger.get(id).unwrap().url;
        assert_ne!(sent("r1"), sent(checks[0].repeat.as_deref().unwrap()));
        let v = david_judah::to_unified(&f[0], "t", &|id| run.ledger.get(id), "x");
        assert_eq!(v["confidence"], "confirmed");
        assert_eq!(v["raw_data"]["evidence"], json!([]), "nothing to compare");
    }
    let state = std::fs::read_to_string(dir.join("state.json")).unwrap();
    assert!(!state.contains(TOKEN));
    drop(run);

    let request = |oast| Request {
        dir: dir.clone(),
        findings: vec!["n2".into(), "n3".into()],
        by: "tester".into(),
        identities: Default::default(),
        judah: dry(),
        oast,
    };
    let verdicts = async |oast| -> Vec<(Verdict, String)> {
        let done = retest(request(oast)).await.unwrap();
        done.into_iter()
            .map(|(_, r)| (r.verdict, r.reason))
            .collect()
    };
    for (v, why) in verdicts(Some(config(server))).await {
        assert_eq!(v, Verdict::Reproduced, "{why}");
    }
    let (v, why) = verdicts(None).await.remove(0);
    assert_eq!(v, Verdict::Inconclusive);
    assert!(why.contains("not configured"), "{why}");
    fixed.store(true, Ordering::SeqCst);
    for (v, why) in verdicts(Some(config(server))).await {
        assert_eq!(v, Verdict::Fixed, "{why}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn callbacks_are_found_confirmed_and_retested() {
    let (fake, server) = fake_server().await;
    let reach = Reach {
        http: server,
        dns: None,
    };
    callbacks_from_start_to_retest("blind-callbacks", server, reach).await;
    assert!(fake.known.lock().unwrap().is_empty(), "it signed off");
}

struct Running(std::process::Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn callbacks_through_our_own_server() {
    use crate::callback_server::{CallbackServer, Listeners, ServerConfig, serve};
    let any: SocketAddr = ([127, 0, 0, 1], 0).into();
    let l = Listeners::bind(any, any, any).await.unwrap();
    let api = l.api.local_addr().unwrap();
    let reach = Reach {
        http: l.http.local_addr().unwrap(),
        dns: Some(l.dns_udp.local_addr().unwrap()),
    };
    let server = CallbackServer::new(ServerConfig {
        domain: DOMAIN.into(),
        public_ip: [127, 0, 0, 1].into(),
        token: TOKEN.into(),
        behind_proxy: false,
    });
    tokio::spawn(serve(server.unwrap(), l));
    callbacks_from_start_to_retest("blind-own", api, reach).await;

    // The open listener has no API, and the API wants the token.
    let get = async |to: SocketAddr, path: &str| {
        let r = reqwest::get(format!("http://{to}/{path}")).await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    };
    let poll = "poll?id=a&secret=b";
    let open = get(reach.http, poll).await;
    assert_eq!(open, get(reach.http, "").await, "nothing to see");
    assert_eq!(get(api, poll).await.0, 401);
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[tokio::test]
async fn callbacks_through_a_real_interactsh_server() {
    let Ok(binary) = std::env::var("DAVID_INTERACTSH_SERVER") else {
        eprintln!("skipped: DAVID_INTERACTSH_SERVER is not set");
        return;
    };
    let home = fresh_dir("blind-real-home");
    std::fs::create_dir_all(&home).unwrap();
    let (web, dns) = (free_port(), free_port());
    let mut cmd = std::process::Command::new(binary);
    cmd.args(["-domain", DOMAIN, "-ip", "127.0.0.1", "-listen-ip"])
        .args(["127.0.0.1", "-skip-acme", "-duc", "-token", TOKEN])
        .args(["-http-port", &web.to_string()])
        .args(["-dns-port", &dns.to_string()]);
    for other in ["https", "smtp", "smtps", "smtp-autotls", "ldap"] {
        cmd.args([format!("-{other}-port"), free_port().to_string()]);
    }
    let _server = Running(cmd.env("HOME", &home).spawn().unwrap());
    let addr = |port| SocketAddr::from(([127, 0, 0, 1], port));
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr(web)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let reach = Reach {
        http: addr(web),
        dns: Some(addr(dns)),
    };
    callbacks_from_start_to_retest("blind-real", addr(web), reach).await;
    std::fs::remove_dir_all(home).unwrap();
}

#[tokio::test]
async fn a_target_that_contacts_every_host_it_sees_is_not_confirmed() {
    let (_fake, server) = fake_server().await;
    let reach = Reach {
        http: server,
        dns: None,
    };
    // Like a filter that visits any URL in a request, whatever parameter.
    let any = async move |uri: axum::http::Uri| {
        let query = uri.query().unwrap_or_default().to_string();
        for part in query.split('&').filter_map(|p| p.split_once("=http")) {
            reach.get(&format!("http{}", part.1)).await;
        }
        "ok"
    };
    let url = format!("http://{}", spawn(Router::new().fallback(any)).await);
    let steps = vec![
        http("w1", "GET", format!("{url}/a?u=http://{{{{CALLBACK}}}}/")),
        check("w2", "r1"),
        http("w3", "GET", format!("{url}/a?x=http://{{{{CALLBACK}}}}/")),
        blind("w4", "ssrf", "r1", "r2"),
        finish_worker("w5"),
    ];
    // Nobody polled between r2 and the finding: only the check notices it.
    let (run, _) = one_worker_in(steps, |s| s.oast = Some(config(server))).await;
    let why = unverified(&run);
    assert!(why.contains("the harmless request got http"), "{why}");
}

#[tokio::test]
async fn a_blind_injection_is_confirmed_by_time_and_a_slow_page_is_not() {
    let nowhere = Reach {
        http: ([127, 0, 0, 1], 9).into(),
        dns: None,
    };
    let fixed = Arc::new(AtomicBool::new(false));
    let url = blind_target(nowhere, fixed.clone()).await;
    let delay = |id: &str, q: &str| {
        let input = json!({ "method": "GET", "url": format!("{url}/item?id={q}") });
        reply(tool_use(id, "test_delay", input))
    };
    let steps = vec![
        delay("w1", "1"),
        delay("w2", "{{SECONDS}}"),
        delay("w3", "1%20{{SECONDS}}"),
        http(
            "w4",
            "GET",
            format!("{url}/fetch?u=http://{{{{CALLBACK}}}}/"),
        ),
        delay("w5", "1'%20AND%20SLEEP({{SECONDS}})--"),
        blind("w6", "sqli", "r8", "r4"),
        finish_worker("w7"),
    ];
    let (run, told) = one_worker_in(steps, |_| ()).await;
    assert!(!told[0].contains("new_callback_host"));
    assert!(told[1].contains("put {{SECONDS}} where"), "{}", told[1]);
    assert!(told[2].contains("whole value of a parameter"));
    assert!(told[3].contains("NO DELAY"), "{}", told[3]);
    assert!(told[4].contains("no callback server is configured"));
    assert!(told[5].contains("FOLLOWS"), "{}", told[5]);
    assert!(told[6].contains("CONFIRMED"), "{}", told[6]);
    let f = run.findings.lock().unwrap()[0].clone();
    assert_eq!(f.proof.as_ref().unwrap().checks.len(), 8);
    assert_eq!(run.ledger.len(), 3 + 8 + 8);

    // The same check after a repair.
    fixed.store(true, Ordering::SeqCst);
    let plan = david_core::blind::AnyPlan::new(
        &run.ledger,
        &run.callbacks,
        &f.request_ids,
        &f.quotes,
        f.control_id.as_deref(),
        &f.vuln_type,
    )
    .unwrap();
    let r = run.checker(None).check(&plan).await;
    assert_eq!(r.verdict, Verdict::Fixed, "{}", r.reason);
    assert_eq!(r.checks.len(), 3, "it stops at the first delay");
}

/// A callback that comes when its worker is gone reaches the planner.
#[tokio::test]
async fn a_late_callback_reaches_the_planner() {
    let (fake, server) = fake_server().await;
    let late = Arc::new(Mutex::new(String::new()));
    let (url, _) = {
        let late = late.clone();
        serve(move |path| {
            let host = path.split("http://").nth(1).unwrap_or_default();
            *late.lock().unwrap() = host.trim_end_matches('/').into();
            (200, "text/plain", "stored".into())
        })
        .await
    };
    let mock = MockHttpClient::new();
    let (asked, contacted) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let mut last = finish_worker("w2");
    (last.signal, last.wait_for) = (Some(asked.clone()), Some(contacted.clone()));
    script(
        &mock,
        vec![
            dispatch("p1", "Test it", "127.0.0.1"),
            reply(end_turn("p2", "ok")),
            reply(tool_use("p3", "prove_goal", json!({ "summary": "done" }))),
        ],
        vec![
            http(
                "w1",
                "GET",
                format!("{url}/save?u=http://{{{{CALLBACK}}}}/"),
            ),
            last,
        ],
    );
    tokio::spawn(async move {
        asked.notified().await;
        fake.contact(&late.lock().unwrap(), "http");
        contacted.notify_one();
    });
    // The mock's own client does not wait for a reply that is held back.
    let client = Client::builder()
        .api_key("test-key")
        .http_client(mock.clone())
        .build()
        .unwrap();
    let mut setup = Setup::new(client);
    setup.oast = Some(config(server));
    let run = make_run(setup);
    crate::engine::execute(run.clone()).await.unwrap();
    let rounds = requests_of(&mock, "You are the planner");
    let text = rounds.last().unwrap().to_string();
    assert!(text.contains("LATE CALLBACKS"), "{text}");
    assert!(
        text.contains("the host of r1 (intent n1): http from"),
        "{text}"
    );
}

#[tokio::test]
async fn the_callback_server_may_be_old_forgetful_or_wrong() {
    let (fake, server) = fake_server().await;
    let oast = Oast::new(config(server)).unwrap();
    let book = Callbacks::default();
    oast.poll(&book).await.unwrap();
    assert_eq!(
        fake.registrations.load(Ordering::SeqCst),
        0,
        "nothing to ask"
    );

    let host = oast.issue(&book, None, "r1").await.unwrap();
    assert_eq!(host.len(), 33 + 1 + DOMAIN.len());
    fake.old_cipher.store(true, Ordering::SeqCst);
    fake.contact(&host, "http");
    oast.poll(&book).await.unwrap();
    assert_eq!(book.hits(&host).len(), 1, "an older server's cipher");
    assert_eq!(book.hits(&host)[0].protocol, "http");

    fake.known.lock().unwrap().clear();
    oast.poll(&book).await.unwrap();
    fake.contact(&host, "dns");
    oast.poll(&book).await.unwrap();
    assert_eq!(book.hits(&host).len(), 2, "the names outlive a restart");
    assert_eq!(fake.registrations.load(Ordering::SeqCst), 2);
    oast.works(&book).await.unwrap();

    let s = |t: &str| Some(t.to_string());
    let with = |url: String, token| {
        let c = OastConfig::optional(Some(url), s(DOMAIN), s(token));
        Oast::new(c.unwrap().unwrap()).unwrap()
    };
    let refused = with(format!("http://{server}"), "wrong");
    let e = refused.issue(&book, None, "x").await.unwrap_err();
    assert!(e.contains("refused the token"), "{e}");
    let gone = with(format!("http://127.0.0.1:{}", free_port()), TOKEN);
    let e = gone.issue(&book, None, "x").await.unwrap_err();
    assert!(e.contains("cannot be reached") && !e.contains(TOKEN), "{e}");
}

#[test]
fn callback_server_settings() {
    let s = |t: &str| Some(t.to_string());
    let of = |server: &str, domain: Option<String>| OastConfig::optional(s(server), domain, None);
    assert!(OastConfig::optional(None, None, None).unwrap().is_none());
    assert!(of("  ", s("x.test")).unwrap().is_none());
    let c = of("oast.example.com", s("")).unwrap().unwrap();
    assert_eq!(c.domain(), "oast.example.com");
    let c = of("http://interactsh:8080", s("Cb.Example.com."));
    assert_eq!(c.unwrap().unwrap().domain(), "cb.example.com");
    for bad in [
        "ftp://oast.example.com",
        "https://token@oast.example.com",
        "http://10.0.0.5",
        "https://",
    ] {
        assert!(of(bad, None).is_err(), "{bad}");
    }
}
