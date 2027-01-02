//! Signs in the recorded traffic that a host is a honeypot.
//!
//! Nothing is sent for this. An exposed `.git`, `.env` or backup is never a
//! sign: those are usually real findings. What counts is content no real
//! server would have, and it is judged by code, so a page cannot talk the
//! model into or out of it.

use std::collections::{BTreeMap, BTreeSet};

use crate::evidence::Exchange;

/// Bytes of a response that are looked at.
const LOOK_MAX: usize = 128 * 1024;
/// Different made-up logins that must all work before it counts as a sign.
const LOGINS_MIN: usize = 3;
/// Rival products on one host that count as a sign, and as a strong one.
const PRODUCTS_MIN: usize = 3;
const PRODUCTS_MANY: usize = 5;

/// Text in the login page of a gateway product. Each sits alone at a network's
/// edge. These are parts of the page's code and not names, which a list of
/// links or a manual would also contain.
const PRODUCTS: &[(&str, &[&str])] = &[
    (
        "Citrix Gateway",
        &[
            "/vpn/js/rdx/",
            "<title>Citrix Gateway</title>",
            "<title>NetScaler Gateway</title>",
        ],
    ),
    (
        "GlobalProtect",
        &[
            "<title>GlobalProtect Portal</title>",
            "/global-protect/portal/",
        ],
    ),
    ("FortiGate", &["/remote/fgt_lang", "fgt_lang?lang="]),
    ("Ivanti Connect Secure", &["/dana-na/"]),
    ("F5 BIG-IP", &["<title>BIG-IP", "/tmui/"]),
    (
        "SonicWall",
        &["<title>SonicWall", "SonicWALL - Virtual Office"],
    ),
    ("Cisco ASA", &["/+CSCOE+/", "/+CSCOU+/"]),
    (
        "Zyxel",
        &["/zld_product_spec.js", "/ext-js/app/common/zyFunction.js"],
    ),
    ("Sophos Firewall", &["/webconsole/webpages/"]),
    (
        "Check Point",
        &["/sslvpn/Login/Login", "<title>Check Point Mobile"],
    ),
    ("VMware vCenter", &["ID_VC_Welcome", "/vsphere-client/"]),
    (
        "Outlook Web App",
        &["/owa/auth/logon.aspx", "/owa/auth/15."],
    ),
];

/// Pages some honeypots ship with: every text must be there.
const DEFAULT_PAGES: &[(&str, &[&str])] = &[
    ("Conpot", &["Technodrome", "Siemens"]),
    (
        "Glastopf",
        &["Please post your comments for the blog", "Blog Comments"],
    ),
];

#[derive(Debug, Default)]
struct Login {
    asks: bool,
    refused: bool,
    accepted: BTreeSet<String>,
}

#[derive(Debug, Default)]
struct Clues {
    products: BTreeSet<&'static str>,
    default_page: Option<&'static str>,
    /// Pages that ask for HTTP Basic logins, by URL without the query.
    logins: BTreeMap<String, Login>,
}

/// A host that looks like a honeypot, and why in David's own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suspect {
    pub host: String,
    pub reasons: Vec<String>,
}

/// What the traffic so far has shown. It is rebuilt from the ledger, so it is
/// not part of a saved run.
#[derive(Debug, Default)]
pub struct Watch {
    seen: usize,
    hosts: BTreeMap<String, Clues>,
}

impl Watch {
    /// Exchanges read so far: the ledger's next ones are new.
    pub fn seen(&self) -> usize {
        self.seen
    }

    pub fn read(&mut self, ex: &Exchange) {
        self.seen += 1;
        let Some(status) = ex.status else { return };
        // A visit gathers several requests, and a callback is not an answer.
        if ex.visit.is_some() || ex.received.is_some() {
            return;
        }
        let clues = self.hosts.entry(ex.host.clone()).or_default();

        let mut end = ex.response_body.len().min(LOOK_MAX);
        while !ex.response_body.is_char_boundary(end) {
            end -= 1;
        }
        let body = &ex.response_body[..end];
        for (name, marks) in PRODUCTS {
            // A page that repeats the address it was asked for proves nothing.
            if !clues.products.contains(name)
                && marks
                    .iter()
                    .any(|m| body.contains(m) && !ex.request_raw.contains(m))
            {
                clues.products.insert(name);
            }
        }
        if clues.default_page.is_none() {
            clues.default_page = DEFAULT_PAGES
                .iter()
                .find(|(_, texts)| texts.iter().all(|t| body.contains(t)))
                .map(|(name, _)| *name);
        }

        // Only logins the model made up: a test account is meant to work.
        if ex.identity.is_some() {
            return;
        }
        let page = ex.url.split(['?', '#']).next().unwrap_or_default();
        match sent_header(ex, "authorization") {
            None if status == 401 && asks_for_basic(ex) => {
                clues.logins.entry(page.to_string()).or_default().asks = true;
            }
            Some(sent) if is_basic(sent) => {
                let login = clues.logins.entry(page.to_string()).or_default();
                match status {
                    200..=399 => {
                        login.accepted.insert(sent.to_string());
                    }
                    401 | 403 => login.refused = true,
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// Hosts with enough signs, with the reasons.
    pub fn suspects(&self) -> Vec<Suspect> {
        self.hosts
            .iter()
            .filter_map(|(host, c)| {
                let mut reasons = Vec::new();
                let mut enough = false;
                if let Some(name) = c.default_page {
                    enough = true;
                    reasons.push(format!("it serves the page the {name} honeypot ships with"));
                }
                let products = c.products.len();
                if products >= PRODUCTS_MIN {
                    enough |= products >= PRODUCTS_MANY;
                    let names: Vec<&str> = c.products.iter().copied().collect();
                    reasons.push(format!(
                        "it claims to be {products} rival gateway products: {}",
                        names.join(", ")
                    ));
                }
                if c.logins
                    .values()
                    .any(|l| l.asks && !l.refused && l.accepted.len() >= LOGINS_MIN)
                {
                    enough = true;
                    reasons.push(format!(
                        "a login page accepted {LOGINS_MIN} or more different made-up logins and \
                         refused none (a broken login check does this too)"
                    ));
                }
                enough.then(|| Suspect {
                    host: host.clone(),
                    reasons,
                })
            })
            .collect()
    }
}

fn sent_header<'a>(ex: &'a Exchange, name: &str) -> Option<&'a str> {
    ex.request_raw
        .lines()
        .skip(1)
        .take_while(|l| !l.trim().is_empty())
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

fn is_basic(value: &str) -> bool {
    value
        .get(..6)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic "))
}

fn asks_for_basic(ex: &Exchange) -> bool {
    ex.response_head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .any(|(k, v)| {
            k.eq_ignore_ascii_case("www-authenticate")
                && v.trim()
                    .get(..5)
                    .is_some_and(|s| s.eq_ignore_ascii_case("basic"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(path: &str, auth: Option<&str>, status: u16, body: &str) -> Exchange {
        let sent = auth
            .map(|a| format!("Authorization: Basic {a}\n"))
            .unwrap_or_default();
        Exchange {
            timed: None,
            probe: None,
            desync: None,
            race: None,
            id: String::new(),
            intent: None,
            method: "GET".into(),
            url: format!("https://app.example.com{path}"),
            host: "app.example.com".into(),
            request_raw: format!("GET {path} HTTP/1.1\nhost: app.example.com\n{sent}\n"),
            status: Some(status),
            response_head: "HTTP/1.1\nwww-authenticate: Basic realm=\"x\"\n".into(),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: None,
            replay: None,
            visit: None,
            callback: None,
            received: None,
            at: chrono::Utc::now(),
        }
    }

    fn judge(exchanges: &[Exchange]) -> Vec<Suspect> {
        let mut w = Watch::default();
        for e in exchanges {
            w.read(e);
        }
        assert_eq!(w.seen(), exchanges.len());
        w.suspects()
    }

    #[test]
    fn exposed_files_are_findings_and_not_signs() {
        let found = judge(&[
            page(
                "/.git/config",
                None,
                200,
                "[core]\nrepositoryformatversion = 0",
            ),
            page("/.env", None, 200, "DB_PASSWORD=hunter2"),
            page("/backup.sql", None, 200, "CREATE TABLE users"),
            page(
                "/blog",
                None,
                200,
                "How we run Cowrie, Conpot and other honeypots",
            ),
        ]);
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn a_page_that_is_every_gateway_at_once() {
        let all = "<title>GlobalProtect Portal</title> <a href=/dana-na/> /remote/fgt_lang \
                   /+CSCOE+/logon.html /tmui/login.jsp";
        let found = judge(&[page("/", None, 200, all)]);
        assert_eq!(found.len(), 1);
        assert!(found[0].reasons[0].contains("5 rival"), "{found:?}");
        // One gateway, or a portal in front of a few, is ordinary.
        assert!(judge(&[page("/", None, 200, "/dana-na/ /tmui/ /remote/fgt_lang")]).is_empty());
    }

    #[test]
    fn addresses_a_page_repeats_do_not_count() {
        let paths = [
            "/dana-na/",
            "/tmui/",
            "/+CSCOE+/",
            "/remote/fgt_lang",
            "/global-protect/portal/",
        ];
        let echoes: Vec<Exchange> = paths
            .iter()
            .map(|p| page(p, None, 404, &format!("{p} was not found")))
            .collect();
        assert!(judge(&echoes).is_empty());
    }

    #[test]
    fn a_login_that_takes_anything() {
        let mut sent = vec![page("/admin", None, 401, "")];
        for a in ["YTph", "Yjpi", "Yzpj"] {
            sent.push(page("/admin?x=1", Some(a), 200, "welcome"));
        }
        assert_eq!(judge(&sent).len(), 1);
        // The same login three times is one login.
        let same: Vec<Exchange> = std::iter::once(page("/admin", None, 401, ""))
            .chain((0..3).map(|_| page("/admin", Some("YTph"), 200, "")))
            .collect();
        assert!(judge(&same).is_empty());
        // One refusal shows that logins are checked.
        sent.push(page("/admin", Some("ZDpk"), 401, ""));
        assert!(judge(&sent).is_empty());
        // A page that never asked for a login ignores the header.
        let open: Vec<Exchange> = ["YTph", "Yjpi", "Yzpj"]
            .iter()
            .map(|a| page("/", Some(a), 200, ""))
            .collect();
        assert!(judge(&open).is_empty());
    }

    #[test]
    fn a_shipped_page_and_a_long_multibyte_body() {
        let found = judge(&[page("/", None, 200, "Siemens, SIMATIC S7-200 Technodrome")]);
        assert!(found[0].reasons[0].contains("Conpot"));
        assert!(judge(&[page("/", None, 200, &"é€".repeat(LOOK_MAX))]).is_empty());
    }
}
