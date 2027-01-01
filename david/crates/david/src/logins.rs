//! Keeps David from locking an account the operator gave it. After two refused
//! logins in a row for such an account, further ones are not sent for a while.
//! Accounts the run registered itself, and other names, are not held.

use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use regex::Regex;
use serde_json::Value;

const REFUSED_MAX: usize = 2;
const HOLD: Duration = Duration::from_secs(30 * 60);

static PASSWORD_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:.*[._\-\[])?(?:pass|passwd|password|passphrase|pwd|pin|passcode|user_?pass(?:word)?|login_?password|j_password)\]?$")
        .expect("valid pattern")
});
static FORM_PART: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)name="([^"]{1,100})"[^\r\n]*(?:\r\n[^\r\n]+)*\r\n\r\n([^\r]{0,300})\r\n--"#)
        .expect("valid pattern")
});

#[derive(Default)]
struct Count {
    refused: usize,
    /// Sent and not answered yet.
    open: usize,
    last: Option<Instant>,
    /// Hashes of passwords the target took.
    good: HashSet<u64>,
}

type Key = (String, String);

#[derive(Default)]
pub struct LoginGuard {
    /// Lower-cased names of the accounts to protect.
    names: Mutex<HashSet<String>>,
    counts: Arc<Mutex<HashMap<Key, Count>>>,
}

/// Logins that are on their way. Dropped without an answer, they count as
/// neither refused nor accepted.
pub struct Sent {
    counts: Arc<Mutex<HashMap<Key, Count>>>,
    key: Key,
    password: u64,
    basic: bool,
    copies: usize,
}

impl Sent {
    /// Notes one answer.
    pub fn answered(&self, status: Option<u16>) {
        let mut all = self.counts.lock().expect("logins poisoned");
        let c = all.entry(self.key.clone()).or_default();
        match status {
            Some(401) => c.refused += 1,
            // With Basic the password was right, and the page is not for them.
            Some(403) if !self.basic => c.refused += 1,
            Some(200..=299) => {
                c.refused = 0;
                c.good.insert(self.password);
            }
            _ => {}
        }
        c.last = Some(Instant::now());
    }
}

impl Drop for Sent {
    fn drop(&mut self) {
        if let Ok(mut all) = self.counts.lock()
            && let Some(c) = all.get_mut(&self.key)
        {
            c.open = c.open.saturating_sub(self.copies);
        }
    }
}

/// Hosts of one owner often check the same directory.
fn site(host: &str) -> String {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    let mut parts: Vec<&str> = host.rsplit('.').take(2).collect();
    parts.reverse();
    parts.join(".")
}

fn walk(v: &Value, name: &str, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(o) => o.iter().for_each(|(k, v)| walk(v, k, out)),
        Value::Array(a) => a.iter().for_each(|v| walk(v, name, out)),
        Value::String(s) => out.push((name.into(), s.clone())),
        Value::Number(n) => out.push((name.into(), n.to_string())),
        _ => {}
    }
}

impl LoginGuard {
    pub fn protect(&self, names: impl IntoIterator<Item = String>) {
        let mut mine = self.names.lock().expect("logins poisoned");
        mine.extend(
            names
                .into_iter()
                .map(|n| n.trim().to_lowercase())
                .filter(|n| n.len() >= 3),
        );
    }

    /// The protected account, the password and whether it is HTTP Basic.
    fn login(
        &self,
        query: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Option<(String, String, bool)> {
        let names = self.names.lock().expect("logins poisoned");
        if names.is_empty() {
            return None;
        }
        for (_, v) in headers
            .iter()
            .filter(|(k, _)| k.trim().eq_ignore_ascii_case("authorization"))
        {
            let text = v
                .trim()
                .split_once(' ')
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
                .and_then(|(_, b)| {
                    base64::engine::general_purpose::STANDARD
                        .decode(b.trim())
                        .ok()
                })
                .map(|b| String::from_utf8_lossy(&b).into_owned());
            if let Some((user, password)) = text.as_deref().and_then(|t| t.split_once(':'))
                && names.contains(&user.to_lowercase())
            {
                return Some((user.to_lowercase(), password.into(), true));
            }
        }
        let form = |b: &[u8]| -> Vec<(String, String)> {
            url::form_urlencoded::parse(b).into_owned().collect()
        };
        let mut fields = form(query.as_bytes());
        if let Some(body) = body.filter(|b| b.len() < 256 * 1024) {
            if let Ok(doc) = serde_json::from_slice::<Value>(body) {
                walk(&doc, "", &mut fields);
            } else if body.starts_with(b"--") {
                let text = String::from_utf8_lossy(body);
                fields.extend(
                    FORM_PART
                        .captures_iter(&text)
                        .map(|c| (c[1].to_string(), c[2].to_string())),
                );
            } else {
                fields.extend(form(body));
            }
        }
        let account = fields
            .iter()
            .map(|(_, v)| v.trim().to_lowercase())
            .find(|v| names.contains(v))?;
        let password = fields.iter().find(|(k, _)| PASSWORD_FIELD.is_match(k))?;
        Some((account, password.1.clone(), false))
    }

    /// Called before a request is sent `copies` times. `Err` if it is a login
    /// that could lock a protected account.
    pub fn begin(
        &self,
        host: &str,
        query: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        copies: usize,
    ) -> Result<Option<Sent>, String> {
        let Some((account, password, basic)) = self.login(query, headers, body) else {
            return Ok(None);
        };
        let mut h = DefaultHasher::new();
        password.hash(&mut h);
        let password = h.finish();
        let key = (site(host), account.clone());
        let mut all = self.counts.lock().expect("logins poisoned");
        let c = all.entry(key.clone()).or_default();
        if c.last.is_some_and(|t| t.elapsed() > HOLD) {
            // One may go out now and then.
            c.refused = c.refused.min(REFUSED_MAX - 1);
        }
        if !c.good.contains(&password) && c.refused + c.open + copies > REFUSED_MAX {
            return Err(format!(
                "nothing was sent: this is a login to {account}, an account the operator gave, and \
                 {} were refused or are unanswered. More wrong passwords could lock it. Use its \
                 session with as_identity, or test logins with an account you registered yourself",
                c.refused + c.open
            ));
        }
        c.open += copies;
        Ok(Some(Sent {
            counts: self.counts.clone(),
            key,
            password,
            basic,
            copies,
        }))
    }

    /// The same for a request written out by hand.
    pub fn begin_raw(&self, host: &str, text: &str) -> Result<Option<Sent>, String> {
        let (head, body) = text
            .split_once("\r\n\r\n")
            .or_else(|| text.split_once("\n\n"))
            .unwrap_or((text, ""));
        let mut lines = head.lines();
        let target = lines.next().unwrap_or_default();
        let query = target
            .split_whitespace()
            .nth(1)
            .and_then(|t| t.split_once('?'))
            .map_or("", |(_, q)| q);
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().into(), v.trim().into()))
            .collect();
        self.begin(host, query, &headers, Some(body.trim_end().as_bytes()), 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> LoginGuard {
        let g = LoginGuard::default();
        g.protect(["alice@shop.example".to_string()]);
        g
    }

    fn json(user: &str, password: &str) -> Vec<u8> {
        serde_json::json!({"email": user, "password": password})
            .to_string()
            .into_bytes()
    }

    #[test]
    fn two_refusals_hold_a_given_account() {
        let g = guard();
        let try_it = |host: &str, user: &str, p: &str, status| {
            let s = g.begin(host, "", &[], Some(&json(user, p)), 1)?;
            if let Some(s) = s {
                s.answered(Some(status));
            }
            Ok::<_, String>(())
        };
        let alice = "Alice@shop.example";
        try_it("app.shop.example", alice, "a", 401).unwrap();
        try_it("app.shop.example", alice, "b", 200).unwrap();
        try_it("app.shop.example", alice, "c", 401).unwrap();
        try_it("api.shop.example", alice, "d", 403).unwrap();
        let e = try_it("app.shop.example", alice, "e", 401).unwrap_err();
        assert!(e.contains("could lock it") && !e.contains("\"e\""), "{e}");
        // The password that worked, another host and another name are free.
        try_it("app.shop.example", alice, "b", 200).unwrap();
        for _ in 0..5 {
            try_it("app.shop.example", "mine@x.example", "z", 401).unwrap();
        }
        try_it("other.example", alice, "e", 401).unwrap();
    }

    #[test]
    fn logins_are_recognised_in_every_form() {
        let g = guard();
        let basic = base64::engine::general_purpose::STANDARD.encode("alice@shop.example:x");
        let h = vec![("Authorization".to_string(), format!("Basic {basic}"))];
        assert!(g.login("", &h, None).unwrap().2);
        let form = b"user=alice%40shop.example&user_password=x";
        assert!(g.login("", &[], Some(form)).is_some());
        assert!(g.login("u=alice@shop.example&pwd=x", &[], None).is_some());
        let multi = b"--b\r\nContent-Disposition: form-data; name=\"u\"\r\n\r\nalice@shop.example\r\n--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nx\r\n--b--\r\n";
        assert!(g.login("", &[], Some(multi)).is_some());
        // Naming the account is no login.
        assert!(g.login("q=alice@shop.example", &[], None).is_none());
        // Copies that could be too many are refused as a whole.
        let b = json("alice@shop.example", "x");
        assert!(g.begin("h.example", "", &[], Some(&b), 3).is_err());
        let open = g.begin("h.example", "", &[], Some(&b), 2).unwrap();
        assert!(g.begin("h.example", "", &[], Some(&b), 1).is_err());
        drop(open);
        assert!(g.begin("h.example", "", &[], Some(&b), 1).is_ok());
        let raw = "POST /l HTTP/1.1\r\nHost: h\r\n\r\nu=alice@shop.example&password=x";
        assert!(g.begin_raw("h.example", raw).unwrap().is_some());
    }
}
