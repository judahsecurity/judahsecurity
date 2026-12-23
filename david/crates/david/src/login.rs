//! Logging test accounts in with a username and password.
//!
//! David logs every such account in when a run starts (and when a resumed
//! run starts again), before the planner's first round; a worker can ask for
//! a fresh login with `relogin` when a session expires. The model never sees
//! the username field's value in a prompt, nor the password anywhere: both
//! go only into the login request, and the password is scrubbed from what is
//! recorded.
//!
//! - **form**: posts `username_field=...&password_field=...` (plus any extra
//!   fields) to the login URL and keeps the cookies it sets.
//! - **json**: posts the same as a JSON object; keeps the cookies, and with
//!   `token_path` the token found at that path in the answer, sent as
//!   `Authorization: Bearer <token>` (header and scheme configurable).
//! - **browser**: opens the login page in the sandbox's Chromium, fills the
//!   two fields, submits, and keeps the browser's cookies (and, with
//!   `token_path`, that localStorage value as the token). For login pages
//!   with CSRF tokens or JavaScript.
//!
//! Then, with `check_url`, the session is tried on a page only a logged-in
//! account can see, which must contain `check_marker` (default the account's
//! first marker). Without it, the login must at least have set a cookie or
//! a token. A failed login stops the run at the start with the reason: an
//! access-control test with a broken account proves nothing.

use serde_json::Value;

use crate::identities::{Identity, LoginKind};
use crate::net::HttpCall;
use crate::run::Run;

/// Logins per account per run, so a worker cannot loop on relogin.
pub const MAX_LOGINS: u32 = 6;

/// Logs in every account that has a login. Returns what happened, or why
/// one failed.
pub async fn login_all(run: &Run) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    for id in run.identities.all().filter(|i| i.login.is_some()) {
        let msg = login(run, id, None)
            .await
            .map_err(|e| format!("test account {} could not log in: {e}", id.name))?;
        tracing::info!("{msg}");
        run.control.events.thinking("planning", &msg);
        done.push(msg);
    }
    Ok(done)
}

fn in_scope_host(run: &Run, url: &str) -> Result<String, String> {
    let u = url::Url::parse(url).map_err(|e| format!("bad URL {url:?}: {e}"))?;
    let host = u
        .host_str()
        .ok_or_else(|| format!("{url} has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if !run.scope.allows(&host) {
        return Err(format!("{host} is out of scope ({})", run.scope_text));
    }
    Ok(host)
}

/// The value at a dotted path (`data.token`, `tokens.0.value`) as text.
pub fn json_path(body: &str, path: &str) -> Option<String> {
    let mut v: Value = serde_json::from_str(body).ok()?;
    for part in path.split('.').filter(|p| !p.is_empty()) {
        v = match v {
            Value::Object(mut m) => m.remove(part)?,
            Value::Array(mut a) => {
                let i: usize = part.parse().ok()?;
                if i >= a.len() {
                    return None;
                }
                a.swap_remove(i)
            }
            _ => return None,
        };
    }
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Records a login exchange as the account, its secrets (now including the
/// new session) replaced by labels.
fn record(run: &Run, id: &Identity, mut ex: david_core::Exchange) -> String {
    ex.identity = Some(id.name.clone());
    // A request that carried the password keeps its head but not its body,
    // whatever the password's length (scrubbing skips very short values).
    if let Some(l) = &id.login {
        let enc: String = url::form_urlencoded::byte_serialize(l.password.as_bytes()).collect();
        let json = serde_json::to_string(&l.password).unwrap_or_default();
        if let Some((head, body)) = ex.request_raw.split_once("\n\n")
            && (body.contains(&format!("[{}: password]", id.name))
                || [l.password.as_str(), enc.as_str(), json.trim_matches('"')]
                    .iter()
                    .any(|p| !p.is_empty() && body.contains(p)))
        {
            ex.request_raw = format!(
                "{head}\n\n[login credentials for {} are not recorded]",
                id.name
            );
        }
    }
    let secrets = run.identities.secrets();
    ex.request_raw = crate::identities::scrub(&ex.request_raw, &secrets);
    ex.response_head = crate::identities::scrub(&ex.response_head, &secrets);
    ex.response_body = crate::identities::scrub(&ex.response_body, &secrets);
    run.ledger.record(ex)
}

/// Logs one account in and checks the session. Returns a summary without
/// any secret.
pub async fn login(run: &Run, id: &Identity, intent: Option<usize>) -> Result<String, String> {
    let l = id
        .login
        .as_ref()
        .ok_or_else(|| format!("{} has no login configured", id.name))?;
    let mut count = id.login_lock.lock().await;
    if *count >= MAX_LOGINS {
        return Err(format!(
            "{} has already logged in {MAX_LOGINS} times this run",
            id.name
        ));
    }
    *count += 1;
    in_scope_host(run, &l.url)?;
    id.reset_session();

    let mut ids: Vec<String> = Vec::new();
    let mut token: Option<String> = None;
    match l.kind {
        LoginKind::Form | LoginKind::Json => {
            let mut fields = vec![
                (l.username_field.clone(), l.username.clone()),
                (l.password_field.clone(), l.password.clone()),
            ];
            fields.extend(l.extra.iter().cloned());
            let (content_type, body) = if l.kind == LoginKind::Form {
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                for (k, v) in &fields {
                    ser.append_pair(k, v);
                }
                ("application/x-www-form-urlencoded", ser.finish())
            } else {
                let m: serde_json::Map<String, Value> = fields
                    .into_iter()
                    .map(|(k, v)| (k, Value::String(v)))
                    .collect();
                ("application/json", Value::Object(m).to_string())
            };
            let call = HttpCall {
                method: "POST".into(),
                url: l.url.clone(),
                headers: vec![
                    ("Content-Type".into(), content_type.into()),
                    (
                        "Accept".into(),
                        "application/json, text/html;q=0.9, */*;q=0.8".into(),
                    ),
                ],
                body: Some(body),
                redact: run.identities.secrets(),
            };
            let ex = run.net.send(&call, intent).await?;
            let status = ex.status;
            id.absorb_set_cookie(&ex.response_head);
            if let Some(path) = &l.token_path {
                token = json_path(&ex.response_body, path);
            }
            if let Some(t) = &token {
                id.set_login_header(&l.token_header, &header_value(&l.token_scheme, t));
            }
            let rid = record(run, id, ex);
            ids.push(rid.clone());
            match status {
                Some(s) if s < 400 => {}
                Some(s) => return Err(format!("the login was refused with status {s} ({rid})")),
                None => return Err(format!("the login got no answer ({rid})")),
            }
            if let (Some(path), None) = (&l.token_path, &token) {
                return Err(format!("the login answer ({rid}) has no token at {path:?}"));
            }
        }
        LoginKind::Browser => {
            let sandbox = run
                .sandbox
                .as_ref()
                .ok_or("a browser login needs the probe sandbox, which is not configured")?;
            let step =
                |action: &str, selector: &str, value: Option<&str>| crate::tools::BrowseAction {
                    action: action.into(),
                    selector: Some(selector.into()),
                    value: value.map(str::to_string),
                    url: None,
                    ms: None,
                };
            let mut actions = vec![
                step("fill", &l.username_field, Some(&l.username)),
                step("fill", &l.password_field, Some(&l.password)),
            ];
            actions.push(match &l.submit {
                Some(sel) => step("click", sel, None),
                None => step("press", &l.password_field, Some("Enter")),
            });
            let base: Vec<(String, String)> = {
                let mut h = Vec::new();
                id.apply(&mut h);
                h.into_iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                    .flat_map(|(_, v)| {
                        v.split(';')
                            .filter_map(|p| {
                                let (a, b) = p.trim().split_once('=')?;
                                Some((a.to_string(), b.to_string()))
                            })
                            .collect::<Vec<_>>()
                    })
                    .collect()
            };
            let script = crate::browser::script(&crate::browser::Params {
                url: &l.url,
                actions: &actions,
                headers: vec![],
                cookies: base,
                settle_ms: 4_000,
                dump_cookies: true,
                storage_key: l.token_path.as_deref(),
            });
            let rules = run.scope.sandbox_rules();
            // The operator configured this login: its submit may post.
            let job = crate::sandbox::Job {
                command: "",
                script: Some(&script),
                browser: true,
                session: None,
                rules: &rules,
                allow_writes: true,
                timeout_secs: 60.0,
                workspace: "",
            };
            let res = sandbox.run(&job).await?;
            let page = crate::browser::parse(&res.stdout);
            if let Some(p) = &page {
                id.set_cookies(
                    p.cookies
                        .iter()
                        .filter(|c| run.scope.allows(c.domain.trim_start_matches('.')))
                        .map(|c| (c.name.clone(), c.value.clone())),
                );
                if l.token_path.is_some() {
                    token = p.storage.clone().filter(|t| !t.trim().is_empty());
                }
                if let Some(t) = &token {
                    id.set_login_header(&l.token_header, &header_value(&l.token_scheme, t));
                }
            }
            let mut exchanges = Vec::new();
            for raw in &res.exchanges {
                if let Some(ex) = crate::sandbox::to_exchange(raw, intent) {
                    id.absorb_set_cookie(&ex.response_head);
                    exchanges.push(ex);
                }
            }
            for ex in exchanges {
                ids.push(record(run, id, ex));
            }
            let Some(page) = page else {
                return Err(format!(
                    "the browser did not finish the login{}",
                    res.error
                        .as_deref()
                        .map(|e| format!(" (sandbox error: {e})"))
                        .unwrap_or_default()
                ));
            };
            let secrets = run.identities.secrets();
            if let Some(e) = &page.error {
                return Err(crate::identities::scrub(
                    &format!("browser error: {e}"),
                    &secrets,
                ));
            }
            let failed: Vec<&String> = page.steps.iter().filter(|s| s.contains("failed")).collect();
            if !failed.is_empty() {
                let steps = failed
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(crate::identities::scrub(
                    &format!("the login form could not be filled: {steps}"),
                    &secrets,
                ));
            }
            if let (Some(key), None) = (&l.token_path, &token) {
                return Err(format!(
                    "no {key:?} in the page's localStorage after the login"
                ));
            }
        }
    }

    // Does the session work?
    let mut check = String::new();
    if let Some(url) = &l.check_url {
        in_scope_host(run, url)?;
        let mut headers = Vec::new();
        id.apply(&mut headers);
        let call = HttpCall {
            method: "GET".into(),
            url: url.clone(),
            headers,
            body: None,
            redact: run.identities.secrets(),
        };
        let ex = run.net.send(&call, intent).await?;
        id.absorb_set_cookie(&ex.response_head);
        let status = ex.status;
        let found = l
            .check_marker
            .as_ref()
            .map(|m| ex.response_body.contains(m.as_str()));
        let rid = record(run, id, ex);
        ids.push(rid.clone());
        match (status, found) {
            (Some(s), _) if s >= 400 => {
                return Err(format!(
                    "the session does not work: {url} answered {s} ({rid})"
                ));
            }
            (None, _) => return Err(format!("{url} did not answer ({rid})")),
            (_, Some(false)) => {
                return Err(format!(
                    "the session does not work: {url} ({rid}) does not show {:?}",
                    l.check_marker.as_deref().unwrap_or_default()
                ));
            }
            (Some(s), Some(true)) => {
                check = format!("; {url} shows its marker (status {s}, {rid})");
            }
            (Some(s), None) => check = format!("; {url} answered {s} ({rid})"),
        }
    } else if id.cookie_names().is_empty() && token.is_none() {
        return Err(
            "the login set no cookie and no token; add check_url to confirm a session that \
             lives elsewhere"
                .into(),
        );
    }

    let kind = match l.kind {
        LoginKind::Form => "form",
        LoginKind::Json => "json",
        LoginKind::Browser => "browser",
    };
    let mut session = Vec::new();
    let cookies = id.cookie_names();
    if !cookies.is_empty() {
        session.push(format!("cookies {}", cookies.join(", ")));
    }
    if token.is_some() {
        session.push(format!("a token in {}", l.token_header));
    }
    Ok(format!(
        "{} logged in ({kind} login, {}): session is {}{check}",
        id.name,
        ids.join(", "),
        if session.is_empty() {
            "unchanged".into()
        } else {
            session.join(" and ")
        }
    ))
}

fn header_value(scheme: &str, token: &str) -> String {
    if scheme.is_empty() {
        token.to_string()
    } else {
        format!("{scheme} {token}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_tokens_by_path() {
        let b = r#"{"data": {"token": "abc.def"}, "list": [{"v": 7}], "empty": ""}"#;
        assert_eq!(json_path(b, "data.token").as_deref(), Some("abc.def"));
        assert_eq!(json_path(b, "list.0.v").as_deref(), Some("7"));
        assert_eq!(json_path(b, "empty"), None);
        assert_eq!(json_path(b, "data.missing"), None);
        assert_eq!(json_path("not json", "a"), None);
    }
}
