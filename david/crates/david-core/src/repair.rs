//! Why a proof failed when it was sent again.
//!
//! A repeat often fails for a reason that has nothing to do with the
//! vulnerability: the session ended, a form token was used up, a filter
//! answered. This compares the two answers and names one cause, so a worker
//! fixes its evidence rather than dropping a real finding or retrying blindly.

use crate::evidence::Exchange;

fn header<'a>(ex: &'a Exchange, name: &str) -> Option<&'a str> {
    ex.response_head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim())
}

fn to_login(ex: &Exchange) -> bool {
    matches!(ex.status, Some(301..=303 | 307 | 308))
        && header(ex, "location").is_some_and(|l| {
            let l = l.to_ascii_lowercase();
            ["login", "signin", "sign-in", "/auth", "sso"]
                .iter()
                .any(|w| l.contains(w))
        })
}

/// Name of a one-time form token in the request, if it carries one.
fn form_token(ex: &Exchange) -> Option<String> {
    let query = ex.url.split_once('?').map_or("", |(_, q)| q);
    let body = ex
        .replay
        .as_ref()
        .and_then(|r| r.body.as_deref())
        .unwrap_or("");
    let headers = ex.replay.iter().flat_map(|r| &r.headers).map(|(k, _)| k);
    query
        .split('&')
        .chain(body.split(['&', ',', '{', '\n'].as_slice()))
        .filter_map(|p| p.split(['=', ':'].as_slice()).next())
        .map(|n| n.trim().trim_matches('"').to_string())
        .chain(headers.cloned())
        .find(|n| {
            let n = n.to_ascii_lowercase();
            n.len() < 60
                && ["csrf", "xsrf", "authenticity_token", "nonce", "viewstate"]
                    .iter()
                    .any(|w| n.contains(w))
        })
}

/// The fixed part of `quote` around numbers and codes that change, if the
/// text holds it with other values in their place.
fn fixed_part(quote: &str, text: &str) -> Option<String> {
    let changes = |w: &str| w.chars().any(|c| c.is_ascii_digit());
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    for w in quote.split_inclusive(|c: char| !c.is_ascii_alphanumeric()) {
        if changes(w) {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push_str(w);
        }
    }
    if parts.is_empty() {
        return None;
    }
    parts.push(cur);
    parts
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| p.len() >= crate::evidence::MIN_QUOTE_LEN && text.contains(p.as_str()))
        .max_by_key(String::len)
}

/// What most likely made the repeat of a proof differ, and what to do.
/// `None` when nothing but the vulnerability explains it.
pub fn why_not(original: &Exchange, repeat: &Exchange, quotes: &[String]) -> Option<String> {
    if quotes.iter().all(|q| repeat.contains(q)) {
        return None;
    }
    let Some(status) = repeat.status else {
        return Some(
            "the repeat got no response at all. Check that the host still answers, then record \
             the finding again"
                .into(),
        );
    };
    let was = original.status.unwrap_or_default();
    let changed = status != was;
    if changed && (status == 401 || to_login(repeat)) && !to_login(original) {
        return Some(match &original.identity {
            Some(name) => format!(
                "the session of {name} ended between the two requests. Log in again, save the \
                 account under the same name, send the proof once more and cite the new request"
            ),
            None => "the repeat was sent without a valid session. Save the account with \
                     save_identity and send the proof with as_identity, so the session is added \
                     to every repeat"
                .into(),
        });
    }
    if changed && matches!(status, 429 | 503) {
        return Some(format!(
            "the server is limiting requests ({status}). Wait before recording the finding again; \
             nothing about the vulnerability changed"
        ));
    }
    if changed
        && matches!(status, 400 | 403 | 419 | 422)
        && let Some(name) = form_token(original)
    {
        return Some(format!(
            "the request carries {name}, which the server probably accepts only once. Look for a \
             request without such a token that shows the same, or try whether it is checked at \
             all; if neither works, record the finding and explain it"
        ));
    }
    if changed && matches!(status, 403 | 406) {
        return Some(format!(
            "the repeat was refused ({status}) where the first request was not: a filter may have \
             noticed the payload. Try a plainer form of it, sent once"
        ));
    }
    if changed && matches!(status, 404 | 409 | 410) {
        return Some(format!(
            "the repeat got {status}: the first request may have used up or changed what it needs. \
             Create that again, and cite a request that only reads the result"
        ));
    }
    if !changed
        && let Some(part) = quotes
            .iter()
            .find_map(|q| fixed_part(q, &repeat.response_body))
    {
        return Some(format!(
            "the quote holds a value that changes with every response. Quote only the fixed part: \
             {part:?}"
        ));
    }
    changed.then(|| {
        format!("the repeat got status {status} and the first request {was}. Find out what changed")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::Replayable;

    fn ex(status: u16, head: &str, body: &str) -> Exchange {
        serde_json::from_value(serde_json::json!({
            "id": "r1", "intent": null, "method": "POST", "url": "https://a.test/x?id=1",
            "host": "a.test", "request_raw": "", "status": status,
            "response_head": format!("HTTP/1.1 {status} X\n{head}"), "response_body": body,
            "body_truncated": false, "error": null, "elapsed_ms": 1,
            "at": "2026-01-01T00:00:00Z"
        }))
        .unwrap()
    }

    fn why(a: &Exchange, b: &Exchange, quote: &str) -> String {
        why_not(a, b, &[quote.to_string()]).unwrap_or_default()
    }

    #[test]
    fn an_ended_session_is_recognised() {
        let mut a = ex(200, "", "secret order");
        let login = ex(302, "Location: /login?next=/x", "");
        assert!(why(&a, &login, "secret order").contains("save_identity"));
        a.identity = Some("alice".into());
        assert!(why(&a, &ex(401, "", "no"), "secret order").contains("session of alice ended"));
    }

    #[test]
    fn a_used_form_token_is_named() {
        let mut a = ex(200, "", "changed it");
        a.replay = Some(Replayable::new(vec![], Some(b"name=x&csrf_token=abc")));
        assert!(why(&a, &ex(403, "", "bad token"), "changed it").contains("csrf_token"));
        // Without one, a refusal points to a filter.
        a.replay = None;
        assert!(why(&a, &ex(403, "", "blocked"), "changed it").contains("filter"));
    }

    #[test]
    fn a_quote_that_changes_is_cut_to_its_fixed_part() {
        let a = ex(200, "", "Welcome back admin, session 8812 active");
        let b = ex(200, "", "Welcome back admin, session 9034 active");
        let w = why(&a, &b, "Welcome back admin, session 8812");
        assert!(w.contains("\"Welcome back admin, session\""), "{w}");
    }

    #[test]
    fn a_real_difference_is_not_explained_away() {
        let a = ex(200, "", "error in your SQL syntax");
        assert_eq!(
            why_not(&a, &ex(200, "", "all fine"), &["error in your SQL".into()]),
            None
        );
        assert_eq!(why_not(&a, &a, &["error in your SQL".into()]), None);
    }
}
