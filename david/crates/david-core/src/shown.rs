//! Whether cited responses can show what a finding claims, beyond holding its
//! quotes: a comparison that could have shown the quotes, a script that would
//! run, and more than a site's own source code.

use crate::dedup::normalize_class;
use crate::evidence::{Exchange, TrafficLedger};
use crate::proof::Proof;

fn content_type(ex: &Exchange) -> String {
    ex.header("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Why the control's response could not have held the quotes whatever the
/// application does, which makes their absence mean nothing. `None` if it could.
pub fn control_says_nothing(proofs: &[Proof], control: &Exchange) -> Option<String> {
    let is = |m: &str| control.method.eq_ignore_ascii_case(m);
    let same_method = proofs
        .iter()
        .any(|p| p.original.method.eq_ignore_ascii_case(&control.method));
    if !same_method && (is("HEAD") || is("OPTIONS") || is("TRACE")) {
        return Some(format!(
            "the answer to {} never holds the page's content",
            control.method.to_ascii_uppercase()
        ));
    }
    if proofs.iter().any(|p| p.original.visit.is_some()) {
        if control.visit.is_none() {
            return Some(
                "the proof is a page opened in a browser, and this is not; open a harmless \
                 version of the page the same way"
                    .into(),
            );
        }
        if let Some(e) = &control.error {
            return Some(format!("the visit did not work: {e}"));
        }
    }
    if proofs.iter().any(|p| p.original.timing.is_some()) {
        if !control.timing.as_ref().is_some_and(|t| t.control) {
            return Some(
                "the proof is a measurement of response times; give the control measurement that \
                 check_timing named with it"
                    .into(),
            );
        }
        if let Some(e) = &control.error {
            return Some(format!("the measurement did not work: {e}"));
        }
    }
    if proofs.iter().any(|p| p.original.received.is_some()) {
        if control.callback.is_none() {
            return Some(
                "the proof is a callback, and this request carried no callback address. Send one \
                 that has {{callback_url}} too, but where the weakness cannot use it, such as \
                 without the characters that make the payload run or in another parameter"
                    .into(),
            );
        }
        // Whether a callback came is all that is compared.
        if proofs.iter().all(|p| p.original.received.is_some()) {
            return None;
        }
    }
    let in_body = proofs.iter().any(|p| {
        p.quotes
            .iter()
            .any(|q| !p.original.response_head.contains(q))
    });
    if !in_body {
        return None;
    }
    if control.status == Some(206) {
        return Some("it returned only a part of the content".into());
    }
    if control.body_truncated {
        return Some("its response is too long to be sure the quotes are missing".into());
    }
    // An empty refusal (401, 403, a redirect to the login) is an answer.
    if matches!(control.status, Some(200..=299 | 304)) && control.response_body.trim().is_empty() {
        return Some("its response is empty".into());
    }
    None
}

fn is_xss(vuln_type: &str) -> bool {
    normalize_class(vuln_type).as_deref() == Some("xss")
        || vuln_type
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|w| w.eq_ignore_ascii_case("xss"))
}

/// Classes whose vulnerability can be that a file's text is readable.
fn is_about_reading(vuln_type: &str) -> bool {
    let class = normalize_class(vuln_type).unwrap_or_default();
    class == "lfi"
        || [
            "disclosure",
            "exposure",
            "leak",
            "secret",
            "hardcoded",
            "traversal",
        ]
        .iter()
        .any(|w| class.contains(w))
}

fn is_script_file(ex: &Exchange) -> bool {
    let t = content_type(ex);
    t.contains("javascript") || t.contains("ecmascript") || t.contains("text/css")
}

/// Whether the proofs show a vulnerability of this class at all.
pub fn class_is_shown(
    ledger: &TrafficLedger,
    proofs: &[Proof],
    vuln_type: &str,
) -> Result<(), String> {
    if proofs.iter().any(|p| p.original.timing.is_some()) {
        let runs_input = matches!(
            normalize_class(vuln_type).as_deref(),
            Some("sqli" | "nosqli" | "rce" | "ssti" | "deserialization")
        );
        if !runs_input {
            return Err(
                "a delay that follows the payload shows that the target runs the input: SQL or \
                 NoSQL injection, command or code execution, or template injection. It does not \
                 show any other class"
                    .into(),
            );
        }
        if !proofs.iter().any(|p| p.original.delay_shown()) {
            return Err("the cited measurement did not show a delay".into());
        }
    }
    if is_xss(vuln_type) {
        return xss_is_shown(ledger, proofs);
    }
    if !is_about_reading(vuln_type) && proofs.iter().all(|p| is_script_file(&p.original)) {
        return Err(
            "the quotes are from the site's script files, which show what the code says, not what \
             an attacker can do. Cite a request that uses the weakness"
                .into(),
        );
    }
    Ok(())
}

fn xss_is_shown(ledger: &TrafficLedger, proofs: &[Proof]) -> Result<(), String> {
    if proofs.iter().any(|p| p.original.script_ran()) {
        return Ok(());
    }
    let pages: Vec<&Proof> = proofs.iter().filter(|p| is_page(&p.original)).collect();
    if pages.is_empty() {
        return Err(
            "no cited response is a page a browser would run: source code and JSON do not show \
             XSS. Cite the HTML response that holds your payload unescaped. If only the site's own \
             script puts it into the page (DOM XSS, or stored data shown by a JavaScript app), \
             that needs a browser: cite a visit in which your script ran. A run without a \
             browser cannot show it, so it stays unverified"
                .into(),
        );
    }
    let sent = ledger.map(sent_text);
    let was_sent = |q: &str| sent.iter().flatten().any(|s| s.contains(q));
    let shown = pages.iter().any(|p| {
        p.quotes
            .iter()
            .any(|q| was_sent(q) && runs_in(&p.original.response_body, q))
    });
    if shown {
        return Ok(());
    }
    Err(
        "no quote is a payload you sent that comes back in the page where a browser would run it. \
         Quote the payload itself, exactly as sent and unescaped, such as <img src=x \
         onerror=alert(1)>"
            .into(),
    )
}

/// Whether a browser would show the response as a page.
fn is_page(ex: &Exchange) -> bool {
    let t = content_type(ex);
    let attached = ex
        .header("content-disposition")
        .is_some_and(|d| d.to_ascii_lowercase().starts_with("attachment"));
    !attached && (t.contains("html") || t.contains("svg") || t.contains("xml"))
}

/// What a request sent, as the application reads it: raw, percent-decoded, and
/// the text values of a JSON body.
fn sent_text(ex: &Exchange) -> Vec<String> {
    let raw = &ex.request_raw;
    let mut out = vec![
        raw.clone(),
        percent_decode(raw),
        percent_decode(&raw.replace('+', " ")),
    ];
    let body = match &ex.replay {
        Some(r) => r.body.as_deref(),
        None => raw.split_once("\n\n").map(|(_, b)| b),
    };
    if let Some(v) = body.and_then(|b| serde_json::from_str(b).ok()) {
        texts(&v, &mut out);
    }
    out
}

fn texts(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|v| texts(v, out)),
        serde_json::Value::Object(o) => o.values().for_each(|v| texts(v, out)),
        _ => {}
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let digit = |i: usize| b.get(i).and_then(|c| (*c as char).to_digit(16));
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], digit(i + 1), digit(i + 2)) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether text placed in a page could run there: it opens a tag, or it leaves
/// a quoted value inside a tag or a script.
fn runs_in(page: &str, text: &str) -> bool {
    let b = text.as_bytes();
    let opens_tag = b
        .windows(2)
        .any(|w| w[0] == b'<' && (w[1].is_ascii_alphabetic() || w[1] == b'/'));
    let leaves_quote = text.contains(['"', '\'', '`']);
    let script_url = text.to_ascii_lowercase().contains("javascript:");
    let lower = page.to_ascii_lowercase();
    page.match_indices(text).any(|(at, _)| {
        let before = &lower[..at];
        // Later opened than closed: the position is inside.
        let inside = |open: &str, close: &str| before.rfind(open) > before.rfind(close);
        let in_script = inside("<script", "</script");
        let in_tag = inside("<", ">");
        let inert = ["textarea", "title", "noscript", "style"]
            .iter()
            .any(|t| inside(&format!("<{t}"), &format!("</{t}")))
            || inside("<!--", "-->");
        if inert && !(text.contains("</") || text.contains("-->")) {
            return false;
        }
        // In a quoted attribute a tag is only text, unless the quote is left.
        if in_tag && !in_script {
            return leaves_quote || script_url;
        }
        if in_script {
            return leaves_quote || lower[at..].starts_with("</script");
        }
        opens_tag
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::Replayable;
    use crate::proof::Plan;
    use chrono::Utc;

    const HTML: &str = "text/html; charset=utf-8";
    const IMG: &str = "<img src=x onerror=alert(1)>";

    fn ex(method: &str, path: &str, status: u16, ctype: &str, body: &str) -> Exchange {
        let url = format!("https://a.example.com{path}");
        Exchange {
            id: String::new(),
            intent: None,
            method: method.into(),
            url,
            host: "a.example.com".into(),
            request_raw: format!("{method} {path} HTTP/1.1\nhost: a.example.com\n\n"),
            status: Some(status),
            response_head: format!("HTTP/1.1 {status}\ncontent-type: {ctype}\n"),
            response_body: body.into(),
            body_truncated: false,
            error: None,
            elapsed_ms: 1,
            identity: None,
            replay: Some(Replayable::default()),
            visit: None,
            timing: None,
            callback: None,
            received: None,
            at: Utc::now(),
        }
    }

    /// The plan for a finding that cites all but the last exchange, which is
    /// its control.
    fn plan(class: &str, quote: &str, list: Vec<Exchange>) -> Result<Plan, String> {
        let l = TrafficLedger::new();
        let n = list.len();
        for e in list {
            l.record(e);
        }
        let ids: Vec<String> = (1..n).map(|i| format!("r{i}")).collect();
        Plan::for_class(&l, &ids, &[quote.into()], Some(&format!("r{n}")), class)
    }

    fn refused(class: &str, quote: &str, list: Vec<Exchange>, why: &str) {
        let e = plan(class, quote, list).unwrap_err();
        assert!(e.contains(why), "{e}");
    }

    #[test]
    fn a_control_must_be_able_to_show_the_quote() {
        let class = "info-disclosure";
        let q = "password_hash";
        let leak = || {
            ex(
                "GET",
                "/rest/memories",
                200,
                "application/json",
                r#"{"password_hash":"6edd"}"#,
            )
        };
        let with = |c: Exchange| vec![leak(), c];
        for m in ["HEAD", "OPTIONS"] {
            refused(
                class,
                q,
                with(ex(m, "/rest/memories", 200, "application/json", "")),
                "never holds the page's content",
            );
        }
        let mut part = ex("GET", "/rest/memories", 206, "application/json", "{\"a\"");
        part.request_raw.push_str("range: bytes=0-3");
        part.replay = Some(Replayable {
            headers: vec![("Range".into(), "bytes=0-3".into())],
            ..Default::default()
        });
        refused(class, q, with(part), "only a part");
        let mut long = ex("GET", "/rest/other", 200, "application/json", "{}");
        long.body_truncated = true;
        refused(class, q, with(long), "too long");
        refused(
            class,
            q,
            with(ex("GET", "/rest/other", 200, "text/html", " ")),
            "is empty",
        );
        // What the message recommends, and an empty refusal, both work.
        for c in [
            ex("GET", "/rest/nothing-here", 404, HTML, "Not found"),
            ex("GET", "/rest/memories?x=1", 403, HTML, ""),
        ] {
            assert!(plan(class, q, with(c)).is_ok());
        }
    }

    #[test]
    fn a_quoted_header_needs_no_body() {
        let redirect = |to: &str, status| {
            let mut e = ex("GET", &format!("/go?to={to}"), status, HTML, "");
            e.response_head.push_str(&format!("location: {to}\n"));
            e
        };
        assert!(
            plan(
                "open-redirect",
                "location: https://evil.example",
                vec![
                    redirect("https://evil.example", 302),
                    redirect("/home", 200)
                ],
            )
            .is_ok()
        );
    }

    #[test]
    fn the_control_is_held_to_it_when_sent_again() {
        let leak = ex("GET", "/rest/memories", 200, "text/plain", "password_hash");
        let control = ex("GET", "/rest/other", 200, "text/plain", "hello");
        let p = plan(
            "info-disclosure",
            "password_hash",
            vec![leak.clone(), control.clone()],
        )
        .unwrap();
        let mut empty = control;
        empty.response_body.clear();
        let r = p.judge(&[Ok(leak), Ok(empty)]);
        assert_eq!(r.verdict, crate::proof::Verdict::Inconclusive);
        assert!(r.reason.contains("is empty"), "{}", r.reason);
    }

    #[test]
    fn source_code_is_no_xss() {
        // What a real run cited.
        let js = "application/javascript; charset=UTF-8";
        let sink = "this.searchValue=this.sanitizer.bypassSecurityTrustHtml(t)";
        let list = || {
            vec![
                ex("GET", "/main.js", 200, js, sink),
                ex("GET", "/other.js", 200, js, "x"),
            ]
        };
        for class in ["xss", "DOM XSS", "dom-based-xss"] {
            refused(class, sink, list(), "no cited response is a page");
        }
        refused("misconfig", sink, list(), "script files");
        assert!(plan("info-disclosure", sink, list()).is_ok());
        assert!(plan("hardcoded-secret", sink, list()).is_ok());
    }

    #[test]
    fn a_payload_must_come_back_where_it_runs() {
        let sent = "/s?q=%3Cimg+src=x+onerror=alert(1)%3E";
        let case = |ctype: &str, page: &str, quote: &str| {
            plan(
                "xss",
                quote,
                vec![
                    ex("GET", sent, 200, ctype, page),
                    ex("GET", "/s?q=lamp", 200, HTML, "<p>lamp</p>"),
                ],
            )
        };
        let page = format!("<p>Results for {IMG}</p>");
        assert!(case(HTML, &page, IMG).is_ok());
        let no = |ctype: &str, page: &str, quote: &str, why: &str| {
            let e = case(ctype, page, quote).unwrap_err();
            assert!(e.contains(why), "{e}");
        };
        no(
            "application/json",
            &page,
            IMG,
            "no cited response is a page",
        );
        let run = "where a browser would run it";
        // Escaped, or markup of the site's own.
        no(
            HTML,
            "<p>&lt;img src=x onerror=alert(1)&gt;</p>",
            "img src=x onerror=alert(1)",
            run,
        );
        no(
            HTML,
            "<p>hi</p><script>boot()</script>",
            "<script>boot()",
            run,
        );
        // Text to the browser: a comment, a text box, a quoted value.
        no(HTML, &format!("<!-- {IMG} -->"), IMG, run);
        no(HTML, &format!("<textarea>{IMG}</textarea>"), IMG, run);
        no(HTML, &format!("<input value=\"{IMG}\">"), IMG, run);
    }

    #[test]
    fn payloads_that_leave_a_value_and_stored_ones() {
        let ok = |payload: &str, page: String| {
            let mut save = ex("POST", "/comments", 201, "application/json", "{}");
            save.replay = Some(Replayable {
                headers: Vec::new(),
                body: Some(serde_json::json!({ "comment": { "text": payload } }).to_string()),
                ..Default::default()
            });
            let list = vec![
                save,
                ex("GET", "/comments", 200, HTML, &page),
                ex("GET", "/comments?page=2", 200, HTML, "<p>none</p>"),
            ];
            plan("stored-xss", payload, list).is_ok()
        };
        let attr = "x\" onfocus=alert(1) autofocus \"";
        assert!(ok(attr, format!("<input value=\"{attr}\">")));
        assert!(!ok(attr, format!("<p>{attr}</p>")), "only text there");
        let js = "';alert(1);//";
        assert!(ok(js, format!("<script>var q='{js}';</script>")));
        assert!(!ok(js, format!("<script>a()</script><p>{js}</p>")));
        assert!(ok(
            "javascript:alert(1)",
            "<a href=\"javascript:alert(1)\">x</a>".into()
        ));
        assert!(ok(IMG, format!("<li>{IMG}</li>")));
    }
}
