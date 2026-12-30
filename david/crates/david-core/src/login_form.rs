//! Finds the sign-in form in a page, and tells from what a page asks for
//! whether somebody is signed in.
//!
//! Only what the HTML itself says is read. A form that script builds or sends
//! is left to a browser.

/// A form with one password field that a plain request can send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginForm {
    /// Where it is sent, as written; the page's own address if `None`.
    pub action: Option<String>,
    /// Every field with the value it starts with, in order.
    pub fields: Vec<(String, String)>,
    /// Names of the two fields to fill in.
    pub username: String,
    pub password: String,
}

#[derive(Debug, Default)]
struct Form {
    action: Option<String>,
    post: bool,
    urlencoded: bool,
    inputs: Vec<Input>,
}

#[derive(Debug, Clone)]
struct Input {
    kind: String,
    name: String,
    value: String,
    checked: bool,
    hint: String,
}

/// Bytes of a page that are read.
const SCAN: usize = 512 * 1024;

fn decoded(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest.find(';').filter(|e| *e <= 10);
        let found = end.and_then(|e| {
            let c = match &rest[1..e] {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                n => {
                    let n = n.strip_prefix('#')?;
                    let code = match n.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => n.parse().ok()?,
                    };
                    char::from_u32(code)?
                }
            };
            Some((c, e))
        });
        match found {
            Some((c, e)) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out + rest
}

/// The attributes of a tag, from just after its name, and what follows it.
fn attributes(mut s: &str) -> (Vec<(String, String)>, &str) {
    let mut out = Vec::new();
    loop {
        s = s.trim_start_matches(|c: char| c.is_whitespace() || c == '/');
        if s.is_empty() {
            return (out, s);
        }
        if let Some(after) = s.strip_prefix('>') {
            return (out, after);
        }
        let end = s
            .char_indices()
            .skip(1)
            .find(|(_, c)| c.is_whitespace() || matches!(c, '=' | '>' | '/'))
            .map_or(s.len(), |(i, _)| i);
        let name = s[..end].to_ascii_lowercase();
        s = s[end..].trim_start();
        let Some(after) = s.strip_prefix('=') else {
            out.push((name, String::new()));
            continue;
        };
        let v = after.trim_start();
        let (value, after) = match v.chars().next() {
            Some(q @ ('"' | '\'')) => match v[1..].split_once(q) {
                Some((value, after)) => (value, after),
                None => (&v[1..], ""),
            },
            _ => v.split_at(
                v.find(|c: char| c.is_whitespace() || c == '>')
                    .unwrap_or(v.len()),
            ),
        };
        out.push((name, decoded(value)));
        s = after;
    }
}

/// The page's forms; the last one holds the fields that are in none.
fn forms(html: &str) -> Vec<Form> {
    let mut out: Vec<Form> = Vec::new();
    let mut open: Option<Form> = None;
    let mut loose = Form::default();
    let mut s = &html[..html.floor_char_boundary(SCAN)];
    while let Some(at) = s.find('<') {
        s = &s[at + 1..];
        if let Some(comment) = s.strip_prefix("!--") {
            s = comment.split_once("-->").map_or("", |(_, after)| after);
            continue;
        }
        let end = s
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '/'))
            .unwrap_or(s.len());
        let tag = s[..end].to_ascii_lowercase();
        if !matches!(
            tag.as_str(),
            "form" | "/form" | "input" | "button" | "script" | "style" | "template"
        ) {
            continue;
        }
        let (attrs, after) = attributes(&s[end..]);
        s = after;
        let get = |name: &str| {
            attrs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };
        match tag.as_str() {
            "script" | "style" | "template" => {
                // Text in a script is not part of the page.
                let close = format!("</{tag}");
                let low = s.to_ascii_lowercase();
                s = low.find(&close).map_or("", |i| &s[i..]);
            }
            "form" => {
                out.extend(open.take());
                let kind = get("enctype").unwrap_or_default().to_ascii_lowercase();
                open = Some(Form {
                    action: get("action").filter(|a| !a.trim().is_empty()),
                    post: get("method").is_some_and(|m| m.trim().eq_ignore_ascii_case("post")),
                    urlencoded: kind.is_empty() || kind == "application/x-www-form-urlencoded",
                    inputs: Vec::new(),
                });
            }
            "/form" => out.extend(open.take()),
            _ => {
                let default = if tag == "button" { "submit" } else { "text" };
                let input = Input {
                    kind: get("type")
                        .unwrap_or(default.into())
                        .trim()
                        .to_ascii_lowercase(),
                    name: get("name").unwrap_or_default(),
                    value: get("value").unwrap_or_default(),
                    checked: get("checked").is_some(),
                    hint: ["name", "id", "autocomplete", "placeholder"]
                        .iter()
                        .filter_map(|a| get(a))
                        .collect::<Vec<_>>()
                        .join(" ")
                        .to_ascii_lowercase(),
                };
                open.as_mut().unwrap_or(&mut loose).inputs.push(input);
            }
        }
    }
    out.extend(open);
    out.push(loose);
    out
}

impl Form {
    /// One password field: with two it registers somebody or changes a password.
    fn signs_in(&self) -> bool {
        self.inputs.iter().filter(|i| i.kind == "password").count() == 1
    }
}

/// The sign-in form of a page, if a plain request can send it.
pub fn login_form(html: &str) -> Option<LoginForm> {
    let form = forms(html)
        .into_iter()
        .find(|f| f.signs_in() && f.post && f.urlencoded)?;
    let at = form.inputs.iter().position(|i| i.kind == "password")?;
    let names_user =
        |i: &&Input| matches!(i.kind.as_str(), "text" | "email" | "tel") && !i.name.is_empty();
    let username = form.inputs[..at]
        .iter()
        .rev()
        .find(names_user)
        .or_else(|| form.inputs[at..].iter().find(names_user))?;
    let password = form.inputs[at].name.clone();
    if password.is_empty() {
        return None;
    }
    let mut pressed = false;
    let fields = form
        .inputs
        .iter()
        .filter(|i| !i.name.is_empty())
        .filter(|i| match i.kind.as_str() {
            "checkbox" | "radio" => i.checked,
            // A browser sends the button that was pressed: the first.
            "submit" => !std::mem::replace(&mut pressed, true),
            "button" | "reset" | "image" | "file" => false,
            _ => true,
        })
        .map(|i| {
            let on = i.value.is_empty() && matches!(i.kind.as_str(), "checkbox" | "radio");
            let value = if on { "on".into() } else { i.value.clone() };
            (i.name.clone(), value)
        })
        .collect();
    Some(LoginForm {
        action: form.action,
        fields,
        username: username.name.clone(),
        password,
    })
}

/// Whether the page asks a visitor to sign in.
pub fn asks_password(html: &str) -> bool {
    forms(html).iter().any(Form::signs_in)
}

/// Whether the page asks for a second factor and not for the password.
pub fn asks_code(html: &str) -> bool {
    const HINTS: &[&str] = &[
        "one-time-code",
        "otp",
        "2fa",
        "mfa",
        "totp",
        "two-factor",
        "twofactor",
        "verification-code",
        "verification_code",
        "verificationcode",
        "auth_code",
        "authcode",
    ];
    !asks_password(html)
        && forms(html)
            .iter()
            .flat_map(|f| &f.inputs)
            .any(|i| i.kind != "hidden" && HINTS.iter().any(|h| i.hint.contains(h)))
}

/// Whether the page has one of the usual CAPTCHAs.
pub fn asks_captcha(html: &str) -> bool {
    let low = html[..html.floor_char_boundary(SCAN)].to_ascii_lowercase();
    [
        "g-recaptcha",
        "h-captcha",
        "cf-turnstile",
        "frc-captcha",
        "geetest",
    ]
    .iter()
    .any(|c| low.contains(c))
}

/// Whether a text says that signing in failed.
pub fn says_refused(text: &str) -> bool {
    let low = text[..text.floor_char_boundary(SCAN)].to_ascii_lowercase();
    const WRONG: &[&str] = &[
        "invalid",
        "incorrect",
        "wrong",
        "not match",
        "unknown",
        "failed",
    ];
    const WHAT: &[&str] = &[
        "password",
        "credential",
        "login",
        "sign in",
        "sign-in",
        "username",
    ];
    // Both in one sentence, in either order.
    low.split(['.', '<', '>', '\n', '!', '"']).any(|part| {
        // Not a field name such as failed_login_count.
        (part.contains(' ') || part.starts_with("invalid"))
            && part.len() < 200
            && WRONG.iter().any(|w| part.contains(w))
            && WHAT.iter().any(|w| part.contains(w))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_form_a_browser_would_send() {
        let html = r#"<!-- <form method=post><input type=password name=old></form> -->
            <script>const x = "<form method=post><input name=u><input type=password name=js>";</script>
            <form action="/search"><input name="q"></form>
            <FORM METHOD='POST' action="/session?next=%2F&amp;a=1">
              <input type="hidden" name="_token" value="a&quot;b&#x2F;c">
              <input name=email type=email required>
              <input type=password name=pass>
              <input type=checkbox name=remember checked><input type=checkbox name=ads>
              <button name="go" value="1">Sign in</button><button name="sso">SSO</button>
            </FORM>"#;
        let f = login_form(html).unwrap();
        assert_eq!(f.action.as_deref(), Some("/session?next=%2F&a=1"));
        assert_eq!((&*f.username, &*f.password), ("email", "pass"));
        let fields: Vec<(&str, &str)> = f.fields.iter().map(|(k, v)| (&**k, &**v)).collect();
        assert_eq!(
            fields,
            [
                ("_token", "a\"b/c"),
                ("email", ""),
                ("pass", ""),
                ("remember", "on"),
                ("go", "1")
            ]
        );
        assert!(asks_password(html));
    }

    #[test]
    fn leaves_other_forms_alone() {
        let register = "<form method=post><input name=u><input type=password name=a>\
                        <input type=password name=b></form>";
        assert!(login_form(register).is_none() && !asks_password(register));
        let by_url = "<form><input name=u><input type=password name=p></form>";
        assert!(
            login_form(by_url).is_none(),
            "the password would be in the address"
        );
        let by_script = "<div><input id=u><input type=password id=p></div>";
        assert!(login_form(by_script).is_none() && asks_password(by_script));
        for odd in [
            "<",
            "<form",
            "<input type=\"password",
            "<form method=post><input =>",
            "é<é",
        ] {
            assert!(login_form(odd).is_none(), "{odd}");
        }
    }

    #[test]
    fn tells_what_a_page_wants() {
        assert!(asks_code(
            "<form><input name=code autocomplete=one-time-code></form>"
        ));
        assert!(!asks_code("<input name=promo_code>"));
        assert!(asks_captcha("<div class='G-Recaptcha' data-sitekey=x>"));
        assert!(!asks_captcha("<p>no captcha here</p>"));
        for no in [
            "<p>Invalid user name or password.</p>",
            r#"{"error":"Login failed"}"#,
            "The credentials you gave are incorrect",
        ] {
            assert!(says_refused(no), "{no}");
        }
        for yes in [
            "Welcome back",
            "Change password. Invalid coupons are listed here.",
            r#"{"failed_login_count":0}"#,
            "",
        ] {
            assert!(!says_refused(yes), "{yes}");
        }
    }
}
