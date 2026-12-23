//! Builds `multipart/form-data` bodies, the format of file uploads. The model
//! names the parts; line ends and boundaries, which it cannot type reliably
//! into a tool call, are added here.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::tools::FormPartInput;

const BOUNDARY: &str = "----DavidFormBoundary";

/// The `Content-Type` and body for `parts`. The same parts give the same
/// bytes, so a repeat of the request is the same request.
pub fn build(parts: &[FormPartInput]) -> Result<(String, Vec<u8>), String> {
    let mut contents = Vec::new();
    for p in parts {
        contents.push(match (&p.value, &p.base64) {
            (Some(_), Some(_)) => {
                return Err(format!(
                    "form part {:?} has both value and base64; give one",
                    p.name
                ));
            }
            (Some(v), None) => v.as_bytes().to_vec(),
            (None, Some(b)) => {
                let b: String = b.split_whitespace().collect();
                STANDARD
                    .decode(b)
                    .map_err(|e| format!("form part {:?}: invalid base64: {e}", p.name))?
            }
            (None, None) => Vec::new(),
        });
    }
    let boundary = (0..)
        .map(|n| format!("{BOUNDARY}{n}"))
        .find(|b| !contents.iter().any(|c| holds(c, b.as_bytes())))
        .expect("some boundary is unused");

    let mut body = Vec::new();
    for (p, content) in parts.iter().zip(&contents) {
        let mut head = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"",
            quoted(&p.name)
        );
        if let Some(f) = &p.filename {
            head.push_str(&format!("; filename=\"{}\"", quoted(f)));
        }
        let content_type = p
            .content_type
            .as_deref()
            .or(p.filename.as_ref().map(|_| "application/octet-stream"));
        if let Some(t) = content_type {
            if t.contains(['\r', '\n']) {
                return Err(format!("form part {:?}: content_type is one line", p.name));
            }
            head.push_str(&format!("\r\nContent-Type: {t}"));
        }
        body.extend_from_slice(head.as_bytes());
        body.extend_from_slice(b"\r\n\r\n");
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Ok((format!("multipart/form-data; boundary={boundary}"), body))
}

/// Names as browsers write them; everything else is sent as given.
fn quoted(s: &str) -> String {
    s.replace('"', "%22")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn holds(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Refuses a multipart body typed by hand without the line ends it needs:
/// servers answer it with a parse error that says nothing about the upload.
pub fn check_typed(headers: &[(String, String)], body: Option<&str>) -> Result<(), String> {
    let multipart = headers.iter().any(|(k, v)| {
        k.trim().eq_ignore_ascii_case("content-type")
            && v.trim()
                .to_ascii_lowercase()
                .starts_with("multipart/form-data")
    });
    let typed = body.is_some_and(|b| {
        b.to_ascii_lowercase().contains("content-disposition") && !b.contains("\r\n")
    });
    if multipart && typed {
        return Err(
            "nothing was sent: this multipart body has no CRLF line ends, so the server \
                    could not read it (escapes such as \\r\\n are sent as typed). Use http_request \
                    with form instead of body"
                .into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(name: &str, value: &str) -> FormPartInput {
        FormPartInput {
            name: name.into(),
            value: Some(value.into()),
            ..Default::default()
        }
    }

    #[test]
    fn builds_fields_and_files() {
        let parts = [
            part("note", "hello"),
            FormPartInput {
                filename: Some("../a\"b.php%00.png".into()),
                content_type: Some("image/png".into()),
                ..part("file", "line 1\nline 2")
            },
        ];
        let (ct, body) = build(&parts).unwrap();
        assert_eq!(ct, "multipart/form-data; boundary=----DavidFormBoundary0");
        assert_eq!(
            String::from_utf8(body.clone()).unwrap(),
            "------DavidFormBoundary0\r\n\
             Content-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n\
             ------DavidFormBoundary0\r\n\
             Content-Disposition: form-data; name=\"file\"; filename=\"../a%22b.php%00.png\"\r\n\
             Content-Type: image/png\r\n\r\nline 1\nline 2\r\n\
             ------DavidFormBoundary0--\r\n"
        );
        assert_eq!(build(&parts).unwrap().1, body, "the same bytes every time");
    }

    #[test]
    fn binary_files_and_mistakes() {
        let mut p = FormPartInput {
            name: "f".into(),
            base64: Some("iVBORw0K\n GgoA/w==".into()),
            filename: Some("a.png".into()),
            ..Default::default()
        };
        let (_, body) = build(std::slice::from_ref(&p)).unwrap();
        assert!(holds(&body, b"\r\n\r\n\x89PNG\r\n\x1a\n\x00\xff\r\n--"));
        assert!(holds(&body, b"Content-Type: application/octet-stream"));
        p.value = Some("x".into());
        assert!(build(std::slice::from_ref(&p)).is_err());
        p.value = None;
        p.base64 = Some("***".into());
        assert!(build(std::slice::from_ref(&p)).is_err());
        p.base64 = None;
        p.content_type = Some("a/b\r\nX: y".into());
        assert!(build(&[p]).is_err());
        let clash = part("a", "----DavidFormBoundary0");
        assert!(build(&[clash]).unwrap().0.ends_with("DavidFormBoundary1"));
    }

    #[test]
    fn hand_typed_bodies() {
        let h = |v: &str| vec![("content-type".to_string(), v.to_string())];
        let form = h("multipart/form-data; boundary=x");
        let typed = r#"--x\r\nContent-Disposition: form-data; name="f"\r\n\r\na\r\n--x--"#;
        assert!(check_typed(&form, Some(typed)).is_err());
        assert!(check_typed(&form, Some(&typed.replace("\\r\\n", "\n"))).is_err());
        assert!(check_typed(&form, Some(&typed.replace("\\r\\n", "\r\n"))).is_ok());
        assert!(check_typed(&form, None).is_ok());
        assert!(check_typed(&h("text/plain"), Some(typed)).is_ok());
    }
}
