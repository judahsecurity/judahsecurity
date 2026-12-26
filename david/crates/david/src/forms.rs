//! Builds `multipart/form-data` bodies, the format of file uploads. The model
//! names the parts; line ends and boundaries, which it cannot type reliably
//! into a tool call, are added here.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use david_core::callback::crc32;

use crate::tools::{FormPartInput, ZipEntryInput};

const BOUNDARY: &str = "----DavidFormBoundary";

/// Bytes of one form. Enough to pass common size limits, not to strain a host.
pub const SIZE_MAX: usize = 1024 * 1024;

/// A request's headers and body, with the names of the files in it.
pub struct Built {
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// For the operator: `, uploading "a.php"`, or empty.
    pub files: String,
}

/// The body of a request: `form` if it has parts, else `body` as typed.
pub fn request(
    mut headers: Vec<(String, String)>,
    body: Option<String>,
    form: &[FormPartInput],
) -> Result<Built, String> {
    if form.is_empty() {
        check_typed(&headers, body.as_deref())?;
        return Ok(Built {
            headers,
            body: body.map(String::into_bytes),
            files: String::new(),
        });
    }
    if body.is_some_and(|b| !b.is_empty()) {
        return Err("give either body or form, not both".into());
    }
    let (content_type, body) = build(form)?;
    headers.retain(|(k, _)| {
        !["content-type", "content-length"]
            .iter()
            .any(|h| k.trim().eq_ignore_ascii_case(h))
    });
    headers.push(("Content-Type".into(), content_type));
    let names: Vec<String> = form
        .iter()
        .filter_map(|p| p.filename.as_ref())
        .map(|f| format!("{f:?}"))
        .collect();
    Ok(Built {
        headers,
        body: Some(body),
        files: if names.is_empty() {
            String::new()
        } else {
            format!(", uploading {}", names.join(", "))
        },
    })
}

/// The bytes of one part.
fn content(p: &FormPartInput) -> Result<Vec<u8>, String> {
    let given = [p.value.is_some(), p.base64.is_some(), !p.zip.is_empty()];
    if given.iter().filter(|g| **g).count() > 1 {
        return Err("give only one of value, base64 and zip".into());
    }
    let mut out = if let Some(b) = &p.base64 {
        let b: String = b.split_whitespace().collect();
        STANDARD
            .decode(b)
            .map_err(|e| format!("invalid base64: {e}"))?
    } else if !p.zip.is_empty() {
        zip(&p.zip)?
    } else {
        p.value.clone().unwrap_or_default().into_bytes()
    };
    if let Some(size) = p.pad_to {
        if !p.zip.is_empty() {
            return Err("a zip archive cannot be padded; make an entry larger".into());
        }
        if size > SIZE_MAX {
            return Err(format!("pad_to is at most {SIZE_MAX} bytes"));
        }
        if size > out.len() {
            out.resize(size, b' ');
        }
    }
    Ok(out)
}

/// A zip archive with the entries stored uncompressed, under exactly the
/// names given.
fn zip(entries: &[ZipEntryInput]) -> Result<Vec<u8>, String> {
    let small = |n: usize| u32::try_from(n).map_err(|_| "the archive is too large".to_string());
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    for e in entries {
        let (name, data) = (e.name.as_bytes(), e.value.as_bytes());
        let name_len = u16::try_from(name.len()).map_err(|_| "an entry name is too long")?;
        // Version, UTF-8 names, stored, 1 January 1980, checksum, sizes.
        let mut common = Vec::new();
        for v in [20u16, 0x0800, 0, 0, 0x21] {
            common.extend(v.to_le_bytes());
        }
        for v in [crc32(data), small(data.len())?, small(data.len())?] {
            common.extend(v.to_le_bytes());
        }
        common.extend(name_len.to_le_bytes());
        common.extend(0u16.to_le_bytes());

        directory.extend(b"PK\x01\x02\x14\x00");
        directory.extend(&common);
        directory.extend([0u8; 10]);
        directory.extend(small(out.len())?.to_le_bytes());
        directory.extend(name);

        out.extend(b"PK\x03\x04");
        out.extend(&common);
        out.extend(name);
        out.extend(data);
    }
    let count = u16::try_from(entries.len()).map_err(|_| "too many entries")?;
    let at = small(out.len())?;
    let size = small(directory.len())?;
    out.extend(directory);
    out.extend(b"PK\x05\x06\x00\x00\x00\x00");
    out.extend(count.to_le_bytes());
    out.extend(count.to_le_bytes());
    out.extend(size.to_le_bytes());
    out.extend(at.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    Ok(out)
}

/// The `Content-Type` and body for `parts`. The same parts give the same
/// bytes, so a repeat of the request is the same request.
fn build(parts: &[FormPartInput]) -> Result<(String, Vec<u8>), String> {
    let mut contents = Vec::new();
    for p in parts {
        contents.push(content(p).map_err(|e| format!("form part {:?}: {e}", p.name))?);
    }
    if contents.iter().map(Vec::len).sum::<usize>() > SIZE_MAX {
        return Err(format!("the form is larger than {SIZE_MAX} bytes"));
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
fn check_typed(headers: &[(String, String)], body: Option<&str>) -> Result<(), String> {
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
                    could not read it (escapes such as \\r\\n are sent as typed). Use form instead \
                    of body"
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
    fn large_files_and_archives() {
        let mut p = FormPartInput {
            pad_to: Some(150_000),
            ..part("file", "%PDF-1.4")
        };
        let c = content(&p).unwrap();
        assert_eq!((c.len(), &c[..9]), (150_000, &b"%PDF-1.4 "[..]));
        p.pad_to = Some(3);
        assert_eq!(content(&p).unwrap(), b"%PDF-1.4", "never cut short");
        p.pad_to = Some(SIZE_MAX + 1);
        assert!(content(&p).is_err());

        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let entry = |name: &str, value: &str| ZipEntryInput {
            name: name.into(),
            value: value.into(),
        };
        p = FormPartInput {
            name: "file".into(),
            zip: vec![entry("../../up.txt", "one"), entry("b/ü.txt", "")],
            ..Default::default()
        };
        let z = content(&p).unwrap();
        if let Ok(path) = std::env::var("DAVID_ZIP_OUT") {
            std::fs::write(path, &z).unwrap();
        }
        assert!(z.starts_with(b"PK\x03\x04") && holds(&z, b"../../up.txtonePK\x03\x04"));
        // The end record points at the directory.
        let end = &z[z.len() - 22..];
        let at = u32::from_le_bytes(end[16..20].try_into().unwrap()) as usize;
        assert!(z[at..].starts_with(b"PK\x01\x02"));
        p.pad_to = Some(1);
        assert!(content(&p).is_err());
        p.pad_to = None;
        p.value = Some("x".into());
        assert!(content(&p).is_err());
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

    /// A repeat puts a new callback address into an uploaded archive, which
    /// must stay a valid archive.
    #[test]
    fn a_new_callback_address_leaves_an_archive_valid() {
        let address = |c: &str| david_core::callback::Address {
            token: c.repeat(20),
            url: format!("http://cb.example.net/{}", c.repeat(20)),
            host: None,
        };
        let (a, b) = (address("a"), address("b"));
        let with = |x: &david_core::callback::Address| {
            let entry = |name: &str, value: String| ZipEntryInput {
                name: name.into(),
                value,
            };
            let part = FormPartInput {
                name: "file".into(),
                filename: Some("a.docx".into()),
                zip: vec![
                    entry("one.xml", format!("<!ENTITY x SYSTEM \"{}\">", x.url)),
                    entry("two.xml", "same".into()),
                    entry("three.xml", x.url.clone()),
                ],
                ..Default::default()
            };
            build(&[part]).unwrap().1
        };
        let old = david_core::Replayable::new(vec![], Some(&with(&a)));
        let new = a.swap_request(&b, &old).unwrap();
        assert_eq!(new.bytes().unwrap().unwrap(), with(&b));
    }
}
