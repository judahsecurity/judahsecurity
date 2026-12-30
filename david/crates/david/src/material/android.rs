//! Reads an Android package without running it: the manifest, the XML files
//! that change what the app trusts, the strings of its code, and the files it
//! carries. Written from the published formats (Android binary XML and DEX).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::LazyLock;

use regex::Regex;

use super::{Content, Zip, binary, clip, entry, re, source};

const NODES_MAX: usize = 100_000;
const STRINGS_MAX: usize = 400_000;
/// Strings of the code kept in the list a worker can read.
const LISTED_MAX: usize = 20_000;

/// Attributes whose name some builds remove; the number stays.
const ATTRIBUTES: &[(u32, &str)] = &[
    (0x0101_0003, "name"),
    (0x0101_0006, "permission"),
    (0x0101_0007, "readPermission"),
    (0x0101_0008, "writePermission"),
    (0x0101_0009, "protectionLevel"),
    (0x0101_000f, "debuggable"),
    (0x0101_0010, "exported"),
    (0x0101_0018, "authorities"),
    (0x0101_001b, "grantUriPermissions"),
    (0x0101_0027, "scheme"),
    (0x0101_0028, "host"),
    (0x0101_002a, "path"),
    (0x0101_002b, "pathPrefix"),
    (0x0101_002c, "pathPattern"),
    (0x0101_020c, "minSdkVersion"),
    (0x0101_0270, "targetSdkVersion"),
    (0x0101_0280, "allowBackup"),
    (0x0101_04ec, "usesCleartextTraffic"),
    (0x0101_0527, "networkSecurityConfig"),
];

#[derive(Debug, Default)]
pub struct Node {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl Node {
    fn get(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.children.iter().filter(move |c| c.name == name)
    }

    fn write(&self, out: &mut String, depth: usize) {
        let pad = "  ".repeat(depth);
        let _ = write!(out, "{pad}<{}", self.name);
        for (k, v) in &self.attributes {
            let _ = write!(out, " {k}={v:?}");
        }
        if self.children.is_empty() {
            out.push_str("/>\n");
            return;
        }
        out.push_str(">\n");
        for c in &self.children {
            c.write(out, depth + 1);
        }
        let _ = writeln!(out, "{pad}</{}>", self.name);
    }
}

fn u16_at(b: &[u8], i: usize) -> Option<usize> {
    let x = b.get(i..i.checked_add(2)?)?;
    Some(u16::from_le_bytes([x[0], x[1]]) as usize)
}

fn u32_at(b: &[u8], i: usize) -> Option<usize> {
    let x = b.get(i..i.checked_add(4)?)?;
    Some(u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize)
}

/// A length of one or two units, and where the text starts.
fn length(b: &[u8], i: usize, wide: bool) -> Option<(usize, usize)> {
    if wide {
        let n = u16_at(b, i)?;
        return match n & 0x8000 {
            0 => Some((n, i + 2)),
            _ => Some((((n & 0x7fff) << 16) | u16_at(b, i + 2)?, i + 4)),
        };
    }
    let n = *b.get(i)? as usize;
    match n & 0x80 {
        0 => Some((n, i + 1)),
        _ => Some((((n & 0x7f) << 8) | *b.get(i + 1)? as usize, i + 2)),
    }
}

fn string_pool(b: &[u8]) -> Option<Vec<String>> {
    let (count, flags, start) = (u32_at(b, 8)?, u32_at(b, 16)?, u32_at(b, 20)?);
    let utf8 = flags & 0x100 != 0;
    let first = u16_at(b, 2)?;
    let mut out = Vec::new();
    for k in 0..count.min(b.len() / 4) {
        let at = start.checked_add(u32_at(b, first + k * 4)?)?;
        let text = if utf8 {
            // Its length in characters, then in bytes.
            let (_, i) = length(b, at, false)?;
            let (n, i) = length(b, i, false)?;
            String::from_utf8_lossy(b.get(i..i.checked_add(n)?)?).into_owned()
        } else {
            let (n, i) = length(b, at, true)?;
            let raw = b.get(i..i.checked_add(n.checked_mul(2)?)?)?;
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units)
        };
        out.push(text);
    }
    Some(out)
}

fn value(strings: &[String], raw: usize, kind: u8, data: usize) -> String {
    if let Some(s) = strings.get(raw) {
        return s.clone();
    }
    match kind {
        0x03 => strings.get(data).cloned().unwrap_or_default(),
        0x01 => format!("@0x{data:08x}"),
        0x02 => format!("?0x{data:08x}"),
        0x12 => (data != 0).to_string(),
        0x11 => format!("0x{data:x}"),
        _ => (data as u32 as i32).to_string(),
    }
}

/// Reads Android's binary XML.
pub fn axml(b: &[u8]) -> Option<Node> {
    if u16_at(b, 0)? != 0x0003 {
        return None;
    }
    let (mut strings, mut ids) = (Vec::new(), Vec::new());
    let mut open = vec![Node::default()];
    let mut i = u16_at(b, 2)?;
    let mut nodes = 0;
    while let (Some(kind), Some(size)) = (u16_at(b, i), u32_at(b, i + 4)) {
        if size < 8 {
            break;
        }
        let Some(chunk) = b.get(i..i.checked_add(size)?) else {
            break;
        };
        match kind {
            0x0001 => strings = string_pool(chunk)?,
            0x0180 => {
                ids = (8..size.saturating_sub(3))
                    .step_by(4)
                    .filter_map(|k| u32_at(chunk, k))
                    .collect();
            }
            0x0102 => {
                nodes += 1;
                if nodes > NODES_MAX || open.len() > 200 {
                    return None;
                }
                let x = u16_at(chunk, 2)?;
                let mut node = Node {
                    name: strings.get(u32_at(chunk, x + 4)?)?.clone(),
                    ..Node::default()
                };
                let (from, each, count) = (
                    u16_at(chunk, x + 8)?,
                    u16_at(chunk, x + 10)?.max(20),
                    u16_at(chunk, x + 12)?,
                );
                for k in 0..count {
                    let a = x + from + k * each;
                    let name = u32_at(chunk, a + 4)?;
                    let known = ids
                        .get(name)
                        .and_then(|id| ATTRIBUTES.iter().find(|(n, _)| *n as usize == *id));
                    let shown = match (known, strings.get(name)) {
                        (Some((_, n)), _) => n.to_string(),
                        (None, Some(n)) => n.clone(),
                        _ => continue,
                    };
                    let v = value(
                        &strings,
                        u32_at(chunk, a + 8)?,
                        *chunk.get(a + 15)?,
                        u32_at(chunk, a + 16)?,
                    );
                    node.attributes.push((shown, v));
                }
                open.push(node);
            }
            0x0103 if open.len() > 1 => {
                let done = open.pop()?;
                open.last_mut()?.children.push(done);
            }
            0x0104 => {
                // Text, such as a domain name in a network rule.
                let x = u16_at(chunk, 2)?;
                if let Some(t) = strings.get(u32_at(chunk, x)?)
                    && let Some(n) = open.last_mut()
                {
                    n.attributes.push(("text".into(), t.trim().to_string()));
                }
            }
            _ => {}
        }
        i += size;
    }
    open.into_iter().next()?.children.into_iter().next()
}

/// The strings a DEX file holds.
pub fn dex_strings(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if !b.starts_with(b"dex\n") {
        return out;
    }
    let (Some(count), Some(table)) = (u32_at(b, 0x38), u32_at(b, 0x3c)) else {
        return out;
    };
    for k in 0..count.min(STRINGS_MAX) {
        let Some(mut at) = table.checked_add(k * 4).and_then(|t| u32_at(b, t)) else {
            break;
        };
        // The length in characters comes first, seven bits per byte.
        while b.get(at).is_some_and(|x| x & 0x80 != 0) {
            at += 1;
        }
        let Some(rest) = b.get(at + 1..) else {
            continue;
        };
        let end = rest.iter().position(|x| *x == 0).unwrap_or(0);
        out.push(String::from_utf8_lossy(&rest[..end]).into_owned());
    }
    out
}

static URL: LazyLock<Regex> = LazyLock::new(|| re(r#"https?://[\w\-.]+(?::\d+)?[^\s"'<>\\]*"#));
static PATH: LazyLock<Regex> =
    LazyLock::new(|| re(r"^/?(?:api|rest|graphql|oauth2?|auth|v[0-9]+)/[\w\-./{}]+$"));
/// Strings worth listing: names of classes and members are left out.
static TELLING: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)https?://|^/?[\w\-]+/[\w\-./{}]+$|[?&=]|\bselect\b|key|secret|token|passw|\.(?:php|json|db|xml)$",
    )
});

/// Addresses in text, for the endpoint map.
pub fn addresses(c: &mut Content, text: &str) {
    for m in URL.find_iter(text).take(2_000) {
        c.urls
            .insert(m.as_str().trim_end_matches(['.', ',', ')']).into());
    }
}

const COMPONENTS: &[&str] = &[
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
];

fn manifest(c: &mut Content, name: &str, m: &Node) {
    let place = || format!("{name}!/AndroidManifest.xml");
    let sdk = |k: &str| {
        m.all("uses-sdk")
            .find_map(|s| s.get(k))
            .and_then(|v| v.parse::<u32>().ok())
    };
    let target = sdk("targetSdkVersion")
        .or(sdk("minSdkVersion"))
        .unwrap_or(0);
    c.about.push(format!(
        "{name}: Android package {} (min SDK {}, target SDK {target})",
        m.get("package").unwrap_or("?"),
        sdk("minSdkVersion").unwrap_or(0),
    ));
    // A permission another app can simply ask for protects nothing.
    let weak: BTreeSet<&str> = m
        .all("permission")
        .filter(|p| {
            let level = p.get("protectionLevel").unwrap_or("0");
            let n = level
                .strip_prefix("0x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or(level.parse().ok());
            matches!(n.map(|n| n & 0xf), Some(0 | 1)) || matches!(level, "normal" | "dangerous")
        })
        .filter_map(|p| p.get("name"))
        .collect();
    let Some(app) = m.all("application").next() else {
        return;
    };
    let on = |k: &str| app.get(k) == Some("true");
    if on("debuggable") {
        c.note(0, "misconfig", place(), "the app is debuggable".into());
    }
    if on("usesCleartextTraffic") {
        c.note(
            1,
            "misconfig",
            place(),
            "cleartext traffic is allowed".into(),
        );
    }
    if app.get("allowBackup") != Some("false") {
        c.note(
            2,
            "misconfig",
            place(),
            "backups of the app's data are not turned off".into(),
        );
    }
    for part in app
        .children
        .iter()
        .filter(|n| COMPONENTS.contains(&n.name.as_str()))
    {
        let filters: Vec<&Node> = part.all("intent-filter").collect();
        let exported = match part.get("exported") {
            Some(v) => v == "true",
            None if part.name == "provider" => target < 17,
            None => !filters.is_empty(),
        };
        if !exported {
            continue;
        }
        let who = part.get("name").unwrap_or("?");
        let actions: Vec<&str> = filters
            .iter()
            .flat_map(|f| f.all("action"))
            .filter_map(|a| a.get("name"))
            .collect();
        let launcher = actions.contains(&"android.intent.action.MAIN");
        let permission = part.get("permission").or(app.get("permission"));
        let open = permission.is_none_or(|p| weak.contains(p));
        for f in &filters {
            let web = f
                .all("category")
                .any(|x| x.get("name") == Some("android.intent.category.BROWSABLE"));
            if !web {
                continue;
            }
            let part = |k: &str| f.all("data").filter_map(|d| d.get(k)).collect::<Vec<_>>();
            let schemes = part("scheme").join("|");
            c.note(
                0,
                "deep-link",
                place(),
                format!(
                    "{who} opens links {schemes}://{}{}",
                    part("host").join("|"),
                    [part("path"), part("pathPrefix"), part("pathPattern")]
                        .concat()
                        .join("|")
                ),
            );
        }
        if open && !launcher {
            c.note(
                if part.name == "provider" { 0 } else { 1 },
                "exported-component",
                place(),
                format!(
                    "{} {who} can be reached by any app{}{}",
                    part.name,
                    match part.get("authorities") {
                        Some(a) => format!(", authority {a}"),
                        None => String::new(),
                    },
                    match permission {
                        Some(p) => format!(" (its permission {p} is not limited to one signer)"),
                        None => String::new(),
                    }
                ),
            );
        }
    }
}

fn network_rules(c: &mut Content, place: &str, n: &Node, debug: bool) {
    let debug = debug || n.name == "debug-overrides";
    if n.get("cleartextTrafficPermitted") == Some("true") {
        let hosts: Vec<&str> = n.all("domain").filter_map(|d| d.get("text")).collect();
        let whom = if hosts.is_empty() {
            "every host".to_string()
        } else {
            hosts.join(", ")
        };
        c.note(
            1,
            "misconfig",
            place.into(),
            format!("cleartext traffic is allowed to {whom}"),
        );
    }
    if n.name == "certificates" && n.get("src") == Some("user") && !debug {
        c.note(
            1,
            "misconfig",
            place.into(),
            "certificates that the user installed are trusted".into(),
        );
    }
    for child in &n.children {
        network_rules(c, place, child, debug);
    }
}

pub fn read(c: &mut Content, name: &str, zip: &mut Zip, depth: usize) {
    // One build of the native libraries is enough.
    let names: Vec<String> = zip.file_names().map(str::to_string).collect();
    let abi = ["arm64-v8a", "armeabi-v7a", "x86_64", "x86"]
        .into_iter()
        .find(|a| names.iter().any(|n| n.starts_with(&format!("lib/{a}/"))));
    let mut listed = BTreeSet::new();
    for (sign, what) in [
        ("libflutter.so", "Flutter: its code is in libapp.so"),
        (
            "assets/index.android.bundle",
            "React Native: its code is in assets/index.android.bundle",
        ),
        (
            "assets/www/index.html",
            "Cordova: its code is in assets/www",
        ),
        (
            "assets/public/index.html",
            "Capacitor: its code is in assets/public",
        ),
    ] {
        if names.iter().any(|n| n.ends_with(sign)) {
            c.about.push(format!("{name}: {what}"));
        }
    }
    for k in 0..zip.len() {
        let Some((inner, data)) = entry(zip, k, |n| !n.starts_with("META-INF/")) else {
            continue;
        };
        let shown = format!("{name}!/{inner}");
        if inner.starts_with("lib/") {
            if abi.is_some_and(|a| inner.starts_with(&format!("lib/{a}/")))
                && binary::is_program(&data)
            {
                c.file(&shown, data, depth + 1);
            }
        } else if inner.ends_with(".dex") {
            for s in dex_strings(&data) {
                addresses(c, &s);
                if PATH.is_match(&s) {
                    c.urls.insert(format!("/{}", s.trim_start_matches('/')));
                }
                if (6..400).contains(&s.len()) && listed.len() < LISTED_MAX && TELLING.is_match(&s)
                {
                    listed.insert(s.replace(['\n', '\r'], " "));
                }
            }
        } else if inner == "AndroidManifest.xml" {
            match axml(&data) {
                Some(m) => {
                    manifest(c, name, &m);
                    let mut text = String::new();
                    m.write(&mut text, 0);
                    c.text(shown, text);
                }
                None => c.about.push(format!("{name}: its manifest cannot be read")),
            }
        } else if inner.starts_with("res/") && inner.ends_with(".xml") {
            // Layouts and drawings say nothing about security.
            if let Some(x) = axml(&data)
                && matches!(
                    x.name.as_str(),
                    "network-security-config" | "paths" | "full-backup-content"
                )
            {
                network_rules(c, &shown, &x, false);
                for p in x.children.iter().filter(|p| {
                    p.name == "root-path"
                        || (x.name == "paths" && matches!(p.get("path"), Some("" | "." | "/")))
                }) {
                    c.note(
                        1,
                        "path-traversal",
                        shown.clone(),
                        format!("a file provider shares a whole folder ({})", p.name),
                    );
                }
                let mut text = String::new();
                x.write(&mut text, 0);
                c.text(shown, text);
            }
        } else if inner.starts_with("assets/") || inner.starts_with("res/raw/") {
            let text = matches!(
                source::ending(&inner),
                "js" | "json"
                    | "html"
                    | "bundle"
                    | "xml"
                    | "properties"
                    | "txt"
                    | "yaml"
                    | "yml"
                    | "env"
                    | "conf"
                    | "sql"
            );
            if text {
                if let Ok(t) = std::str::from_utf8(&data) {
                    addresses(c, t);
                }
                c.file(&shown, data, depth + 1);
            }
        }
    }
    if !listed.is_empty() {
        let lines: Vec<String> = listed.into_iter().collect();
        // Shaped like code, so that secrets in it are found.
        for (k, l) in lines.iter().enumerate() {
            if let Some(what) = source::secret(l) {
                c.note(
                    0,
                    "secret",
                    format!("{name}!/strings.txt:{}", k + 1),
                    clip(&what, 160).into(),
                );
            }
        }
        c.text(format!("{name}!/strings.txt"), lines.join("\n"));
    }
}
