//! Reads a compiled program without running it: what it was built for, which
//! protections it has, what it calls, and the text in it.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::LazyLock;
use std::time::Duration;

use object::read::elf::{ElfFile32, ElfFile64, FileHeader, ProgramHeader};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile32, PeFile64};
use object::{Endianness, Object, ObjectSection, ObjectSymbol, elf, macho, pe};
use regex::Regex;
use serde_json::Value;

use super::{Content, Ghidra, android, re, source};

const STRINGS_MAX: usize = 20_000;
/// As long as Judah's Ghidra service takes at most by default.
const GHIDRA_SECS: u64 = 900;

pub fn is_program(b: &[u8]) -> bool {
    b.starts_with(b"\x7fELF")
        || (b.starts_with(b"MZ") && b.len() > 0x40)
        || [
            [0xcf, 0xfa, 0xed, 0xfe],
            [0xce, 0xfa, 0xed, 0xfe],
            [0xca, 0xfe, 0xba, 0xbe],
        ]
        .iter()
        // A Java class starts like a fat Mach-O; its next number is larger.
        .any(|m| {
            b.starts_with(m)
                && (m[0] != 0xca
                    || b.get(4..8)
                        .is_some_and(|n| n[3] < 20 && n[..3] == [0, 0, 0]))
        })
}

/// Calls that are hard to use safely, or that say what a program does.
static RISKY: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (
            re(
                r"^_?(?:gets|strcpy|strcat|sprintf|vsprintf|scanf|sscanf|stpcpy|wcscpy|lstrcpy[AW]?)$",
            ),
            "copies without a length",
        ),
        (
            re(
                r"^_?(?:system|popen|execl[pe]?|execv[pe]?|posix_spawnp?|WinExec|ShellExecute(?:Ex)?[AW]?|CreateProcess[AW]?)$",
            ),
            "starts programs",
        ),
        (
            re(r"^_?(?:mktemp|tmpnam|tempnam)$"),
            "guessable temporary files",
        ),
        (re(r"^_?(?:rand|srand|random)$"), "guessable random numbers"),
        (
            re(r"^_?(?:recv|recvfrom|accept4?|listen|WSARecv|SSL_read)$"),
            "reads from the network",
        ),
        (re(r"^_?(?:MD5|SHA1|DES_|RC4)"), "old cryptography"),
    ]
});

static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^.{0,30}\b(?:openssl|libcurl|curl|zlib|sqlite|busybox|dropbear|lighttpd|nginx|libpng|ffmpeg|boringssl|mbed ?tls|wolfssl|dnsmasq)[ /v\-]*\d+\.\d+.{0,30}$|^go1\.\d+(?:\.\d+)?$|^GCC: \(.*$",
    )
});

fn strings(b: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut keep = |s: Vec<u8>| {
        if s.len() >= 6 && s.len() < 1_000 && out.len() < STRINGS_MAX {
            out.insert(String::from_utf8(s).expect("ASCII"));
        }
    };
    let printable = |x: u8| (0x20..0x7f).contains(&x);
    let mut now = Vec::new();
    for x in b {
        if printable(*x) {
            now.push(*x);
        } else {
            keep(std::mem::take(&mut now));
        }
    }
    keep(now);
    // Windows programs keep their text as two bytes per letter.
    if b.starts_with(b"MZ") {
        let mut now = Vec::new();
        for x in b.as_chunks::<2>().0 {
            if x[1] == 0 && printable(x[0]) {
                now.push(x[0]);
            } else {
                keep(std::mem::take(&mut now));
            }
        }
        keep(now);
    }
    out
}

/// A protection: whether it is there, or `None` if the file does not say.
type Shield = (&'static str, Option<bool>);

fn elf_shields<H: FileHeader<Endian = Endianness>>(
    f: &object::read::elf::ElfFile<'_, H>,
) -> Vec<Shield> {
    let e = f.endian();
    let has = |t: u32| f.elf_program_headers().iter().any(|p| p.p_type(e) == t);
    let stack = f
        .elf_program_headers()
        .iter()
        .find(|p| p.p_type(e) == elf::PT_GNU_STACK);
    let writable_code = f.elf_program_headers().iter().any(|p| {
        p.p_type(e) == elf::PT_LOAD
            && p.p_flags(e) & elf::PF_X != 0
            && p.p_flags(e) & elf::PF_W != 0
    });
    vec![
        (
            "position independent (PIE)",
            Some(f.elf_header().e_type(e) == elf::ET_DYN),
        ),
        (
            "stack not executable (NX)",
            stack.map(|p| p.p_flags(e) & elf::PF_X == 0),
        ),
        (
            "no memory both writable and executable",
            Some(!writable_code),
        ),
        (
            "relocations read-only (RELRO)",
            Some(has(elf::PT_GNU_RELRO)),
        ),
    ]
}

fn pe_shields<Pe: ImageNtHeaders>(f: &object::read::pe::PeFile<'_, Pe>) -> Vec<Shield> {
    let flags = f.nt_headers().optional_header().dll_characteristics();
    let on = |x: u16| Some(flags & x != 0);
    vec![
        (
            "address randomised (ASLR)",
            on(pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
        ),
        (
            "data not executable (DEP)",
            on(pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
        ),
        (
            "control flow guard",
            on(pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF),
        ),
    ]
}

fn shields(b: &[u8], f: &object::File<'_>, calls: &BTreeSet<String>) -> Vec<Shield> {
    let mut out = if let Ok(f) = ElfFile64::<Endianness>::parse(b) {
        elf_shields(&f)
    } else if let Ok(f) = ElfFile32::<Endianness>::parse(b) {
        elf_shields(&f)
    } else if let Ok(f) = PeFile64::parse(b) {
        pe_shields(&f)
    } else if let Ok(f) = PeFile32::parse(b) {
        pe_shields(&f)
    } else {
        let pie = match f.flags() {
            object::FileFlags::MachO { flags } => Some(flags & macho::MH_PIE != 0),
            _ => None,
        };
        vec![("position independent (PIE)", pie)]
    };
    // Without the check's name in a file that lists no names, nothing is known.
    let named = !calls.is_empty();
    let canary = calls
        .iter()
        .any(|c| c.contains("stack_chk_fail") || c.contains("__security_check_cookie"));
    if !b.starts_with(b"MZ") {
        out.push(("stack canary", named.then_some(canary)));
    }
    out
}

pub fn read(c: &mut Content, name: &str, data: &[u8]) {
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data)
        .as_ref()
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
    let mut report = format!("{name}\nsha256: {hash}\nsize: {} bytes\n", data.len());
    let Ok(f) = object::File::parse(data) else {
        c.about.push(format!(
            "{name}: a program in a form that cannot be read (such as one for several processors)"
        ));
        return;
    };
    let mut calls: BTreeSet<String> = f
        .imports()
        .unwrap_or_default()
        .iter()
        .map(|i| String::from_utf8_lossy(i.name()).into_owned())
        .collect();
    calls.extend(
        f.dynamic_symbols()
            .chain(f.symbols())
            .filter(|s| s.is_undefined())
            .filter_map(|s| s.name().ok())
            .filter(|n| !n.is_empty())
            .map(|n| n.split('@').next().unwrap_or(n).to_string()),
    );
    let shields = shields(data, &f, &calls);
    let text = strings(data);
    let go =
        text.iter().any(|s| s.starts_with("go1.")) && f.section_by_name(".gopclntab").is_some();
    let what = format!(
        "{:?} for {:?}{}{}",
        f.format(),
        f.architecture(),
        if go { ", written in Go" } else { "" },
        if f.symbols().next().is_none() {
            ", without symbols"
        } else {
            ""
        },
    );
    let _ = writeln!(report, "type: {what}\n\nprotections:");
    let mut missing = Vec::new();
    for (shield, there) in &shields {
        let state = match there {
            Some(true) => "yes",
            Some(false) => "NO",
            None => "not known",
        };
        let _ = writeln!(report, "- {shield}: {state}");
        // Go has its own checks and needs no canary.
        if *there == Some(false) && !(go && *shield == "stack canary") {
            missing.push(*shield);
        }
    }
    c.about.push(format!(
        "{name}: {what}{}",
        if missing.is_empty() {
            String::new()
        } else {
            format!("; missing: {}", missing.join(", "))
        }
    ));
    let place = format!("{name}!/report.txt");
    for (re, why) in RISKY.iter() {
        let hit: Vec<&str> = calls
            .iter()
            .filter(|x| re.is_match(x))
            .map(String::as_str)
            .collect();
        if hit.is_empty() {
            continue;
        }
        let _ = writeln!(report, "\n{why}: {}", hit.join(", "));
        let network = why.starts_with("reads");
        c.note(
            if network { 2 } else { 1 },
            "memory-safety",
            place.clone(),
            format!("{why}: {}", hit.join(", ")),
        );
    }
    let versions: Vec<&String> = text
        .iter()
        .filter(|s| VERSION.is_match(s))
        .take(30)
        .collect();
    if !versions.is_empty() {
        report.push_str("\nversions named in it:\n");
        for v in versions {
            let _ = writeln!(report, "- {v}");
        }
    }
    let _ = writeln!(report, "\nsections:");
    for s in f.sections() {
        let _ = writeln!(report, "- {} ({} bytes)", s.name().unwrap_or("?"), s.size());
    }
    let _ = writeln!(
        report,
        "\ncalls ({}):\n{}",
        calls.len(),
        calls.iter().cloned().collect::<Vec<_>>().join("\n")
    );
    c.text(place, report);
    for (k, s) in text.iter().enumerate() {
        android::addresses(c, s);
        if let Some(what) = source::secret(s) {
            c.note(1, "secret", format!("{name}!/strings.txt:{}", k + 1), what);
        }
    }
    c.text(
        format!("{name}!/strings.txt"),
        text.into_iter().collect::<Vec<_>>().join("\n"),
    );
}

/// Sends a program to Judah's Ghidra service and writes down what it found.
pub async fn ghidra(g: &Ghidra, name: &str, data: &[u8]) -> Result<String, String> {
    // The service is on the internal network: never through a proxy.
    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;
    let file = name.rsplit('/').next().unwrap_or("program");
    let safe: String = file
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    let resp = http
        .post(format!("{}/analyze", g.url))
        .bearer_auth(&g.token)
        .header("Content-Type", "application/octet-stream")
        .header("X-Filename", safe)
        .header("X-Timeout", GHIDRA_SECS.to_string())
        .body(data.to_vec())
        .timeout(Duration::from_secs(GHIDRA_SECS + 60))
        .send()
        .await
        .map_err(|e| format!("Ghidra cannot be reached: {e}"))?;
    if resp.status().as_u16() == 429 {
        return Err("Ghidra is analysing another program; try again later".into());
    }
    let v: Value = resp
        .json()
        .await
        .map_err(|e| format!("Ghidra's answer was not understood: {e}"))?;
    if v["ok"] != true {
        return Err(format!(
            "Ghidra did not finish: {}",
            v["error"].as_str().unwrap_or("no reason given")
        ));
    }
    Ok(describe(&v["export"]))
}

fn describe(e: &Value) -> String {
    let list = |k: &str| e[k].as_array().map_or(&[][..], Vec::as_slice);
    let s = |v: &Value, k: &str| v[k].as_str().unwrap_or("").to_string();
    let mut out = format!(
        "program: {} {} {}\n\nfunctions ({}), largest first:\n",
        s(&e["program"], "format"),
        s(&e["program"], "language"),
        s(&e["program"], "compiler"),
        e["function_count"]
    );
    let mut functions: Vec<&Value> = list("functions")
        .iter()
        .filter(|f| f["thunk"] != true && f["external"] != true)
        .collect();
    functions.sort_by_key(|f| std::cmp::Reverse(f["size"].as_u64().unwrap_or(0)));
    for f in functions {
        let _ = writeln!(
            out,
            "{} {} ({} bytes, calls {})",
            s(f, "address"),
            s(f, "name"),
            f["size"],
            f["calls"]
        );
    }
    out.push_str("\nimports:\n");
    for i in list("imports") {
        let _ = writeln!(out, "{} from {}", s(i, "name"), s(i, "library"));
    }
    out.push_str("\nexports:\n");
    for i in list("exports") {
        let _ = writeln!(out, "{} {}", s(i, "address"), s(i, "name"));
    }
    out.push_str("\nstrings:\n");
    for i in list("strings") {
        let _ = writeln!(out, "{} {:?}", s(i, "address"), s(i, "value"));
    }
    out
}
