use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Json, Router, routing::get};
use serde_json::json;

use super::*;

/// Shaped like NVD's records, with the cases that are easy to get wrong.
fn record(id: &str) -> Value {
    json!({
        "id": id, "published": "2021-10-05T09:15:07.593", "vulnStatus": "Analyzed",
        "cveTags": [], "cisaExploitAdd": "2021-11-03",
        "descriptions": [
            { "lang": "es", "value": "Un fallo" },
            { "lang": "en", "value": "A flaw was found\nin path normalization." }
        ],
        "metrics": {
            "cvssMetricV31": [
                { "type": "Secondary", "cvssData": { "version": "3.1", "baseScore": 7.5,
                    "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N/C:L" } },
                { "type": "Primary", "cvssData": { "version": "3.1", "baseScore": 9.8,
                    "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/C:H" } }
            ],
            "cvssMetricV2": [{ "type": "Primary", "baseSeverity": "MEDIUM",
                "cvssData": { "version": "2.0", "baseScore": 4.3 } }]
        },
        "weaknesses": [{ "description": [{ "lang": "en", "value": "CWE-22" }] },
                       { "description": [{ "lang": "en", "value": "CWE-22" }] }],
        "configurations": [
            { "nodes": [{ "cpeMatch": [
                { "vulnerable": true, "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*" },
                { "vulnerable": true, "criteria": "cpe:2.3:a:acme:shop\\:cart:*:*:*:*:*:wordpress:*:*",
                  "versionStartIncluding": "1.2", "versionEndExcluding": "1.9" }
            ]}]},
            { "operator": "AND", "nodes": [
                { "cpeMatch": [{ "vulnerable": true,
                    "criteria": "cpe:2.3:o:acme:router_firmware:-:*:*:*:*:*:*:*" }]},
                { "cpeMatch": [{ "vulnerable": false,
                    "criteria": "cpe:2.3:h:acme:router:-:*:*:*:*:*:*:*" }]}
            ]}
        ],
        "references": [
            { "url": "https://a.test/blog" },
            { "url": "https://a.test/blog", "tags": ["Press"] },
            { "url": "https://a.test/fix", "tags": ["Patch"] },
            { "url": "https://a.test/poc", "tags": ["Exploit", "Third Party Advisory"] },
            { "url": "javascript:alert(1)", "tags": ["Exploit"] }
        ]
    })
}

#[test]
fn a_record_is_told_in_full() {
    let t = describe(&record("CVE-2021-41773"));
    for part in [
        "CVE-2021-41773, published 2021-10-05, NVD status: Analyzed",
        "\nA flaw was found in path normalization.\n",
        "Kind: CWE-22\n",
        "CVSS 3.1: 9.8 CRITICAL (CVSS:3.1/AV:N/C:H)",
        "Exploited in the wild: YES, in CISA's catalog since 2021-11-03",
        "- apache http_server: version 2.4.49\n",
        "- acme shop:cart for wordpress: from 1.2, before 1.9\n",
        "- acme router_firmware: version not stated (only together with acme router)",
    ] {
        assert!(t.contains(part), "{part:?} is missing in\n{t}");
    }
    let at = |s: &str| t.find(s).unwrap();
    assert!(at("/poc") < at("/fix") && at("/fix") < at("/blog"));
    assert!(!t.contains("javascript"));
    assert_eq!(t.matches("/blog").count(), 1);
}

#[test]
fn a_record_without_analysis_uses_what_the_vendor_said() {
    let v = |from: &str, k: &str, to: &str| json!({ "version": from, k: to, "status": "affected" });
    let t = describe(&json!({
        "id": "CVE-2026-1000", "vulnStatus": "Awaiting Analysis",
        "metrics": { "ssvcV203": [{ "ssvcData": { "options": [{ "exploitation": "poc" }] } }] },
        "affected": [{ "affectedData": [
            { "vendor": "Google", "product": "libwebp",
              "versions": [v("1.3.2", "lessThan", "1.3.2"), v("0", "lessThan", "0.9")] },
            { "vendor": "IBM", "product": "Integrator", "versions": [
                v("6.2.1.0", "lessThanOrEqual", "6.2.1.3"),
                { "version": "7.0", "status": "unaffected" }
            ]},
            { "vendor": "A", "product": "B", "versions": [{
                "version": "3.0", "lessThan": "4.0", "status": "affected",
                "changes": [{ "at": "3.5.1", "status": "unaffected" }]
            }]}
        ]}]
    }));
    for part in [
        "NVD has not analysed it",
        "- Google libwebp: before 1.3.2; before 0.9\n",
        "- IBM Integrator: from 6.2.1.0, up to and including 6.2.1.3\n",
        "- A B: from 3.0, before 4.0; unaffected from 3.5.1",
        "not in CISA's catalog; CISA's assessment of exploitation: poc",
    ] {
        assert!(t.contains(part), "{part:?} is missing in\n{t}");
    }
    assert!(!t.contains("7.0"), "{t}");
}

#[test]
fn what_is_missing_or_left_out_is_said() {
    let t = describe(&json!({
        "id": "CVE-2022-1", "vulnStatus": "Rejected",
        "cveTags": [{ "tags": ["disputed"] }], "metrics": "not an object"
    }));
    assert!(t.contains("REJECTED") && t.contains("DISPUTED"), "{t}");
    assert!(t.contains("Affected versions: NOT GIVEN"), "{t}");

    // Many products contain a library; the library itself comes last here.
    let cpe = |name: &str, version: &str| {
        let cpe = format!("cpe:2.3:a:acme:{name}:{version}:*:*:*:*:*:*:*");
        json!({ "vulnerable": true, "criteria": cpe })
    };
    let mut all: Vec<Value> = (0..20).map(|k| cpe(&format!("shop{k}"), "1")).collect();
    all.extend((0..23).map(|k| cpe("logger", &format!("2.{k}"))));
    let t = describe(&json!({
        "descriptions": [{ "lang": "en", "value": "A flaw in Logger2 of Acme." }],
        "configurations": [{ "nodes": [{ "cpeMatch": all }] }]
    }));
    let first = t.lines().position(|l| l.starts_with("- ")).unwrap();
    let first = t.lines().nth(first).unwrap();
    assert!(
        first.starts_with("- acme logger: version 2.0; version 2.1;"),
        "{t}"
    );
    assert!(first.ends_with("and 3 more that are NOT shown"), "{t}");
    assert!(
        t.contains("- and 9 more products, versions NOT shown: acme shop11,"),
        "{t}"
    );
}

/// A stand-in for NVD that counts the requests and keeps their queries.
async fn nvd() -> (String, Arc<(AtomicUsize, std::sync::Mutex<Vec<String>>)>) {
    type Seen = Arc<(AtomicUsize, std::sync::Mutex<Vec<String>>)>;
    async fn answer(
        State(seen): State<Seen>,
        uri: axum::http::Uri,
        Query(q): Query<HashMap<String, String>>,
    ) -> axum::response::Response {
        seen.0.fetch_add(1, SeqCst);
        seen.1.lock().unwrap().push(uri.query().unwrap().into());
        let list = match q["cveId"].as_str() {
            "CVE-2021-0000" => vec![],
            "CVE-2021-0001" => return StatusCode::FORBIDDEN.into_response(),
            "CVE-2021-0002" => return "<html>maintenance".into_response(),
            "CVE-2021-0003" => vec![json!({ "cve": record("CVE-1999-9999") })],
            id => vec![json!({ "cve": record(id) })],
        };
        Json(json!({ "vulnerabilities": list })).into_response()
    }
    let seen = Seen::default();
    let app = Router::new()
        .route("/cves", get(answer))
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/cves", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, seen)
}

#[tokio::test]
async fn only_a_number_is_sent_and_only_once() {
    let (url, seen) = nvd().await;
    let c = Cves::new(Some(&url));
    for bad in [
        "apache 2.4.49",
        "CVE-2021-41773 on shop.example.com",
        "CVE-2021-41773&x=1",
        "https://shop.example.com",
        "",
    ] {
        assert!(c.look_up(bad).await.is_err(), "{bad}");
    }
    assert_eq!(seen.0.load(SeqCst), 0);

    for id in ["CVE-2021-41773", " cve-2021-41773 "] {
        assert!(c.look_up(id).await.unwrap().contains("apache http_server"));
    }
    assert_eq!(*seen.1.lock().unwrap(), ["cveId=CVE-2021-41773"]);
}

#[tokio::test]
async fn no_record_and_no_answer_are_different() {
    let (url, seen) = nvd().await;
    let c = Cves::new(Some(&url));
    for _ in 0..2 {
        let e = c.look_up("CVE-2021-0000").await.unwrap_err();
        assert!(e.contains("NVD has no record"), "{e}");
    }
    assert_eq!(seen.0.load(SeqCst), 1);
    for id in ["CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003"] {
        let e = c.look_up(id).await.unwrap_err();
        assert!(e.contains("could not be looked up"), "{e}");
        assert!(e.contains("says nothing about whether it exists"), "{e}");
    }
    let off = Cves::new(None).look_up("CVE-2021-41773").await;
    assert!(off.unwrap_err().contains("turned off"));
}

#[tokio::test]
async fn the_sixth_lookup_waits_for_its_turn() {
    let (url, seen) = nvd().await;
    let c = Cves::new(Some(&url));
    for k in 0..PER_WINDOW {
        c.look_up(&format!("CVE-2022-100{k}")).await.unwrap();
    }
    let short = Duration::from_millis(300);
    let sixth = c.look_up("CVE-2022-2000");
    assert!(tokio::time::timeout(short, sixth).await.is_err());
    assert_eq!(seen.0.load(SeqCst), PER_WINDOW);
    // One that is known does not wait.
    let known = c.look_up("CVE-2022-1000");
    assert!(tokio::time::timeout(short, known).await.is_ok());
    // Once the first ones are old enough, the next goes out.
    for t in c.state.lock().await.asked.iter_mut() {
        *t -= WINDOW;
    }
    c.look_up("CVE-2022-2000").await.unwrap();
}

/// Asks the real NVD: `cargo test -p david real_nvd -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "needs services.nvd.nist.gov"]
async fn the_real_nvd_is_read() {
    let c = Cves::new(Some(NVD));
    for (id, has) in [
        ("CVE-2021-41773", "- apache http_server: version 2.4.49\n"),
        ("CVE-2021-44228", "in CISA's catalog since 2021-12-10"),
        ("CVE-2025-15704", "before 3.1.0"),
    ] {
        let t = c.look_up(id).await.unwrap();
        println!("{t}\n");
        assert!(t.contains(has), "{t}");
    }
}
