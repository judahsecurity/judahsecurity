use super::*;
use serde_json::json;

fn ex(url: &str, status: u16, head: &str, body: &str) -> Exchange {
    let host = url::Url::parse(url)
        .unwrap()
        .host_str()
        .unwrap()
        .to_string();
    Exchange {
        id: "r1".into(),
        intent: None,
        method: "GET".into(),
        url: url.into(),
        host,
        request_raw: format!("GET {url} HTTP/1.1\n"),
        status: Some(status),
        response_head: format!("HTTP/1.1 {status}\n{head}\n"),
        response_body: body.into(),
        body_truncated: false,
        error: None,
        elapsed_ms: 1,
        identity: None,
        replay: None,
        visit: None,
        callback: None,
        timed: None,
        probe: None,
        desync: None,
        race: None,
        received: None,
        at: chrono::Utc::now(),
    }
}

fn seen(url: &str, status: u16, head: &str, body: &str) -> Vec<String> {
    let mut v = Versions::default();
    v.add(&ex(url, status, head, body));
    let all = v.finish();
    all.iter()
        .map(|s| format!("{} {}", s.product.name, s.version))
        .collect()
}

const U: &str = "https://a.example.com/";

#[test]
fn versions_are_compared_by_their_parts() {
    for (a, b) in [
        ("2.4.9", "2.4.49"),
        ("1.1.1", "1.1.1k"),
        ("1.1.1k", "1.1.1l"),
        ("9.0.0-M1", "9.0.0"),
        ("1.0.2", "1.0.2m"),
        ("1.1.1a", "1.1.1b"),
        ("1.0b2", "1.0"),
        ("1.0.0-rc1", "1.0.0-rc2"),
        ("1.0.0-rc2", "1.0"),
        ("1.1.1k", "1.1.2"),
        ("9.4.40.v20210413", "9.4.41"),
        ("5.8", "5.8.1"),
    ] {
        assert_eq!(compare(a, b), Ordering::Less, "{a} < {b}");
        assert_eq!(compare(b, a), Ordering::Greater, "{b} > {a}");
    }
    assert_eq!(compare("1.0", "1.0.0"), Ordering::Equal);
    assert_eq!(compare("9.0.0.M1", "9.0.0-milestone1"), Ordering::Equal);
}

#[test]
fn versions_are_read_from_headers_pages_and_scripts() {
    assert_eq!(
        seen(
            U,
            200,
            "Server: Apache/2.4.49 (Unix) OpenSSL/1.1.1k PHP/7.4.3",
            ""
        ),
        ["Apache httpd 2.4.49", "OpenSSL 1.1.1k", "PHP 7.4.3"]
    );
    assert_eq!(
        seen(U, 200, "Server: Microsoft-IIS/10.0", ""),
        ["Microsoft IIS 10.0"]
    );
    assert_eq!(seen(U, 403, "X-Jenkins: 2.319.1", ""), ["Jenkins 2.319.1"]);
    let html = "Content-Type: text/html";
    let page = r#"<meta name="generator" content="WordPress 6.1.1">
        <script src="/js/jquery-3.4.1.min.js"></script>
        <script src="https://cdn.example.net/ajax/libs/angularjs/1.5.8/angular.min.js"></script>
        <link href="https://cdn.example.net/npm/bootstrap@4.1.3/dist/css/bootstrap.min.css">
        <script src="/js/react-bootstrap-1.0.0.js"></script>
        <script src="/js/angular@12.0.1.js"></script>
        <p>We moved from nginx/1.2.3 and jQuery 1.2.3</p>"#;
    assert_eq!(
        seen(U, 200, html, page),
        [
            "AngularJS 1.5.8",
            "Bootstrap 4.1.3",
            "WordPress 6.1.1",
            "jQuery 3.4.1"
        ]
    );
    assert_eq!(
        seen(U, 404, html, "<h3>Apache Tomcat/9.0.30</h3>"),
        ["Apache Tomcat 9.0.30"]
    );
    assert_eq!(
        seen(
            U,
            200,
            "Content-Type: application/javascript",
            "/*! jQuery v3.4.1 | (c) JS"
        ),
        ["jQuery 3.4.1"]
    );
}

#[test]
fn vague_or_echoed_versions_do_not_count() {
    for h in [
        "Server: Apache",
        "Server: Apache/2",
        "Server: Apache-Coyote/1.1",
        "Server: nginx/x",
    ] {
        assert!(seen(U, 200, h, "").is_empty(), "{h}");
    }
    let page = "<h1>Not found: Apache Tomcat/9.0.30</h1>";
    let url = "https://a.example.com/apache%20tomcat/9.0.30";
    assert!(seen(url, 404, "Content-Type: text/html", page).is_empty());
}

#[test]
fn a_distribution_in_the_header_is_noted() {
    let mut v = Versions::default();
    v.add(&ex(U, 200, "Server: Apache/2.4.52 (Ubuntu)", ""));
    assert!(v.finish()[0].distribution);
}

/// The shape of NVD's answers, cut down.
fn traversal() -> Value {
    json!({ "cve": {
        "id": "CVE-2021-41773", "vulnStatus": "Analyzed", "cisaExploitAdd": "2021-11-03",
        "descriptions": [
            { "lang": "es", "value": "no" },
            { "lang": "en", "value": "A flaw was found in\n path normalization." }
        ],
        "metrics": {
            "cvssMetricV31": [
                { "type": "Secondary", "cvssData": { "baseScore": 9.8, "vectorString": "x" } },
                { "type": "Primary", "cvssData": { "baseScore": 7.5,
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" } }
            ]
        },
        "weaknesses": [{ "description": [{ "lang": "en", "value": "CWE-22" }] }],
        "configurations": [{ "nodes": [{ "operator": "OR", "negate": false, "cpeMatch": [
            { "vulnerable": true, "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*" }
        ]}]}],
        "references": [
            { "url": "https://one.example/", "tags": [] },
            { "url": "https://two.example/", "tags": ["Exploit", "Third Party Advisory"] }
        ]
    }})
}

#[test]
fn a_record_is_read() {
    let c = Cve::read(&traversal()).unwrap();
    assert_eq!(c.description, "A flaw was found in path normalization.");
    assert_eq!(c.score, Some(7.5));
    assert!(c.exploited && c.public_exploit && c.notable() && !c.only_stops());
    assert_eq!(c.references[0], "https://two.example/");
    assert!(c.cwes.contains("CWE-22"));
    let http = ["apache:http_server".to_string()];
    assert!(c.applies(&http, "2.4.49").is_some());
    assert!(c.applies(&http, "2.4.48").is_none());
    assert!(c.applies(&["f5:nginx".into()], "2.4.49").is_none());
    let mut rejected = traversal();
    rejected["cve"]["vulnStatus"] = json!("Rejected");
    assert!(Cve::read(&rejected).is_none());
}

#[test]
fn ranges_updates_and_companions_decide() {
    let of = |config: Value| {
        let mut v = traversal();
        v["cve"]["configurations"] = json!([config]);
        Cve::read(&v).unwrap()
    };
    let cpes = ["php:php".to_string()];
    let hit = |c: &Cve, v: &str| c.applies(&cpes, v).map(|a| a.versions());
    let range = of(json!({ "nodes": [{ "cpeMatch": [
        { "vulnerable": true, "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*",
          "versionStartIncluding": "7.4.0", "versionEndExcluding": "7.4.21" },
        { "vulnerable": true, "criteria": "cpe:2.3:a:php:php:8.0.0:rc1:*:*:*:*:*:*" },
        { "vulnerable": false, "criteria": "cpe:2.3:a:php:php:5.0.0:*:*:*:*:*:*:*" },
        { "vulnerable": true, "criteria": "cpe:2.3:a:php:php:-:*:*:*:*:*:*:*" },
        { "vulnerable": true, "criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*" }
    ]}]}));
    assert_eq!(hit(&range, "7.4.3").unwrap(), "from 7.4.0 before 7.4.21");
    assert!(hit(&range, "7.4.0").is_some() && hit(&range, "7.4.21").is_none());
    assert!(hit(&range, "8.0.0-rc1").is_some());
    assert!(hit(&range, "8.0.0").is_none() && hit(&range, "5.0.0").is_none());
    let with = of(json!({ "operator": "AND", "nodes": [
        { "cpeMatch": [{ "vulnerable": true, "criteria": "cpe:2.3:a:php:php:7.4.3:*:*:*:*:*:*:*" }] },
        { "cpeMatch": [{ "vulnerable": false,
                         "criteria": "cpe:2.3:o:microsoft:windows_server:-:*:*:*:*:*:*:*" }] }
    ]}));
    let a = with.applies(&cpes, "7.4.3").unwrap();
    assert!(a.with.contains("windows server"));
}

#[test]
fn what_only_stops_a_service_is_not_notable() {
    let mut v = traversal();
    v["cve"]["metrics"]["cvssMetricV31"][1]["cvssData"]["vectorString"] =
        json!("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H");
    assert!(!Cve::read(&v).unwrap().notable());
}

#[test]
fn cve_ids_are_checked() {
    assert!(is_cve_id("CVE-2021-41773") && is_cve_id("CVE-2026-152654"));
    for bad in [
        "cve-2021-41773",
        "CVE-21-41773",
        "CVE-2021-1",
        "CVE-2021-41773&x=1",
        "CVE-2021-41773-1",
    ] {
        assert!(!is_cve_id(bad), "{bad}");
    }
}
