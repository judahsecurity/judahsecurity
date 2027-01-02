use super::*;
use chrono::Utc;

fn finding(node: crate::NodeId, class: &str, url: &str, verification: Verification) -> Finding {
    Finding {
        node,
        intent: None,
        title: format!("{class} at {url}"),
        severity: Severity::High,
        vuln_type: class.into(),
        cwe_id: None,
        host: "a.test".into(),
        url: Some(url.into()),
        description: String::new(),
        reproduction: String::new(),
        remediation: None,
        request_ids: Vec::new(),
        quotes: Vec::new(),
        control_id: None,
        verification,
        doubt: None,
        proof: None,
        retests: Vec::new(),
        at: Utc::now(),
    }
}

fn place(endpoint: &str, params: &[&str]) -> Place {
    Place {
        host: "a.test".into(),
        endpoint: endpoint.into(),
        params: params.iter().map(|p| p.to_string()).collect(),
    }
}

fn ids(f: &[FollowUp]) -> Vec<&str> {
    f.iter().map(|f| f.id.as_str()).collect()
}

const ORDER: &str = "https://a.test/api/orders/7";

#[test]
fn a_confirmed_flaw_asks_for_its_next_step_and_its_copies() {
    let g = ExplorationGraph::new("goal");
    let f = [finding(7, "IDOR", ORDER, Verification::Verified)];
    let places = [
        place("/api/orders/{id}", &[]),
        place("/api/orders/{id}/invoice", &[]),
        place("/api/news", &[]),
    ];
    let got = follow_ups(&f, &g, &places);
    assert_eq!(ids(&got), ["chain:n7", "sweep:n7"]);
    assert!(got[1].text.contains("/api/orders/{id}/invoice"));
    // Being under /api alone is no relation.
    assert!(!got[1].text.contains("news"), "{}", got[1].text);
}

#[test]
fn a_shared_parameter_relates_endpoints() {
    let g = ExplorationGraph::new("goal");
    let f = [finding(
        1,
        "sqli",
        "https://a.test/search?q=1",
        Verification::Verified,
    )];
    let got = follow_ups(
        &f,
        &g,
        &[place("/export", &["q"]), place("/about", &["lang"])],
    );
    assert!(got[1].text.ends_with("Test sqli on /export"), "{got:?}");
}

#[test]
fn an_intent_takes_a_follow_up_on_unless_it_fails() {
    let mut g = ExplorationGraph::new("goal");
    let f = [finding(7, "ssrf", ORDER, Verification::Verified)];
    let mut run = |status| {
        let id = g.add_intent(0, "follow", "", None).unwrap();
        g.nodes[id].follow_up = Some("chain:n7".into());
        g.set_status(id, status);
        follow_ups(&f, &g, &[]).len()
    };
    assert_eq!(run(IntentStatus::Failed), 1, "one failure leaves it open");
    assert_eq!(run(IntentStatus::Failed), 0, "two give it up");
    assert_eq!(run(IntentStatus::Running), 0);
}

#[test]
fn two_flaws_of_a_class_ask_once() {
    let mut g = ExplorationGraph::new("goal");
    let f = [
        finding(7, "idor", ORDER, Verification::Verified),
        finding(
            9,
            "bola",
            "https://a.test/api/users/1",
            Verification::Verified,
        ),
    ];
    assert_eq!(ids(&follow_ups(&f, &g, &[])), ["chain:n7"]);
    // Taken on through either of them.
    let id = g.add_intent(0, "follow", "", None).unwrap();
    g.nodes[id].follow_up = Some("chain:n9".into());
    assert!(follow_ups(&f, &g, &[]).is_empty());
}

#[test]
fn an_unproven_or_doubted_finding_asks_for_proof_only() {
    let g = ExplorationGraph::new("goal");
    let mut f = finding(
        3,
        "sqli",
        ORDER,
        Verification::Unverified("no control".into()),
    );
    let got = follow_ups(std::slice::from_ref(&f), &g, &[]);
    assert_eq!(ids(&got), ["prove:n3"]);
    assert!(got[0].text.contains("no control"));

    f.verification = Verification::Verified;
    f.doubt = Some("the quote is a help text".into());
    assert_eq!(
        ids(&follow_ups(std::slice::from_ref(&f), &g, &[])),
        ["prove:n3"]
    );

    // Nobody needs to prove a note.
    f.verification = Verification::Unverified("x".into());
    f.severity = Severity::Info;
    assert!(follow_ups(&[f], &g, &[]).is_empty());
}

#[test]
fn a_place_already_tried_for_the_class_is_left_out() {
    let mut g = ExplorationGraph::new("goal");
    let f = [finding(7, "idor", ORDER, Verification::Verified)];
    let places = [place("/api/orders/{id}/invoice", &[])];
    let id = g.add_intent(0, "invoice", "", None).unwrap();
    let t = Target::new(
        Some("idor"),
        Some("a.test"),
        Some("/api/orders/3/invoice"),
        None,
        "",
    );
    g.set_target(id, t);
    assert_eq!(ids(&follow_ups(&f, &g, &places)), ["chain:n7"]);
}
