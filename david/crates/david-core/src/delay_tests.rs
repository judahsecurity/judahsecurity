use super::*;
use crate::evidence::Replayable;

const SLEEP: &str = "https://a.example.com/item?id=1'%20AND%20SLEEP({{seconds}})--";

fn timed(url: &str, body: Option<&str>, seconds: u32) -> Timed {
    Timed {
        url: url.into(),
        headers: Vec::new(),
        body: body.map(str::to_string),
        seconds,
    }
}

fn ex(url: &str, seconds: u32, status: Option<u16>, ms: u64) -> Exchange {
    let t = timed(url, None, seconds);
    Exchange {
        id: String::new(),
        intent: None,
        method: "GET".into(),
        url: t.filled().0,
        host: "a.example.com".into(),
        request_raw: String::new(),
        status,
        response_head: String::new(),
        response_body: "ok".into(),
        body_truncated: false,
        error: None,
        elapsed_ms: ms,
        identity: None,
        replay: Some(Replayable::default()),
        visit: None,
        callback: None,
        received: None,
        timed: Some(t),
        probe: None,
        desync: None,
        race: None,
        at: Utc::now(),
    }
}

#[test]
fn the_number_is_filled_in_wherever_it_belongs() {
    let mut t = timed(
        "https://a.example.com/%7B%7Bseconds%7D%7D?a={{seconds}}&b=%7b%7bseconds%7d%7d",
        Some("sleep {{seconds}}"),
        5,
    );
    t.headers = vec![("Referer".into(), "x;sleep {{seconds}}".into())];
    assert!(t.marked());
    let (url, headers, body) = t.filled();
    assert_eq!(url, "https://a.example.com/5?a=5&b=5");
    assert_eq!(headers[0].1, "x;sleep 5");
    assert_eq!(body.unwrap(), "sleep 5");
    assert!(!timed("https://a.example.com/seconds", Some("{seconds}"), 0).marked());
}

#[test]
fn a_parameter_that_is_only_the_number_is_not_a_payload() {
    let t = |url: &str, body: Option<&str>| timed(url, body, 0);
    let u = "https://a.example.com/x";
    for plain in [
        t("https://a.example.com/x?wait={{seconds}}", None),
        t("https://a.example.com/delay/{{seconds}}", None),
        t(u, Some("a=1&wait={{seconds}}")),
        t(u, Some(r#"{"a":{"wait":{{seconds}}}}"#)),
        t(u, Some(r#"{"a":["{{seconds}}"]}"#)),
    ] {
        assert!(plain.is_a_plain_value(), "{plain:?}");
    }
    for payload in [
        t(SLEEP, None),
        t(u, Some("host=1;sleep+{{seconds}}")),
        t(u, Some(r#"{"a":"1; WAITFOR DELAY '0:0:{{seconds}}'"}"#)),
    ] {
        assert!(!payload.is_a_plain_value(), "{payload:?}");
    }
}

fn samples(ms: [u64; 8]) -> Vec<Sample> {
    SCHEDULE
        .iter()
        .zip(ms)
        .map(|(&seconds, ms)| Sample {
            seconds,
            repeat: Ok(ex(SLEEP, seconds, Some(200), ms)),
        })
        .collect()
}

#[test]
fn only_a_time_that_follows_the_number_is_a_delay() {
    // In the order of the schedule: 0 0 2 0 5 0 5 2.
    let of = |ms| judge_delay(&samples(ms), Some(200));
    let shown = |ms| assert_eq!(of(ms).0, Outcome::Shown, "{}", of(ms).1);
    shown([20, 21, 2030, 25, 5040, 19, 5030, 2020]);
    shown([3000, 21, 2030, 25, 5040, 19, 5030, 2020]); // a cold start
    shown([300, 420, 2700, 250, 5300, 610, 5500, 2250]); // a noisy network
    shown([20, 21, 4030, 25, 10040, 19, 10030, 4020]); // it runs twice

    let absent = |ms| assert_eq!(of(ms).0, Outcome::Absent, "{}", of(ms).1);
    absent([20, 21, 30, 25, 40, 19, 30, 20]);
    absent([800, 700, 900, 650, 1100, 720, 900, 700]);

    let unclear = |ms| assert_eq!(of(ms).0, Outcome::Unclear, "{}", of(ms).1);
    unclear([20, 21, 3000, 25, 3010, 19, 3020, 3000]); // held up for a fixed time
    unclear([20, 20, 2000, 2500, 5000, 5000, 5100, 2000]); // slow without a delay too
    unclear([20, 20, 2030, 20, 5030, 20, 30, 2020]); // once in a while
    unclear([20, 20, 30, 20, 5030, 20, 5030, 30]);
    unclear([20, 20, 9000, 20, 100, 20, 100, 9000]);

    let (o, why) = judge_delay(&samples([20, 20, 20_020, 0, 0, 0, 0, 0])[..3], None);
    assert_eq!(o, Outcome::Unclear, "it stops before the longer delay");
    assert!(why.contains("10 times over"), "{why}");

    let mut s = samples([20, 21, 2030, 25, 5040, 19, 5030, 2020]);
    assert_eq!(judge_delay(&s, Some(302)).0, Outcome::Unclear);
    s[4].repeat = Err("refused".into());
    assert_eq!(judge_delay(&s, None).0, Outcome::Unclear);
    let mut dead = ex(SLEEP, 2, None, 30_000);
    dead.error = Some("timed out".into());
    s[2].repeat = Ok(dead);
    let (o, why) = judge_delay(&s[..3], None);
    assert_eq!(o, Outcome::Unclear);
    assert!(why.contains("once per row"), "{why}");
    assert_eq!(judge_delay(&[], None).0, Outcome::Unclear);
}

#[test]
fn what_a_delay_finding_must_cite() {
    let l = TrafficLedger::new();
    l.record(ex(SLEEP, 0, Some(200), 20));
    l.record(ex(SLEEP, 5, Some(200), 5020));
    let other = "https://a.example.com/item?id=SLEEP({{seconds}})";
    l.record(ex(other, 0, Some(200), 20));
    let plan = |r: &str, c: Option<&str>| AnyPlan::new(&l, &[r.into()], &[], c, "sqli");
    let AnyPlan::Delay(p) = plan("r2", Some("r1")).unwrap() else {
        panic!()
    };
    let r = p.judge(&samples([20, 21, 2030, 25, 5040, 19, 5030, 2020]));
    assert_eq!(r.verdict, Verdict::Reproduced);
    assert_eq!(r.checks.len(), 8);
    let r = p.judge(&samples([20, 21, 30, 25, 40, 19, 30, 20])[..3]);
    assert_eq!(r.verdict, Verdict::Fixed, "{}", r.reason);
    for (r, c, why) in [
        ("r1", Some("r1"), "asked for a delay"),
        ("r2", None, "no control request"),
        ("r2", Some("r3"), "not the same request"),
        ("r2", Some("r2"), "not the same request"),
        ("r9", Some("r1"), "does not exist"),
    ] {
        let e = plan(r, c).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
}
