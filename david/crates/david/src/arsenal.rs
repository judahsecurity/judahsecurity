//! The worker tools that need more than one plain request: raw HTTP, races,
//! the browser, and analysis of recorded traffic. Each keeps to the same
//! rules as `http_request`: scope, write policy, the per-host write lock,
//! pacing, and a recorded exchange for everything that is sent.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use david_core::{Exchange, NodeId, Replayable, traffic};

use crate::h2race;
use crate::identities::{Identity, scrub, similarity};
use crate::prove::{send_raw, settle_identity};
use crate::race::{self, Item, RaceOutcome};
use crate::run::Run;
use crate::sandbox::{Job, Work};
use crate::tools::*;
use crate::wire::{self, DEFAULT_TIMEOUT_MS, MAX_SEQUENCE, MAX_TIMEOUT_MS, Peer, Spec};
use crate::wirelab;
use crate::worker::{acquire_mutation_lease, record_sandbox, sandbox_leave, slice_bytes};

const PREVIEW: usize = 600;
/// Similarity at which two pages count as the same answer.
const SAME_PAGE: f64 = 0.9;
/// Similarity below which two pages are different pages.
const ANOTHER_PAGE: f64 = 0.5;

fn pairs(h: Vec<HeaderInput>) -> Vec<(String, String)> {
    h.into_iter().map(|h| (h.name, h.value)).collect()
}

/// A request the model described, checked against the scope, with its
/// account's session added.
struct Prepared<'a> {
    peer: Peer,
    spec: Spec,
    identity: Option<&'a Identity>,
}

fn prepare(run: &Run, i: RawRequestInput, defaults: bool) -> Result<Prepared<'_>, String> {
    let (url, host) = run.net.check_url(&i.url)?;
    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    let mut spec = Spec {
        method: i.method,
        headers: pairs(i.headers),
        body: i.body.unwrap_or_default(),
        raw: i.raw_wire.filter(|r| !r.is_empty()),
        strict: i.strict,
    };
    if let Some(id) = identity {
        if spec.raw.is_some() {
            return Err("a session cannot be added to raw_wire; use headers and body".into());
        }
        id.apply(&mut spec.headers);
    }
    if defaults {
        spec = race::with_defaults(spec);
    }
    let built = wire::build(&spec, &url)?;
    wire::check_hosts(run.net.scope(), &built.bytes)?;
    Ok(Prepared {
        peer: Peer {
            host,
            url,
            sni: None,
        },
        spec,
        identity,
    })
}

/// Asks for leave to change data on every host named, unless the requests
/// can only read.
async fn leave(
    run: &Arc<Run>,
    intent: NodeId,
    hosts: impl Iterator<Item = String>,
    what: String,
) -> Result<(), String> {
    // In one order, so two intents never wait for each other's locks.
    let hosts: BTreeSet<String> = hosts.collect();
    for h in &hosts {
        acquire_mutation_lease(run, intent, h).await?;
    }
    run.approver
        .approve(format!("worker n{intent}: {what}"))
        .await
}

/// Records an exchange without the session it was sent with.
fn record(run: &Run, intent: NodeId, identity: Option<&Identity>, ex: &mut Exchange) {
    if let Some(id) = identity {
        settle_identity(&run.identities, id, ex);
    } else {
        let secrets = run.identities.secrets();
        ex.request_raw = scrub(&ex.request_raw, &secrets);
        ex.response_head = scrub(&ex.response_head, &secrets);
        ex.response_body = scrub(&ex.response_body, &secrets);
    }
    run.graph
        .lock()
        .expect("graph poisoned")
        .touch_asset(&ex.host, Some(intent));
    ex.id = run.ledger.record(ex.clone());
}

fn outcome(ex: &Exchange) -> String {
    match (&ex.error, ex.status) {
        (Some(e), _) => format!("failed: {e}"),
        (None, Some(s)) => format!(
            "{s}, {} bytes, {} ms",
            ex.response_body.len(),
            ex.elapsed_ms
        ),
        (None, None) => "no response".into(),
    }
}

fn preview(ex: &Exchange, bytes: usize) -> String {
    format!(
        "--- {} ---\n{}\n{}\n",
        ex.id,
        ex.response_head,
        slice_bytes(&ex.response_body, 0, bytes)
    )
}

pub async fn raw_http(run: &Arc<Run>, intent: NodeId, i: RawHttpInput) -> Result<String, String> {
    let timeout = i
        .timeout_ms
        .unwrap_or(DEFAULT_TIMEOUT_MS)
        .clamp(100, MAX_TIMEOUT_MS);
    let lab = Lab {
        run,
        intent,
        sni: i.tls_server_name.filter(|s| !s.trim().is_empty()),
        timeout: Duration::from_millis(timeout),
    };
    match (i.requests.is_empty(), i.desync_probe, i.waf_differential) {
        (false, None, None) => lab.plain(i.requests).await,
        (true, Some(d), None) => lab.desync(d).await,
        (true, None, Some(w)) => lab.waf(w).await,
        _ => Err("give exactly one of requests, desync_probe and waf_differential".into()),
    }
}

struct Lab<'a> {
    run: &'a Arc<Run>,
    intent: NodeId,
    sni: Option<String>,
    timeout: Duration,
}

impl Lab<'_> {
    /// Sends the requests on one connection and records every exchange.
    async fn send(
        &self,
        url: &url::Url,
        reqs: &[(Spec, Option<&Identity>)],
    ) -> Result<wire::Sequence, String> {
        let specs: Vec<Spec> = reqs.iter().map(|(s, _)| s.clone()).collect();
        let net = &self.run.net;
        let sni = self.sni.clone();
        let mut sent = send_raw(
            net,
            url.as_str(),
            sni,
            &specs,
            self.timeout,
            Some(self.intent),
        )
        .await?;
        for (ex, (_, id)) in sent.exchanges.iter_mut().zip(reqs) {
            record(self.run, self.intent, *id, ex);
        }
        Ok(sent)
    }

    fn one_origin(&self, all: &[&Prepared<'_>]) -> Result<(), String> {
        if all.iter().any(|p| p.peer.origin() != all[0].peer.origin()) {
            return Err("every request here must go to the same scheme, host and port".into());
        }
        Ok(())
    }

    async fn plain(&self, reqs: Vec<RawRequestInput>) -> Result<String, String> {
        let run = self.run;
        if reqs.len() > MAX_SEQUENCE {
            return Err(format!("at most {MAX_SEQUENCE} requests on one connection"));
        }
        let reqs = reqs
            .into_iter()
            .map(|r| prepare(run, r, false))
            .collect::<Result<Vec<_>, _>>()?;
        self.one_origin(&reqs.iter().collect::<Vec<_>>())?;
        let mut built = Vec::new();
        for r in &reqs {
            built.push(wire::build(&r.spec, &r.peer.url)?);
        }
        if !built.iter().all(|b| wire::only_reads(&b.bytes)) {
            let what = format!("raw HTTP to {}", reqs[0].peer.url);
            leave(
                run,
                self.intent,
                [reqs[0].peer.host.clone()].into_iter(),
                what,
            )
            .await?;
        }
        let secrets = run.identities.secrets();
        let net = &run.net;
        let specs: Vec<Spec> = reqs.iter().map(|r| r.spec.clone()).collect();
        let sni = self.sni.clone();
        let url = reqs[0].peer.url.as_str();
        // Each request has its own path, so the bytes are fixed here.
        let raw: Vec<Spec> = built
            .iter()
            .map(|b| Spec {
                raw: Some(String::from_utf8_lossy(&b.bytes).into_owned()),
                ..Spec::default()
            })
            .collect();
        let mut sent = send_raw(net, url, sni, &raw, self.timeout, Some(self.intent)).await?;
        let alone = reqs.len() == 1 && self.sni.is_none();
        for ((ex, r), raw) in sent.exchanges.iter_mut().zip(&reqs).zip(&raw) {
            ex.url = r.peer.url.to_string();
            let bytes = raw.raw.as_deref().unwrap_or_default();
            // Only a request that needs neither a session nor the requests
            // before it is the same when it is sent again.
            if alone && r.identity.is_none() && !secrets.iter().any(|(s, _)| bytes.contains(s)) {
                ex.replay = Some(Replayable {
                    wire: Some(bytes.to_string()),
                    ..Replayable::default()
                });
            }
            record(run, self.intent, r.identity, ex);
        }
        let mut out = format!("{} raw request(s) on one connection:\n", specs.len());
        for ex in &sent.exchanges {
            out.push_str(&format!(
                "- {}: {} {} -> {}\n",
                ex.id,
                ex.method,
                ex.url,
                outcome(ex)
            ));
        }
        if sent.leftover > 0 {
            out.push_str(&format!(
                "{} more bytes arrived after the last expected response: the server answered more \
                 requests than were sent\n",
                sent.leftover
            ));
        }
        let shown: String = sent.exchanges.iter().map(|e| preview(e, 2_000)).collect();
        out.push_str(&run.boundary.wrap(url, &shown));
        Ok(out)
    }

    async fn desync(&self, d: DesyncProbe) -> Result<String, String> {
        let run = self.run;
        let names: Vec<&str> = if d.variants.is_empty() {
            wirelab::DESYNC_VARIANTS.to_vec()
        } else {
            d.variants.iter().map(String::as_str).collect()
        };
        if let Some(n) = names.iter().find(|n| !wirelab::DESYNC_VARIANTS.contains(n)) {
            return Err(format!("unknown variant {n:?}"));
        }
        let mut smuggled = d.smuggled;
        if let Some(h) = d.smuggled_host.filter(|h| !h.trim().is_empty()) {
            if smuggled.raw_wire.is_some() {
                return Err("smuggled_host cannot be put into raw_wire".into());
            }
            smuggled
                .headers
                .retain(|x| !x.name.eq_ignore_ascii_case("host"));
            smuggled.headers.insert(
                0,
                HeaderInput {
                    name: "Host".into(),
                    value: h,
                },
            );
        }
        let carrier = prepare(run, d.carrier, false)?;
        let smuggled = prepare(run, smuggled, false)?;
        let follower = prepare(run, d.follower, false)?;
        self.one_origin(&[&carrier, &smuggled, &follower])?;
        let url = carrier.peer.url.clone();
        let hidden = wire::build(&smuggled.spec, &smuggled.peer.url)?.bytes;
        let as_raw = |p: &Prepared<'_>| -> Result<Spec, String> {
            let b = wire::build(&p.spec, &p.peer.url)?;
            Ok(Spec {
                raw: Some(String::from_utf8_lossy(&b.bytes).into_owned()),
                ..Spec::default()
            })
        };
        let next = as_raw(&follower)?;
        let mut plans = Vec::new();
        for n in names {
            let b = wirelab::desync(n, &carrier.spec, &url, &hidden)?;
            wire::check_hosts(run.net.scope(), &b.bytes)?;
            let raw = String::from_utf8_lossy(&b.bytes).into_owned();
            plans.push((
                n,
                Spec {
                    raw: Some(raw),
                    ..Spec::default()
                },
            ));
        }
        let what = format!("{} request smuggling probes on {url}", plans.len());
        leave(
            run,
            self.intent,
            [carrier.peer.host.clone()].into_iter(),
            what,
        )
        .await?;

        let clean = self
            .send(&url, &[(next.clone(), follower.identity)])
            .await?;
        let clean = &clean.exchanges[0];
        if clean.status.is_none() {
            return Err(format!(
                "the follower gets no answer on a clean connection ({}), so there is nothing to \
                 compare with",
                outcome(clean)
            ));
        }
        let mut out = format!(
            "follower on a clean connection: {} -> {}\n",
            clean.id,
            outcome(clean)
        );
        let mut shown = preview(clean, PREVIEW);
        for (name, spec) in plans {
            let reqs = [(spec, carrier.identity), (next.clone(), follower.identity)];
            let sent = match self.send(&url, &reqs).await {
                Ok(s) => s,
                Err(e) => {
                    out.push_str(&format!("- {name}: not sent: {e}\n"));
                    continue;
                }
            };
            let (c, f) = (&sent.exchanges[0], &sent.exchanges[1]);
            let differs = f.status.is_some() && !same_answer(clean, f);
            let verdict = if differs || sent.leftover > 0 {
                "DEVIATION: the follower got another answer than on a clean connection"
            } else if f.status.is_none() {
                "no answer to the follower (the server closed the connection or is still waiting \
                 for the rest of the body)"
            } else {
                "no difference"
            };
            out.push_str(&format!(
                "- {name}: carrier {} -> {}; follower {} -> {}. {verdict}\n",
                c.id,
                outcome(c),
                f.id,
                outcome(f)
            ));
            if differs {
                shown.push_str(&preview(f, PREVIEW));
            }
        }
        out.push_str(
            "One connection of your own was used throughout. A deviation shows that the smuggled \
             request was processed; that a front end and a back end disagree still has to be shown.\n",
        );
        out.push_str(&run.boundary.wrap(url.as_str(), &shown));
        Ok(out)
    }

    async fn waf(&self, w: WafDifferential) -> Result<String, String> {
        let run = self.run;
        if w.benign_baseline.raw_wire.is_some() || w.blocked_probe.raw_wire.is_some() {
            return Err("waf_differential needs method, headers and body, not raw_wire".into());
        }
        let benign = prepare(run, w.benign_baseline, true)?;
        let blocked = prepare(run, w.blocked_probe, true)?;
        self.one_origin(&[&benign, &blocked])?;
        let mut variants = wirelab::waf_variants(
            &blocked.spec,
            &blocked.peer.url,
            &benign.spec,
            &benign.peer.url,
        );
        let known: Vec<String> = variants.iter().map(|v| v.name.clone()).collect();
        if !w.variants.is_empty() {
            variants.retain(|v| w.variants.contains(&v.name));
        }
        if variants.is_empty() {
            return Err(if known.is_empty() {
                "no variants apply: the blocked request needs a query, or a form, JSON or \
                 multipart body with its Content-Type"
                    .into()
            } else {
                format!(
                    "none of those variants apply; these do: {}",
                    known.join(", ")
                )
            });
        }
        let mut reads = true;
        for (s, u) in [
            (&benign.spec, &benign.peer.url),
            (&blocked.spec, &blocked.peer.url),
        ]
        .into_iter()
        .chain(variants.iter().map(|v| (&v.spec, &v.url)))
        {
            reads &= wire::only_reads(&wire::build(s, u)?.bytes);
        }
        if !reads {
            let what = format!(
                "{} forms of a blocked request to {}",
                variants.len(),
                blocked.peer.url
            );
            leave(
                run,
                self.intent,
                [blocked.peer.host.clone()].into_iter(),
                what,
            )
            .await?;
        }
        let one = async |p: &Spec, url: &url::Url, id| -> Result<Exchange, String> {
            let mut sent = self.send(url, &[(p.clone(), id)]).await?;
            Ok(sent.exchanges.remove(0))
        };
        let good = one(&benign.spec, &benign.peer.url, benign.identity).await?;
        let bad = one(&blocked.spec, &blocked.peer.url, blocked.identity).await?;
        let mut out = format!(
            "benign: {} -> {}\nblocked: {} -> {}\n",
            good.id,
            outcome(&good),
            bad.id,
            outcome(&bad)
        );
        let unlike = good.status != bad.status || likeness(&good, &bad) < ANOTHER_PAGE;
        if good.status.is_none() || bad.status.is_none() || !unlike {
            out.push_str(
                "The two get the same answer or none, so there is no filter to compare against; \
                 no variants were sent.\n",
            );
            return Ok(out);
        }
        let mut passed = Vec::new();
        let mut shown = String::new();
        for v in variants {
            let ex = match one(&v.spec, &v.url, blocked.identity).await {
                Ok(ex) => ex,
                Err(e) => {
                    out.push_str(&format!("- {}: not sent: {e}\n", v.name));
                    break;
                }
            };
            let verdict = if ex.status.is_none() {
                "no answer"
            } else if closest(&ex, &bad, &good) {
                "blocked"
            } else if closest(&ex, &good, &bad) {
                passed.push(v.name.clone());
                "BYPASS CANDIDATE, answered like the benign request"
            } else if ex.status.is_some_and(|s| s < 400) {
                passed.push(v.name.clone());
                "BYPASS CANDIDATE, answered like neither"
            } else {
                "another error"
            };
            out.push_str(&format!(
                "- {}: {} -> {}: {verdict}\n",
                v.name,
                ex.id,
                outcome(&ex)
            ));
            if passed.last() == Some(&v.name) && passed.len() <= 4 {
                shown.push_str(&preview(&ex, PREVIEW));
            }
        }
        out.push_str(&if passed.is_empty() {
            "No variant got past the filter.\n".to_string()
        } else {
            format!(
                "Candidates: {}. Check that the application really used the payload.\n",
                passed.join(", ")
            )
        });
        out.push_str(&run.boundary.wrap(blocked.peer.url.as_str(), &shown));
        Ok(out)
    }
}

/// How alike two bodies are, 0 to 1, apart from what always changes.
fn likeness(a: &Exchange, b: &Exchange) -> f64 {
    let (x, y) = (
        traffic::skeleton(&a.response_body),
        traffic::skeleton(&b.response_body),
    );
    if x == y { 1.0 } else { similarity(&x, &y) }
}

fn same_answer(a: &Exchange, b: &Exchange) -> bool {
    a.status == b.status && likeness(a, b) >= SAME_PAGE
}

/// Whether `ex` is an answer like `a` rather than like `b`. A page often
/// repeats the payload, so it need not be the same as either.
fn closest(ex: &Exchange, a: &Exchange, b: &Exchange) -> bool {
    let like = likeness(ex, a);
    ex.status == a.status
        && like >= ANOTHER_PAGE
        && (ex.status != b.status || like > likeness(ex, b))
}

pub async fn race_requests(
    run: &Arc<Run>,
    intent: NodeId,
    i: RaceRequestsInput,
) -> Result<String, String> {
    let max = race::MAX_REQUESTS;
    let inputs: Vec<RawRequestInput> = match (i.url, i.requests.is_empty()) {
        (Some(url), true) => {
            if !(2..=max).contains(&i.copies) {
                return Err(format!("copies must be between 2 and {max}"));
            }
            let one = RawRequestInput {
                method: i.method,
                url,
                headers: i.headers,
                body: i.body,
                raw_wire: None,
                strict: false,
                as_identity: i.as_identity,
            };
            vec![one; i.copies]
        }
        (None, false) if (2..=max).contains(&i.requests.len()) => i.requests,
        (None, false) => return Err(format!("give 2 to {max} requests")),
        _ => return Err("give either requests, or method and url with copies".into()),
    };
    let h2 = match i.mode.as_deref().map(str::trim).unwrap_or("") {
        "" | "last_byte_h1" => false,
        "h2_single_packet" => true,
        m => {
            return Err(format!(
                "unknown mode {m:?}; use last_byte_h1 or h2_single_packet"
            ));
        }
    };
    let rounds = i.rounds.unwrap_or(1);
    if !(1..=race::MAX_ROUNDS).contains(&rounds) {
        return Err(format!("rounds must be between 1 and {}", race::MAX_ROUNDS));
    }
    if i.between_rounds.is_some() && rounds < 2 {
        return Err("between_rounds needs 2 or more rounds".into());
    }
    let total = inputs.len() * rounds + i.between_rounds.iter().len() * (rounds - 1);
    if total > race::MAX_TOTAL {
        return Err(format!(
            "{total} requests in all; at most {} per call",
            race::MAX_TOTAL
        ));
    }
    let reqs = inputs
        .into_iter()
        .map(|r| prepare(run, r, true))
        .collect::<Result<Vec<_>, _>>()?;
    let between = i
        .between_rounds
        .map(|r| prepare(run, r, true))
        .transpose()?;

    let mut reads = true;
    for r in reqs.iter().chain(&between) {
        reads &= wire::only_reads(&wire::build(&r.spec, &r.peer.url)?.bytes);
    }
    let first = &reqs[0].peer.url;
    let label = {
        let m = wire::build(&reqs[0].spec, first)?
            .method
            .to_ascii_uppercase();
        let alike = reqs.iter().all(|r| r.peer.url == *first);
        format!("{m} {first}{}", if alike { "" } else { " and others" })
    };
    if !reads {
        let hosts = reqs.iter().chain(&between).map(|r| r.peer.host.clone());
        let what = format!("race of {} x {label}, {rounds} round(s)", reqs.len());
        leave(run, intent, hosts, what).await?;
    }

    let gov = run.net.governor();
    let mut exchanges: Vec<Exchange> = Vec::new();
    let mut spread = Duration::ZERO;
    let mut note = String::new();
    let mut done = 0;
    for round in 0..rounds {
        if round > 0
            && let Some(b) = &between
        {
            let url = b.peer.url.as_str();
            let timeout = Duration::from_secs(20);
            let specs = [b.spec.clone()];
            match send_raw(&run.net, url, None, &specs, timeout, Some(intent)).await {
                Ok(mut s) => {
                    let ex = &mut s.exchanges[0];
                    record(run, intent, b.identity, ex);
                    note.push_str(&format!("between rounds: {} -> {}\n", ex.id, outcome(ex)));
                }
                Err(e) => {
                    note.push_str(&format!("stopped after round {round}: {e}\n"));
                    break;
                }
            }
        }
        // Sessions may have changed since the last round.
        let items: Vec<Item> = reqs
            .iter()
            .map(|r| {
                let mut spec = r.spec.clone();
                if let Some(id) = r.identity {
                    id.apply(&mut spec.headers);
                }
                Item {
                    peer: r.peer.clone(),
                    spec,
                }
            })
            .collect();
        match burst(run, &items, h2, intent).await {
            Ok(mut o) => {
                spread = spread.max(o.release_spread);
                for (ex, r) in o.exchanges.iter_mut().zip(&reqs) {
                    gov.record(&ex.host, ex.status, None);
                    record(run, intent, r.identity, ex);
                }
                exchanges.append(&mut o.exchanges);
                done += 1;
            }
            Err(e) if exchanges.is_empty() => return Err(e),
            Err(e) => {
                note.push_str(&format!("stopped after round {round}: {e}\n"));
                break;
            }
        }
    }
    Ok(show_race(run, &label, &exchanges, done, h2, spread, &note))
}

/// One round. A ticket is taken for each host: it waits out any backoff. The
/// burst itself is the point of the test, so it is not spread out.
async fn burst(run: &Run, items: &[Item], h2: bool, intent: NodeId) -> Result<RaceOutcome, String> {
    let timeout = Duration::from_secs(20);
    let gov = run.net.governor();
    let hosts: BTreeSet<&str> = items.iter().map(|i| i.peer.host.as_str()).collect();
    let mut tickets = Vec::new();
    for h in &hosts {
        tickets.push(gov.acquire(h).await?);
    }
    let internal = run.net.allow_internal();
    let out = if h2 {
        h2race::single_packet(items, timeout, internal, Some(intent)).await?
    } else {
        race::last_byte(items, timeout, internal, Some(intent)).await?
    };
    for h in hosts {
        let n = items.iter().filter(|i| i.peer.host == h).count() as u64;
        gov.note_burst(h, n - 1);
    }
    Ok(out)
}

fn show_race(
    run: &Run,
    label: &str,
    exchanges: &[Exchange],
    rounds: usize,
    h2: bool,
    spread: Duration,
    note: &str,
) -> String {
    // Alike in status and shape; what is rare is what a race looks like.
    let mut groups: Vec<(Option<u16>, String, Vec<&Exchange>)> = Vec::new();
    for ex in exchanges {
        let key = match &ex.error {
            Some(e) => e.clone(),
            None => traffic::skeleton(&ex.response_body),
        };
        match groups
            .iter_mut()
            .find(|(s, k, _)| *s == ex.status && *k == key)
        {
            Some(g) => g.2.push(ex),
            None => groups.push((ex.status, key, vec![ex])),
        }
    }
    groups.sort_by_key(|g| g.2.len());
    let how = if h2 {
        "in one HTTP/2 write".to_string()
    } else {
        format!("within {} us", spread.as_micros())
    };
    let mut s = format!(
        "race: {} copies of {label} in {rounds} round(s), released {how}; {} distinct outcome(s):\n",
        exchanges.len(),
        groups.len()
    );
    let mut shown = String::new();
    for (status, _, v) in &groups {
        let st = status.map_or("no response".to_string(), |s| s.to_string());
        let ids: Vec<&str> = v.iter().map(|e| e.id.as_str()).collect();
        let bodies: BTreeSet<&str> = v.iter().map(|e| e.response_body.as_str()).collect();
        let times = v.iter().map(|e| e.elapsed_ms);
        s.push_str(&format!(
            "- {} x {st}: {} ({}-{} ms{})\n",
            v.len(),
            ids.join(", "),
            times.clone().min().unwrap_or(0),
            times.max().unwrap_or(0),
            if bodies.len() > 1 {
                format!(", {} bodies that differ in numbers or ids", bodies.len())
            } else {
                String::new()
            }
        ));
        shown.push_str(&match &v[0].error {
            Some(e) => format!("--- {} ---\nerror: {e}\n", v[0].id),
            None => format!(
                "--- {} ---\n{}\n{}\n",
                v[0].id,
                v[0].response_head.lines().next().unwrap_or(""),
                slice_bytes(&v[0].response_body, 0, PREVIEW)
            ),
        });
    }
    s.push_str(note);
    s.push_str(&run.boundary.wrap(label, &shown));
    s.push_str("\nread_response reads any of them in full.");
    s
}

pub fn analyze_traffic(run: &Run, i: AnalyzeTrafficInput, host: &str) -> Result<String, String> {
    let host = match i.host.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
        Some(h) => match url::Url::parse(h)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
        {
            Some(h) => h,
            None => h.to_ascii_lowercase(),
        },
        None => host.to_string(),
    };
    let limit = |default: usize| i.limit.unwrap_or(default).clamp(1, 100);
    let all = || run.ledger.all();
    let text = match i.kind.trim() {
        "signals" => traffic::show_signals(&all(), &host, limit(30)),
        "surface" => traffic::show_surface(&all(), &host, limit(50)),
        "object_flow" => traffic::show_object_flow(&all(), &host, limit(30)),
        "ai_surface" => traffic::show_ai_surface(&all(), &host, limit(40)),
        "blind_diff" => {
            let get = |ids: &[String]| {
                ids.iter()
                    .map(|id| {
                        run.ledger
                            .get(id.trim())
                            .ok_or(format!("request {id} does not exist"))
                    })
                    .collect::<Result<Vec<_>, _>>()
            };
            traffic::blind_diff(
                &get(&i.baseline_ids)?,
                &get(&i.probe_ids)?,
                &get(&i.false_ids)?,
                i.canary.as_deref(),
            )?
        }
        k => {
            return Err(format!(
                "unknown kind {k:?}; use signals, surface, object_flow, ai_surface or blind_diff"
            ));
        }
    };
    Ok(run.boundary.wrap("recorded traffic", &text))
}

pub async fn browser(run: &Arc<Run>, intent: NodeId, i: BrowserInput) -> Result<String, String> {
    let sandbox = run
        .sandbox
        .as_ref()
        .ok_or("the sandbox is not configured for this run")?;
    crate::browser::check_steps(&i.steps)?;
    let mut origin = None;
    for s in i.steps.iter().filter(|s| s.action == "goto") {
        let (url, _) = run.net.check_url(s.url.as_deref().unwrap_or_default())?;
        origin.get_or_insert(url.origin().ascii_serialization());
    }
    let identity = run.identities.resolve_name(i.as_identity.as_deref())?;
    let mut session = Vec::new();
    if let Some(id) = identity {
        id.apply(&mut session);
    }
    // Without a first page the browser goes on where it was, and has the
    // session's cookies from then.
    if origin.is_none() {
        session.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
    }
    let origin = origin.unwrap_or_default();
    let script = crate::browser::script(&i.steps, &session, &origin);
    let (allow_writes, note) = sandbox_leave(
        run,
        intent,
        "the browser may send state-changing requests".into(),
    )
    .await?;
    // An account's browser keeps its session on disk, out of reach of the
    // commands this worker runs.
    let workspace = format!(
        "db-{}-{intent}-{}",
        run.sandbox_nonce,
        identity.map_or(0, |id| 1 + run
            .identities
            .names()
            .iter()
            .position(|n| *n == id.name)
            .unwrap_or(0))
    );
    let rules = run.scope.sandbox_rules();
    let job = Job {
        work: Work::Browser(&script),
        rules: &rules,
        allow_writes,
        timeout_secs: crate::browser::TIMEOUT_SECS,
        workspace: &workspace,
    };
    let res = sandbox.run(&job).await?;
    let recorded = record_sandbox(run, intent, &res, identity);
    let secrets = run.identities.secrets();
    let page = match crate::browser::Page::parse(&res.stdout) {
        Ok(p) => p,
        Err(e) => {
            return Err(format!(
                "{e}. {} {}",
                res.error.unwrap_or_default(),
                scrub(slice_bytes(&res.stderr, 0, 800), &secrets)
            ));
        }
    };
    let shown = scrub(&page.show(), &secrets);

    // The rendered page is kept too: a script that ran shows only here.
    let id = if let Ok(url) = url::Url::parse(&page.url)
        && let Some(host) = url.host_str()
    {
        let steps = serde_json::to_string_pretty(&i.steps).unwrap_or_default();
        let ex = Exchange {
            id: String::new(),
            intent: Some(intent),
            method: "BROWSER".into(),
            url: scrub(url.as_str(), &secrets),
            host: host.to_ascii_lowercase(),
            request_raw: format!("BROWSER steps\n\n{}", scrub(&steps, &secrets)),
            status: Some(200),
            response_head: "Rendered page, not an HTTP response".into(),
            response_body: shown.clone(),
            body_truncated: false,
            error: None,
            elapsed_ms: 0,
            identity: identity.map(|i| i.name.clone()),
            replay: None,
            at: Utc::now(),
        };
        run.ledger.record(ex)
    } else {
        "not recorded".into()
    };
    let mut out = format!(
        "{note}browser result {id}\n{}\n",
        run.boundary.wrap("browser", &shown)
    );
    out.push_str(&format!("{} request(s) recorded:\n", recorded.len()));
    // The page and its data calls come first; assets are rarely of interest.
    let asset = |l: &str| {
        [
            ".js", ".css", ".png", ".svg", ".woff", ".woff2", ".ico", ".jpg", ".gif",
        ]
        .iter()
        .any(|e| {
            l.split(" -> ")
                .next()
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("")
                .ends_with(e)
        })
    };
    let (rest, listed): (Vec<&String>, Vec<&String>) = recorded.iter().partition(|l| asset(l));
    for l in listed.iter().take(25) {
        out.push_str(&format!("- {l}\n"));
    }
    let more = rest.len() + listed.len().saturating_sub(25);
    if more > 0 {
        out.push_str(&format!(
            "- ... and {more} more, mostly assets; analyze_traffic surface lists them\n"
        ));
    }
    Ok(out)
}
