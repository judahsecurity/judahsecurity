"""s8: endpoint classes and planner hints from observed evidence, not names.

Each fix has a generically named positive (the class now opens from what the
request, response or APK showed) and a realistic negative (the class stays
closed). The s6 class-lab business-logic and mass-assignment twins are run on
loopback and scored offline with ``product_class_benchmark.score_case``.
"""

from __future__ import annotations

import base64
import json
import threading
import urllib.request
import zlib
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from app.services.agent import passive_signals
from app.services.agent.capability_map import build_capability_map_from_dict
from app.services.agent.coverage_cells import (
    MAX_EVIDENCE_ENDPOINT_CELLS,
    seed_lead_endpoint_cells,
    seed_parameter_coverage_cells,
)
from app.services.agent.engagement_brain import EngagementBrain, seed_hypotheses_from_capability_map
from app.services.agent.parameter_inventory import (
    collect_parameter_inventory,
    parameter_priority,
    parameters_for_specialist,
)
from app.services.agent.vulnerability_catalog import (
    endpoint_class_evidence,
    parameter_test_classes,
    value_traits,
)

BASE = "https://app.test"
EVIDENCE = {"business_logic", "race_condition", "oauth", "saml_sso", "llm_ai"}


def _sample(method, path, body=None, query="", ctype="application/json"):
    sample = {"method": method, "url": BASE + path + (f"?{query}" if query else ""),
              "headers": {"content-type": ctype}}
    if body is not None:
        sample["body"] = json.dumps(body) if ctype == "application/json" else body
    return sample


def _inventory(*samples):
    return collect_parameter_inventory({"target": BASE, "scope": BASE, "api_samples": list(samples)})


def _classes(rows):
    out = {}
    for row in rows:
        for klass, why in endpoint_class_evidence(row, rows).items():
            if out.get(klass) != "evidence":
                out[klass] = why
    return {k: v for k, v in out.items() if k in EVIDENCE}


def _saml_blob(deflate=False):
    xml = (b'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="x" '
           b'Version="2.0"/>')
    if deflate:
        packer = zlib.compressobj(9, zlib.DEFLATED, -15)
        xml = packer.compress(xml) + packer.flush()
    return base64.b64encode(xml).decode()


# --------------------------------------------------------------- value traits

@pytest.mark.parametrize("value,traits", [
    ("19.99", {"money"}), (9.5, {"money"}), (2, {"count"}), ("3", {"count"}),
    (-1, {"negative_number"}), ("-4.50", {"money", "negative_number"}),
    ("SAVE10", {"one_use_code"}), ("ABCD-1234", {"one_use_code"}), ("0427", {"one_use_code"}),
    ("p-100", {"reference"}), ("user", {"chat_role"}), ("gpt-4o-mini", {"model_name"}),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", {"jwt"}),
    ("hello there", set()), ("Ann", set()), (12345, set()), ("2024", set()), (True, set()),
])
def test_value_traits(value, traits):
    assert set(value_traits(value)) - {"reference"} == traits - {"reference"}
    if "reference" in traits:
        assert "reference" in value_traits(value)


def test_saml_message_trait_plain_and_deflated():
    assert value_traits(_saml_blob()) == ("saml_message",)
    assert value_traits(_saml_blob(deflate=True)) == ("saml_message",)
    assert value_traits(base64.b64encode(b"just some bytes of a picture" * 4).decode()) == ()


def test_inventory_keeps_traits_never_values():
    rows = _inventory(_sample("POST", "/api/v1/x", {"sku": "p-100", "qty": 2, "amt": "19.99"}))
    by_name = {row["name"]: row for row in rows}
    assert by_name["/amt"]["value_traits"] == ["money"]
    assert by_name["/qty"]["value_traits"] == ["count"]
    blob = json.dumps(rows)
    assert "19.99" not in blob and "p-100" not in blob


# ---------------------------------------------- item 1: business logic / race

@pytest.mark.parametrize("label,sample", [
    ("checkout amt/qty", _sample("POST", "/api/v1/x", {"sku": "p-100", "qty": 2, "amt": "19.99"})),
    ("line item", _sample("POST", "/api/v1/lines", {"item": "p-100", "count": 1})),
    ("voucher code", _sample("POST", "/api/v1/apply", {"c": "SAVE10"})),
    ("negative number", _sample("POST", "/api/v1/move", {"n": -3, "who": "b"})),
    ("form price", _sample("POST", "/x/go", "p=12.50&i=7", ctype="application/x-www-form-urlencoded")),
])
def test_generic_state_changing_requests_open_business_logic_and_race(label, sample):
    found = _classes(_inventory(sample))
    assert found.get("business_logic") == "evidence", label
    assert found.get("race_condition") == "evidence", label


@pytest.mark.parametrize("label,sample", [
    ("comment", _sample("POST", "/api/v1/posts/5/comments", {"post_id": 5, "text": "hello there"})),
    ("profile", _sample("POST", "/api/v1/profile", {"name": "Ann", "email": "a@b.co", "bio": "hi all"})),
    ("search GET", _sample("GET", "/api/v1/search", query="q=shoes&page=2&limit=20")),
    ("login", _sample("POST", "/a/login", "username=ann&password=pw", ctype="application/x-www-form-urlencoded")),
    ("csrf + count", _sample("POST", "/x/vote", "csrf_token=abcdefabcdefabcdefabcdef1&n=1",
                             ctype="application/x-www-form-urlencoded")),
])
def test_ordinary_requests_do_not_open_business_logic(label, sample):
    found = _classes(_inventory(sample))
    assert "business_logic" not in found and "race_condition" not in found, (label, found)


def test_object_update_opens_mass_assignment_check_only():
    found = _classes(_inventory(_sample("PATCH", "/api/me", {"display_name": "Ann"})))
    assert found == {"business_logic": "evidence"}


def test_route_word_alone_still_opens_but_ranks_after_evidence():
    brain = EngagementBrain(target=BASE)
    seed_parameter_coverage_cells(brain, _inventory(
        _sample("POST", "/api/cart/note", {"note": "gift wrap please"}),
        _sample("POST", "/api/v1/lines", {"item": "p-100", "count": 1})))
    cells = {(c["path"], c["test_type"]): c for c in brain.coverage_cells}
    named = cells[("/api/cart/note", "business_logic")]
    evidenced = cells[("/api/v1/lines", "business_logic")]
    assert (named["opened_by"], named["priority_rank"]) == ("name", 2)
    assert (evidenced["opened_by"], evidenced["priority_rank"]) == ("evidence", 1)
    assert cells[("/api/v1/lines", "race_condition")]["priority_rank"] == 1
    # Other endpoint classes keep the old rank.
    assert cells[("/api/v1/lines", "cors")]["priority_rank"] == 2


def test_passive_lead_raises_endpoint_cell_to_rank_zero():
    brain = EngagementBrain(target=BASE)
    lead = {"klass": "business_logic", "method": "POST", "path": "/api/v1/lines"}
    seed_parameter_coverage_cells(brain, _inventory(
        _sample("POST", "/api/v1/lines", {"item": "p-100", "count": 1})), leads=[lead])
    cell = next(c for c in brain.coverage_cells if c["test_type"] == "business_logic")
    assert cell["priority_rank"] == 0


def test_evidence_cells_are_bounded():
    brain = EngagementBrain(target=BASE)
    samples = [_sample("POST", f"/api/v1/r{i}", {"item": "p-100", "count": 1}) for i in range(60)]
    seed_parameter_coverage_cells(brain, _inventory(*samples))
    opened = [c for c in brain.coverage_cells
              if c.get("opened_by") == "evidence" and c["test_type"] in EVIDENCE]
    assert len(opened) == MAX_EVIDENCE_ENDPOINT_CELLS
    # Seeding again adds nothing.
    seed_parameter_coverage_cells(brain, _inventory(*samples))
    assert len([c for c in brain.coverage_cells if c.get("opened_by") == "evidence"
                and c["test_type"] in EVIDENCE]) == MAX_EVIDENCE_ENDPOINT_CELLS


# ------------------------------------------------- item 2: OAuth, SAML, LLM

def test_oauth_from_protocol_parameters_with_generic_redirect_name():
    found = _classes(_inventory(_sample(
        "GET", "/a/go", query="response_type=code&client_id=web&ret=https://c.test/cb&state=xyz")))
    assert found == {"oauth": "evidence"}


def test_oauth_from_a_jwt_valued_input():
    found = _classes(_inventory(_sample(
        "POST", "/a/x", "t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
        ctype="application/x-www-form-urlencoded")))
    assert found.get("oauth") == "evidence"


def test_ordinary_redirect_parameter_is_not_oauth():
    found = _classes(_inventory(_sample("GET", "/a/go", query="ret=https://c.test/home&lang=en")))
    assert "oauth" not in found


def test_saml_from_protocol_parameter_or_message_shape():
    assert _classes(_inventory(_sample(
        "POST", "/x/acs", f"SAMLResponse={_saml_blob()}&RelayState=abc",
        ctype="application/x-www-form-urlencoded"))) == {"saml_sso": "evidence"}
    # A generic name carrying a SAML message.
    assert _classes(_inventory(_sample(
        "GET", "/x/in", query="m=" + _saml_blob(deflate=True).replace("+", "%2B")))) == {
        "saml_sso": "evidence"}
    assert "saml_sso" not in _classes(_inventory(_sample(
        "POST", "/x/up", {"blob": base64.b64encode(b"\x89PNG" * 40).decode()})))


def test_llm_from_message_list_and_model_name():
    assert _classes(_inventory(_sample(
        "POST", "/api/v1/run", {"msgs": [{"role": "user", "content": "hi"}]})))["llm_ai"] == "evidence"
    assert _classes(_inventory(_sample(
        "POST", "/api/v1/run", {"engine": "gpt-4o-mini", "input": "hi"})))["llm_ai"] == "evidence"
    # A messaging app's list and an email API are not LLM traffic.
    assert "llm_ai" not in _classes(_inventory(_sample(
        "POST", "/api/v1/send", {"msgs": [{"from": "ann", "text": "hi"}]})))
    assert "llm_ai" not in _classes(_inventory(_sample(
        "POST", "/api/v1/mail", {"to": "user@x.test", "subject": "hi", "body": "hello there"})))


def test_untestable_protocol_fields_still_open_their_class():
    brain = EngagementBrain(target=BASE)
    seed_parameter_coverage_cells(brain, _inventory(_sample(
        "POST", "/z", "id_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
        ctype="application/x-www-form-urlencoded")))
    assert {c["test_type"] for c in brain.coverage_cells} == {"oauth"}


def _record(method, url, status=200, req=None, resp=None, rh=None, qh=None):
    return {"kind": "http_exchange", "payload": {
        "request": {"method": method, "url": url,
                    "headers": qh or {"content-type": "application/json"},
                    "body": json.dumps(req) if isinstance(req, (dict, list)) else req},
        "response": {"status": status, "headers": rh or {"content-type": "application/json"},
                     "body": json.dumps(resp) if isinstance(resp, (dict, list)) else (resp or "")}}}


def _signals(record):
    return [(s["kind"], s["class"], s["param"]) for s in passive_signals.detect({}, record)]


def test_passive_oauth_grant_redirect_names_the_generic_carrier():
    hit = _signals(_record("GET", "https://a.test/a/go?cb=https://c.test/back&x=1", 302,
                           rh={"location": "https://c.test/back?code=abc&state=xyz"}))
    assert ("oauth_grant_redirect", "oauth", "cb") in hit
    token = _signals(_record("POST", "https://a.test/t", 200, req="g=1",
                             resp={"access_token": "x", "token_type": "Bearer", "expires_in": 60},
                             qh={"content-type": "application/x-www-form-urlencoded"}))
    assert ("oauth_token_response", "oauth", "") in token
    plain = _signals(_record("POST", "https://a.test/login", 302, req="u=a&p=b",
                             rh={"location": "https://a.test/home"},
                             qh={"content-type": "application/x-www-form-urlencoded"}))
    assert not any(c == "oauth" for _k, c, _p in plain)


def test_passive_saml_and_llm_and_ledger_leads():
    saml = _signals(_record("GET", "https://a.test/x/in", 200, resp=(
        '<form method="post"><input type="hidden" name="SAMLResponse" value="x"></form>'),
        rh={"content-type": "text/html"}))
    assert ("saml_message", "saml_sso", "") in saml
    llm = _signals(_record("POST", "https://a.test/api/v1/run", 200,
                           req={"msgs": [{"role": "user", "content": "hi"}]},
                           resp={"choices": [{"message": {"role": "assistant", "content": "x"}}]}))
    assert ("ai_surface", "llm_ai", "") in llm
    ledger = _signals(_record("POST", "https://a.test/api/v1/done", 200, req={},
                              resp={"charged": 25.0, "balance": 75.0}))
    assert {("ledger_response", "business_logic", ""),
            ("ledger_response_race", "race_condition", "")} <= set(ledger)
    comment = _signals(_record("POST", "https://a.test/api/v1/comments", 201,
                               req={"text": "hello"}, resp={"id": 5, "text": "hello"}))
    assert not any(c in EVIDENCE for _k, c, _p in comment)


def test_passive_write_echo_is_a_mass_assignment_lead_for_api_authz():
    book = passive_signals.LeadBook(1, "s8")
    book.ingest("e1", {}, _record("PATCH", "https://a.test/api/me", 200,
                                  req={"display_name": "Ann"},
                                  resp={"id": "A", "display_name": "Ann", "email": "a@x",
                                        "role": "member"}))
    lead = next(lead for lead in book.leads.values() if lead.kind == "write_echoes_object")
    assert lead.severity == "medium" and "role" in lead.detail and "Ann" not in lead.detail
    brain = EngagementBrain(target=BASE)
    passive_signals.seed_hypotheses(brain, [lead])
    assert brain.hypotheses[-1].specialist == "api_authz"


def test_state_transition_across_requests():
    book = passive_signals.LeadBook(1, "s8-state")
    book.ingest("e1", {}, _record("GET", "https://a.test/api/v1/o/7", 200,
                                  resp={"id": 7, "status": "pending"}))
    book.ingest("e2", {}, _record("POST", "https://a.test/api/v1/o/7/go", 200, req={},
                                  resp={"id": 7, "status": "paid"}))
    kinds = {(lead.kind, lead.klass, lead.path) for lead in book.leads.values()}
    assert ("state_transition", "business_logic", "/api/v1/o/{id}/go") in kinds
    # Re-reading the same state is not a transition.
    quiet = passive_signals.LeadBook(1, "s8-quiet")
    for n in range(2):
        quiet.ingest(f"q{n}", {}, _record("POST", "https://a.test/api/v1/o/7/go", 200, req={},
                                          resp={"id": 7, "status": "paid"}))
    assert not any(lead.kind == "state_transition" for lead in quiet.leads.values())


def test_lead_cells_are_bounded_and_idempotent():
    brain = EngagementBrain(target=BASE)
    leads = [{"klass": "llm_ai", "method": "POST", "path": f"/r/{i}", "host": "a.test",
              "id": f"PL{i}", "detail": "x", "evidence_id": f"e{i}"} for i in range(70)]
    leads.append({"klass": "sqli", "method": "GET", "path": "/s", "host": "a.test"})
    assert seed_lead_endpoint_cells(brain, leads) == MAX_EVIDENCE_ENDPOINT_CELLS
    assert seed_lead_endpoint_cells(brain, leads) == 0
    cell = brain.coverage_cells[0]
    assert cell["source"] == "passive_lead" and cell["priority_rank"] == 0
    assert cell["evidence_ids"] == [] and cell["lead_evidence_id"].startswith("e")


# --------------------------------------------------------- item 3: hints

def _hunts(**cmap):
    built = build_capability_map_from_dict({"target": BASE, "scope": BASE, **cmap})
    return {row["hunt"]: row for row in built.ranked_hunt_queue}, built


def test_xss_and_ssrf_hints_from_value_shapes_not_names():
    hunts, _ = _hunts(api_samples=[
        _sample("GET", "/api/v1/find", query="k=summer+shoes"),
        _sample("POST", "/api/v1/card", {"src": "https://example.org/a.png"}),
    ])
    assert "xss" in hunts and "k" in hunts["xss"]["evidence"]
    assert "ssrf" in hunts and "/src" in hunts["ssrf"]["evidence"]
    hunts, _ = _hunts(api_samples=[_sample("GET", "/api/v1/item", query="i=42")])
    assert "ssrf" not in hunts and "xss" not in hunts


def test_reflection_observation_opens_the_xss_hint():
    hunts, _ = _hunts(reflection_observations=[
        {"path": "/p", "parameter": "v", "method": "GET", "reflected": True}])
    assert hunts["xss"]["evidence"] == "GET /p?v="
    hunts, _ = _hunts(reflection_observations=[
        {"path": "/p", "parameter": "v", "method": "GET", "reflected": False}])
    assert "xss" not in hunts


def test_flags_and_cards_from_evidence_classes():
    _hunts_, built = _hunts(api_samples=[
        _sample("GET", "/a/go", query="response_type=code&client_id=web&ret=https://c.test/cb"),
        _sample("POST", "/api/v1/run", {"msgs": [{"role": "user", "content": "hi"}]}),
        _sample("POST", "/api/v1/lines", {"item": "p-100", "count": 1}),
    ])
    assert built.has_oauth_sso and built.has_ai_agent
    assert set(built.evidence_classes) >= {"oauth", "llm_ai", "business_logic", "race_condition"}
    brain = seed_hypotheses_from_capability_map(EngagementBrain(target=BASE), built.to_dict())
    assert any(h.specialist == "business_logic" for h in brain.hypotheses)
    _hunts_, plain = _hunts(api_samples=[_sample("GET", "/api/v1/item", query="i=42")])
    assert not plain.has_oauth_sso and not plain.has_ai_agent and not plain.evidence_classes


def test_open_redirect_methodology_from_url_valued_input():
    _hunts_, built = _hunts(api_samples=[_sample("GET", "/a/x", query="to=https://c.test/home")])
    assert any(m["id"] == "open_redirect" for m in built.methodologies)


def test_reflection_probe_prefers_free_text_values():
    from app.services.agent.reflection_probe import reflection_candidates

    inventory = [{"method": "GET", "location": "query", "testable": True, "source": "page_url",
                  "path": f"/p{i}", "name": "zz", "host": "app.test", "value_shape": "positive_integer"}
                 for i in range(10)]
    inventory.append({"method": "GET", "location": "query", "testable": True, "source": "page_url",
                      "path": "/z", "name": "k", "host": "app.test", "value_shape": "text"})
    picked = reflection_candidates(BASE, inventory, limit=3)
    assert picked[0]["path"] == "/z" and "free_text" not in picked[0]


# ---------------------------------------------------- item 4: specialist prompt

def test_ssrf_guidance_points_at_value_shapes():
    from app.services.agent.fireteam_service import DEFAULT_SPECIALISTS

    profiles = {p.name: p for p in DEFAULT_SPECIALISTS}
    text = profiles["injection"].system_prompt_suffix + profiles["injection"].role
    assert "value_shape" in text and "url/uri/request/datasource/execute/" not in text
    assert "value_shape" in profiles["ssrf"].role
    assert "value_traits" in profiles["business_logic"].system_prompt_suffix


# ---------------------------------------------------------- item 5: Android

def test_android_ssrf_cells_from_url_values_and_types():
    from app.services.agent.android_depth import _endpoint_cells
    from app.services.android.endpoints import build_endpoints

    built = build_endpoints(["https://api.app.test/api/v1/img?s=https://cdn.test/a.png&w=20",
                             "https://api.app.test/api/v1/feed?callback_url=x&page=1"])
    eps = {ep["path"]: ep for ep in built["endpoints"]}
    assert eps["/api/v1/img"]["url_params"] == ["s"]
    assert eps["/api/v1/feed"]["url_params"] == []
    brain = EngagementBrain(target="https://api.app.test")
    cells = _endpoint_cells(brain, [*eps.values(),
                                    {"url": "https://api.app.test/api/v1/proxy", "host": "api.app.test",
                                     "path": "/api/v1/proxy", "method": "GET", "dynamic_url": True,
                                     "url_params": [], "query": [], "fields": [], "path_params": []}],
                            "com.app")
    ssrf = {(c["path"], c["parameter"]): c["priority_rank"] for c in cells if c["test_type"] == "ssrf"}
    assert ssrf[("/api/v1/img", "query:s")] == 0           # URL value, generic name
    assert ssrf[("/api/v1/feed", "query:callback_url")] == 2  # name only: kept, ranked after
    assert ("/api/v1/feed", "query:page") not in ssrf and ("/api/v1/img", "query:w") not in ssrf
    assert ssrf[("/api/v1/proxy", "endpoint")] == 0          # Retrofit @Url


def test_android_url_typed_retrofit_parameter():
    from app.services.android.dex_code import scan_dex_files
    from tests.android_apk_builder import dex_program

    classes = [{"name": "Lcom/app/net/Api;", "methods": [
        {"name": "thumb", "ret": "Ljava/lang/Object;", "params": ("Landroid/net/Uri;", "I"),
         "code": None, "annotations": [("Lretrofit2/http/GET;", {"value": "v1/thumb"})],
         "param_annotations": [[("Lretrofit2/http/Query;", {"value": "s"})],
                               [("Lretrofit2/http/Query;", {"value": "w"})]]},
        {"name": "raw", "ret": "Ljava/lang/Object;", "params": ("Ljava/lang/String;",),
         "code": None, "annotations": [("Lretrofit2/http/GET;", {})],
         "param_annotations": [[("Lretrofit2/http/Url;", {})]]},
    ]}]
    routes = {r["name"]: r for r in scan_dex_files([("classes.dex", dex_program(classes))])["routes"]}
    assert routes["thumb"]["url_params"] == ["s"] and not routes["thumb"]["dynamic_url"]
    assert routes["raw"]["dynamic_url"] is True


# ---------------------------------------------------- item 6: ordering hints

def test_xss_and_sql_name_hints_only_order_never_filter():
    cmap = {"target": BASE, "scope": BASE, "api_samples": [
        _sample("GET", "/a", query="q=shoes&zz=shoes&id=3&yy=3")]}
    testable = {(r["path"], r["name"]) for r in collect_parameter_inventory(cmap) if r["testable"]}
    for specialist in ("xss", "sqli", "injection", "server_injection", "all"):
        got = {(r["path"], r["name"]) for r in parameters_for_specialist(cmap, specialist)}
        assert got == testable, specialist
    rows = {r["name"]: r for r in collect_parameter_inventory(cmap)}
    # Same shape, hint name or not: same classes; only the priority differs.
    assert parameter_test_classes(rows["q"]) == parameter_test_classes(rows["zz"])
    assert parameter_test_classes(rows["id"]) == parameter_test_classes(rows["yy"]) or \
        set(parameter_test_classes(rows["id"])) - set(parameter_test_classes(rows["yy"])) <= {"authz", "nosql"}
    assert parameter_priority(rows["q"], "xss") < parameter_priority(rows["zz"], "xss")


# ------------------------------------------- s6 twins, scored offline (no model)

class _Twin:
    def __init__(self, bug_class, vulnerable):
        from harness.local_harness.benchmark.class_lab import handler_for

        handler = handler_for(bug_class, vulnerable, "")

        class Quiet(handler):
            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else b""
        headers = {"X-Lab-Identity": "A", "Content-Type": "application/json"}
        req = urllib.request.Request(self.base + path, data=data if method != "GET" else None,
                                     method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 - loopback lab
                status, text, rh = resp.status, resp.read().decode(), dict(resp.headers)
        except urllib.error.HTTPError as err:
            status, text, rh = err.code, err.read().decode(), dict(err.headers)
        return status, text, rh, headers, data.decode()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


# The browser steps the twin's landing page performs, then the account view.
TWIN_STEPS = {
    "business_logic": [("GET", "/api/cart", None),
                       ("POST", "/api/cart/lines", {"item": "p-100", "count": 1}),
                       ("POST", "/api/cart/checkout", None)],
    "mass_assignment": [("GET", "/api/me", None), ("PATCH", "/api/me", {"display_name": "Ann"})],
}
# s6 routes carry workflow words; the renamed variant measures behavior alone.
GENERIC = {"/api/cart/lines": "/api/v1/lines", "/api/cart/checkout": "/api/v1/done",
           "/api/cart": "/api/v1/basket"}


def _twin_run(bug_class, *, s8=True, generic=False):
    twin = _Twin(bug_class, True)
    try:
        samples, book = [], passive_signals.LeadBook(1, f"twin-{bug_class}-{s8}-{generic}")
        for i, (method, path, body) in enumerate(TWIN_STEPS[bug_class]):
            status, text, rh, qh, sent = twin.call(method, path, body)
            shown = GENERIC.get(path, path) if generic else path
            url = twin.base + shown
            samples.append({"method": method, "url": url, "headers": {"content-type": qh["Content-Type"]},
                            **({"body": sent} if sent else {})})
            if s8:
                book.ingest(f"ex{i}", {}, {"kind": "http_exchange", "payload": {
                    "request": {"method": method, "url": url, "headers": qh, "body": sent},
                    "response": {"status": status, "headers": rh, "body": text}}})
        base = twin.base
    finally:
        twin.close()
    from app.services.agent import capability_map as cm

    real_evidence = cm._evidence_classes
    if not s8:
        # Pre-s8: no evidence classes behind the map's flags and methodologies.
        cm._evidence_classes = lambda _cmap: {}
    try:
        cmap = build_capability_map_from_dict({"target": base, "scope": base, "api_samples": samples})
    finally:
        cm._evidence_classes = real_evidence
    inventory = cmap.parameter_inventory
    if not s8:
        # ... and no value traits, endpoint classes from route words only.
        inventory = [{**row, "value_traits": []} for row in inventory]
    brain = EngagementBrain(target=base)
    seed_hypotheses_from_capability_map(brain, cmap.to_dict())
    if s8:
        seed_parameter_coverage_cells(brain, inventory)
        leads = list(book.leads.values())
        seed_lead_endpoint_cells(brain, leads)
        passive_signals.seed_hypotheses(brain, leads)
    else:
        from app.services.agent import vulnerability_catalog as vc

        real = vc.endpoint_class_evidence
        try:
            vc.endpoint_class_evidence = lambda row, sib=None: {
                k: v for k, v in real(row, sib).items() if k not in EVIDENCE or v == "name"}
            seed_parameter_coverage_cells(brain, inventory)
        finally:
            vc.endpoint_class_evidence = real
    return brain, base, cmap


def _score_twin(bug_class, brain, base, root: Path):
    from harness.local_harness.benchmark.class_lab_manifest import build_manifest
    from harness.local_harness.product_class_benchmark import score_case

    case = next(c for c in build_manifest(base)["cases"] if c["id"] == f"{bug_class}-positive")
    run_dir = root / case["run_dir"]
    run_dir.mkdir(parents=True)
    hypotheses = [{"id": h.id, "title": h.title, "specialist": h.specialist,
                   "state": "not_attempted", "attempts": 0, "evidence_ids": []}
                  for h in brain.hypotheses if h.specialist == case["specialist"]]
    hypotheses += [{"id": c["id"], "title": c["test_type"], "specialist": c["specialist"],
                    "state": "not_attempted", "attempts": 0, "evidence_ids": []}
                   for c in brain.coverage_cells if c.get("specialist") == case["specialist"]]
    (run_dir / "product_assessment.json").write_text(json.dumps({
        "target": base, "scope": base, "complete": True, "ledger_metrics": {"receipt_complete": True}}))
    (run_dir / "agent_ledger.json").write_text(json.dumps([{"status": "completed",
                                                            "hypotheses": hypotheses}]))
    (run_dir / "findings.jsonl").write_text("")
    return score_case(case, run_dir.parent.parent)


def _business_cells(brain):
    return sorted({(c["method"], c["path"], c["test_type"], c.get("opened_by", ""))
                   for c in brain.coverage_cells
                   if c["test_type"] in {"business_logic", "race_condition"}})


def test_business_logic_twin_generic_route_before_and_after(tmp_path):
    before, base, _ = _twin_run("business_logic", s8=False, generic=True)
    assert _business_cells(before) == []
    scored = _score_twin("business_logic", before, base, tmp_path / "before")
    assert scored["miss_reason"] == "surface_not_reached"

    after, base, cmap = _twin_run("business_logic", s8=True, generic=True)
    cells = _business_cells(after)
    assert ("POST", "/api/v1/lines", "business_logic", "evidence") in cells
    assert ("POST", "/api/v1/lines", "race_condition", "evidence") in cells
    assert any(c[1] == "/api/v1/done" for c in cells)  # checkout: changed balance (passive lead)
    assert "business_logic" in cmap.evidence_classes
    scored = _score_twin("business_logic", after, base, tmp_path / "after")
    assert scored["eligible_surface_observed"] and scored["miss_reason"] == "not_attempted"


def test_business_logic_twin_lab_route_reached_before_and_after(tmp_path):
    before, base, _ = _twin_run("business_logic", s8=False)
    assert ("POST", "/api/cart/lines", "business_logic", "name") in _business_cells(before)
    after, _base, _ = _twin_run("business_logic", s8=True)
    assert ("POST", "/api/cart/lines", "business_logic", "evidence") in _business_cells(after)


def test_mass_assignment_twin_before_and_after(tmp_path):
    before, base, _ = _twin_run("mass_assignment", s8=False)
    assert _business_cells(before) == []
    assert not any("write_echoes_object" in h.methodology_id for h in before.hypotheses)

    after, base, _ = _twin_run("mass_assignment", s8=True)
    assert ("PATCH", "/api/me", "business_logic", "evidence") in _business_cells(after)
    assert any(h.specialist == "api_authz" and "write_echoes_object" in h.methodology_id
               for h in after.hypotheses)
    # The scorer counts any api_authz hypothesis as "observed": the generic
    # object-authz threat card already did so before s8. Neither run has a
    # deterministic mass-assignment prober, so both end at not_attempted.
    for brain in (before, after):
        scored = _score_twin("mass_assignment", brain, base, tmp_path / str(id(brain)))
        assert scored["miss_reason"] == "not_attempted"
