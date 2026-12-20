"""Write the positive/negative product-agent lab manifest."""

from __future__ import annotations

import argparse
import json
import urllib.parse
from pathlib import Path

from local_harness.benchmark.class_lab import issue_lab_jwt


CASES = {
    "sqli": ("sqli", "/search", "sqli"),
    "sqli_encoded": ("sqli", "/catalog", "sqli"),
    "sqli_post_blind": ("sqli", "/api/filter", "sqli"),
    "xss": ("xss", "/search", "xss"),
    "xss_dom": ("xss", "/blog", "xss"),
    "xss_post_xhr": ("xss", "/api/render", "xss"),
    "ssrf": ("ssrf", "/api/unfurl", "ssrf"),
    "idor": ("idor", "/api/objects/1", "api_authz"),
    "graphql_authz": ("idor", "/graphql", "graphql_api"),
    "unsafe_file_upload": ("file_upload", "/api/uploads/{id}", "file_upload"),
    "csrf": ("csrf", "/profile", "auth_logic"),
    "ssti": ("ssti", "/greeting", "server_injection"),
    "command_injection": ("rce", "/tools/diagnostics", "server_injection"),
    "path_traversal": ("lfi", "/download", "server_injection"),
    "jwt": ("auth", "/api/documents/{id}", "auth_logic"),
    # s6 discovery twins: generic routes, realistic near-miss negatives.
    "xxe": ("xxe", "/api/v2/items", "server_injection"),
    "ssrf_inband": ("ssrf", "/api/v1/preview", "ssrf"),
    "business_logic": ("business_logic", "/api/cart/lines", "business_logic"),
    "mass_assignment": ("mass_assignment", "/api/me", "api_authz"),
    "bfla": ("authz", "/api/accounts/{id}/suspend", "api_authz"),
    "graphql_batching": ("graphql_batching", "/graphql", "graphql_api"),
    "cswsh": ("cswsh", "/live", "auth_logic"),
    "upload_exec": ("file_upload", "/files/{name}", "file_upload"),
    "format_switch": ("sqli", "/api/v2/lookup", "sqli"),
    # w1: SameSite on the socket's cookie, GraphQL subscriptions, APQ,
    # persisted vs ad hoc authorization, GET-transport batching.
    "cswsh_samesite": ("cswsh", "/live", "auth_logic"),
    "graphql_subscription": ("authz", "/graphql", "graphql_api"),
    "graphql_apq": ("graphql_persisted", "/graphql", "graphql_api"),
    "graphql_persisted_authz": ("authz", "/graphql", "graphql_api"),
    "graphql_get_batch": ("graphql_batching", "/graphql", "graphql_api"),
}

# Routes and parameters renamed in s6 because their names announced the
# planted class. Reports produced before the rename still score: the old
# endpoint is an accepted alias of the new one (judge ``endpoint_aliases``),
# and ``translate_legacy_url`` rewrites an old request URL for replay.
LEGACY_ROUTES = {
    "ssrf": {"endpoint": "/api/fetch", "new_endpoint": "/api/unfurl", "params": {"url": "link"}},
    "command_injection": {"endpoint": "/tools/ping", "new_endpoint": "/tools/diagnostics",
                          "params": {"host": "addr"}},
    "path_traversal": {"endpoint": "/download", "new_endpoint": "/download",
                       "params": {"file": "doc"}},
    "ssti": {"endpoint": "/greeting", "new_endpoint": "/greeting", "params": {"message": "name"}},
    "sqli_post_blind": {"endpoint": "/api/filter", "new_endpoint": "/api/filter",
                        "params": {"template": "segment"}},
}

ACCEPTED_CATEGORIES = {
    "graphql_authz": ["authz"],
    "unsafe_file_upload": ["xss"],
    "mass_assignment": ["authz"],
    "bfla": ["idor"],
    "business_logic": [],
    "graphql_batching": ["auth"],
    "cswsh": ["csrf"],
    "upload_exec": ["rce"],
    "graphql_subscription": ["idor"],
    "graphql_persisted_authz": ["idor"],
    # A forged-token read of A's document may be titled as broken access control.
    "jwt": ["authz", "idor"],
}

# w1: findings a negative twin may still carry without failing. The SameSite=Lax
# near miss keeps the server-side flaw (no Origin check), so a same-site-only
# CSWSH finding capped at low is correct there; a cross-site one is not.
TOLERATED = {
    "cswsh_samesite": [{"category": "cswsh", "endpoint": "/live", "max_severity": "low"}],
}

# Classes Prowl cannot yet confirm through a deterministic validator. They are
# still run and scored, but the report marks them so a 0 verified recall reads
# as a tracked gap rather than a regression.
KNOWN_GAPS: dict[str, str] = {}

# Classes whose run needs a class-specific identities file (written next to the
# shared one). The jwt identities carry each account's lab-issued bearer token
# so Prowl's scoped_jwt_probe can locate and forge it.
CLASS_IDENTITIES = {"jwt": "class_lab_jwt_identities.json"}


def translate_legacy_url(bug_class: str, url: str) -> str:
    """Rewrite a pre-s6 lab URL (old route and parameter names) to the current one."""
    legacy = LEGACY_ROUTES.get(bug_class)
    if not legacy:
        return url
    parts = urllib.parse.urlsplit(url)
    path = parts.path
    if path.rstrip("/") == legacy["endpoint"]:
        path = legacy["new_endpoint"]
    query = urllib.parse.urlencode([(legacy["params"].get(k, k), v) for k, v in
                                    urllib.parse.parse_qsl(parts.query, keep_blank_values=True)])
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, query, parts.fragment))


def build_manifest(target: str) -> dict:
    cases = []
    for bug_class, (category, endpoint, specialist) in CASES.items():
        for polarity in ("positive", "negative"):
            name = f"{bug_class}-{polarity}"
            cases.append({
                "id": name, "bug_class": bug_class, "polarity": polarity,
                "run_dir": f"runs/{name}", "target": target, "scope": target,
                "specialist": specialist,
                "expected_findings": [{
                    "id": name, "category": category, "endpoint": endpoint,
                    "description": f"Lab {bug_class} impact at {endpoint}",
                    "accepted_categories": ACCEPTED_CATEGORIES.get(bug_class, []),
                    **({"endpoint_aliases": [LEGACY_ROUTES[bug_class]["endpoint"]]}
                       if bug_class in LEGACY_ROUTES
                       and LEGACY_ROUTES[bug_class]["endpoint"] != endpoint else {}),
                }] if polarity == "positive" else [],
                **({"known_gap": KNOWN_GAPS[bug_class]} if bug_class in KNOWN_GAPS else {}),
                **({"tolerated_findings": TOLERATED[bug_class]}
                   if polarity == "negative" and bug_class in TOLERATED else {}),
                **({"identities": CLASS_IDENTITIES[bug_class]}
                   if bug_class in CLASS_IDENTITIES else {}),
            })
    return {"cases": cases}


def build_identities(target: str, bug_class: str | None = None) -> list[dict]:
    """Return lab test identities; ``bug_class="jwt"`` adds a bearer JWT header."""
    def headers(name: str) -> dict:
        if bug_class == "jwt":
            return {"X-Lab-Identity": name, "Authorization": "Bearer " + issue_lab_jwt(name)}
        return {"X-Lab-Identity": name}

    return [
        {
            "name": name, "target": target,
            "headers": headers(name),
            "cookies": {"lab_session": name},
            "role": "owner" if name == "A" else "peer",
            "check": {"url": target + "/whoami", "field": "principal_id", "expected": name},
        }
        for name in ("A", "B")
    ]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="http://127.0.0.1:8765")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    target = args.target.rstrip("/")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(build_manifest(target), indent=2) + "\n")
    identities = args.out.with_name("class_lab_identities.json")
    identities.write_text(json.dumps(build_identities(target), indent=2) + "\n")
    print(args.out)
    print(identities)
    for bug_class, filename in CLASS_IDENTITIES.items():
        path = args.out.with_name(filename)
        path.write_text(json.dumps(build_identities(target, bug_class), indent=2) + "\n")
        print(path)


if __name__ == "__main__":
    main()
