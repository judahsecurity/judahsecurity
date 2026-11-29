"""
GitHub Public Mention Monitor

Finds public GitHub repositories, outside the ones an organization already
knows about, whose code mentions the organization's domains or brand names
(e.g. ``"rockwellautomation.com"``, ``"Allen-Bradley"``). Contractors,
employees' personal accounts and forks are the usual sources.

A mention is not a vulnerability. Each matching repository becomes one
INFO-severity review finding so an analyst can decide whether the repo
affects the organization:

* ``FALSE_POSITIVE`` = not related (integration sample, docs, unrelated use)
* ``ACCEPTED`` / ``IN_PROGRESS`` / ``RESOLVED`` = related, handled normally

The analyst's verdict is kept on later runs. New hits only update evidence,
except when a credential pattern appears in a repo previously marked
``FALSE_POSITIVE``: that repo is reopened, because the new evidence changes
the answer.

The matched files are also checked against ``SECRET_PATTERNS``. A pattern
match raises the finding's severity to that pattern's severity.

GitHub code search: authenticated only, 10 requests/minute, at most 1,000
results per query. Requests are paced by ``SEARCH_INTERVAL_SECONDS``.
"""

from __future__ import annotations

import logging
import re
import time
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Optional

import httpx

from app.core.config import settings
from app.db.database import SessionLocal
from app.models.asset import Asset, AssetType
from app.models.vulnerability import Severity, Vulnerability, VulnerabilityStatus
from app.services.github_secret_service import SECRET_PATTERNS, GitHubSecretService

logger = logging.getLogger(__name__)

GITHUB_API = "https://api.github.com"
DETECTED_BY = "github_mention_monitor"

# Code search allows 10 requests/minute for an authenticated user.
SEARCH_INTERVAL_SECONDS = 6.5
MAX_RESULTS_PER_QUERY_CAP = 1000
MAX_FILE_BYTES = 1_000_000

# Combined with each term to surface the hits most likely to matter first.
# Each one costs at least one extra search request per term.
CREDENTIAL_DORKS = [
    "password",
    "secret",
    "api_key",
    "token",
    "filename:.env",
    "filename:.npmrc",
    "extension:pem",
]

_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _quote(term: str) -> str:
    term = term.strip().strip('"')
    return f'"{term}"'


def build_queries(
    terms: Iterable[str],
    exclude_owners: Iterable[str] = (),
    include_dorks: bool = True,
) -> List[Dict[str, str]]:
    """Return ``[{"term", "dork", "q"}, ...]`` code-search queries."""
    exclusions = " ".join(f"-org:{o} -user:{o}" for o in exclude_owners if o)
    queries: List[Dict[str, str]] = []
    seen = set()
    for raw in terms:
        term = raw.strip().strip('"')
        if not term or term.lower() in seen:
            continue
        seen.add(term.lower())
        for dork in [""] + (CREDENTIAL_DORKS if include_dorks else []):
            q = " ".join(p for p in (_quote(term), dork, exclusions) if p)
            queries.append({"term": term, "dork": dork, "q": q})
    return queries


def default_terms_for_org(db, organization_id: int) -> List[str]:
    """The organization's root domains, the highest-signal search terms."""
    rows = (
        db.query(Asset.root_domain, Asset.value)
        .filter(
            Asset.organization_id == organization_id,
            Asset.asset_type == AssetType.DOMAIN,
        )
        .all()
    )
    domains = {(root or value or "").strip().lower() for root, value in rows}
    return sorted(d for d in domains if d and "." in d)


class GitHubMentionService:
    def __init__(
        self,
        token: Optional[str] = None,
        client: Optional[httpx.Client] = None,
        sleep: Callable[[float], None] = time.sleep,
        session_factory: Callable = SessionLocal,
    ):
        self.token = token if token is not None else settings.GITHUB_TOKEN
        self._client = client
        self._sleep = sleep
        self._session_factory = session_factory
        self._last_search = 0.0
        # Reuse the placeholder filter and redaction of the secret scanner.
        self._secret_helpers = GitHubSecretService.__new__(GitHubSecretService)

    def is_available(self) -> bool:
        return bool(self.token) and settings.GITHUB_SECRET_SCAN_ENABLED

    # ------------------------------------------------------------------ HTTP

    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(timeout=60.0)
        return self._client

    def _headers(self, accept: str = "application/vnd.github+json") -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self.token}",
            "Accept": accept,
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def _pace(self) -> None:
        wait = SEARCH_INTERVAL_SECONDS - (time.monotonic() - self._last_search)
        if wait > 0:
            self._sleep(wait)
        self._last_search = time.monotonic()

    def _search_page(self, q: str, page: int) -> Dict[str, Any]:
        self._pace()
        resp = self.client.get(
            f"{GITHUB_API}/search/code",
            params={"q": q, "per_page": 100, "page": page},
            headers=self._headers(),
        )
        if resp.status_code in (403, 429):
            # Secondary rate limit: honour Retry-After once, then give up on the query.
            retry_after = int(resp.headers.get("Retry-After", "60"))
            logger.warning("GitHub code search rate limited; waiting %ss", retry_after)
            self._sleep(retry_after)
            self._last_search = time.monotonic()
            resp = self.client.get(
                f"{GITHUB_API}/search/code",
                params={"q": q, "per_page": 100, "page": page},
                headers=self._headers(),
            )
        resp.raise_for_status()
        return resp.json()

    def _fetch_file(self, contents_url: str) -> Optional[str]:
        try:
            resp = self.client.get(
                contents_url, headers=self._headers("application/vnd.github.raw+json")
            )
            if resp.status_code != 200 or len(resp.content) > MAX_FILE_BYTES:
                return None
            return resp.text
        except httpx.HTTPError as e:
            logger.debug("Could not fetch %s: %s", contents_url, e)
            return None

    # ---------------------------------------------------------------- search

    def search(
        self,
        terms: List[str],
        exclude_owners: Iterable[str] = (),
        include_dorks: bool = True,
        max_results_per_query: int = 300,
    ) -> Dict[str, Any]:
        """Run the queries and group hits by repository (no file fetches)."""
        exclude = {o.lower() for o in exclude_owners}
        limit = max(1, min(max_results_per_query, MAX_RESULTS_PER_QUERY_CAP))
        repos: Dict[str, Dict[str, Any]] = {}
        warnings: List[str] = []
        queries = build_queries(terms, exclude_owners, include_dorks)

        for query in queries:
            fetched = 0
            page = 1
            while fetched < limit:
                try:
                    data = self._search_page(query["q"], page)
                except httpx.HTTPError as e:
                    warnings.append(f"{query['q']}: {e}")
                    break
                items = data.get("items") or []
                total = int(data.get("total_count") or 0)
                if page == 1 and total > MAX_RESULTS_PER_QUERY_CAP:
                    warnings.append(
                        f"{query['q']}: {total} matches, GitHub returns only the first 1,000"
                    )
                if data.get("incomplete_results"):
                    warnings.append(f"{query['q']}: GitHub returned incomplete results")

                for item in items:
                    repo = item.get("repository") or {}
                    full_name = repo.get("full_name")
                    owner = ((repo.get("owner") or {}).get("login") or "").lower()
                    if not full_name or owner in exclude:
                        continue
                    entry = repos.setdefault(full_name, {
                        "repository": full_name,
                        "html_url": repo.get("html_url"),
                        "owner": owner,
                        "fork": bool(repo.get("fork")),
                        "terms": set(),
                        "dorks": set(),
                        "files": {},
                    })
                    entry["terms"].add(query["term"])
                    if query["dork"]:
                        entry["dorks"].add(query["dork"])
                    path = item.get("path")
                    if path and path not in entry["files"]:
                        entry["files"][path] = {
                            "path": path,
                            "html_url": item.get("html_url"),
                            "contents_url": item.get("url"),
                        }

                fetched += len(items)
                if len(items) < 100 or page * 100 >= min(total, MAX_RESULTS_PER_QUERY_CAP):
                    break
                page += 1

        return {"queries": [q["q"] for q in queries], "repos": repos, "warnings": warnings}

    def scan_files_for_secrets(
        self, repos: Dict[str, Dict[str, Any]], max_files: int = 200
    ) -> None:
        """Fetch matched files and attach ``SECRET_PATTERNS`` hits, in place.

        Files from credential-dork hits are fetched first.
        """
        ordered = sorted(repos.values(), key=lambda r: not r["dorks"])
        budget = max_files
        for repo in ordered:
            repo.setdefault("secrets", [])
            for f in repo["files"].values():
                if budget <= 0:
                    return
                if not f.get("contents_url"):
                    continue
                budget -= 1
                content = self._fetch_file(f["contents_url"])
                if not content:
                    continue
                for secret_type, cfg in SECRET_PATTERNS.items():
                    for m in re.finditer(cfg["pattern"], content):
                        text = m.group()
                        if not self._secret_helpers._is_likely_secret(text, secret_type):
                            continue
                        repo["secrets"].append({
                            "type": secret_type,
                            "description": cfg["description"],
                            "severity": cfg["severity"].value,
                            "file": f["path"],
                            "line": content[: m.start()].count("\n") + 1,
                            "match": self._secret_helpers._redact_secret(text),
                            "url": f.get("html_url"),
                        })

    # --------------------------------------------------------------- persist

    def store_review_findings(
        self, repos: Dict[str, Dict[str, Any]], organization_id: int
    ) -> Dict[str, int]:
        """Upsert one review finding per repository."""
        counts = {"created": 0, "updated": 0, "reopened": 0}
        db = self._session_factory()
        try:
            now = datetime.utcnow()
            for repo in repos.values():
                asset_value = f"github:{repo['repository']}"
                asset = db.query(Asset).filter(
                    Asset.value == asset_value,
                    Asset.organization_id == organization_id,
                ).first()
                if not asset:
                    asset = Asset(
                        name=repo["repository"],
                        value=asset_value,
                        asset_type=AssetType.URL,
                        organization_id=organization_id,
                        first_seen=now,
                        discovery_source=DETECTED_BY,
                    )
                    db.add(asset)
                    db.flush()
                asset.last_seen = now

                secrets = repo.get("secrets") or []
                severity = Severity.INFO
                for s in secrets:
                    sev = Severity(s["severity"])
                    if _SEVERITY_RANK[sev] > _SEVERITY_RANK[severity]:
                        severity = sev

                vuln = db.query(Vulnerability).filter(
                    Vulnerability.asset_id == asset.id,
                    Vulnerability.detected_by == DETECTED_BY,
                ).first()

                files = sorted(repo["files"])
                terms = sorted(repo["terms"])
                dorks = sorted(repo["dorks"])

                if vuln is None:
                    vuln = Vulnerability(
                        title=f"Public GitHub repository references organization: {repo['repository']}",
                        severity=severity,
                        asset_id=asset.id,
                        detected_by=DETECTED_BY,
                        status=VulnerabilityStatus.OPEN,
                        first_detected=now,
                        remediation=(
                            "Analyst review: decide whether this repository affects the organization.\n"
                            "- Not related (integration sample, docs, unrelated use): mark False Positive.\n"
                            "- Related (internal code, employee/contractor repo, real hostnames or "
                            "credentials): contact the owner or GitHub, rotate any credential, "
                            "and add the owner to the scan's known list or exclusions."
                        ),
                        tags=["github", "code-mention", "needs-review"],
                        metadata_={},
                    )
                    db.add(vuln)
                    counts["created"] += 1
                else:
                    old = dict(vuln.metadata_ or {})
                    files = sorted(set(old.get("files", [])) | set(files))
                    terms = sorted(set(old.get("terms", [])) | set(terms))
                    dorks = sorted(set(old.get("dorks", [])) | set(dorks))
                    old_secret_keys = {
                        (s.get("type"), s.get("file"), s.get("match"))
                        for s in old.get("secrets", [])
                    }
                    new_secrets = [
                        s for s in secrets
                        if (s["type"], s["file"], s["match"]) not in old_secret_keys
                    ]
                    secrets = old.get("secrets", []) + new_secrets
                    for s in secrets:
                        sev = Severity(s["severity"])
                        if _SEVERITY_RANK[sev] > _SEVERITY_RANK[severity]:
                            severity = sev
                    if new_secrets and vuln.status == VulnerabilityStatus.FALSE_POSITIVE:
                        vuln.status = VulnerabilityStatus.OPEN
                        counts["reopened"] += 1
                    counts["updated"] += 1

                vuln.severity = severity
                vuln.last_detected = now
                vuln.description = self._describe(repo, terms, dorks, files, secrets)
                vuln.evidence = (
                    f"Matched terms: {', '.join(terms)}"
                    + (f"; credential keywords: {', '.join(dorks)}" if dorks else "")
                    + (f"; {len(secrets)} secret pattern match(es)" if secrets else "")
                )
                vuln.metadata_ = {
                    "repository": repo["repository"],
                    "repository_url": repo.get("html_url"),
                    "owner": repo.get("owner"),
                    "fork": repo.get("fork", False),
                    "terms": terms,
                    "dorks": dorks,
                    "files": files,
                    "secrets": secrets,
                }
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
        return counts

    @staticmethod
    def _describe(repo, terms, dorks, files, secrets) -> str:
        lines = [
            f"Public repository {repo['repository']} ({repo.get('html_url')}) contains code "
            f"mentioning: {', '.join(terms)}.",
            "A mention alone is not an exposure. Review whether the repository is related "
            "to and could affect the organization.",
            "",
            f"Owner: {repo.get('owner')}" + (" (fork)" if repo.get("fork") else ""),
        ]
        if dorks:
            lines.append(f"Also matched credential keywords: {', '.join(dorks)}")
        lines.append(f"Matched files ({len(files)}):")
        lines += [f"  - {p}" for p in files[:25]]
        if len(files) > 25:
            lines.append(f"  ... and {len(files) - 25} more")
        if secrets:
            lines.append("")
            lines.append("Secret patterns matched (redacted):")
            lines += [
                f"  - [{s['severity']}] {s['description']} in {s['file']}:{s.get('line')} -> {s['match']}"
                for s in secrets[:25]
            ]
        return "\n".join(lines)

    # ------------------------------------------------------------------- run

    def run(
        self,
        organization_id: int,
        terms: Optional[List[str]] = None,
        exclude_owners: Iterable[str] = (),
        include_dorks: bool = True,
        max_results_per_query: int = 300,
        scan_secrets: bool = True,
        max_files: int = 200,
    ) -> Dict[str, Any]:
        if not self.is_available():
            return {"error": "GitHub mention monitoring not available. Configure GITHUB_TOKEN."}

        if not terms:
            db = self._session_factory()
            try:
                terms = default_terms_for_org(db, organization_id)
            finally:
                db.close()
        if not terms:
            return {"error": "No search terms given and the organization has no domain assets."}

        result = self.search(terms, exclude_owners, include_dorks, max_results_per_query)
        repos = result["repos"]
        if scan_secrets and repos:
            self.scan_files_for_secrets(repos, max_files=max_files)
        counts = self.store_review_findings(repos, organization_id) if repos else {
            "created": 0, "updated": 0, "reopened": 0,
        }
        logger.info(
            "GitHub mention monitor org=%s terms=%s repos=%d %s",
            organization_id, terms, len(repos), counts,
        )
        return {
            "terms": terms,
            "queries": result["queries"],
            "repositories_found": len(repos),
            "repositories": sorted(repos),
            "findings": counts,
            "warnings": result["warnings"],
        }


_service: Optional[GitHubMentionService] = None


def get_github_mention_service() -> GitHubMentionService:
    global _service
    if _service is None:
        _service = GitHubMentionService()
    return _service
