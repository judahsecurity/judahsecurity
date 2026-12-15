# s1: tenancy and auth hardening

The requirement: users and agents only ever reach their own organization's
data. This phase fixes the routes an audit found, sweeps every route for the
same class of bug, and closes three auth gaps: inactive users,
the forced-password-change gate, and token revocation.

There is no feature flag. Every change closes an access gap.

## Shared rules

`backend/app/api/tenancy.py` holds the new helpers:

- `resolve_org_id(user, requested, required=True)`. A superuser gets
  `requested`, or their own org. With `required=False` and neither, it
  returns None, which means "all orgs" on list routes. Anyone else gets their
  own org. A different `organization_id` gets **403**. A user with no org
  gets 400.
- `ensure_org_access` and `get_scoped_or_404` handle by-id lookups. An id
  from another org gets **404**, the same as a missing id, so a caller cannot
  probe which ids exist.
- Finding routes reuse `vulnerabilities._review_finding`. It answers 404 for
  a missing finding and 403 for another org's finding, as the vulnerability
  routes already did.

Superusers keep the explicit `organization_id` override wherever a route
already took one.

## 1. Labels (`labels.py`): fixed

**Routes:** list, get, update, delete, `POST/DELETE /{id}/assets`,
`/by-asset/{asset_id}`, `/search-assets`, create, quick-create and
bulk-assign.

- Every query is filtered by the caller's org.
- `assign` and `bulk-assign` refuse the whole request (404) when any asset
  or label id is missing or belongs to another org.
- `LabelCreate.organization_id` is now optional and defaults to the caller's
  org.
- `GET /labels/search-assets` was unreachable: `/{label_id}` was registered
  first and answered 422. It now comes before `/{label_id}`.

## 2. Acquisitions (`acquisitions.py`): fixed

- `GET/PUT/DELETE /{id}`, `POST /{id}/add-domain`,
  `POST /{id}/discover-domains` and `GET /{id}/assets` are org-checked (404).
- `GET /` and `GET /summary` are scoped. `/summary` no longer defaults to
  org 1.
- `POST /` writes into the caller's org.
- `POST /import-from-tracxn`:
  - no longer defaults to `organization_id=1`;
  - uses only the target org's Tracxn key: the caller's org, or the org a
    superuser names;
  - dedups per org.

  `tracxn_id` is unique across all orgs. When another org already imported a
  target, the new row keeps that id in `metadata.tracxn_id` only.

## 3. Custom Nuclei templates (`custom_templates.py`): fixed

- `GET/PUT/DELETE /{id}` and `POST /{id}/activate` and `/{id}/disable`:
  404 for another org's template.
- List, create and `/manifest` resolve the org from the caller.
  `organization_id` is now optional.
- `/generate` and `/refine` resolve the org the same way. `/refine` also
  refuses a `vulnerability_id` outside that org.

## 4. Finding, scan and job routes: fixed

**Remediation**

- `GET /for-finding/{id}` and `POST /for-finding/{id}/assign` go through
  `_review_finding`.
- `/stats`, `/workload` and `/prioritized-list` are limited to the caller's
  org. Before this, they counted or listed every org's findings.

**Scoring**

- `POST /submit/{vuln_id}` goes through `_review_finding`.
- `POST /batch` and `/rescore-all/{organization_id}` resolve the org from the
  caller.

**Delphi and MITRE**

- `POST /enrich/{id}` checks the finding's org before enriching.

**LLM red team**

- `GET /scan/{id}` answers 404 for another org's scan. It used to return the
  scan config, including endpoint auth tokens, and the results.
- `POST /scan` writes into the caller's org.

**Recon jobs**

Jobs carry tenant data: the URL, the agent session id, the options and the
crawl result, including any captured `auth_session`.

- `GET /recon/jobs/{id}` is org-checked (404).
- When an analyst or admin JWT acts as a worker instead of the shared
  `INTERCEPTOR_WORKER_TOKEN`:
  - `/jobs/next` claims only that org's jobs (`claim_next_job` gained an
    `organization_id` filter);
  - `/jobs/{id}/complete` refuses other orgs' jobs.

  Token workers and superusers stay global, because workers are platform
  infrastructure.

## 5. Sweep and guard test

`backend/tests/test_s1_route_org_scoping.py` checks every route that has an
id path parameter or that takes `organization_id` or `org_id` (query or body
field). It parses the routers that `main.py` registers, because importing
`main.py` connects to the production database.

**How each route is classified**

- **superuser-only**: the dependency chain contains `get_current_superuser`.
- **service key**: the PROWL ingest key.
- **org-checked**: an org-check marker appears in the endpoint, or in a
  same-module helper up to three calls deep.
- **allowlisted**: the route is listed with a reason. Most are global
  catalogs: CVE, CWE and MITRE lookups, playbooks, the tool registry, and
  stubs.

A route that takes `organization_id` must also show that the parameter
itself is checked.

**Output.** The test fails on any unclassified route. To print the full
table, run `S1_PRINT_ROUTE_SCOPING=1 pytest -s backend/tests/test_s1_route_org_scoping.py`.
About 670 rows are classified.

**Helper guard.** A second test asserts that every module-level
`check_org_access(user, org_id)` refuses an org admin from another org.

### Fixed by the sweep

**Users**

- `POST /users/` let an org admin create users, including admins, in any
  org. It now pins org admins to their own org.
- `DELETE /users/{id}` and `POST /users/{id}/force-password-reset`:
  - answer 404 outside the caller's org;
  - refuse an org admin acting on a superuser.

**Vulnerabilities**

- `GET /{id}/related` goes through `_review_finding`. It drops linked,
  primary and related findings and assets from other orgs.

**Discovery**

- These routes now check the org:
  - `POST /subdomains/{domain}`, which wrote assets into any org;
  - `POST /login-portals`, which defaulted to org 1;
  - `GET /login-portals/{organization_id}`.

**External discovery**

- `POST /enrich-dns` and `/enrich-whois` defaulted to org 1 and used that
  org's API keys. They now resolve the org from the caller.
- `GET /dns/{asset_id}` and `/whois/{asset_id}` are org-checked.

**Netblocks**

- `POST /discover` and `GET /targets/by-org/{organization_id}` check the
  org.
- `POST /targets/by-ids` takes ids in the body. It now ignores other orgs'
  ids.

**Org admins treated as global admins**

Several places treated the `admin` role (an org admin) as a platform admin:

- `app_structure.py`, on `/summary`, `/`, `/by-domain`, `/scans`,
  `/by-asset`, the entries and evidence routes, and the evidence import;
- `check_org_access` in `screenshots.py` and `external_discovery.py`;
- `waybackurls.py` and `nuclei.py`.

All of them now use `is_superuser`.

## 6. Inactive users and the password-change gate: fixed

`deps.user_for_token` is now the one place a token becomes a user. It
refuses a request in these cases:

| Case | Answer |
| --- | --- |
| Not an access token | 401 |
| Unknown subject | 401 |
| `tv` claim does not match the user's token version (revoked) | 401 |
| Session logged out | 401 |
| Inactive user | 403 `Inactive user` |
| `must_change_password` is set | 403 `password_change_required` |

**Dependencies**

- `get_current_user` enforces all of these checks. The roughly 78 routes
  that depend on it directly are therefore covered.
- `get_current_active_user` is now a pass-through.
- `get_current_user_active_only` skips the password gate. It is used only by
  `GET /auth/me`, `POST /auth/change-password`, `/auth/logout` and
  `/auth/logout-all`.
- `get_current_user_optional` treats inactive and gated users as anonymous.

**Other token paths.** The agent websocket, the pentest websocket and
`GET /screenshots/image/{id}?token=` use the same resolver. The screenshot
path used to accept refresh tokens.

**Frontend flow.** This was checked, and it still works:

1. Login.
2. `/auth/me` reports `must_change_password`.
3. The app redirects to `/change-password`.
4. `POST /auth/change-password`.
5. `checkAuth`.

## 7. Token revocation (P44 note): done

**Token claims**

- Every access and refresh token carries `tv`, the user's `token_version`.
- Every token also carries a unique `jti`.
- Every token carries a login session id, `sid`. The access and refresh
  tokens of one login share it, and refreshes keep it.

**Storage**

- `users.token_version` is an integer, default 0, added through the ALTER
  list in `main.py`.
- The new table `auth_session_revocations` holds logged-out sessions. Expired
  rows are pruned on insert.

**What revokes**

| Trigger | Effect |
| --- | --- |
| `POST /auth/change-password` | Bumps `token_version`. The response now carries a fresh `access_token` and `refresh_token`, which the frontend stores. |
| `PUT /users/{id}` that sets a password | Bumps `token_version` |
| `PUT /users/{id}` that deactivates the user | Bumps `token_version` |
| `POST /users/{id}/force-password-reset` | Bumps `token_version`. The user signs in again with the old password and is sent to the change-password step. |
| `POST /auth/logout-all` (new) | Bumps `token_version`: logs out all devices. |
| `POST /auth/logout` | Revokes only the presented session (`sid`), which ends both its access and its refresh token. A `refresh_token` in the body is revoked too, if it is the same user's. Other devices stay signed in. |

**Checks**

- `/auth/refresh` checks `tv` and `sid` as well as `is_active`.
- `SECRET_KEY` and `SECRET_KEY_PREVIOUS` signing and verification are
  unchanged. This is tested both with and without
  `SECRET_KEY_PREVIOUS_ACCEPT_TOKENS`.

**Upgrade path**

- Tokens issued before s1 have no `tv`. They count as version 0, so existing
  sessions survive the deploy until the first revocation.
- Tokens issued before s1 also have no `sid`. Logging out with one bumps
  `token_version`, which means that logout logs out all devices.

**Frontend.** `api.logout()` sends the refresh token, and there is a new
`api.logoutAllSessions()`. No UI button was added for "log out everywhere".

## Behaviour changes for API clients

- **Cross-org ids.** Another org's id now gets 404 on label, acquisition,
  custom template, LLM red-team scan, recon job, external-discovery, asset
  and user routes. Finding routes that use `_review_finding` answer 403.
- **Foreign `organization_id`.** A non-superuser who passes another org's
  `organization_id` gets 403 instead of that org's data. Where
  `organization_id` used to be required (labels create and quick-create,
  acquisitions create, custom templates, scoring batch, LLM red-team scan),
  it is now optional and defaults to the caller's org.
- **No default org 1.** Routes that used to default to org 1 now use the
  caller's org: acquisitions summary and Tracxn import, discovery login
  portals, and external-discovery DNS and WHOIS enrichment.
- **Org admins.** Org admins no longer see other orgs on app-structure,
  screenshots, external-discovery, Wayback or Nuclei routes.
- **Inactive users** get 403 on every authenticated route, not only on
  routes built on `get_current_active_user`.
- **Users pending a password change** get 403 `password_change_required`
  everywhere except `/auth/me`, `/auth/change-password`, `/auth/logout` and
  `/auth/logout-all`.
- **Signing in again.** A user is signed out on every device after changing
  their password, an admin password set, a force reset, a deactivation or
  logout-all. An admin who changes their own password through
  `PUT /users/{self}` must also sign in again.
- **Analyst JWTs as Interceptor workers.** These only claim and complete
  their own org's recon jobs.
- **Bug fix.** `PUT /users/{id}` by an org admin used to write NULL into
  role and organization and failed with a 500. The restricted fields are
  now dropped from the update instead.

## Shared files touched

- `backend/app/main.py`: the ALTER for `token_version` and the model import.
- `backend/app/api/deps.py`
- `backend/app/core/security.py`
- `backend/app/models/__init__.py`
- `backend/app/models/user.py`
- `frontend/src/lib/api.ts`: `changePassword`, `logout`, `logoutAllSessions`
- `backend/app/api/routes/agent.py`: websocket authentication only.

## Left out

**Guard test limits**

- The guard test is a heuristic. It proves that an org check is present, not
  that it is correct.
- Ids sent as lists in a request body are not covered by the scan. Of these,
  only labels bulk-assign, label assign and netblocks `targets/by-ids` were
  reviewed and fixed.

**Roles**

- Labels write routes keep their current role rule: any authenticated role
  can create or delete labels in its own org. Restricting them to analysts
  was not requested.

**Target scope**

- The LLM red-team `POST /scan` and `/discover`, discovery
  `/subdomains/{domain}` and custom template `/refine` recheck still accept
  any target URL or domain. That is a scope issue (RoE and assets), not
  cross-org data access.

**Token revocation**

- Refresh tokens are not single-use or rotated with reuse detection.
  Several browser tabs share one refresh token through `localStorage`, so a
  single-use refresh token would log out the other tabs. Logout and
  `token_version` cover revocation.
- Superusers can still reach any org's users (by design).

**Recon workers**

- Token-authenticated recon workers remain global.
