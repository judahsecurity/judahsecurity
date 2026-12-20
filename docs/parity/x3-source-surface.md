# x3-source-surface: grey-box route surface from the run's checkout (E97)

Audit gap G7. Before this phase, a source-aware run (`source_ref` under
`AGENT_SOURCE_ROOT`) only produced semgrep sink leads. A route with no auth
guard in code never became a test, and without semgrep the run got nothing
from its source at all.

## What shipped

### 1. Route inventory (`services/agent/source_routes.py`)

The checkout is read as text. Nothing in it is executed, imported or built.
For each route the inventory records:

- the method
- the normalised path template (`/users/{id}`, with types from converters,
  regex groups and constraints)
- the handler, and the file:line of the declaration
- the handler's body span
- the parameters the handler reads: path, query, form or JSON

Frameworks covered:

| Family | Frameworks and what is read |
|---|---|
| JS/TS | Express, Koa (router), Fastify (shorthand, `route({...})`, `register` with prefix), Hono, NestJS (`@Controller`, verb decorators, `setGlobalPrefix`), Next.js (`pages/api`, `app/**/route.ts`, `middleware.ts` matchers) |
| Python | Flask (blueprints, `url_prefix`, `register_blueprint`, `before_request`), FastAPI (`APIRouter` prefix/dependencies, `include_router`, `Depends`/`Security` in signatures), Django (`path`/`re_path`/`url`, `include` across modules, DRF routers/ViewSets, CBV methods, `permission_classes`, `DEFAULT_PERMISSION_CLASSES`, admin site) |
| JVM | Spring MVC (class and method mappings, `RequestMethod`, `@PreAuthorize`/`@Secured`/`@RolesAllowed`), JAX-RS (`@Path` + verbs), Spring Security matcher rules (`requestMatchers`/`antMatchers`... `permitAll`/`authenticated`/`hasRole`, `anyRequest`; first match wins) |
| Ruby | Rails `config/routes.rb`: `resources`/`resource` with `only`/`except`, nesting, `member`/`collection`, `namespace`, `scope`, verbs, `root`. Controller callbacks are followed up the inheritance chain, with `skip_before_action` and `only`/`except` |
| PHP | Laravel `routes/*.php`: verbs, `match`/`any`, `resource`/`apiResource`, fluent and array groups (prefix, middleware), the `/api` prefix, and controller-constructor `middleware()->only/except` |
| Go | net/http (including Go 1.22 `"GET /x/{id}"` and wrapped handlers), gin and echo (`Group`, `Use`), chi (`Route`/`Group` blocks, `With`, `Use`), gorilla/mux (`PathPrefix().Subrouter()`, `.Methods`) |
| C# | ASP.NET Core attribute routing (`[Route]`, `[Http*]`, `[controller]`/`[action]`, `[Authorize]`, `[AllowAnonymous]`), minimal APIs (`Map*`, `MapGroup`, `RequireAuthorization`/`AllowAnonymous`), global fallback policy |

**Mount prefixes that are not literals.** Examples are `prefix=settings.API_PREFIX`,
`f"{BASE}/x"` and `` `${base}/x` ``. The route is kept, and
`prefix_unresolved` is set on it. It is then matched to traffic as a path
suffix (`/api/v1/users/5` matches `/users/{user_id}`), and its cell reasons
say the live path may carry a prefix.

**Bounds.** 4000 files, 512 KB per file, 48 MB in total, 20 000 directories,
a depth of 24 and 2500 routes. The output carries `truncated` and notes when a
limit cuts it short. The walk skips vendored, build and test directories,
minified files and binary files.

**Untrusted input.**
- Symbolic links are never followed, for files or directories, and each skip
  is counted in a note.
- Files are opened with `O_NOFOLLOW`, and each real path is re-checked to be
  inside the checkout.
- Repository strings are passed through a single-line charset filter
  (`source_surface.safe`) before they are stored or shown.

### 2. Auth detection

Per route, guards are collected from these places:

- decorators, attributes and annotations
- route middleware and router-level `use`/`Use`/hooks
- mount middleware (`app.use('/x', auth, router)` across files)
- blueprint and router dependencies
- class-level guards
- global guards: Nest `APP_GUARD`/`useGlobalGuards`, DRF default permissions,
  Django `LoginRequiredMiddleware`, ASP.NET fallback policy, Spring and
  Next.js path rules
- checks in the handler body

The result is:

- `auth`: `guarded`, `public` or `none`. An explicit public marker wins.
- `role`: `checked` or `none`.
- `auth_evidence`, `role_evidence` and `ownership_hint`, each as file:line.

Flags:

- `unauthenticated`: no guard, or explicitly public. Login, health, static,
  OAuth and similar routes are excluded.
- `admin_without_role`: an admin-like path or handler with no role check.
- `role_unchecked`: a guarded route, admin-like or PUT/PATCH/DELETE, with no
  role check.

Documentation and routing decorators never count as guards. Examples are
`@ApiTags('admin')`, `@Operation`, `passport.initialize()` and bare
`[Authorize]`, which is auth but not a role check.

### 3. Frontier seeding (`services/agent/source_surface.py`)

`seed_frontier` maps routes onto the run's base URL, and only when the URL
passes `assert_url_in_scope`. Routes are seeded in risk order: linked sink,
unauthenticated write or admin route, admin without a role check, other
flags, object routes, then the rest.

Each route gets these cells:

| Cell | When | Rank |
|---|---|---|
| `surface_review` "Unobserved in traffic: test directly" | the route matches no observed operation | 1 with flags or sinks, else 2 |
| `authorization`, identity anonymous, `check=missing_authentication` | `unauthenticated` | 0 for writes or admin routes, else 1 |
| `authorization`, `check=function_level` (BFLA) | `admin_without_role` or `role_unchecked` | 0 |
| `authz` on `path:<id param>` (IDOR/BOLA) | id-like or int/uuid-typed path parameter | 0 with no ownership check in the handler, else 1 |
| injection classes per handler input | query/form/JSON inputs (at most 4 per route) | classes and ranks from s7 `parameter_test_classes`/`class_rank`; a linked sink's class is rank 0 |
| endpoint cell of the sink class | the route has a sink but no listed inputs | 0 |

How seeded cells interact with existing work:

- **Observed routes.** A route that matches traffic (template regex, method
  and host) is seeded on the observed concrete path. Its cells merge with
  traffic-derived cells instead of adding a second set.
- **Existing cells are never reset.** An open, unleased cell only gets
  `source_route` and a lower rank. A leased or finished cell is left alone.
- **What each cell carries.** `source_route` (template, file:line, handler,
  auth, role, flags, observed, sinks) and `observation_source`, which is
  `source_route` or `source_route+traffic`.
- **Caps.** 400 routes and 900 source cells. The summary reports truncation.

`reconcile_with_traffic` runs after operation ingest
(`AssessmentCapabilities._queue_operation_inputs`). It moves open,
unobserved template cells onto the concrete path that traffic now shows,
and closes the template cell as `skipped` with a pointer to the new cell.
When the template is the concrete path (no path parameters), the cell stays
open and is only marked observed.

### 4. Sink leads stay

`scan_source_leads` still runs semgrep and still creates hypotheses. Each lead
is now tied to the route whose handler span contains it. If no handler span
contains it, the nearest preceding declaration in the same file (within 200
lines) is used. The lead then gets `route`, `route_id`, `route_method` and
`route_auth`, and the hypothesis targets the resolved full route. The route
lists its sinks (at most 8).

If semgrep is missing, the inventory and its cells are still produced.

### 5. Planner and workers

- **Planner block.** The commander's q2 planner block now includes
  `## Source surface (planner only)`. It lists unauthenticated and
  role-unchecked routes, and routes never seen in traffic, with up to 8 rows
  each and "N more" counts. The rows sit inside a `DataEnvelope` field
  `source_surface`, so marker text in repository paths is neutralised.
- **`source_routes` tool.** It gives paged read access to the inventory:
  `query`, `flag`, `unobserved`, `offset` and `limit`, with observed paths per
  route. Its output is target content (`TARGET_CONTENT_TOOLS`), so it is
  framed. On a source-aware run it is granted to api_authz, auth_logic,
  app_mapper, code_sast, vuln_triage, injection, sqli, server_injection,
  ssrf, xss, business_logic, file_upload, graphql_api, content_api and
  explorer.
- **Worker packet.** `lead_packet_for_cell` passes the cell's `source_route`
  to the worker.

## Flags

`AGENT_SOURCE_SURFACE` defaults to on. The change only adds work, and only on
runs that already have an operator-rooted source checkout. Turned off,
`scan_source_leads` behaves as before.

## Bugs fixed on the way

- `source_leads.grep_source` followed symlinked files out of the checkout
  (`leak.py -> /anything` was searched and the matching lines were returned to
  the model). It now skips links and re-checks the real path.
- `source_leads.read_source_file` and `route_hint` loaded files of any size
  whole. They are now capped at `MAX_SOURCE_FILE_BYTES` (2 MB).
- `pentest/source_analysis.collect_repo_files` (white-box pentest, per-org
  `PENTEST_REPO_DIR/<org>/`) had two problems:
  - It followed symlinked files, so a repository in one organization's folder
    could read another organization's files or server files into the LLM
    context.
  - A dangling link raised an unhandled exception from `stat()` and aborted
    the whole analysis.

  Links are now skipped, the real path must stay in the repository, and
  `stat` errors are caught.

## Left out on purpose

- **No archive upload path.** Agent runs only take checkouts under the
  operator's `AGENT_SOURCE_ROOT`. The other zip readers (org skills, APK/IPA,
  reverse archives) already reject links and `..` paths and never extract to
  disk.
- **Heuristic extraction.** These are not resolved:
  - routes built dynamically (string concatenation, loops, decorators
    generated at runtime)
  - Express mounts more than 5 levels deep
  - Fastify plugin encapsulation beyond the prefix
  - Rails `concern`/`constraints` blocks (they open a scope without a path)
  - Laravel route-model binding types
  - Spring `@RequestMapping` on interfaces

  Auth hints are leads. A wrong "unauthenticated" flag costs one anonymous
  request.
- **Pydantic, DTO and model body fields** are not expanded into parameters.
  Only named scalar inputs are.
- **The inventory is not persisted.** It lives on the session's tool manager
  and is rebuilt when a resumed run calls `source_routes` or
  `scan_source_leads`. The cells it seeded are in the brain.
