"""Application configuration settings."""

from pydantic_settings import BaseSettings
from pydantic import field_validator
from functools import lru_cache
from typing import Optional

from app.db.url import sqlalchemy_database_url


def _strip_api_key(v: Optional[str]) -> Optional[str]:
    """Strip whitespace and optional surrounding quotes from API keys (avoids 401s)."""
    if v is None or not isinstance(v, str):
        return v
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
        v = v[1:-1].strip()
    return v if v else None


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""
    
    # Application
    APP_NAME: str = "Judah Security ASM"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    API_PREFIX: str = "/api/v1"
    
    # Database
    DATABASE_URL: str = "postgresql://asm_user:asm_password@db:5432/asm_db"
    
    # JWT Authentication
    # No default: SECRET_KEY must be supplied via the environment. A missing or
    # placeholder value makes HS256 tokens forgeable, so we fail closed at startup.
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    
    # Registration
    # Public self-registration is disabled by default; admins provision users via
    # POST /users/. Flip to True only for deployments that intentionally allow it.
    ALLOW_PUBLIC_REGISTRATION: bool = False

    # Customer-facing external posture grade. This is an operational kill switch;
    # keep the default on for new deployments and set false to hide it instantly.
    POSTURE_GRADE_ENABLED: bool = True

    # CAPTCHA (bot / brute-force protection on auth endpoints)
    # Disabled by default: with no secret key configured, verification is skipped
    # so local/dev logins keep working. Set CAPTCHA_ENABLED=true + the keys in prod.
    CAPTCHA_ENABLED: bool = False
    CAPTCHA_PROVIDER: str = "turnstile"  # turnstile | hcaptcha | recaptcha
    CAPTCHA_SECRET_KEY: Optional[str] = None
    # Public site key — safe to expose to the browser (served via GET /auth/config).
    CAPTCHA_SITE_KEY: Optional[str] = None

    # How long the dashboard prioritization funnel is cached in Redis (REDIS_URL).
    # 0 turns the cache off.
    FUNNEL_CACHE_SECONDS: int = 60

    # Rate limiting (brute-force / abuse protection on auth + expensive endpoints)
    RATE_LIMIT_ENABLED: bool = True
    # slowapi storage backend. "memory://" is per-process (fine for a single
    # worker); use "redis://redis:6379" to share limits across workers/instances.
    RATE_LIMIT_STORAGE_URI: str = "memory://"
    RATE_LIMIT_LOGIN: str = "5/minute"
    RATE_LIMIT_REGISTER: str = "5/hour"
    RATE_LIMIT_REFRESH: str = "20/minute"
    # Ceiling for every HTTP API route combined, per client IP. Empty disables it.
    RATE_LIMIT_GLOBAL: str = "1200/minute"

    # Proxies whose X-Forwarded-For / X-Forwarded-Proto we believe (IPs or CIDRs,
    # comma-separated). Anyone else's headers are ignored, so a client can't fake
    # its address to dodge rate limits. Add your CDN's ranges if one is in front.
    TRUSTED_PROXIES: str = "127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8"

    # Serve /api/docs, /api/redoc and /api/openapi.json. Off by default: they
    # hand anonymous visitors a full map of the API. DEBUG=true also enables them.
    ENABLE_API_DOCS: bool = False

    # CORS
    CORS_ORIGINS: list[str] = [
        "http://localhost",
        "http://localhost:80",
        "http://localhost:3000",
        "http://localhost:8080",
        "https://aegis.theforcesecurity.io",
        "https://www.aegis.theforcesecurity.io",
        "https://aegis.judahsecurity.io",
    ]
    # Always allow the production HTTPS frontends even if CORS_ORIGINS in .env
    # is stale (missing theforcesecurity.io). Starlette fullmatch.
    CORS_ORIGIN_REGEX: str = r"https://(.*\.)?(theforcesecurity|judahsecurity)\.io"
    
    # Pagination
    DEFAULT_PAGE_SIZE: int = 20
    MAX_PAGE_SIZE: int = 100
    
    # ProjectDiscovery Cloud API Key (for Chaos subdomain dataset)
    PDCP_API_KEY: str = ""
    
    # AI Agent Configuration (default: Claude)
    # Supported: openai | anthropic | deepseek | kimi | groq | ollama
    AI_PROVIDER: str = "anthropic"
    
    # OpenAI Configuration
    OPENAI_API_KEY: Optional[str] = None
    OPENAI_MODEL: str = "gpt-4o"
    
    # Anthropic/Claude Configuration (default agent)
    # Use key from https://console.anthropic.com (API keys) — NOT Claude Code / Cursor keys
    ANTHROPIC_API_KEY: Optional[str] = None
    ANTHROPIC_MODEL: str = "claude-sonnet-4-6"

    # DeepSeek (OpenAI-compatible). Optional; per-org keys can also be set in the
    # encrypted API-config store. Provider string: "deepseek".
    DEEPSEEK_API_KEY: Optional[str] = None
    # deepseek-chat / deepseek-reasoner are retired; old names are mapped to
    # deepseek-flash / deepseek-v4-pro (llm_factory.RETIRED_MODEL_ALIASES).
    DEEPSEEK_MODEL: str = "deepseek-v4-pro"

    # Moonshot / Kimi (OpenAI-compatible). Optional; per-org keys via API-config
    # store (service name "kimi"). Env var matches Moonshot docs: MOONSHOT_API_KEY.
    MOONSHOT_API_KEY: Optional[str] = None
    KIMI_MODEL: str = "kimi-k3"

    # Groq (OpenAI-compatible, free tier). Provider string: "groq".
    GROQ_API_KEY: Optional[str] = None
    GROQ_MODEL: str = "llama-3.3-70b-versatile"

    # Local Ollama (OpenAI-compatible). No cloud key required.
    # Docker Desktop: http://host.docker.internal:11434/v1
    OLLAMA_BASE_URL: str = "http://127.0.0.1:11434/v1"
    OLLAMA_MODEL: str = "qwen2.5:14b"
    # Local Ollama fallback is opt-in (needs a GPU/RAM box). Default off so
    # small app hosts use cloud APIs only.
    OLLAMA_FALLBACK_ENABLED: bool = False

    @field_validator("AGENT_CHECKPOINTER")
    @classmethod
    def validate_agent_checkpointer(cls, v: str) -> str:
        value = (v or "memory").strip().lower()
        if value not in ("memory", "postgres"):
            raise ValueError('AGENT_CHECKPOINTER must be "memory" or "postgres"')
        return value

    @field_validator("DATABASE_URL")
    @classmethod
    def pin_database_driver(cls, v: str) -> str:
        return sqlalchemy_database_url(v)

    @field_validator(
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "DEEPSEEK_API_KEY",
        "MOONSHOT_API_KEY",
        "GROQ_API_KEY",
        mode="before",
    )
    @classmethod
    def strip_api_keys(cls, v: Optional[str]) -> Optional[str]:
        return _strip_api_key(v)

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, v: str) -> str:
        """Refuse to start with a missing, placeholder, or weak signing key.

        A predictable SECRET_KEY lets anyone forge valid JWTs for any user
        (including the superuser), so this is enforced at startup rather than
        left to operator discipline.
        """
        value = (v or "").strip()
        insecure = {
            "your-super-secret-key-change-in-production",
            "please-change-me-locally-only",
            "changeme",
            "change-me",
            "secret",
            "secret-key",
        }
        if not value or value.lower() in insecure:
            raise ValueError(
                "SECRET_KEY is missing or set to a known placeholder. Set a strong, "
                "unique value in the environment (generate one with `openssl rand -hex 32`)."
            )
        if len(value) < 32:
            raise ValueError(
                "SECRET_KEY must be at least 32 characters. Generate one with "
                "`openssl rand -hex 32`."
            )
        return value
    
    # Agent settings (overridable per-org via project_settings.agent)
    AGENT_MAX_ITERATIONS: int = 100
    # Scales every specialist's turn limit (bounded 0.5-4). Use for equal-budget
    # benchmark runs of bigger budgets without editing specialist profiles.
    AGENT_SPECIALIST_TURN_MULTIPLIER: float = 1.0
    # Continuous worker pool for attack waves: when a specialist finishes, its
    # slot claims the next ready task-graph node at once instead of idling
    # until the slowest specialist ends. Scheduled autonomy runs keep fixed
    # waves. See docs/PROWL_ARTEX_ALIGNMENT.md (Phase 2).
    AGENT_WORKER_POOL: bool = True
    # Start one attack wave on recon-seeded hypotheses (archive parameters, JS
    # endpoints, fingerprinted products) while the queued Interceptor browser
    # walk is still running, instead of waiting for the walk to finish. Later
    # waves still use the full map. Agent mode only.
    AGENT_EARLY_ATTACK_WAVE: bool = True
    # Default assessment depth when a request does not choose one: "standard"
    # (deterministic pipeline) or "deep" (model-led after recon, larger budgets;
    # same scope and publication gates). See services/agent/assessment_depth.py.
    AGENT_ASSESSMENT_MODE: str = "standard"
    AGENT_MAX_OUTPUT_TOKENS: int = 4096  # Max tokens for LLM response (Claude/OpenAI); increase for long answers (e.g. 8192, 16384, 64000)
    AGENT_TOOL_OUTPUT_MAX_CHARS: int = 20000  # RedAmon-style default; truncation for LLM context
    AGENT_ANALYZE_TIMEOUT_SECONDS: int = 90  # Optional tool-output analysis must not stall an assessment.
    # Per-step tool-output analysis: which model task runs it ("recon" = the
    # cheaper model; set "offensive" for the flagship) and how much output it reads.
    AGENT_ANALYZE_TASK: str = "recon"
    AGENT_ANALYZE_MAX_CHARS: int = 8000
    # Anthropic prompt-cache lifetime for the planner prefix: "5m" (default) or
    # "1h" when tool steps often outlast five minutes between plan calls.
    AGENT_PROMPT_CACHE_TTL: str = "5m"
    # Assign each fireteam specialist the next provider from the org's keyed
    # cloud providers (A, B, A, B) instead of sending every parallel specialist
    # to one provider's rate limit. Off = one model per task. A single keyed
    # provider makes this a no-op.
    # Pool: agent config task_models["rotation"], else every keyed cloud provider.
    AGENT_PROVIDER_ROTATION: bool = True
    # Where provider breakers and rotation cursors persist across restarts:
    # "auto" = Redis when AGENT_LLM_STATE_REDIS_URL or REDIS_URL is set, else
    # memory; "redis"; "memory". An unreachable Redis silently means memory.
    AGENT_LLM_STATE_STORE: str = "auto"
    AGENT_LLM_STATE_REDIS_URL: Optional[str] = None
    AGENT_LLM_ROTATION_CURSOR_TTL_SECONDS: int = 86400
    # Pending tool confirmations shared between backend workers
    # (confirmation_shared.py), so an approval sent to any worker reaches the
    # run waiting on another: "auto" = Redis when AGENT_CONFIRMATION_REDIS_URL,
    # AGENT_LLM_STATE_REDIS_URL or REDIS_URL is set, else process memory;
    # "redis"; "memory". An unreachable Redis means process memory.
    AGENT_CONFIRMATION_STORE: str = "auto"
    AGENT_CONFIRMATION_REDIS_URL: Optional[str] = None
    # Local model server discovery (Settings > "Detect local models"). Only
    # these operator-set hosts are probed, on the fixed ports of known
    # OpenAI-compatible gateways; never a host supplied by the request.
    LOCAL_MODEL_DISCOVERY_ENABLED: bool = True
    LOCAL_MODEL_DISCOVERY_HOSTS: str = "127.0.0.1,localhost,host.docker.internal"
    LOCAL_MODEL_DISCOVERY_TIMEOUT_SECONDS: float = 0.7
    AGENT_PLAN_TIMEOUT_SECONDS: int = 90  # Bound a queued planning call before the provider's long timeout.
    AGENT_REST_MAX_ITERATIONS: int = 15  # Cap per REST request to avoid proxy timeouts
    # David, the Rust agent (david/), as a service the /agent page can start
    # runs on. Empty URL turns the David option off.
    DAVID_SERVICE_URL: str = ""
    DAVID_SERVICE_TOKEN: str = ""
    AGENT_WS_MAX_ITERATIONS: int = 160  # Allow a full assessment to continue past the initial recon loop.
    AGENT_REQUEST_TIMEOUT_SECONDS: int = 7200  # Hard timeout for a single agent REST/WS turn (2h).
    # Per-run spend ceilings (0 disables). When reached the loop stops choosing
    # new tools and writes a partial report, like the iteration cap.
    AGENT_RUN_TOKEN_BUDGET: int = 0
    AGENT_RUN_COST_BUDGET_USD: float = 0.0
    # Internal wall-clock budget for one agent turn's ReAct loop. Once exceeded the
    # loop stops picking new tools and wraps up with a partial report. Keep below
    # AGENT_REQUEST_TIMEOUT_SECONDS so the graceful path wins over the hard cutoff.
    # 10 minutes was shorter than Interceptor crawl + fireteam on a live app.
    AGENT_TURN_BUDGET_SECONDS: int = 6900  # Reserve five minutes for the final report.
    # Hard USD spend cap for one agent session (CAI CAI_PRICE_LIMIT analog).
    # 0 disables the cap. Checked before each LLM think so we stop before overspend.
    AGENT_PRICE_LIMIT_USD: float = 20.0
    # Auto-compact the execution trace once it exceeds this many steps.
    AGENT_COMPACT_TRACE_STEPS: int = 24
    # Also compact when the trace's text reaches this many characters (about
    # 57k tokens), whatever the step count; 0 = step count only.
    AGENT_COMPACT_TRACE_CHARS: int = 200_000
    # Context window of the local Ollama fallback, so a request too large for
    # it goes to another provider instead (model_router._eligible).
    AGENT_OLLAMA_CONTEXT_TOKENS: int = 8192
    # One state-changing test per host at a time across all specialists
    # (host_lease.py); a second writer waits up to 20 s, then is refused.
    AGENT_HOST_MUTATION_LEASE: bool = True
    # Opt-in: write every model request/response (redacted, gzip JSON) under
    # AGENT_LLM_RECORD_DIR/<session>/ for debugging and evals (llm_recorder.py).
    AGENT_LLM_RECORD: bool = False
    AGENT_LLM_RECORD_DIR: str = ""
    # Timeout for attaching an external MCP server (Burp/Caido).
    AGENT_MCP_CONNECT_TIMEOUT_SECONDS: float = 8.0
    # External MCP isolation (mcp_client.py): concurrency limits, the bounded
    # wait for a free slot, and a per-server circuit breaker on transport
    # failures (N consecutive failures -> stop sending for the cooldown).
    AGENT_MCP_MAX_CONCURRENT_PER_SERVER: int = 4
    AGENT_MCP_MAX_CONCURRENT_TOTAL: int = 16
    AGENT_MCP_QUEUE_TIMEOUT_SECONDS: float = 30.0
    AGENT_MCP_BREAKER_FAILURES: int = 5
    AGENT_MCP_BREAKER_COOLDOWN_SECONDS: float = 60.0
    # LangGraph checkpointer for interactive agent runs. "memory" keeps
    # checkpoints in-process (lost on restart). "postgres" stores them in the
    # app database (DATABASE_URL) via AsyncPostgresSaver so a run paused for
    # approval or a question, or interrupted mid-run, resumes after a backend
    # restart. Checkpoint tables are created at startup.
    AGENT_CHECKPOINTER: str = "memory"
    # Node-level ceiling for a single tool call. Bounds any one tool so a hung
    # tool can never block the turn, and guarantees a tool_complete event is
    # emitted (so the UI never dangles on a tool_start).
    AGENT_TOOL_HARD_TIMEOUT_SECONDS: int = 600
    # Per-host egress governor shared by every specialist in a run
    # (egress_governor.py): passthrough | quiet | balanced | aggressive.
    # passthrough adds no limiter. See docs/PROWL_ARTEX_ALIGNMENT.md, Phase 4.
    # The efficiency flags above and this profile default to what
    # docker-compose.yml runs, so runs started elsewhere (harness, tests,
    # other deploys) take the same path.
    AGENT_EGRESS_PROFILE: str = "balanced"
    # Loop guard (loop_guard.py): a tool call with the same arguments that
    # fails with the same error AGENT_LOOP_GUARD_THRESHOLD times in a row, or
    # returns the identical result that often, is not sent again. Applies to
    # Joshua and to fireteam specialists (a specialist that only loops stops
    # as blocked).
    AGENT_LOOP_GUARD: bool = True
    AGENT_LOOP_GUARD_THRESHOLD: int = 3
    # Sweep guard (loop_guard.py, after ARTEX's constant gate): once a tool
    # has sent AGENT_SWEEP_GUARD_THRESHOLD calls to one route (method + host
    # + path) with different query/body values and every normalized response
    # was identical, further value-sweeps of that route are refused. Polling
    # tools are exempt.
    AGENT_SWEEP_GUARD: bool = True
    AGENT_SWEEP_GUARD_THRESHOLD: int = 5
    # Specialist transcript compaction (specialist_compaction.py): once a
    # specialist's transcript passes AGENT_SPECIALIST_COMPACTION_CHARS, tool
    # results older than the last AGENT_SPECIALIST_COMPACTION_KEEP_TURNS turns
    # become short digests (tool, success, first ..._DIGEST_CHARS chars,
    # evidence ids, a recall pointer). Compacts in batches so the cached
    # prompt prefix stays stable between compactions.
    AGENT_SPECIALIST_COMPACTION: bool = True
    AGENT_SPECIALIST_COMPACTION_CHARS: int = 80000
    AGENT_SPECIALIST_COMPACTION_KEEP_TURNS: int = 4
    AGENT_SPECIALIST_COMPACTION_DIGEST_CHARS: int = 300
    # Layered budgets (layered_budget.py, after ARTEX's budget.go): with a run
    # cost cap (AGENT_RUN_COST_BUDGET_USD and/or AGENT_PRICE_LIMIT_USD) each
    # specialist may spend at most min(its own cap, run remaining - wrap-up
    # reserve). The worker pool stops claiming once the next specialist
    # (at least AGENT_MIN_WORKER_BUDGET_USD, or the wave's average) is not
    # affordable, and the run ends with one report round paid from the
    # reserve = max(AGENT_BUDGET_WRAPUP_RESERVE_PCT of the cap, ..._MIN_USD).
    # No run cap: unchanged.
    AGENT_LAYERED_BUDGET: bool = True
    AGENT_BUDGET_WRAPUP_RESERVE_PCT: float = 0.05
    AGENT_BUDGET_WRAPUP_RESERVE_MIN_USD: float = 0.25
    AGENT_MIN_WORKER_BUDGET_USD: float = 0.10
    # Scoped worker context (worker_projection.py, after ARTEX's worker
    # projection): a specialist's opening carries only the engagement-brain
    # hosts and hypothesis lineage its directive touches, plus a local
    # brain_overview tool to pull more on demand, instead of the first 6000
    # characters of the whole brain.
    AGENT_WORKER_PROJECTION: bool = True
    # Frame every target-content tool output (non-JSON) between nonce-tagged
    # UNTRUSTED_DATA markers, not only when the regex injection scan fires.
    # Marker text inside the data is neutralised so it cannot close the frame.
    AGENT_UNTRUSTED_BOUNDARY: bool = True
    # Deterministic duplicate check in create_finding (finding_fingerprint.py):
    # class + host + endpoint/parameter. An open match or a reviewer's
    # false_positive/accepted match is not filed again; a resolved match is
    # filed as a regression linked to it.
    AGENT_FINDING_DEDUP: bool = True
    # Lessons from settled findings on the target (finding_lessons.py):
    # off | shadow (log only) | inject (a framed block in Joshua's context, the
    # hunt planner's prompt and each specialist's notes).
    AGENT_FINDING_LESSONS: str = "inject"
    # retest_finding (finding_retest.py) records reproduced / fixed /
    # inconclusive on the finding. When on, a fixed retest also moves an
    # open finding to resolved and a reproduced one reopens a resolved finding.
    AGENT_RETEST_UPDATES_STATUS: bool = False
    # create_finding refuses a web finding of medium severity or higher with no
    # bound proof snapshot (finding_evidence.missing_required_proof).
    AGENT_REQUIRE_FINDING_PROOF: bool = True
    # Cold-node digests for the engagement brain (cold_graph.py, ARTEX
    # coldgraph/compaction): settled cards and old approaches that stay cold
    # for AGENT_COLD_GRAPH_COLD_ROUNDS planner rounds are grouped (lineage,
    # then host) and compressed by the cheap recon-tier model in a background
    # task; the prompt shows the digest (with source and evidence ids)
    # instead of their bodies. Open, proven and candidate-linked cards are
    # never folded and the brain data is unchanged.
    # off | autonomy (scheduled autonomy runs only) | on (every run).
    AGENT_COLD_GRAPH_COMPACTION: str = "autonomy"
    AGENT_COLD_GRAPH_COLD_ROUNDS: int = 6
    AGENT_COLD_GRAPH_MIN_BLOCK: int = 2
    AGENT_COLD_GRAPH_MAX_BLOCK: int = 24
    AGENT_COLD_GRAPH_MIN_UNCOVERED: int = 8
    AGENT_COLD_GRAPH_COOLDOWN_S: float = 60.0
    # Cheap closed-list decisions (decision_triage.py, ARTEX triage.go): a
    # tiny prompt to the cheapest model answers "which listed finding is this
    # a duplicate of, if any?". Used as a second opinion in create_finding
    # when the deterministic fingerprint finds no match.
    # off | shadow (log the answer, change nothing) | enforce (a confident
    # duplicate answer stops the filing, like a fingerprint duplicate) |
    # auto (enforce when AGENT_TRIAGE_BASE_URL names a local decision model,
    # else shadow; see docker-compose.triage.yml).
    AGENT_DECISION_TRIAGE: str = "auto"
    # Minimum confidence (label probability from logprobs) for enforce mode
    # to act. Answers without logprobs never act.
    AGENT_TRIAGE_MIN_CONFIDENCE: float = 0.7
    AGENT_TRIAGE_TIMEOUT_S: float = 15.0
    # Optional OpenAI-compatible endpoint (llama.cpp server, Ollama /v1) for
    # triage, e.g. http://localhost:11434/v1. Empty = the org's recon-tier model.
    AGENT_TRIAGE_BASE_URL: str = ""
    AGENT_TRIAGE_MODEL: str = ""
    AGENT_TRIAGE_API_KEY: str = ""
    # How the deterministic assessment pipeline (tester_loop.forced_next_step)
    # drives Joshua once the app is mapped. "strict" forces every pipeline step.
    # "advisory" shows the pipeline step as a suggestion and gives the model
    # AGENT_STEERING_FREE_TURNS of its own decisions before the step is forced.
    # Mapping, proof bookkeeping, CVE applicability and pilot steps are always
    # forced, and the completion gate is unchanged in both modes.
    AGENT_STEERING_MODE: str = "strict"
    AGENT_STEERING_FREE_TURNS: int = 2
    # Add hunting-discipline rules (exhaust bypasses, depth over breadth,
    # re-examine negatives, hand off side clues) to Joshua and specialists.
    AGENT_HUNT_DISCIPLINE_PROMPT: bool = False
    # Hunters must attach an adversarial self-review (reachability,
    # preconditions, downstream controls, scope, benign explanation, strongest
    # objection, disproof test) to submit_finding_candidate. The verifier gets
    # it as a checklist; inconclusive candidates with hunter evidence and a
    # challenge are flagged needs_analyst_review instead of disappearing.
    AGENT_SELF_CHALLENGE: bool = True
    # A specialist "killed" verdict backed by one evidence receipt or one
    # testing tool goes back once for a different technique before closing.
    AGENT_RECHECK_WEAK_NEGATIVES: bool = False
    # The independent verifier scores severity from the impact it reproduced,
    # without seeing the hunter's severity. A confirmed candidate publishes at
    # the lower of the two. The LLM verifier must send severity with confirmed.
    AGENT_VERIFIER_SEVERITY: bool = False
    # Low findings need a confirmed independent-verify receipt too (medium+
    # always do). Version-only CVE leads capped at low stay exempt; they are
    # filed with "not demonstrated" and cannot be confirmed.
    AGENT_VERIFY_LOW_FINDINGS: bool = False
    # A confirmed high or critical candidate is re-checked by
    # a second fresh verifier, as it will be filed, before create_finding may
    # publish it. A re-check that does not confirm leaves it unpublishable.
    AGENT_PUBLISH_RECHECK: bool = False
    # Source-aware runs. A run may name a checkout (source_ref) relative to this
    # directory; specialists then read the code and static-analysis hits become
    # live-test hypotheses. Empty disables source-aware runs.
    AGENT_SOURCE_ROOT: str = ""
    AGENT_SOURCE_SEMGREP_CONFIG: str = "p/default"
    # When a turn ends on its iteration or time budget, one bounded model call
    # lists leads the trace shows but that were never submitted, and saves them
    # as pending, evidence-free candidates for the next run's verifier
    # (services/agent/settlement.py). Never publishes anything.
    AGENT_SETTLEMENT_BACKFILL: bool = True
    AGENT_SETTLEMENT_TIMEOUT_SECONDS: int = 45
    # End a turn after this many planning steps in a row start no tool, instead
    # of letting the model re-plan until the iteration budget runs out. 0 = off.
    AGENT_MAX_IDLE_PLANNING_TURNS: int = 4
    # Close coverage cells from recorded traffic (coverage_from_traffic.py): at
    # most this often, in seconds; 0 turns it off.
    AGENT_COVERAGE_FROM_TRAFFIC_SECONDS: int = 30
    # Queue leads from recorded traffic without sending requests
    # (passive_signals.py): reflected CORS with credentials, weak JWT headers,
    # secrets and stack traces in responses, reflected parameters. Each is an
    # open hypothesis, never a finding. Runs on the same interval as above.
    AGENT_PASSIVE_SIGNALS: bool = True
    # Idle planning turns go to the hunt engine (when it has something new to
    # plan) from this many in a row, at most AGENT_HUNT_IDLE_HANDOFFS per run.
    AGENT_HUNT_HANDOFF_AFTER_IDLE: int = 2
    # Lean run: code drives recon (the pipeline), then the hunt engine, then
    # verification and the report; the planner model runs only for operator
    # steers. Needs AGENT_HUNT_ENGINE. Off by default until benchmarked.
    AGENT_LEAN_RUN: bool = False
    AGENT_HUNT_IDLE_HANDOFFS: int = 3
    # Hard ceiling on target requests per session (0 = none). An operator's
    # assessment_policy.max_target_requests overrides it. Discovery (kickoff,
    # crawls, maps) may use only (1 - AGENT_TESTING_RESERVE_FRACTION) of it;
    # the rest is reserved for input testing and verification.
    AGENT_MAX_TARGET_REQUESTS: int = 0
    AGENT_TARGET_REQUESTS_PER_SECOND: int = 0
    AGENT_TESTING_RESERVE_FRACTION: float = 0.6
    # Run the bounded SQLi/XSS first pass on inputs while execute_deep_crawl is
    # still mapping, instead of only after it returns (streaming_first_pass.py).
    AGENT_STREAMING_FIRST_PASS: bool = False
    # Event-driven LLM planner + parallel specialist workers over first-pass
    # signals (hunt_engine.py). Off by default; the model calls run_hunt_engine.
    AGENT_HUNT_ENGINE: bool = False
    # Anonymous GETs to well-known sensitive paths (.git, .env, API schemas,
    # actuator, server-status, phpinfo...) once per target; hits become
    # exposure candidates (exposure_check.py). About a dozen requests.
    AGENT_EXPOSURE_CHECK: bool = True
    # Library versions + browser probes for client-side issues, early in the
    # run (client_first_pass.py), so the time limit cannot starve them.
    AGENT_CLIENT_FIRST_PASS: bool = True
    # Hunters must cite what the verifier needs (proof_packet.py): refused once,
    # by name, when missing; a repeat is accepted and verified last.
    AGENT_PROOF_PACKET: bool = False
    # At submission, attach the exchange that showed the bug (proof_receipt.py)
    # from recorded traffic; replay and the verifier start from it.
    AGENT_PROOF_RECEIPT: bool = True
    # Tool results carry a digest of the engagement state instead of the whole
    # brain, and sandbox results stay valid JSON within the output limit with
    # large stdout spilled to evidence (compact_results.py).
    AGENT_COMPACT_TOOL_RESULTS: bool = True
    # Before a run stops on its request ceiling, spend cap, time budget or a
    # planning stall, replay open candidates and verify the best-supported
    # ones (final_verification.py). The request budget holds back
    # AGENT_FINAL_VERIFY_REQUESTS (at most 5% of the ceiling) and planning
    # stops at (1 - AGENT_FINAL_VERIFY_SPEND_SHARE) of the spend cap to pay for it.
    AGENT_FINAL_VERIFY: bool = True
    AGENT_FINAL_VERIFY_SECONDS: int = 480
    AGENT_FINAL_VERIFY_CANDIDATES: int = 6
    AGENT_FINAL_VERIFY_REQUESTS: int = 60
    AGENT_FINAL_VERIFY_SPEND_SHARE: float = 0.1
    # Verify hunt candidates while the hunt runs (not only after it ends).
    AGENT_HUNT_VERIFY_INLINE: bool = True
    # Run goals that close only on proof (run_goals.py, after ARTEX's task
    # goals): off | track (evaluate, show the planner, stop the hunt once all
    # are met) | enforce (also: all goals met lets the run complete past the
    # methodology gate).
    AGENT_RUN_GOALS: str = "track"
    AGENT_RUN_GOAL_TEMPLATE: str = "web"
    # Hash-chained log of every egress allow/deny decision per run, in the
    # action ledger (egress_audit.py, after ARTEX's egress audit). Past
    # AGENT_EGRESS_AUDIT_MAX rows, allowed decisions are only counted.
    AGENT_EGRESS_AUDIT: bool = True
    # Model reasoning ("thinking") mode: a default plus task=mode overrides
    # (tasks: reasoning, offensive, report, recon, vision; modes: off, on,
    # provider). Off by default: it burned budget and broke JSON verdicts in
    # the ARTEX + DeepSeek V4 run. Applied where the provider takes a switch
    # (DeepSeek V4); "provider" sends nothing.
    AGENT_MODEL_THINKING: str = "off"
    # Run target-facing scanners (nuclei, httpx, katana, ffuf, sqlmap, nmap,
    # naabu) in probe-runner during agent runs, so their only way out is
    # probe-egress (scanner_sandbox.py, after ARTEX's per-task worker):
    # off | prefer (fall back to the backend when a command cannot be
    # sandboxed) | isolated (refuse it instead).
    AGENT_SCANNER_SANDBOX: str = "off"
    AGENT_SCANNER_SANDBOX_TIMEOUT: float = 600.0
    # Requests reserved per scanner job from the run's ceiling; unused ones
    # are refunded. probe-egress caps a job at PROBE_MAX_SCANNER_REQUESTS.
    AGENT_SCANNER_SANDBOX_REQUESTS: int = 2000
    AGENT_EGRESS_AUDIT_MAX: int = 20000
    AGENT_HUNT_WORKERS: int = 3
    # Share of the testing budget the first pass may use before the hunt gets
    # its turn (it also yields after two batches); batches resume afterwards.
    AGENT_FIRST_PASS_BUDGET_SHARE: float = 0.35
    # Each hunt task's soft time and turn budget. The worker wraps up (writes
    # its facts) before the soft deadline; the engine cancels 60 s after it.
    AGENT_HUNT_WORKER_SECONDS: int = 540
    AGENT_HUNT_WORKER_TURNS: int = 24
    AGENT_HUNT_MAX_ROUNDS: int = 8
    AGENT_HUNT_MAX_INTENTS: int = 24
    # Test as leads appear (live_hunt.py). Hunt during the crawl once the
    # partial map holds a lead; feed new endpoints, parameters and server
    # errors from live traffic to a running hunt; keep the hunt open until
    # its time, the request ceiling or its model spend runs out.
    # Application graph per asset (services/app_graph.py): page/endpoint
    # edges, test status, login boundaries; read by the hunt planner.
    AGENT_APP_GRAPH: bool = True
    AGENT_HUNT_DURING_CRAWL: bool = False
    AGENT_HUNT_LIVE_TRAFFIC: bool = False
    AGENT_HUNT_AUTO_SECONDS: int = 1800      # one automatic hunt
    AGENT_HUNT_AUTO_MAX_RUNS: int = 0        # 0 = no count limit (each needs new leads)
    AGENT_HUNT_AUTO_MAX_ROUNDS: int = 40
    AGENT_HUNT_AUTO_MAX_INTENTS: int = 96
    AGENT_HUNT_LINGER_SECONDS: int = 90      # idle wait for new leads before stopping
    AGENT_HUNT_MAX_SPEND_USD: float = 25.0   # model spend of all hunts in a run; 0 = none
    AGENT_HUNT_TURN_RESERVE_SECONDS: int = 600  # left for the pipeline and the report
    # spa_client covers client-side classes (template injection, DOM sinks,
    # prototype pollution, vulnerable JS libraries) that no other hunt worker can.
    AGENT_HUNT_SPECIALISTS: str = ("sqli,xss,ssrf,injection,server_injection,"
                                   "auth_logic,business_logic,api_authz,spa_client,explorer")
    AGENT_CRAWL_NOVELTY_STOP: bool = False
    AGENT_CRAWL_NOVELTY_PATIENCE: int = 3
    AGENT_CRAWL_NOVELTY_MIN_PAGES: int = 4
    # Declining an approval refuses that exact action for the rest of the run;
    # the run continues (to verify and publish) and stops at this many declines.
    AGENT_PILOT_MAX_DECLINES: int = 3
    # Where run_custom_probe / run_poc_python execute model-written Python.
    # "off": tool disabled. "isolated": sent to the probe-runner container
    # through the scope-enforcing probe-egress relay (AGENT_PROBE_RUNNER_URL).
    # "inprocess": legacy subprocess inside this container; its AST checks are
    # bypassable (shell and file access), so use it only on isolated lab hosts.
    AGENT_CUSTOM_PROBE_MODE: str = "off"
    AGENT_PROBE_RUNNER_URL: str = "http://probe-egress:9000"
    AGENT_PROBE_RUNNER_TOKEN: str = ""
    # Expected probe-runner toolbox fingerprint (from GET /identity of the pinned
    # image). When set, a sandbox job whose runner reports a different
    # fingerprint is flagged as toolbox drift in the provenance receipt, proving
    # no tool was added mid-engagement. Empty = trust-on-first-use (report only).
    AGENT_PROBE_RUNNER_FINGERPRINT: str = ""
    # Give specialists sandbox_shell (bash + curl/sqlmap/ffuf/python) inside
    # probe-runner. Needs AGENT_CUSTOM_PROBE_MODE=isolated; never runs in-process.
    AGENT_SANDBOX_SHELL: bool = False
    # Scoped runs: allow POST/PUT/PATCH to any in-scope path (an operator
    # policy's allow_writes overrides). Every successful write is recorded as
    # a created_record in the run ledger; DELETE always needs a person's
    # approval of the exact path (request_delete_approval).
    AGENT_ALLOW_WRITES: bool = False
    # Out-of-band callbacks (Interactsh/OAST) for blind XXE, SSRF and
    # injection proof. Sends a callback host to the target and polls a public
    # callback service; off unless the operator turns it on (or the run's
    # objective or policy authorizes it).
    AGENT_ALLOW_OOB_CALLBACKS: bool = False
    # Give client-side, XSS and explorer workers sandbox_browser: a Playwright
    # script in headless Chromium inside probe-runner, every request through
    # probe-egress (scope, ceiling, recording). Needs the isolated sandbox.
    AGENT_SANDBOX_BROWSER: bool = True
    # Long scanners (tool_executions.BACKGROUND_TOOLS) are waited on this many
    # seconds once running; if still running they continue in the background
    # under the hard cap and the agent gets an execution_id. 0 disables.
    AGENT_TOOL_WAIT_SECONDS: int = 120
    # Tool docs in the planner prompt: "full" (every tool's full description,
    # ~15k tokens), "core" (full docs for the core tools in
    # prompts.CORE_TOOL_NAMES, one line for the rest) or "index" (one line per
    # tool, ~3.6k tokens; the agent calls describe_tools for full docs).
    # Default "index": the planner reads a tool's full docs only when it picks
    # it (production default). Set "full" to restore the old prompt.
    AGENT_TOOL_DOCS_MODE: str = "index"
    # Tool RAG (tool_rag.py, ARTEX toolrag.go): with a value above 0, only the
    # core tools, tools already used and this many tools most relevant to the
    # objective and latest steps keep an index line; the rest are listed by
    # name (search_tools / describe_tools still reach every tool). 0 = off.
    AGENT_TOOL_RAG_TOP_K: int = 0
    # World-model sidecar (jepa.py, jepa_sidecar/, docker-compose.jepa.yml;
    # ARTEX docs/jepa.md). off | shadow: shadow scores recorded exchanges and
    # keeps calibration only; nothing the agent does changes. "active" is not
    # implemented and is treated as shadow. Off by default, as in ARTEX.
    AGENT_JEPA_MODE: str = "off"
    # Append secret-free (context, target) exchange pairs to the training
    # archive under AGENT_JEPA_ARCHIVE_DIR (empty = ~/.aegis/jepa-archive).
    AGENT_JEPA_RECORD: bool = False
    AGENT_JEPA_ARCHIVE_DIR: str = ""
    AGENT_JEPA_URL: str = ""
    AGENT_JEPA_TOKEN: str = ""
    AGENT_JEPA_TIMEOUT_S: float = 2.0
    # Planner decisions through the provider's native tool calling (a forced
    # submit_decision call validated against the decision schema) instead of
    # pulling a JSON object out of free text. Providers that do not support
    # tool binding fall back to the text format.
    AGENT_NATIVE_DECISION: bool = False
    # Read each tool's output in the planner's next decision instead of a
    # separate analysis model call, so a tool step costs one call, not two
    # (how ARTEX's planner works). On by default; pilot mode keeps its
    # separate analysis. Set False to restore the extra analysis call.
    AGENT_FOLD_OUTPUT_ANALYSIS: bool = True
    # Tool guard (tool_guard.py): regex block-list checked before any tool
    # runs, on top of the scope allow-list. The default rule blocks
    # government/military domains; disable it only for engagements that are
    # authorized against them. AGENT_TOOL_GUARD_RULES is a JSON list of
    # {"name", "pattern", "reminder", "enabled"} objects.
    # Chat notifications (chat_notifier.py). The bot token is a platform secret;
    # each org opts in and lists its own chat IDs in the notifications module.
    # Platform audit log (platform_audit.py): who did what. 0 keeps rows forever.
    AUDIT_ENABLED: bool = True
    AUDIT_RETENTION_DAYS: int = 365
    # ---- Prowl governance (services/agent/governance, docs/PROWL_GOVERNANCE.md) ----
    # Append-only, SHA-256 hash-chained audit records per organization
    # (governance_audit_chain). Never pruned by AUDIT_RETENTION_DAYS.
    AUDIT_HASH_CHAIN: bool = True
    # Publish the signed chain head off-database every N appends (log line on
    # "audit_chain.anchor", plus this JSON Lines file when set); 0 = off.
    AUDIT_CHAIN_ANCHOR_EVERY: int = 100
    AUDIT_CHAIN_ANCHOR_FILE: str = ""
    # Explainable pre-tool risk score with prompt-injection taint: off | shadow | enforce.
    # shadow records verdicts; enforce sends calls at/above the threshold to a human.
    AGENT_RISK_SCORER: str = "shadow"
    AGENT_RISK_APPROVAL_THRESHOLD: float = 0.65
    # How long a prompt-injection taint escalates a run's later tool calls.
    AGENT_RISK_TAINT_TTL_SECONDS: int = 1800
    # Comma-separated indicator substrings/hosts (IOC list) that add a risk signal.
    AGENT_RISK_INDICATORS: str = ""
    # Risky action classes needing one human approval: off | shadow | enforce.
    AGENT_RISKY_ACTION_APPROVAL: str = "shadow"
    AGENT_APPROVAL_CLASSES: str = (
        "state_change_production,credential_testing,destructive,oob_callback,high_risk_score"
    )
    # Hostname globs treated as non-production (staging/dev/lab hosts are
    # recognised by name already), e.g. "*.qa.example.com,10.*".
    AGENT_NONPRODUCTION_HOST_PATTERNS: str = ""
    # When on, the approver of a governed action must be a different user than
    # the run's initiator. Off: one approval from any Judah user with
    # agent.approve_tools is enough.
    AGENT_APPROVAL_SEPARATE_APPROVER: bool = False
    # Governed approvals must say why.
    AGENT_APPROVAL_REQUIRE_REASON: bool = True
    TELEGRAM_BOT_TOKEN: str = ""
    # Base URL of the web app, used for links in notifications (optional).
    PUBLIC_APP_URL: str = ""
    AGENT_TOOL_GUARD_ENABLED: bool = True
    AGENT_TOOL_GUARD_DEFAULT_RULES: bool = True
    AGENT_TOOL_GUARD_RULES: str = ""

    # Private scoped-assessment executor. Aegis remains the agent/model runtime.
    PROWL_ASSESSMENT_URL: str = ""
    PROWL_ADMIN_TOKEN: str = ""
    # Observation -> model-proposed follow-up work (observation_followups.py).
    PROWL_FOLLOWUP_PLANNER_ENABLED: bool = True
    PROWL_FOLLOWUP_MAX_EVENTS_PER_RUN: int = 60

    # ---- Aegis Lictor / Censor / Augur (deterministic guard layer) ----
    # Lictor pre/post tool-execution hooks. Disabling skips ALL guards (not recommended).
    AGENT_LICTOR_ENABLED: bool = True
    # Restrict tool targets to assets in the calling org (Asset hosts, URL
    # hosts, root domains, IP_RANGE assets and in-scope netblocks). On by
    # default for multi-tenant safety: a target must be registered as an asset
    # of the org before the agent attacks it. A failed scope lookup blocks the
    # call. Set False only on single-tenant lab hosts doing ad-hoc recon.
    AGENT_ENFORCE_ORG_SCOPE: bool = True
    # Per-(org, tool) token-bucket rate limit.
    AGENT_TOOL_RATE_CAPACITY: int = 30      # burst size
    AGENT_TOOL_RATE_PER_MINUTE: int = 30    # sustained refill
    # Censor input-validation gate (rejects malformed args before subprocess spawn).
    AGENT_CENSOR_ENABLED: bool = True
    # Augur output interpreter (smart nuclei/nmap/ffuf/etc filtering + next-step pivots).
    AGENT_AUGUR_ENABLED: bool = True
    # Verbose mode keeps the raw scanner output in addition to Augur's reading.
    AGENT_AUGUR_VERBOSE: bool = False

    # Optional: Tavily API for agent web search (CVE/exploit research). Get key at tavily.com
    TAVILY_API_KEY: Optional[str] = None
    
    # Neo4j Graph Database Configuration
    NEO4J_URI: str = "bolt://neo4j:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = "neo4j_password"
    
    # GitHub Secret Scanning Configuration
    GITHUB_TOKEN: Optional[str] = None
    GITHUB_SECRET_SCAN_ENABLED: bool = True
    
    # MITRE ATT&CK Enrichment
    MITRE_ENRICHMENT_ENABLED: bool = True

    # Delphi (CISA KEV + FIRST EPSS) Enrichment
    DELPHI_ENRICHMENT_ENABLED: bool = True
    DELPHI_REFRESH_HOURS: int = 24  # Re-fetch KEV + EPSS after this many hours
    DELPHI_AUTO_ENRICH_ON_INGEST: bool = True  # Enrich CVEs during ingestion pipeline
    # Extended exploitation feeds: VulnCheck KEV, Shadowserver (via CIRCL),
    # KEVIntel attestations (via CIRCL). Disable to keep Delphi on CISA-only.
    DELPHI_EXTENDED_KEV_ENABLED: bool = True
    # Optional operator FIRE export (JSON). See backend/data/breach_intel/fire_cves.json.
    DELPHI_FIRE_CVE_PATH: Optional[str] = None
    DELPHI_BREACH_INTEL_DIR: Optional[str] = None

    # Vulnerability intelligence API keys (also resolvable via api_configs / env)
    VULNCHECK_API_TOKEN: Optional[str] = None
    NVD_API_KEY: Optional[str] = None

    # Oracle (LLM analyst-grade analysis) — background enrichment at ingest.
    # Enabled: every new finding (CVE-backed or not) enqueues a non-blocking
    # background Oracle analysis immediately after Delphi runs. Requires the
    # aegis-oracle service to be running; failures are logged and never block
    # ingestion.
    ORACLE_AUTO_ENRICH_ON_INGEST: bool = True

    # Detection suppression — pattern-based false-positive handling.
    # A template is flagged for suppression review only once false-positive
    # signals (validator verdicts + analyst feedback + manual status) span at
    # least this many distinct hosts. Suppression is enforced only after an
    # analyst approves the recommendation.
    DETECTION_PATTERN_MIN_HOSTS: int = 3
    # How many findings to auto-queue for validator review when suggested.
    DETECTION_PATTERN_VALIDATE_SAMPLE: int = 5

    # Custom Nuclei templates shipped with the platform.
    # Relative to the backend/ directory; resolved to an absolute path at runtime.
    # Set to an empty string or override via env to disable custom templates.
    NUCLEI_CUSTOM_TEMPLATES_PATH: str = "nuclei-templates"

    # Analyst-written / AI-generated custom Nuclei templates are stored in the
    # `custom_nuclei_templates` DB table (source of truth) and materialized to
    # this directory on disk so the scanner can actually run them.
    # Relative to the backend/ directory; resolved to an absolute path at runtime.
    NUCLEI_GENERATED_TEMPLATES_PATH: str = "nuclei-templates-generated"

    # Path to the official Nuclei templates on disk (populated by
    # `nuclei -update-templates`). Used to look up an official template's YAML for
    # the existence check, validator diagnosis, and refinement. Leave empty to
    # auto-detect common locations (~/.config/nuclei/nuclei-templates, ~/nuclei-templates, …).
    NUCLEI_OFFICIAL_TEMPLATES_PATH: str = ""

    # Cloudflare WAF scanner whitelist — egress IPs and dedicated UA used when
    # syncing skip rules (and by scanners identifying themselves to those rules).
    # Comma-separated IPv4/IPv6 addresses or CIDRs, e.g. "203.0.113.10,198.51.100.0/24".
    ASM_SCANNER_EGRESS_IPS: str = ""
    ASM_SCANNER_USER_AGENT: str = "JudahSecurity-ASM-Scanner/1.0"
    # Exact public source IP of the backend worker used for bounded agent
    # pilots. Required before the pilot mode can start; kept separate from the
    # scanner CIDR allowlist above.
    AEGIS_AGENT_EGRESS_IP: str = ""

    # Dual Interceptor workers (Mac desktop + Ubuntu browser host)
    INTERCEPTOR_BIN: Optional[str] = None
    INTERCEPTOR_WORKER_TOKEN: Optional[str] = None
    INTERCEPTOR_WORKER_HEARTBEAT_TTL_SEC: int = 90
    RECON_JOB_TIMEOUT_SEC: int = 900
    # When True, execute_interceptor creates a remote job if any worker is online
    # before trying local CLI / deep_crawl.
    INTERCEPTOR_PREFER_REMOTE_WORKERS: bool = True

    # Optional OTLP HTTP endpoint for redacted agent traces (Phoenix / self-hosted Langfuse).
    OTEL_EXPORTER_OTLP_ENDPOINT: Optional[str] = None
    OTEL_EXPORTER_OTLP_HEADERS: Optional[str] = None
    LANGFUSE_PUBLIC_KEY: Optional[str] = None
    LANGFUSE_SECRET_KEY: Optional[str] = None
    
    class Config:
        env_file = ".env"
        case_sensitive = True
        # Ignore unknown environment variables. The project's .env is shared with
        # docker-compose and carries orchestration-only keys (POSTGRES_USER,
        # DB_PORT, DEFAULT_ADMIN_PASSWORD, …) that are not Settings fields. In
        # Docker the container only receives a curated env list so this never
        # bites, but running the app directly against the full .env must not crash
        # on those extras.
        extra = "ignore"


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()


settings = get_settings()



