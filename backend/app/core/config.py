"""Application configuration settings."""

from pydantic_settings import BaseSettings
from pydantic import field_validator, model_validator
from functools import lru_cache
from typing import Optional

from app.db.url import sqlalchemy_database_url


def unexpanded_shell_text(value: Optional[str]) -> bool:
    """True for a secret that still holds a shell substitution ("$(", "${", a
    backtick): copied from documentation into .env without running it."""
    text = str(value or "")
    return "$(" in text or "${" in text or "`" in text


def _strip_api_key(v: Optional[str]) -> Optional[str]:
    """Strip whitespace and optional surrounding quotes from API keys (avoids 401s)."""
    if v is None or not isinstance(v, str):
        return v
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
        v = v[1:-1].strip()
    return v if v else None


# The ARTEX assessment profile (docs/parity/l1-artex-profile.md): the
# assessment-shaping features shipped off by the parity batches, turned on
# together. Each one still yields to an explicit environment value, so
# AGENT_WORKER_POOL=false keeps the pool off with the profile on, and
# AGENT_ARTEX_PROFILE=false restores every one of their own defaults.
# Nothing here widens what the agent may do to a target: writes, OOB
# callbacks, the sandbox shell and private-address reach are not in it.
ARTEX_PROFILE_FLAGS = (
    # how work flows
    "AGENT_WORKER_POOL", "AGENT_INTENT_LEASES", "AGENT_EARLY_ATTACK_WAVE",
    "AGENT_HUNT_ENGINE", "AGENT_HUNT_DURING_CRAWL", "AGENT_HUNT_LIVE_TRAFFIC",
    "AGENT_GOALS", "AGENT_HIERARCHICAL_BUDGET", "AGENT_PROVIDER_ROTATION",
    # how it reasons
    "AGENT_SPECIALIST_FACTS", "AGENT_PLANNER_MEMORY_BLOCK", "AGENT_HUNT_DISCIPLINE_PROMPT",
    "AGENT_FIELD_DISCIPLINE_PACK", "AGENT_HYPOTHESIS_REOPEN_GATE",
    "AGENT_RECHECK_WEAK_NEGATIVES", "AGENT_LESSONS_SPECIALISTS", "AGENT_CRAWL_NOVELTY_STOP",
    # how bugs are proven
    "AGENT_PROOF_PACKET", "AGENT_CONSTANT_RESPONSE_GATE", "AGENT_PROOF_INDICATOR_STRICT",
    "AGENT_PUBLISH_RECHECK", "AGENT_VERIFY_LOW_FINDINGS",
    # engine health (x2)
    "AGENT_TARGET_HEALTH", "AGENT_WORKER_DEBRIEF", "AGENT_NEGATION_AUDIT",
    "AGENT_WORKER_STATE_PROJECTION",
)
# Non-boolean settings the profile needs (lessons must be injected for
# AGENT_LESSONS_SPECIALISTS to change specialist prompts).
ARTEX_PROFILE_VALUES = {"AGENT_FINDING_LESSONS": "inject"}
# Never part of the profile: they change what the agent may do to a target.
ARTEX_PROFILE_EXCLUDED = (
    "AGENT_ALLOW_WRITES", "AGENT_ALLOW_OOB_CALLBACKS", "AGENT_SANDBOX_SHELL",
    "AGENT_SANDBOX_PTY", "AGENT_SCOPE_REQUEST_ALLOW_PRIVATE", "AGENT_PROXY_CHECK_ALLOW_PRIVATE",
    "AGENT_EGRESS_GUARD_ALLOW_PRIVATE", "AGENT_ADB_ACCESS", "AGENT_MCP_CONTAINERS",
)


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # On by default: the agent runs assessments the ARTEX way (see
    # ARTEX_PROFILE_FLAGS above). Explicit per-flag values still win.
    AGENT_ARTEX_PROFILE: bool = True
    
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
    # Key rotation (app/core/key_ring.py, DEPLOYMENT.md "Key rotation"):
    # comma-separated keys SECRET_KEY replaced, newest first. They are only
    # used to decrypt and verify; everything new is encrypted and signed with
    # SECRET_KEY. Remove a key once scripts/rekey.py reports nothing left on it.
    SECRET_KEY_PREVIOUS: str = ""
    # The same for API_KEY_ENCRYPTION_KEY, when that dedicated Fernet key is set.
    API_KEY_ENCRYPTION_KEY_PREVIOUS: str = ""
    # Accept login tokens signed with a SECRET_KEY_PREVIOUS key until they
    # expire (planned rotation without logging everyone out). Leave off when
    # rotating because a key leaked.
    SECRET_KEY_PREVIOUS_ACCEPT_TOKENS: bool = False
    # Connect-time DNS pinning (app/services/pinned_transport.py): outbound
    # requests to configured or agent-chosen hosts connect to the address the
    # SSRF / scope check judged, so a DNS answer that changes after the check
    # (rebinding) is never used. Off = the pre-check only (emergency switch).
    EGRESS_PINNING: bool = True
    # Assessment traffic (pinned transport): refuse a host *name* other than
    # localhost / *.localhost that resolves to a loopback address (DNS
    # rebinding onto the platform's own services). On by default since f1;
    # local labs that map other names to 127.0.0.1 set it false. The
    # never-list (metadata, link-local, unspecified, multicast), RoE
    # exclusions and scope-request pins are always enforced at connect time.
    AGENT_ASSESSMENT_REFUSE_LOOPBACK_NAMES: bool = True
    # q1: a fact or planning wait that claims a platform refusal (scope,
    # guard, approval, budget) must match a refusal the harness issued in the
    # session (refusal_ledger); otherwise the fact is stored as unverified
    # target text and the wait is refused. On by default (fails closed).
    AGENT_PLATFORM_CLAIM_CHECK: bool = True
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

    # Rate limiting (brute-force / abuse protection on auth + expensive endpoints)
    RATE_LIMIT_ENABLED: bool = True
    # slowapi storage backend. "memory://" is per-process (fine for a single
    # worker); use "redis://redis:6379" to share limits across workers/instances.
    RATE_LIMIT_STORAGE_URI: str = "memory://"
    RATE_LIMIT_LOGIN: str = "5/minute"
    RATE_LIMIT_REGISTER: str = "5/hour"
    RATE_LIMIT_REFRESH: str = "20/minute"

    # CORS
    CORS_ORIGINS: list[str] = [
        "http://localhost",
        "http://localhost:80",
        "http://localhost:3000",
        "http://localhost:8080",
        "http://3.88.137.29",
        "http://3.88.137.29:80",
        "http://3.88.137.29:3000",
        "http://3.88.137.29:8000",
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
    DEEPSEEK_MODEL: str = "deepseek-chat"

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

    # ── LLM platform (profiles, usage, health) — docs/parity/p6-llm.md ──
    # Hosts / CIDRs an LLM profile base_url may point at even though they are
    # private, loopback or link-local (Ollama / vLLM on the LAN). Comma list,
    # e.g. "ollama,10.20.0.0/16,gpu-box.internal". Empty = public hosts only.
    LLM_PRIVATE_BASE_URL_ALLOWLIST: str = ""
    # Operator default egress proxy for LLM provider clients (http(s)://[user:pass@]host:port).
    # An org's "LLM provider egress" proxy (agent traffic settings) takes precedence.
    # Empty = direct. Never applied to the platform Ollama or ollama-format profiles.
    LLM_EGRESS_PROXY_URL: str = ""
    # SDK retries per model call when the org has not set llm_retry.max_retries.
    LLM_MAX_RETRIES: int = 2
    # Consecutive transient failures (rate limit / overload / timeout) that open
    # a model's breaker so later calls skip it. 0 = off (only quota/billing/auth
    # failures open breakers, as before).
    LLM_SOFT_FAIL_TRIP_AFTER: int = 0
    # P16: a transient failure (overload, 5xx, timeout, network, also one
    # raised mid-response) moves this one call to the next model in the chain
    # instead of raising, without opening the breaker. Safe because the chain
    # returns nothing until a member has produced the whole reply. Off: only
    # hard failures and open breakers advance the chain, as before.
    LLM_TRANSIENT_FAILOVER: bool = False
    # One llm_usage row per model call, written by a background thread.
    LLM_USAGE_LOG_ENABLED: bool = True
    LLM_USAGE_RETENTION_DAYS: int = 180
    # Byte sizes per prompt section on each llm_usage row (no content).
    LLM_CONTEXT_TELEMETRY: bool = True
    # Ceiling for the per-org llm_records body size and retention settings.
    LLM_RECORDS_MAX_BYTES: int = 262144
    LLM_RECORDS_MAX_RETENTION_DAYS: int = 30
    # P55: require a passing refusal-posture check (POST /llm/profiles/{id}/
    # posture-check) before a profile may be bound to an autonomous (agent /
    # pilot) run. Off by default — the probe is informational until an operator
    # turns the gate on.
    LLM_REQUIRE_POSTURE_CHECK: bool = False

    # ── G1: cross-process coordination of control-plane state ────────────
    # memory | redis | postgres(not implemented: falls back to memory). Empty
    # = redis when REDIS_URL is set, else memory (single process, exactly as
    # before: nothing leaves the process).
    COORDINATION_BACKEND: str = ""
    REDIS_URL: str = ""
    # Ownership of a run / shared browser expires this long after its owner's
    # last heartbeat (heartbeats every quarter of it).
    COORDINATION_OWNER_TTL_SECONDS: float = 20.0
    # How long an operator call waits for the owning process to answer.
    COORDINATION_REQUEST_TIMEOUT_SECONDS: float = 5.0

    # ── P13b: integrations long tail ─────────────────────────────────────
    # In-process ring buffer of backend log records for /admin/logs
    # (superusers only). Secrets are masked before a record is stored.
    LOG_VIEW_ENABLED: bool = True
    LOG_VIEW_BUFFER_SIZE: int = 5000
    LOG_VIEW_MIN_LEVEL: str = "INFO"
    # Optional persistence of the same masked records to the database.
    LOG_VIEW_PERSIST: bool = False
    LOG_VIEW_PERSIST_MIN_LEVEL: str = "WARNING"
    LOG_VIEW_RETENTION_DAYS: int = 7
    # Opt-in check for a newer release (GitHub releases API). Off by default:
    # no request is made at all unless enabled. Sends no identifiers.
    UPDATE_CHECK_ENABLED: bool = False
    UPDATE_CHECK_URL: str = "https://api.github.com/repos/judahsecurity/judahsecurity/releases/latest"
    # Optional Ghidra headless REST sidecar (docker-compose.ghidra.yml). Empty
    # = the ghidra_* agent tools are hidden.
    GHIDRA_URL: str = ""
    GHIDRA_API_KEY: str = ""
    GHIDRA_TIMEOUT_SECONDS: int = 60
    GHIDRA_MAX_UPLOAD_BYTES: int = 536870912
    # Per-session file workspace (uploads the agent may hand to Ghidra).
    AGENT_WORKSPACE_DIR: str = "/tmp/prowl-workspace"
    AGENT_WORKSPACE_MAX_FILE_BYTES: int = 104857600
    # bbot output import limits.
    BBOT_IMPORT_MAX_BYTES: int = 52428800
    BBOT_IMPORT_MAX_EVENTS: int = 200000

    @model_validator(mode="after")
    def _apply_artex_profile(self):
        if not self.AGENT_ARTEX_PROFILE:
            return self
        explicit = self.model_fields_set
        for name in ARTEX_PROFILE_FLAGS:
            if name not in explicit:
                object.__setattr__(self, name, True)
        for name, value in ARTEX_PROFILE_VALUES.items():
            if name not in explicit:
                object.__setattr__(self, name, value)
        return self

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

    @field_validator("AGENT_PROBE_RUNNER_TOKEN", "AGENT_EGRESS_GUARD_FEED_TOKEN")
    @classmethod
    def refuse_unexpanded_token(cls, v: str, info) -> str:
        """Refuse a token that is an unexpanded shell command or variable (h1).

        ``TOKEN=$(openssl rand -hex 32)`` copied into .env is not run by
        compose: the literal text becomes the token, the same on every
        installation that copied the line. The value is never echoed."""
        if unexpanded_shell_text(v):
            raise ValueError(
                f"{info.field_name} holds an unexpanded shell command or variable "
                "(\"$(\" or \"${\"). Run `openssl rand -hex 32` in a shell and paste its output.")
        return v

    @field_validator("SECRET_KEY")
    @classmethod
    def validate_secret_key(cls, v: str) -> str:
        """Refuse to start with a missing, placeholder, or weak signing key.

        A predictable SECRET_KEY lets anyone forge valid JWTs for any user
        (including the superuser), so this is enforced at startup rather than
        left to operator discipline.
        """
        value = (v or "").strip()
        if unexpanded_shell_text(value):
            raise ValueError(
                "SECRET_KEY holds an unexpanded shell command or variable (\"$(\" or \"${\"). "
                "Run `openssl rand -hex 32` in a shell and paste its output.")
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
    AGENT_WORKER_POOL: bool = False
    # P16: fireteam_dispatch refuses a specialist whose specialist + target +
    # goal (hypothesis ids / coverage cell) duplicates one still running in the
    # same session, naming the running one, and gives back the leases the
    # refused member claimed. On by default since f3 (duplicate work wastes
    # budget and races on the same target).
    AGENT_DISPATCH_INFLIGHT_DEDUP: bool = True
    # Start one attack wave on recon-seeded hypotheses (archive parameters, JS
    # endpoints, fingerprinted products) while the queued Interceptor browser
    # walk is still running, instead of waiting for the walk to finish. Later
    # waves still use the full map. Agent mode only; off by default.
    AGENT_EARLY_ATTACK_WAVE: bool = False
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
    # to one provider's rate limit. Off = one model per task, as before.
    # Pool: agent config task_models["rotation"], else every keyed cloud provider.
    AGENT_PROVIDER_ROTATION: bool = False
    AGENT_PLAN_TIMEOUT_SECONDS: int = 90  # Bound a queued planning call before the provider's long timeout.
    AGENT_REST_MAX_ITERATIONS: int = 15  # Cap per REST request to avoid proxy timeouts
    AGENT_WS_MAX_ITERATIONS: int = 160  # Allow a full assessment to continue past the initial recon loop.
    AGENT_REQUEST_TIMEOUT_SECONDS: int = 7200  # Hard timeout for a single agent REST/WS turn (2h).
    # Per-run spend ceilings (0 disables). When reached the loop stops choosing
    # new tools and writes a partial report, like the iteration cap.
    AGENT_RUN_TOKEN_BUDGET: int = 0
    AGENT_RUN_COST_BUDGET_USD: float = 0.0
    # Run control (docs/parity/n6-run-control.md).
    # Optional wall-clock deadline per run (0 = none). Checked at turn
    # boundaries; the run then wraps up like a budget wrap-up (E68).
    AGENT_RUN_MAX_SECONDS: int = 0
    # Total seconds operators may add to one run's deadline (E68).
    AGENT_RUN_MAX_EXTENSION_SECONDS: int = 7200
    # Attempts one operator rerun grants a blocked/exhausted work item (E65, max 3).
    AGENT_RERUN_ATTEMPTS: int = 1
    # Longest delay (not_before) a work item may be given (E66).
    AGENT_MAX_WORK_DELAY_SECONDS: int = 3600
    # Pause / resume (docs/parity/f4b-pause-resume.md). Only acts when an
    # operator pauses a run; the turn-boundary gates are no-ops otherwise.
    AGENT_RUN_PAUSE_ENABLED: bool = True
    # A run paused longer than this is stopped with reason ``paused_timeout``.
    AGENT_RUN_PAUSE_MAX_SECONDS: int = 86400
    # Orchestrator chat: a conversation that drives runs through operator tools (E63).
    AGENT_MAIN_AGENT: bool = False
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
    AGENT_EGRESS_PROFILE: str = "passthrough"
    # g1 (E54): render the active egress profile as a code-owned prompt block
    # (per-scanner rate flags) for the commander and specialists. Renders
    # nothing for passthrough, so prompts change only when a profile is set.
    AGENT_NOISE_PROFILE_PROMPT: bool = True
    # d4: what one governor's per-host pacing covers. "org" (default): every
    # run of an organization shares the per-host token bucket, concurrency cap
    # and cooldown, so parallel runs cannot multiply the load on one host.
    # "run": the old per-run buckets. Only matters with a profile other than
    # passthrough (env or the org's traffic settings).
    AGENT_EGRESS_PACE_SCOPE: str = "org"
    # d4: also enforce each org's per-host rate across processes through the
    # coordination store (only with COORDINATION_BACKEND=redis). Off by default.
    AGENT_EGRESS_DISTRIBUTED_PACING: bool = False
    # d4: detect JS bot checkpoints (Cloudflare, Akamai, PerimeterX, DataDome,
    # Imperva interstitials) and cool the host down instead of hammering it.
    AGENT_EGRESS_CHECKPOINT_BACKOFF: bool = True
    # Cooldown after a checkpoint (seconds); the host's rate is halved for
    # ten times as long.
    AGENT_EGRESS_CHECKPOINT_COOLDOWN_SECONDS: float = 30.0
    # Traffic shaping (docs/parity/p11-traffic-shaping.md).
    # Apply operator rewrite rules, signing hooks and the engagement
    # identification User-Agent/header to in-scope assessment traffic. Rules
    # and hooks are empty until an operator writes one, so this changes
    # nothing by itself; off removes the hooks from the transport entirely.
    AGENT_TRAFFIC_SHAPING: bool = True
    # f8 (docs/parity/f8-sandbox-rewrite-tamper.md): send the org's full
    # rewrite rule set and signing hooks (secrets sealed to the relay token
    # and the job) with every sandbox job, so probe-egress applies them to
    # sandboxed tools' HTTP traffic as the backend transport does. Off: only
    # header-only request rules and identification reach the sandbox (pre-f8).
    # No rules and no hooks means no change, as in ARTEX's capture proxy.
    AGENT_SANDBOX_TRAFFIC_RULES: bool = True
    # d4: store a response body in full (beside its evidence record, sealed
    # with the org's evidence key) when it is larger than the 1 MiB kept in
    # the record, up to this many bytes; 0 = off. Needs AEGIS_EVIDENCE_DIR.
    # Per-org override in the traffic settings (full_body_max_bytes).
    AGENT_TRAFFIC_FULL_BODY_MAX_BYTES: int = 16 * 1024 * 1024
    # Encrypt persisted evidence records (AES-GCM, per-org key derived from
    # SECRET_KEY) and keep only minimal metadata in the on-disk traffic index.
    # Legacy plaintext records and indexes are still read (and migrated).
    AGENT_EVIDENCE_ENCRYPT_AT_REST: bool = True
    # Agent tool request_network_access: how long one call waits for an
    # operator decision before returning "pending" (the agent may ask again).
    AGENT_SCOPE_REQUEST_WAIT_SECONDS: int = 240
    # Lab only: let an approved scope request resolve to private addresses.
    AGENT_SCOPE_REQUEST_ALLOW_PRIVATE: bool = False
    # Register web_search for every run, resolving the backend (Tavily, Brave)
    # from the organization's settings at call time. Off: web_search exists
    # only when TAVILY_API_KEY or BRAVE_SEARCH_API_KEY is set (old behavior).
    AGENT_WEB_SEARCH_ORG_BACKENDS: bool = False
    BRAVE_SEARCH_API_KEY: Optional[str] = None
    # f6 (security): add_asset checks the asset rules, the RoE and the org's
    # scope before inserting; outside the run's declared scope it needs an
    # operator's approval; out of scope becomes a fact. Off: the old behavior.
    AGENT_ADD_ASSET_SCOPE_CHECK: bool = True
    # f6 (P41): queue DNS resolution + HTTP probe scans for in-scope assets the
    # agent inserts (per-org switch in Settings > Traffic; off = none).
    AGENT_ASSET_ENRICHMENT: bool = False
    AGENT_ASSET_ENRICHMENT_PER_HOUR: int = 30
    AGENT_ASSET_ENRICHMENT_DEDUPE_HOURS: float = 24.0
    # f6: longest wait for an LLM profile's rate limit before the call fails
    # over to the next profile in the chain (or fails when it is the last).
    LLM_PROFILE_RATE_LIMIT_MAX_WAIT_SECONDS: float = 10.0
    # Default User-Agent of agent HTTP clients when the engagement sets none.
    AGENT_DEFAULT_USER_AGENT: str = "Mozilla/5.0 (compatible; JudahSecurity-Prowl/1.0; authorized assessment)"
    # URL fetched through an upstream proxy by its health check.
    AGENT_PROXY_HEALTH_URL: str = "https://www.google.com/generate_204"
    # POST /agent/proxies/{id}/check connects to the proxy from the backend:
    # loopback/private proxy hosts are refused unless this is on (metadata
    # and link-local addresses are refused always).
    AGENT_PROXY_CHECK_ALLOW_PRIVATE: bool = False
    # Loop guard (loop_guard.py): a tool call with the same arguments that
    # fails with the same error AGENT_LOOP_GUARD_THRESHOLD times in a row, or
    # returns the identical result that often, is not sent again. Applies to
    # Joshua and to fireteam specialists (a specialist that only loops stops
    # as blocked).
    AGENT_LOOP_GUARD: bool = True
    AGENT_LOOP_GUARD_THRESHOLD: int = 3
    # Engine efficiency (docs/parity/p4-engine.md).
    # Constant-response gate (constant_gate.py): when N distinct inputs to one
    # route (host + method + path) all get the same normalized response, record
    # a gate_constant observation, block matching cells/hypotheses and refuse
    # further probes of that route until a different response is seen.
    AGENT_CONSTANT_RESPONSE_GATE: bool = False
    AGENT_CONSTANT_RESPONSE_GATE_N: int = 6
    # Hierarchical budgets (run_budget.py): clamp each specialist's spend,
    # token and turn limits to what the run has left minus a wrap-up reserve,
    # refuse to start a specialist the run cannot afford, and keep the reserve
    # for the final commander/settlement round.
    AGENT_HIERARCHICAL_BUDGET: bool = False
    AGENT_BUDGET_WRAPUP_RESERVE: float = 0.1
    # Per-host mutation leases (mutation_leases.py): state-changing tool calls
    # from concurrent specialists on one host run one at a time per run.
    # f2 (T52/E29): on by default since f2, as in ARTEX. Set false to let
    # concurrent specialists change state on one host at the same time.
    AGENT_MUTATION_LEASES: bool = True
    AGENT_MUTATION_LEASE_WAIT_SECONDS: float = 90.0
    # x1: send_raw_http, exact HTTP/1.x bytes on one pinned, scope-checked,
    # recorded connection (raw_wire.py). Additive; write rules still apply.
    AGENT_RAW_WIRE_TOOL: bool = True
    # x1: a race_condition coverage cell closes tested_clean only on a
    # synchronized race receipt (race_sync.py), never on single exchanges.
    AGENT_RACE_REQUIRE_SYNC_RECEIPT: bool = True
    # Engine depth (docs/parity/d2-engine-depth.md).
    # Past the full run ceiling (wrap-up reserve spent), stop the run with no
    # further model call and record why. Only acts with AGENT_HIERARCHICAL_BUDGET.
    AGENT_BUDGET_HARD_BREAKER: bool = True
    # Hold a host's mutation lease for a specialist's whole directive (intent),
    # with heartbeat and TTL; needs AGENT_MUTATION_LEASES.
    AGENT_INTENT_LEASES: bool = False
    AGENT_MUTATION_LEASE_TTL_SECONDS: float = 900.0
    # Refuse a mutation to a host until a 2xx/3xx GET/HEAD to it was recorded
    # in the run; needs AGENT_MUTATION_LEASES. On by default since f2: login
    # and auth endpoints, and the org's exemption list, do not need a baseline
    # (docs/parity/f2-approval-depth.md).
    AGENT_MUTATION_BASELINE_GATE: bool = True
    # f2 (T31): model judge for calls no interception rule matched. Each org
    # also opts in (intercept_judge.mode: freeform | closed). Default off.
    AGENT_INTERCEPT_JUDGE: bool = False
    # Constant-response gate depth: end a specialist after this many gate
    # refusals (0 = never), and refuse a dispatch onto a gated route unless it
    # cites hypothesis ids or a reopen_reason (strict).
    AGENT_CONSTANT_GATE_SWEEP_ABORT: int = 0
    AGENT_CONSTANT_GATE_STRICT: bool = False
    # Provider content refusal (stop_reason "refusal", finish_reason
    # "content_filter") fails over to the next model in the chain for that
    # call, without tripping the credential breaker.
    AGENT_REFUSAL_FAILOVER: bool = True
    # Also treat a short tool-less completion that only says "I can't help
    # with that" as a refusal. Off: text heuristics can misfire.
    AGENT_REFUSAL_TEXT_FAILOVER: bool = False
    # Context-window guard (context_guard.py): drop the oldest middle turns,
    # or refuse with a clear error, instead of sending a request whose
    # protected part already exceeds the model's window minus its max output.
    AGENT_CONTEXT_GUARD: bool = True
    # 0 = per-model table; set to override the context window for every model.
    AGENT_CONTEXT_WINDOW_TOKENS: int = 0
    # Semantic duplicate triage (duplicate_triage.py): when the fingerprint has
    # no match, a cheap model compares the new finding with the asset's most
    # similar open agent findings. Advisory and fail-open; stored in metadata.
    AGENT_FINDING_TRIAGE: bool = False
    AGENT_FINDING_TRIAGE_TOP_N: int = 5
    AGENT_FINDING_TRIAGE_CONFIDENCE: float = 0.8
    # Frame every target-content tool output (non-JSON) between nonce-tagged
    # UNTRUSTED_DATA markers, not only when the regex injection scan fires.
    # Marker text inside the data is neutralised so it cannot close the frame.
    AGENT_UNTRUSTED_BOUNDARY: bool = True
    # f3 (docs/parity/f3-injection-hardening.md).
    # Constant-response gate mode: off | shadow | enforce. Shadow (default)
    # detects and records gates and warns the planner but never refuses or
    # blocks; AGENT_CONSTANT_RESPONSE_GATE=true still means enforce.
    AGENT_CONSTANT_GATE_MODE: str = "shadow"
    # E18 discovery gate: refuse "route space exhausted" / "no more routes" /
    # coverage-complete fact claims until the run did real discovery.
    AGENT_DISCOVERY_GATE: bool = True
    # Per-host gate with all five checks (wordlist >= 50, nested wordlist,
    # parameters, method probe, complete JS/docs harvest); parity j1 G6.
    AGENT_DISCOVERY_GATE_STRICT: bool = True
    # E28 task brief in each specialist's opening message (goals, teammates,
    # open hypotheses, newest facts/findings), framed as data and capped.
    AGENT_TASK_BRIEF: bool = True
    # Deterministic duplicate check in create_finding (finding_fingerprint.py):
    # class + host + endpoint/parameter. An open match or a reviewer's
    # false_positive/accepted match is not filed again; a resolved match is
    # filed as a regression linked to it.
    AGENT_FINDING_DEDUP: bool = True
    # Lessons from settled findings on the target (finding_lessons.py):
    # off | shadow (log only) | inject (add a framed block to Joshua's context).
    AGENT_FINDING_LESSONS: str = "shadow"
    # retest_finding (finding_retest.py) records reproduced / fixed /
    # inconclusive on the finding. When on, a fixed retest also moves an
    # open finding to resolved and a reproduced one reopens a resolved finding.
    AGENT_RETEST_UPDATES_STATUS: bool = False
    # create_finding refuses a web finding of medium severity or higher with no
    # bound proof snapshot (finding_evidence.missing_required_proof).
    AGENT_REQUIRE_FINDING_PROOF: bool = True
    # When on, the agent's create_finding / bind_finding_evidence refuse a
    # proof binding whose indicator text is not in the bound response body
    # (finding_evidence.check_indicator). Off: the result is only recorded as
    # indicator_found. Analyst binding through the API is always strict.
    AGENT_PROOF_INDICATOR_STRICT: bool = False
    # Batch evidence ZIP (POST /vulnerabilities/evidence-bundle) limits.
    EVIDENCE_BATCH_MAX_FINDINGS: int = 200
    EVIDENCE_BATCH_MAX_BYTES: int = 200 * 1024 * 1024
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
    # x3 (E97): grey-box route inventory from the run's checkout (no code is
    # run): routes, auth/role hints, sink links, coverage cells for in-scope
    # routes, a planner block and the source_routes tool. Only acts on runs
    # with a source checkout.
    AGENT_SOURCE_SURFACE: bool = True
    # When a turn ends on its iteration or time budget, one bounded model call
    # lists leads the trace shows but that were never submitted, and saves them
    # as pending, evidence-free candidates for the next run's verifier
    # (services/agent/settlement.py). Never publishes anything.
    AGENT_SETTLEMENT_BACKFILL: bool = False
    AGENT_SETTLEMENT_TIMEOUT_SECONDS: int = 45
    # End a turn after this many planning steps in a row start no tool, instead
    # of letting the model re-plan until the iteration budget runs out. 0 = off.
    AGENT_MAX_IDLE_PLANNING_TURNS: int = 4
    # When that stop fires while coverage cells are open and budget remains,
    # dispatch the top open cells (stall_recovery.py) instead, at most this
    # many times per run; 0 restores the plain stop.
    AGENT_STALL_RECOVERY_WAVES: int = 2
    # k1 (G3): once a test identity is registered, every authorization-relevant
    # operation gets an authz coverage cell for anonymous and for each
    # registered identity (identity_matrix.py). Bounded by the cell cap below.
    AGENT_IDENTITY_MATRIX: bool = True
    AGENT_IDENTITY_MATRIX_MAX_CELLS: int = 400
    # m1: before a fireteam wave, replay open matrix cells whose baseline
    # request was recorded this run as the cell's actor (compare_requests /
    # diff_identity), at most AGENT_IDENTITY_MATRIX_REPLAY_PER_WAVE per wave
    # and AGENT_IDENTITY_MATRIX_REPLAY_MAX per run. Writes only when
    # AGENT_ALLOW_WRITES and the run's write rules allow them; DELETE never.
    AGENT_IDENTITY_MATRIX_AUTO_REPLAY: bool = True
    AGENT_IDENTITY_MATRIX_REPLAY_MAX: int = 60
    AGENT_IDENTITY_MATRIX_REPLAY_PER_WAVE: int = 8
    # m1: when every actor gets the same deny on an operation only a role no
    # registered identity holds was seen using (or an admin-like route with no
    # admin identity), close its matrix cells as skipped
    # (no_identity_with_role:<role>); they reopen when such an identity registers.
    AGENT_IDENTITY_MATRIX_ROLE_SKIP: bool = True
    # m1: warn the planner once per host when responses look like a default
    # vhost, CDN/WAF block, parking page, catch-all 404 or an off-host
    # redirect, and hold route-exhaustion claims on that host until a request
    # reaches the real application (target_fingerprint.py).
    AGENT_TARGET_FINGERPRINT: bool = True
    # Close coverage cells from recorded traffic (coverage_from_traffic.py): at
    # most this often, in seconds; 0 turns it off.
    AGENT_COVERAGE_FROM_TRAFFIC_SECONDS: int = 30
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
    # s7: every body/query input gets the baseline server-side classes (SQLi,
    # XSS, command injection, path traversal, SSTI), whatever its name; names
    # and observed value shapes only rank them (vulnerability_catalog.py).
    AGENT_PARAM_CLASS_BASELINE: bool = True
    # s7: the observed-input batch also screens SSTI / command injection /
    # traversal cells without a model: one control plus one probe per class,
    # escalating to the full recipes only on a signal (server_injection_screen.py).
    AGENT_SERVER_INJECTION_SCREEN: bool = True
    AGENT_SERVER_INJECTION_SCREEN_MAX_INPUTS: int = 12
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
    # Generic quoted-replay proof (generic_replay_proof.py, parity j1 G1):
    # classes with no validator, in-band SSRF/XXE, account enumeration and
    # anonymous PII exposure are confirmed only by fresh replays of a cited
    # attack and control whose responses differ on hunter-declared quotes.
    # Fails closed on any missing piece; severity capped at high.
    AGENT_GENERIC_REPLAY_PROOF: bool = True
    # v1: business-logic (logic_tamper) and mass-assignment
    # (mass_assignment_readback) proof through test_logic_tamper and its
    # scripted verifier (logic_tamper.py). Writes follow the run's write rules;
    # fails closed; severity capped at high. Off: the tool refuses and both
    # proof kinds are refused, so these claims stay inconclusive as before.
    AGENT_LOGIC_TAMPER_PROOF: bool = True
    # v3 class verifiers (docs/parity/v3-class-verifiers.md): hunter receipt +
    # scripted verifier pairs, each recomputed from stored exchanges, fail
    # closed, severity capped at high. Off: the tool refuses (or, for XXE, the
    # probe records no receipt), the proof kind is refused and the verifier
    # steps aside.
    # In-band XXE: a fresh entity re-reads one allowlisted file's signature.
    AGENT_INBAND_XXE_PROOF: bool = True
    # GraphQL batching / per-operation authz (test_graphql_batch). Mutations
    # follow the run's write rules.
    AGENT_GRAPHQL_BATCH_PROOF: bool = True
    # w1: GraphQL subscriptions over WebSocket, APQ registration bypass and
    # persisted vs ad hoc authorization (test_graphql_transport). Read-only
    # (subscriptions and queries; mutations refused), bounded, fails closed.
    AGENT_GRAPHQL_TRANSPORT_PROOF: bool = True
    # IDOR/BOLA read replay and BFLA function attempt (test_authz_replay);
    # registry identities only, function attempts need write rules + an undo.
    AGENT_AUTHZ_REPLAY_PROOF: bool = True
    # w1: read mode finds the actor's own object on record when the hunter
    # names none (the actor's own traffic on the same route, its identity
    # check response, a list it read); at most 3 observed candidates, never
    # enumerated. Off: only a named actor_own_url is used, as in v3.
    AGENT_AUTHZ_OWN_OBJECT_DISCOVERY: bool = True
    # Cross-site WebSocket hijacking (test_websocket_origin); read-only.
    AGENT_CSWSH_PROOF: bool = True
    # w1 (docs/parity/w1-verifier-gaps.md): test_websocket_origin(browser_check=true)
    # also opens the socket from a Chromium page on another loopback site and
    # records whether the session cookie went with it. Per-call opt-in,
    # read-only; off: the receipt says so and the SameSite verdict comes from
    # the recorded cookie attributes alone.
    AGENT_CSWSH_BROWSER_CHECK: bool = True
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
    # v4: plus every attack lane coverage cells route to (graphql_api,
    # file_upload, saml_sso, agent_tools). The hunt stays bounded by
    # AGENT_HUNT_WORKERS, AGENT_HUNT_MAX_INTENTS and its rounds and spend;
    # more names only widen what the planner may assign.
    AGENT_HUNT_SPECIALISTS: str = ("sqli,xss,ssrf,injection,server_injection,"
                                   "auth_logic,business_logic,api_authz,spa_client,"
                                   "graphql_api,file_upload,saml_sso,agent_tools,explorer")
    AGENT_CRAWL_NOVELTY_STOP: bool = False
    AGENT_CRAWL_NOVELTY_PATIENCE: int = 3
    AGENT_CRAWL_NOVELTY_MIN_PAGES: int = 4
    # k2: the deep crawl fills and submits forms and clicks write controls, but
    # every in-scope non-safe request (POST/PUT/PATCH/DELETE, state-changing
    # GETs) is answered locally by a stub and recorded as a harvested, never
    # sent operation; non-safe requests to other origins are aborted. Needs no
    # AGENT_ALLOW_WRITES. A per-call "stub_writes": false opts out.
    AGENT_STUBBED_HARVEST: bool = True
    AGENT_STUBBED_HARVEST_MAX_FORMS: int = 12
    AGENT_STUBBED_HARVEST_MAX_STUBS: int = 150
    # n1: unscoped runs (assist mode without a policy) keep browser writes open
    # under the existing rules. With this on, every unscoped execute_browser
    # call holds its writes: same-origin non-safe requests are answered by the
    # harvest stub and recorded, other origins' are aborted; a per-call
    # "stub_writes": false is ignored. Off by default; a per-call
    # "stub_writes": true holds one call's writes either way.
    AGENT_STUBBED_HARVEST_UNSCOPED: bool = False
    # m2: while the harvest is on, the deep crawl reads client-side routes from
    # the bundles it loaded and opens unlinked views with history.pushState
    # (bounded per crawl and per route). Their requests go through the same
    # harvest stub and scope route; nothing new can be written.
    AGENT_ROUTE_FORCING: bool = True
    AGENT_ROUTE_FORCING_MAX_ROUTES: int = 15
    AGENT_ROUTE_FORCING_SECONDS: float = 6.0
    # s5: a forced route whose view does not change is opened with a full
    # page load (a same-origin GET under the same harvest stub and scope
    # route). A per-call "force_routes_full_load": false opts out.
    AGENT_ROUTE_FORCING_FULL_LOAD: bool = True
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
    # n5 (E64): interactive PTY shells in probe-runner (shell_open / shell_send /
    # shell_read / shell_close / shell_list). Needs AGENT_SANDBOX_SHELL too.
    # Every shell_send goes through the interception gate as a sandbox_shell
    # command. Off: a new long-lived tool surface (docs/parity/n5-shells-gate-waf.md).
    AGENT_SANDBOX_PTY: bool = False
    # Open shells per agent session (the runner enforces its own cap as well).
    AGENT_SANDBOX_PTY_MAX_PER_SESSION: int = 3
    # n7 (T57): controlled ADB access to admin-registered Android device
    # endpoints (agent tool ``adb``; probe-egress ADB broker; every shell /
    # exec command through the interception gate). Needs isolated sandbox
    # mode. Off: a new device-control surface (docs/parity/n7-android-device.md).
    AGENT_ADB_ACCESS: bool = False
    # g1 (E62): with ADB access on and an enabled endpoint for the org, open
    # requires_device coverage cells block completion unless an operator
    # waived the app asset (coverage waiver on android:<package>). Changes
    # nothing while ADB access is off (the default) or no endpoint exists.
    AGENT_DEVICE_AWARE_COVERAGE: bool = True
    # n7 (P52): pure-Python reverse-engineering tools (re_archive,
    # re_sourcemap) on session workspace files. Read-only, additive.
    AGENT_RE_TOOLS: bool = True
    # n5 (T61): org target-gate exemptions (admin list, audited) are added to
    # every run's scope. Additive: an empty list changes nothing.
    AGENT_TARGET_GATE_EXEMPTIONS: bool = True
    # Operator control of a live run (docs/parity/p5-control.md).
    # Durable allow/deny constraints and steer hints rendered into the
    # commander and every specialist prompt (additive: empty with no rows).
    AGENT_OPERATOR_CONSTRAINTS: bool = True
    # Specialists may pause on ask_operator until a person answers; with no
    # answer before the timeout the specialist ends as blocked. Off: an
    # unattended run must not wait for someone who is not watching.
    AGENT_SPECIALIST_ASK_OPERATOR: bool = False
    AGENT_SPECIALIST_ASK_TIMEOUT_SECONDS: int = 600
    # Shared browser with live view and take-over (docs/parity/p10-browser.md).
    # Off: execute_browser keeps a fresh private browser per call. On: one
    # persistent context per agent session (profile under DATA_DIR, deleted
    # when the session's browser closes), a CDP screencast for analysts, an
    # operator lock that refuses agent browser actions while held, and a
    # hand-off to ask_operator/ask_user on CAPTCHA/OTP/bot challenges.
    AGENT_SHARED_BROWSER: bool = False
    AGENT_SHARED_BROWSER_LOCK_TIMEOUT_SECONDS: int = 900
    AGENT_SHARED_BROWSER_DATA_DIR: str = "/app/data/browser-profiles"
    AGENT_SHARED_BROWSER_MAX_SESSIONS: int = 6
    AGENT_SHARED_BROWSER_MAX_FPS: int = 4
    AGENT_SHARED_BROWSER_MAX_VIEWERS: int = 5
    AGENT_SHARED_BROWSER_IDLE_CLOSE_SECONDS: int = 3600
    # d4 (T42): the agent that last drove the shared browser keeps it for this
    # many idle seconds; other specialists' navigating calls are refused until
    # then (read-only actions still run). 0 = no lease. Only with the flag above.
    AGENT_SHARED_BROWSER_AGENT_LEASE_SECONDS: int = 90
    # Side questions about a running session, answered by the recon-task
    # model from a read-only snapshot (never written into the run).
    AGENT_SIDE_QUESTIONS: bool = True
    # Async side questions (f4b): answers running at once per process, and the
    # wall clock one answer (summaries included) may take.
    AGENT_SIDE_QUESTION_MAX_CONCURRENT: int = 4
    AGENT_SIDE_QUESTION_TIMEOUT_SECONDS: int = 120
    # Closing a hypothesis needs a close_reason; reopening a closed one (or
    # adding a close variant) needs new_evidence and a reopen_reason.
    AGENT_HYPOTHESIS_REOPEN_GATE: bool = False
    # Runs as objects (docs/parity/p9-runs.md).
    # Goals: a cheap model splits the objective into 1-6 verifiable goals at
    # run start; prove_goal closes one with cited evidence; completion then
    # needs every goal proven or waived by an operator. Off by default: it
    # changes when a run may complete.
    AGENT_GOALS: bool = False
    AGENT_GOALS_MAX: int = 6
    # Ambiguity gate: a new autonomous (mode=agent) run whose objective names
    # no URL/host/IP/asset id and is shorter than the minimum is refused (422)
    # unless the request sets targetless=true.
    AGENT_OBJECTIVE_GATE: bool = True
    AGENT_OBJECTIVE_GATE_MIN_CHARS: int = 60
    # Run archives: local directory (default ~/.aegis/archives) or S3
    # (boto3; bucket required). Packages are verified before any trim.
    AGENT_RUN_ARCHIVE_STORAGE: str = "local"
    AGENT_RUN_ARCHIVE_DIR: str = ""
    AGENT_RUN_ARCHIVE_S3_BUCKET: str = ""
    AGENT_RUN_ARCHIVE_S3_PREFIX: str = "prowl/run-archives"
    AGENT_RUN_ARCHIVE_S3_REGION: str = ""
    AGENT_RUN_ARCHIVE_S3_ENDPOINT: str = ""
    AGENT_RUN_ARCHIVE_S3_SSE: str = "AES256"
    # Sign each archive manifest (HMAC-SHA256 from SECRET_KEY via HKDF, plus
    # Ed25519 when `cryptography` is installed). Additive: one extra member.
    AGENT_RUN_ARCHIVE_SIGNING: bool = True
    # Scheduled archiving worker. Off by default; each org also opts in
    # (agent_run_archive_schedules.enabled, default false).
    AGENT_RUN_ARCHIVE_SCHEDULER: bool = False
    AGENT_RUN_ARCHIVE_SCHEDULER_INTERVAL_SECONDS: int = 300
    # Event triggers worker. Each trigger is created disabled.
    AGENT_RUN_TRIGGERS_ENABLED: bool = True
    # f4a run concurrency queue. The worker only admits queued launches; nothing
    # is queued unless a cap is set (org max_running_runs or the global cap).
    AGENT_RUN_QUEUE_WORKER: bool = True
    # Global cap on running runs across all orgs (0 = off).
    AGENT_MAX_RUNNING_RUNS: int = 0
    AGENT_RUN_QUEUE_POLL_SECONDS: float = 10.0
    # Queued launches older than this are expired (never started).
    AGENT_RUN_QUEUE_MAX_WAIT_HOURS: int = 24
    # G3 (docs/parity/g3-functional.md).
    # ScopeSentry scheduled sync worker. Off by default; each connection also
    # needs its own sync_interval_minutes (NULL = on demand only).
    SCOPESENTRY_SCHEDULED_SYNC: bool = False
    SCOPESENTRY_SCHEDULED_SYNC_TICK_SECONDS: int = 60
    # Specialists get the record_fact tool (origin=specialist:<name>, server-set).
    AGENT_SPECIALIST_FACTS: bool = False
    # N2 Android static surface (docs/parity/n2-android-surface.md). Additive
    # tools android_surface / ingest_android_surface (ingest is confirm-gated).
    AGENT_ANDROID_SURFACE_TOOLS: bool = True
    # ingest_android_surface stores out-of-scope / third-party hosts as facts;
    # off: as agent notes (category android_host).
    AGENT_ANDROID_INGEST_FACTS: bool = True
    # q3 (docs/parity/q3-android-depth.md): ingest_android_surface turns
    # in-scope API endpoints from the APK into API_ENDPOINT assets and web
    # coverage cells (out-of-scope ones are discovered, not tested). Additive;
    # the ingest tool itself stays confirm-gated.
    AGENT_ANDROID_API_ENDPOINTS: bool = True
    # q3 (E93): the android_device playbook goes to the main agent and the
    # mobile specialists when ADB access is on for the run (AGENT_ADB_ACCESS,
    # off by default); otherwise only its short "needs operator approval" note.
    AGENT_ANDROID_DEVICE_PLAYBOOK: bool = True
    # Repeater history: analyst replays kept per session (newest N).
    AGENT_REPLAY_HISTORY_MAX: int = 50
    # P13a engine memory. Additive persistence and read-only tools default on;
    # anything that changes what the planner or a specialist sees defaults off.
    # Exploration graph (agent_graph_nodes/edges) populated from run events.
    AGENT_EXPLORATION_GRAPH: bool = True
    # Persist specialist tool results and reports (agent_specialist_traces).
    AGENT_PERSIST_SPECIALIST_TRACES: bool = True
    # Add facts, open planning checkpoints, the capability ledger and the
    # untested-asset frontier to the commander's context each turn.
    AGENT_PLANNER_MEMORY_BLOCK: bool = False
    # h1: open observation blind spots (record_fact untested_dimensions,
    # deduped by scope, redacted, framed, capped at 1600 bytes) in the
    # commander's turn input and the hunt planner prompt. On by default: it
    # is bounded, read-only and only appears when facts declare untested
    # dimensions (observation_blindspots.py).
    AGENT_PLANNER_BLINDSPOTS: bool = True
    # q2 (T75): passive leads from this run's recorded traffic (reflected
    # parameters, SQL/template/stack errors, source maps, credentialed CORS
    # reflection, unsigned or placeholder-signed JWTs, session cookie flags,
    # secret-shaped leaks) in the planner input, 10 new per round, framed as
    # data; never evidence (passive_signals.py). On: bounded and read-only.
    AGENT_PASSIVE_LEADS: bool = True
    # q2 (T76): actor model over recorded traffic (logins, renewed cookies,
    # JWT subjects) -> refused-only and single-actor access-gap leads; marks
    # matching identity-matrix cells as priority (access_gaps.py).
    AGENT_PASSIVE_ACCESS_GAPS: bool = True
    # q2 (T77): with the run's OOB grant only, one owner-bound Interactsh
    # session per run with a fresh token per probe, polled in the background
    # with backoff for the run's lifetime; late callbacks are recorded and
    # wake the planner (oob_late.py). Inert without AGENT_ALLOW_OOB_CALLBACKS
    # or the operator's oob_callbacks_allowed policy.
    AGENT_OOB_LATE_CALLBACKS: bool = True
    AGENT_OOB_LATE_MAX_SECONDS: int = 14400
    # q2 (E89): host-scoped complete and one-step-away capability chains from
    # proven results in the planner input (chain_perceptor.py). Planner only.
    AGENT_PLANNER_CHAIN_LEADS: bool = True
    # q2 (E90): planner-only pivot warning when a host or direction keeps
    # running without new facts, coverage or candidates (stagnation.py).
    # Advice only: it never stops the run.
    AGENT_STAGNATION_WARNING: bool = True
    AGENT_STAGNATION_HOST_ATTEMPTS: int = 6
    # x2 (E90 extension): planner-only reassessment advice on route+class
    # fixation and shallow switching (reassessment.py). Advice only.
    AGENT_PLANNER_REASSESSMENT: bool = True
    # x2 (T80): per-host outage detection over the run's own traffic
    # (target_health.py). After AGENT_TARGET_OUTAGE_THRESHOLD consecutive
    # gateway/transport failures on 2+ routes of a host that answered before,
    # the planner is warned, a light in-scope GET / liveness probe runs and
    # work on that host (not the run) pauses until it answers again, waiting at
    # most AGENT_TARGET_OUTAGE_WAIT_SECONDS per request. Results from the
    # outage are recorded as target_unavailable, never as negatives.
    AGENT_TARGET_HEALTH: bool = False
    AGENT_TARGET_OUTAGE_THRESHOLD: int = 15
    AGENT_TARGET_OUTAGE_PROBE_SECONDS: float = 15.0
    AGENT_TARGET_OUTAGE_WAIT_SECONDS: float = 60.0
    # x2 (E95): hunt and fireteam workers end with a structured debrief
    # (observed deltas, adjacent pivots, falsification attempted, remaining
    # mutation budget) that feeds the planner and the next worker.
    AGENT_WORKER_DEBRIEF: bool = False
    AGENT_WORKER_MUTATION_BUDGET: int = 3
    # x2 (E96): audit universal negative claims on state writes (hunt facts,
    # record_fact, hypothesis kills, debriefs): unqualified ones are scoped to
    # what was tested and kept re-checkable (negation_audit.py).
    AGENT_NEGATION_AUDIT: bool = False
    # x2 (E27 extension): worker missions also carry same-host verified state
    # facts and prior debriefs/negatives for the same route (bounded, framed).
    AGENT_WORKER_STATE_PROJECTION: bool = False
    # h1: compact planner control-state view. The commander's turn keeps
    # goals, queue state, frontier counts, findings, coverage, guard state and
    # the blind-spot block, and drops historical lists (facts, proven
    # hypotheses, tried approaches, planning checkpoints, untested-asset
    # lists); it pulls them on demand with list_facts / graph_overview /
    # get_node / list_planning_waits / list_untested_assets.
    AGENT_PLANNER_COMPACT_VIEW: bool = False
    # Refuse a specialist directive that assumes a closed capability (shadow
    # logging only when off).
    AGENT_CAPABILITY_STRICT: bool = False
    # Give specialists the finding lessons of their lane (needs
    # AGENT_FINDING_LESSONS=inject to change prompts; shadow only records usage).
    AGENT_LESSONS_SPECIALISTS: bool = False
    # Background reflection over long runs (per-session switch also required).
    AGENT_DREAMER: bool = False
    AGENT_DREAMER_DAILY_CAP: int = 24
    AGENT_DREAMER_INTERVAL_SECONDS: int = 600
    # Replace collapsed trace blocks with model-written digests that
    # expand_digest can restore (originals kept in the run snapshot).
    AGENT_DIGEST_COMPACTION: bool = False
    # Build digests in a background task and apply them on a later turn
    # (needs AGENT_DIGEST_COMPACTION; d2).
    AGENT_DIGEST_BACKGROUND: bool = False
    # Project the planner's tool list per turn by BM25 relevance to the
    # objective and recent steps, on top of phase gating (core tools kept).
    AGENT_TOOL_RAG: bool = False
    AGENT_TOOL_RAG_TOP_K: int = 30
    # Refuse runtime writes to prompts, skills and methodology packs from agent
    # tools (RSI Loop C contract, docs/RSI_CONTRACT.md).
    AGENT_RSI_GUARD: bool = True
    # Add the field_discipline skill pack (ownership before first packet,
    # scoped negatives, re-probe before publishing) to every hunter's prompt.
    AGENT_FIELD_DISCIPLINE_PACK: bool = False
    # Directory ingest_scan_output may read files from (empty: path input off).
    AGENT_SCAN_INGEST_DIR: str = ""
    # Folder white-box pentests read repositories from: repo_path must resolve
    # under <PENTEST_REPO_DIR>/<organization id>/ (empty: repo_path refused).
    # Analysts may run ordinary active scanners (policy "confirm") through
    # /mcp/call and /mcp/execute; never-auto tools and org confirm rules stay admin-only.
    MCP_DIRECT_ANALYST_ACTIVE_SCANS: bool = True
    PENTEST_REPO_DIR: str = ""
    # Workspace bytes a run archive carries (sec3); files past the cap are
    # left out and counted as workspace_skipped in the archive manifest.
    AGENT_ARCHIVE_WORKSPACE_MAX_BYTES: int = 64 * 1024 * 1024
    # "<org_id>:<sha256 revision>" pairs (comma separated): materialize an org's
    # custom Nuclei templates only when the active catalog matches its pin.
    NUCLEI_TEMPLATE_PINNED_REVISION: str = ""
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
    # Sandbox hardening (docs/parity/p12-sandbox.md).
    # Isolation self-test at startup (isolated mode only): a sandbox job tries
    # to reach the DB, Redis, the backend API and cloud metadata and to read a
    # canary secret; every attempt must fail. Result: GET /admin/sandbox/health.
    AGENT_SANDBOX_SELFTEST_ON_STARTUP: bool = True
    # Refuse sandbox tools while the latest self-test result is "failed".
    # s2: default on. It only refuses on a proven isolation failure ("failed"),
    # never while the test has not run or the runner is unreachable.
    AGENT_SANDBOX_REQUIRE_SELFTEST: bool = True
    AGENT_SANDBOX_SELFTEST_BACKEND_URL: str = "http://backend:8000"
    # Extra host:port pairs the runner must not reach (comma separated).
    AGENT_SANDBOX_SELFTEST_EXTRA_TARGETS: str = ""
    # s2: public addresses a job must not reach directly (no proxy): proof the
    # worker network has no route out. "host:port" = TCP (a plain HTTP request
    # must get no answer), "host:port/udp" = a DNS query that must get no
    # NOERROR answer. IP literals only (no DNS needed). Empty disables.
    AGENT_SANDBOX_SELFTEST_PUBLIC_TARGETS: str = (
        "1.1.1.1:80,8.8.8.8:443,[2606:4700:4700::1111]:80,1.1.1.1:53/udp,8.8.8.8:53/udp")
    # Sandbox results and the planner prompt carry a compact note of refused
    # egress (and hosts approved since, to retry). Additive.
    AGENT_EGRESS_DENIAL_NOTES: bool = True
    # f7 (T14): let probe-egress tunnel WebSocket upgrades from sandbox tools
    # (scope, never-list, method policy and request ceiling still apply) and
    # record their frames as traffic. False: the relay strips Upgrade as before.
    AGENT_SANDBOX_WEBSOCKET: bool = True
    # s2 (T14): let probe-egress stream text/event-stream and chunked or
    # length-less responses to sandbox tools as they arrive (tee'd to the
    # recorder with caps, one record per SSE event; idle/lifetime limits like
    # the WebSocket tunnel). False: the relay buffers every response whole.
    AGENT_SANDBOX_HTTP_STREAMING: bool = True
    # n2 (P77): admin host mappings (host -> addresses) sent with sandbox jobs
    # for hosts in the job's scope and applied by probe-egress's resolver and
    # admission. Additive: no mappings, no change. Off ignores every mapping.
    AGENT_SANDBOX_HOST_MAPPINGS: bool = True
    # n2: backend Playwright screenshots resolve each host once through the
    # scope pinner and Chromium connects only to those addresses
    # (--host-resolver-rules); EyeWitness, which cannot be pinned, is not used
    # as a fallback for scoped captures. EGRESS_PINNING=false also turns it off.
    SCREENSHOT_PIN_BROWSER: bool = True
    # r2: network CLIs launched by the backend or the scanner worker (nuclei,
    # httpx, katana, ffuf, whatweb, curl, ...) under a target scope (agent
    # call: run scope; platform job: the organization's scope) go through a
    # per-job local pinning proxy (services/cli_egress.py). Tools that cannot
    # be proxied run only with scope-checked addresses, or are refused.
    # EGRESS_PINNING=false also turns it off.
    CLI_EGRESS_PINNING: bool = True
    CLI_EGRESS_MAX_CONNECTIONS: int = 64
    CLI_EGRESS_IDLE_SECONDS: int = 120
    CLI_EGRESS_MAX_LIFETIME_SECONDS: int = 6 * 3600
    # s4: reach checked destinations through an upstream HTTP proxy (a
    # corporate egress proxy): "" = direct; "http://[user:pass@]host:port";
    # "env" = the backend's HTTPS_PROXY/HTTP_PROXY; "assessment" =
    # AEGIS_ASSESSMENT_PROXY_URL. The pinning proxy still checks scope and
    # never-list and pins the address; it sends CONNECT <checked-ip>:<port>.
    CLI_EGRESS_UPSTREAM_PROXY: str = ""
    # s4: CONNECT by name and let the upstream resolve (for networks where
    # the backend cannot resolve public names). Weaker: the name is still
    # scope-checked but the address the upstream picks is not judged.
    CLI_EGRESS_UPSTREAM_RESOLVE: bool = False
    # s4: nuclei tcp ("network") and ssl templates run inside a CLI egress
    # job when every target is a checked address (nuclei dials exactly those
    # IP:port); platform nuclei scans add a tcp/ssl pass on the pinned
    # addresses of their name targets. websocket and javascript templates
    # stay excluded. Off: r2's behaviour (all four excluded in jobs).
    CLI_EGRESS_NUCLEI_NETWORK_TEMPLATES: bool = True
    # f7 (T11): default per-direction cap (bytes) on raw TCP (SOCKS) payload
    # kept as evidence blobs when an org turns capture on in its traffic
    # settings. The org value is clamped to AGENT_TCP_CAPTURE_MAX_BYTES.
    AGENT_TCP_CAPTURE_MAX_BYTES: int = 256 * 1024
    # s2 (T12): most an org may set for the per-datagram preview kept for
    # SOCKS UDP traffic (capture stays off until the org sets
    # udp_capture_bytes in its traffic settings).
    AGENT_UDP_CAPTURE_MAX_BYTES: int = 4096
    # Egress-guard export (GET /admin/sandbox/egress-guard): keep private
    # addresses of in-scope hosts in the allowlist (lab targets).
    AGENT_EGRESS_GUARD_ALLOW_PRIVATE: bool = False
    # f1: shared secret for GET /admin/sandbox/egress-guard/feed, the
    # endpoint the egress-guard sidecar (deploy/egress-guard/guard.sh) polls to
    # refresh its nftables sets. Empty = the feed is off (404). At least 24
    # characters. The feed covers every organization's live sessions (the
    # guard protects the one shared probe-egress), so treat it as a platform
    # operator credential.
    AGENT_EGRESS_GUARD_FEED_TOKEN: str = ""
    # Task-scoped stdio MCP servers in per-session containers (needs the
    # runner's docker backend, PROBE_SANDBOX_BACKEND=docker). Off by default.
    AGENT_MCP_CONTAINERS: bool = False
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
    # Planner decisions through the provider's native tool calling (a forced
    # submit_decision call validated against the decision schema) instead of
    # pulling a JSON object out of free text. Providers that do not support
    # tool binding fall back to the text format.
    AGENT_NATIVE_DECISION: bool = False
    # Read each tool's output in the planner's next decision instead of a
    # separate analysis model call, so a tool step costs one call, not two.
    AGENT_FOLD_OUTPUT_ANALYSIS: bool = False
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
    TELEGRAM_BOT_TOKEN: str = ""
    # Base URL of the web app, used for links in notifications (optional).
    PUBLIC_APP_URL: str = ""
    # Notification channels (notification_service.py): per-org Slack/Teams/
    # Discord/webhook/e-mail/Telegram destinations with filters, a delivery
    # log and retries. Additive: nothing is sent until an admin adds a channel.
    NOTIFICATION_CHANNELS_ENABLED: bool = True
    # Allow webhook/channel URLs on private networks (loopback, RFC 1918).
    # Link-local / cloud metadata addresses are refused regardless.
    NOTIFY_ALLOW_PRIVATE_TARGETS: bool = False
    # Default SMTP relay for e-mail channels that do not set their own.
    NOTIFY_SMTP_HOST: str = ""
    NOTIFY_SMTP_PORT: int = 587
    NOTIFY_SMTP_USERNAME: str = ""
    NOTIFY_SMTP_PASSWORD: str = ""
    NOTIFY_SMTP_FROM: str = ""
    # Inbound chat bridge (chat_bridge.py): Telegram long-polling worker that
    # accepts commands, steers and Allow/Deny approval presses from
    # allowlisted chats. Off by default: it is a remote control surface.
    CHAT_BRIDGE_ENABLED: bool = False
    CHAT_BRIDGE_POLL_TIMEOUT_SECONDS: int = 25
    # f4b: free text that reads as a question is answered through side
    # questions (read-only) instead of being sent to the run as a steer.
    # /ask and /steer force either path.
    CHAT_BRIDGE_ANSWER_QUESTIONS: bool = True
    # MCP server exposing the platform (mcp_platform_server.py) at
    # /api/v1/mcp/platform. Additive: requires an agent API key that carries
    # the mcp:read (and, to start runs, mcp:run) scope.
    MCP_SERVER_ENABLED: bool = True
    # Registered MCP servers (mcp_server_registry): the agent may call their
    # tools with mcp_registry_call. Additive: an admin must register a server.
    AGENT_MCP_REGISTRY_ENABLED: bool = True
    # Parity P8 (docs/parity/p8-workspace.md). Each is additive: nothing changes
    # until an admin adds an org skill, custom tool or prompt override, or an
    # operator uploads a file.
    AGENT_ORG_SKILLS_ENABLED: bool = True
    AGENT_SKILL_USAGE_ENABLED: bool = True
    AGENT_CUSTOM_TOOLS_ENABLED: bool = True
    # d1 (docs/parity/d1-interception-hardening.md, T53): autonomous runs with
    # agent_autonomous_auto_approve never auto-approve never-auto tools
    # (NEVER_AUTO_TOOLS / prefixes) or custom tool calls; those wait for a
    # person (or the AI reviewer). Default on; false restores the old behaviour.
    AGENT_AUTONOMOUS_NEVER_AUTO_HUMAN: bool = True
    AGENT_CUSTOM_PROMPTS_ENABLED: bool = True
    # f5 (docs/parity/f5-agent-definitions.md): org agent definitions
    # (built-in role changes, custom specialists, wrap-up) and tool catalog
    # overrides. Additive: nothing changes until an admin saves one.
    AGENT_DEFINITIONS_ENABLED: bool = True
    AGENT_TOOL_OVERRIDES_ENABLED: bool = True
    # User-created chat assistants (read-only tools; start_run only when an
    # admin grants it). Off by default.
    AGENT_CUSTOM_ASSISTANTS: bool = False
    # Workspace browser on top of the P13b session workspace
    # (AGENT_WORKSPACE_DIR, services/agent/workspace.py): chat attachments,
    # scripts the agent ran, mirrored sandbox task files, saved artifacts
    # (session_workspace.py). Per-file cap: AGENT_WORKSPACE_MAX_FILE_BYTES.
    AGENT_WORKSPACE_ENABLED: bool = True
    AGENT_WORKSPACE_MAX_SESSION_BYTES: int = 1024 * 1024 * 1024
    # f7: largest text file one write may store, for the operator write API
    # (PUT /agent/sessions/{id}/workspace/file) and the agent's
    # workspace_write_file. Every write is audited.
    AGENT_WORKSPACE_WRITE_MAX_BYTES: int = 1024 * 1024
    # f7 (E17): keep a per-run asset set (scope hosts, add_asset hosts,
    # hosts with recorded traffic, operator attach/detach) and widen
    # list_untested_assets inside a run to it. Additive: on by default.
    AGENT_RUN_ASSET_SET: bool = True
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
    # Lictor's scope pre-hook at the MCP chokepoint (every scanner call, also
    # those that do not come through the agent gate). m3: on by default and
    # backed by the shared org-scope check (tool_target_scope.lictor_hook);
    # AGENT_RUN_ORG_SCOPE off also turns it off.
    AGENT_ENFORCE_ORG_SCOPE: bool = True
    # m3: target files (-l / -iL / -dL / sqlmap -r ...) the agent's scanner
    # calls name are read (workspace only) and every target checked; a file
    # over either cap refuses the call.
    AGENT_TARGET_FILE_MAX_BYTES: int = 1024 * 1024
    AGENT_TARGET_FILE_MAX_TARGETS: int = 20000
    # m3: at API startup, re-check scan schedules' explicit targets against
    # their organization's scope and flag (never delete) out-of-scope ones.
    SCAN_SCHEDULE_SCOPE_STARTUP_CHECK: bool = True
    # s4: at API startup, re-check (once per asset) in-scope assets that
    # tldfinder (before m3) or the Android ingest (before q3) created, against
    # the organization's scope without their own coverage; out-of-scope ones
    # are marked in_scope=False with a reason (never deleted, audited).
    LEGACY_DISCOVERY_SCOPE_STARTUP_CHECK: bool = True
    # s3: agent runs stay inside the organization's approved scope
    # (app/services/target_scope.py): a run's scope keeps only hosts the org
    # scope covers (approved scope requests and target-gate exemptions are the
    # explicit exceptions), target-taking tools are refused outside it, and a
    # run cannot be launched or retargeted at an out-of-scope seed.
    AGENT_RUN_ORG_SCOPE: bool = True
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
    # q4: one OpenTelemetry GenAI span per model call (model, provider, tokens,
    # latency, finish reason, error type), sent only when an OTLP endpoint is
    # set. No prompt, response or thought text leaves the platform unless
    # AGENT_OTEL_CAPTURE_CONTENT is on (it also governs the thoughts in the
    # post-run replay export, which earlier versions sent by default).
    AGENT_OTEL_LLM_SPANS: bool = True
    AGENT_OTEL_CAPTURE_CONTENT: bool = False
    # q4 (P66): at startup, a read-only scan of encrypted settings and secrets
    # for values no configured key opens (rekey dry run, off the event loop).
    # Counts per table are logged and shown at GET /admin/key-rotation; with
    # STARTUP_SECRET_CHECK_STRICT a non-zero count stops startup.
    STARTUP_SECRET_CHECK: bool = True
    STARTUP_SECRET_CHECK_STRICT: bool = False
    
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
        # A refused secret (SECRET_KEY, runner tokens) is named, never echoed.
        hide_input_in_errors = True


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance."""
    return Settings()


settings = get_settings()



