# Environment Configuration

Copy this to `.env` in your project root:

```bash
# =============================================================================
# ASM Platform - Environment Configuration
# =============================================================================

# Database
POSTGRES_USER=asm_user
POSTGRES_PASSWORD=CHANGE_ME_TO_A_SECURE_PASSWORD
POSTGRES_DB=asm_db
DB_PORT=5432

# Database, Redis, backend, Oracle, and optional admin ports bind to loopback by
# default. Set this only when a private network must reach them directly.
HOST_BIND_ADDRESS=127.0.0.1

# Backend
BACKEND_PORT=8000
SECRET_KEY=GENERATE_WITH_openssl_rand_hex_32
DEBUG=false

# Severity evaluation gap agent (LLM). When true, findings whose risk factors
# the rules could not measure are sent to the agent for proposals after they
# are scored; analysts still confirm every proposal. Off by default.
SEVERITY_AGENT_AUTO=false
SEVERITY_AGENT_WORKERS=2
# Severity worker: how often it re-scores findings whose inputs changed, and
# how often it re-scores every open finding regardless.
SEVERITY_EVAL_INTERVAL_SECONDS=60
SEVERITY_FULL_SWEEP_HOURS=24

# Frontend
# When running behind the bundled nginx + Let's Encrypt (recommended), leave
# NEXT_PUBLIC_API_URL EMPTY. The frontend will use window.location.origin in
# the browser and nginx will proxy /api/ to the backend.
# Only set this if you bypass nginx (e.g. http://YOUR_PUBLIC_IP:8000).
NEXT_PUBLIC_API_URL=
# FRONTEND_PORT is unused when nginx is running (nginx owns 80/443). Kept
# for backward compatibility if you re-enable the direct port publish in
# docker-compose.yml.
FRONTEND_PORT=80

# CORS Origins - IMPORTANT:
#   - With nginx + HTTPS: include https://YOUR_DOMAIN
#   - Without nginx: include http://YOUR_PUBLIC_IP and http://YOUR_PUBLIC_IP:8000
CORS_ORIGINS=["https://YOUR_DOMAIN","http://localhost"]

# =============================================================================
# HTTPS / Let's Encrypt (used by scripts/init-letsencrypt.sh and the nginx
# service in docker-compose.yml). DOMAIN must have an A record pointing at
# this server's public IP, and ports 80 + 443 must be open in the security
# group BEFORE running the bootstrap script.
# =============================================================================
DOMAIN=your.domain.com
LETSENCRYPT_EMAIL=you@example.com
# Set to 1 to use Let's Encrypt's STAGING server while testing (avoids hitting
# the strict production rate limits). Switch back to 0 and re-run the script
# with --force when you're ready for a real cert.
LETSENCRYPT_STAGING=0

# Redis
REDIS_PORT=6379

# =============================================================================
# Assessment evidence and OAST callbacks
# =============================================================================
# Compose supplies these production-safe defaults. Evidence and Interactsh
# session state are stored in private named volumes so backend/worker restarts
# do not discard callback correlation or proof artifacts.
AEGIS_INTERACTSH_RPC_ENABLED=true
AEGIS_INTERACTSH_RPC_TIMEOUT_SECONDS=35
AEGIS_EVIDENCE_DIR=/app/data/evidence
AEGIS_EVIDENCE_RETENTION_SECONDS=86400

# =============================================================================
# Auth hardening: CAPTCHA + rate limiting (brute-force / bot protection)
# =============================================================================

# --- CAPTCHA (login + registration) ---
# Disabled by default so local/dev logins work with no setup. Turn ON in prod.
# Provider-agnostic: "turnstile" (Cloudflare, recommended/free), "hcaptcha",
# or "recaptcha" (Google reCAPTCHA v2). The backend fails CLOSED when enabled,
# so if the verifier is unreachable the login is rejected.
#
# Cloudflare Turnstile setup (free):
#   1. https://dash.cloudflare.com → Turnstile → Add site
#   2. Add your domain (e.g. aegis.judahsecurity.io)
#   3. Copy the Site Key -> CAPTCHA_SITE_KEY (public, safe for the browser)
#      and the Secret Key -> CAPTCHA_SECRET_KEY (keep private)
CAPTCHA_ENABLED=false
CAPTCHA_PROVIDER=turnstile
CAPTCHA_SITE_KEY=
CAPTCHA_SECRET_KEY=

# --- Cloudflare WAF scanner whitelist ---
# Used by the Cloudflare WAF integration to create skip rules for scanner traffic.
# Comma-separated public egress IPs (or CIDRs) of your scanners/workers.
# ASM_SCANNER_EGRESS_IPS=203.0.113.10,198.51.100.0/24
# ASM_SCANNER_USER_AGENT=JudahSecurity-ASM-Scanner/1.0

# --- Bounded agent pilot ---
# Set this to the worker's actual static public egress IP before launching a
# bounded assessment from /agent. The pilot fails closed if it is missing.
# AEGIS_AGENT_EGRESS_IP=your.public.egress.ip
# REDIS_URL=redis://redis:6379/0

# --- Rate limiting ---
# On by default. Uses in-process memory storage (fine for a single backend
# worker). For multiple workers/instances, point at Redis so limits are shared.
RATE_LIMIT_ENABLED=true
# RATE_LIMIT_STORAGE_URI=redis://redis:6379
RATE_LIMIT_LOGIN=5/minute
RATE_LIMIT_REGISTER=5/hour
RATE_LIMIT_REFRESH=20/minute

# AWS Configuration (optional)
AWS_REGION=us-east-1
SQS_QUEUE_URL=

# ProjectDiscovery Cloud (optional - for Chaos subdomain dataset)
# Get API key at: https://cloud.projectdiscovery.io
PDCP_API_KEY=

# IPinfo network intelligence (optional deployment-wide fallback)
# Prefer adding a per-organization key in Settings -> API Keys -> IPinfo Core.
# Keep either form server-side; never expose it through NEXT_PUBLIC_* variables.
IPINFO_TOKEN=
# Optional override: ipinfo, ip-api, or whoisxml
# GEOLOCATION_PROVIDER=ipinfo
# Hosted-domain enrichment additionally requires an eligible IPinfo plan and
# is requested explicitly by the asset enrichment API.

# WPScan API token (optional but required for vulnerable plugin/theme CVE mapping).
# Free tier (25 req/day): https://wpscan.com/register
# Without this, `wpscan --enumerate vp` aborts instead of scanning.
WPSCAN_API_TOKEN=

# =============================================================================
# AI Agent Configuration (optional)
# =============================================================================

# AI Provider: anthropic, openai, deepseek, kimi, groq, or ollama.
# If the selected cloud key is unavailable, the agent tries another configured key.
# These keys also enable Katana AI secrets scan (set ai_secrets_scan: true in Katana scan config).
AI_PROVIDER=openai

# OpenAI Configuration
# Get API key at: https://platform.openai.com/api-keys
OPENAI_API_KEY=
OPENAI_MODEL=gpt-4o

# Anthropic/Claude Configuration (use API key from Console, NOT Cursor/Claude Code)
# Get key at: https://console.anthropic.com/ → API Keys (must start with sk-ant-)
ANTHROPIC_API_KEY=
ANTHROPIC_MODEL=claude-sonnet-4-6

# =============================================================================
# Aegis Vanguard (autonomous pentest agent + on-demand finding validator)
# Code lives in aegis-vanguard/. See aegis-vanguard/DEPLOYMENT.md.
# =============================================================================
# How the scanner worker revalidates findings:
#   native           — replay original detector / steps_to_reproduce on the
#                      scanner (nuclei template, TCP/HTTP probes). No Docker.
#   docker           — `docker run aegis-vanguard:latest` (needs CLI + sock)
#   subprocess       — run aegis-vanguard/validate_finding.py in-process
#   auto (default)   — native first; escalate to docker/subprocess if inconclusive.
#                      Agent findings are never re-confirmed by reachability alone.
AEGIS_VALIDATOR_MODE=auto
AEGIS_VANGUARD_IMAGE=aegis-vanguard:latest
# AEGIS_VANGUARD_PATH=/path/to/aegis-vanguard   # only for subprocess mode
# AEGIS_VALIDATE_MAX_TURNS=20
# AEGIS_VALIDATE_TIMEOUT=900
# Agent-side (also used inside the Vanguard container):
# AEGIS_MODEL=claude-sonnet-4-6
# AEGIS_LLM_BACKEND=auto
# AEGIS_GUARDRAILS=true
# AEGIS_TRACING=true
# Optional: write traces next to harness artifacts, and/or export redacted OTLP
# to a self-hosted Phoenix/Langfuse (never Langfuse Cloud — spans hold engagement data).
# AEGIS_TRACES_DIR=/tmp/aegis-traces
# OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:6006/v1/traces
# COMPOSE_PROFILES=observability
# If Anthropic/OpenAI credits run out, Vanguard retries on local Ollama when
# reachable (same OLLAMA_* vars as the platform agent; disable with
# OLLAMA_FALLBACK_ENABLED=false).
# DOCKER_SOCK=/var/run/docker.sock   # only needed for docker mode

# DeepSeek (OpenAI-compatible). Set AI_PROVIDER=deepseek to use it by default,
# or use "deepseek:<model>" in per-organization task_models.
# Get key at: https://platform.deepseek.com/
# DEEPSEEK_API_KEY=
# DEEPSEEK_MODEL=deepseek-chat

# Moonshot / Kimi (OpenAI-compatible). Optional. Provider string in task_models: "kimi"
# Get key at: https://platform.kimi.ai/
# Per-org keys can also be saved in Settings → API Keys (service name: kimi).
# MOONSHOT_API_KEY=
# KIMI_MODEL=kimi-k3

# Groq (OpenAI-compatible, free tier). Provider string: "groq"
# Get key at: https://console.groq.com/keys
# GROQ_API_KEY=
# GROQ_MODEL=llama-3.3-70b-versatile

# Local Ollama (no cloud key). Provider string: "ollama"
# Docker Compose (recommended on EC2): enable the ollama profile so the
# `ollama` + `ollama-init` services start and pull the model automatically.
#   COMPOSE_PROFILES=ollama
#   OLLAMA_BASE_URL=http://ollama:11434/v1
#   docker compose --profile ollama up -d
# Host / Docker Desktop instead: OLLAMA_BASE_URL=http://host.docker.internal:11434/v1
# Smaller instances: OLLAMA_MODEL=qwen2.5:7b  (~8 GB RAM). 14b needs ~12–16 GB.
# When a preferred cloud provider has no API key, OR a cloud call fails with
# credit/quota/billing errors OR an invalid API key
# (e.g. Anthropic "credit balance is too low" / "API key is invalid"),
# the agent falls back to Ollama if it is reachable
# (disable with OLLAMA_FALLBACK_ENABLED=false).
# COMPOSE_PROFILES=ollama
# OLLAMA_BASE_URL=http://ollama:11434/v1
# OLLAMA_MODEL=qwen2.5:14b
# OLLAMA_FALLBACK_ENABLED=true

# Per-task model routing (bring-your-own-key):
#   These env vars are the GLOBAL default keys/models. Each organization can
#   override provider + model per task (reasoning / offensive / report) and
#   supply its own encrypted keys via Settings → API Keys (or the API-config
#   store) — see the "agent" module in project settings
#   ("task_models": {"offensive": "anthropic:claude-sonnet-4-6",
#                    "reasoning": "groq:llama-3.3-70b-versatile", ...}).
#   Provider keys are only ever handed to the model SDK; they are never placed
#   into prompts, tool output, or agent state.

# Optional: Tavily API for agent web search (CVE/exploit research, RedAmon-style)
# Get key at: https://tavily.com (free tier available)
# TAVILY_API_KEY=

# Agent LLM max output tokens (default 4096; increase for long answers, e.g. 8192, 16384, 64000)
# AGENT_MAX_OUTPUT_TOKENS=4096

# Agent tool output truncation (chars passed to LLM; default 20000)
# AGENT_TOOL_OUTPUT_MAX_CHARS=20000

# Long scanners (nuclei, nmap, ffuf, sqlmap, ...) are waited on this many seconds
# once running; still running -> they continue in the background (same hard cap)
# and the agent gets an execution_id for wait/cancel_tool_execution. 0 disables.
# AGENT_TOOL_WAIT_SECONDS=120

# Platform audit log (logins, settings, approvals, exports, user changes).
# AUDIT_ENABLED=true
# AUDIT_RETENTION_DAYS=365

# Notifications (agent run finished / new finding / agent needs input). Channels
# this deployment allows; each org then enables its own under Settings ->
# Notifications. Slack and webhook URLs and the webhook signing secret are
# entered there by an org admin, stored encrypted, and never shown again.
# NOTIFICATION_CHANNELS=telegram,slack,email,webhook
# Telegram: create a bot with @BotFather, put the token in your secret store
# (never commit it); orgs list their chat IDs.
# TELEGRAM_BOT_TOKEN=
# Email (STARTTLS); orgs list their recipients.
# SMTP_HOST=smtp.example.com
# SMTP_PORT=587
# SMTP_USER=
# SMTP_PASSWORD=
# SMTP_FROM=notifications@example.com
# Two-way chat bridge: linked people check runs, answer David's questions,
# decide approvals and pause/stop runs from chat. Each transport is off until
# its secret is set. Telegram: register the webhook with this secret_token:
#   curl "https://api.telegram.org/bot$TELEGRAM_BOT_TOKEN/setWebhook" \
#     -d url=https://judah.example.com/api/v1/chat-bridge/telegram -d secret_token=$TELEGRAM_WEBHOOK_SECRET
# Slack: create an app with a slash command (/judah) pointing at
#   https://judah.example.com/api/v1/chat-bridge/slack/command, and set its signing secret.
# TELEGRAM_WEBHOOK_SECRET=
# SLACK_SIGNING_SECRET=
# Web app URL used for links in notifications (optional)
# PUBLIC_APP_URL=https://prowl.example.com

# Planner tool docs: "full" (default, ~15k tokens/step) or "index" (one line per
# tool, ~3.6k tokens; the agent calls describe_tools for details). The fixed
# prompt prefix is cached on Anthropic either way. Benchmark before switching.
# Tools the agent reads with describe_tools keep their full docs in the prompt
# for the rest of the run.
# AGENT_TOOL_DOCS_MODE=full

# Planner decisions through native tool calling (a forced submit_decision call
# checked against the decision schema) instead of JSON parsed out of text.
# Models that cannot bind tools keep answering in text.
# AGENT_NATIVE_DECISION=false
# Planner reads each tool's output in its next decision instead of a separate
# analysis model call: one model call per tool step instead of two. Pilot mode
# keeps its separate analysis.
# AGENT_FOLD_OUTPUT_ANALYSIS=false

# Tool guard: regex block-list checked before any agent tool runs, on top of
# scope. The default rule blocks government/military domains (.gov, .mil,
# gov.<cc>); set DEFAULT_RULES=false only for engagements authorized against them.
# Extra rules: JSON list of {"name","pattern","reminder","enabled"}.
# AGENT_TOOL_GUARD_ENABLED=true
# AGENT_TOOL_GUARD_DEFAULT_RULES=true
# AGENT_TOOL_GUARD_RULES=[{"name":"no-prod","pattern":"prod\\.example\\.com"}]

# External MCP (Burp/Caido) isolation: concurrency limits, slot wait, and a
# per-server circuit breaker on transport failures.
# AGENT_MCP_MAX_CONCURRENT_PER_SERVER=4
# AGENT_MCP_MAX_CONCURRENT_TOTAL=16
# AGENT_MCP_QUEUE_TIMEOUT_SECONDS=30
# AGENT_MCP_BREAKER_FAILURES=5
# AGENT_MCP_BREAKER_COOLDOWN_SECONDS=60

# David: goal-driven planner/worker agent (mode "david"; docs/DAVID_AGENT.md).
# Off by default; the /agent route rejects mode=david until enabled. Budgets are
# per run: tokens are measured from real model calls; a resumed run continues
# on what remains. The session price limit (price_limit_usd) also stops a run.
# AGENT_DAVID_ENABLED=false
# AGENT_DAVID_RUN_TOKEN_BUDGET=1500000
# AGENT_DAVID_RUN_TURN_BUDGET=120
# AGENT_DAVID_MAX_ROUNDS=40
# AGENT_DAVID_MAX_CONCURRENCY=3
# Worker path: "generic" (David's own worker: cited facts, bound-traffic
# findings), "dispatch" (fireteam_dispatch, leased coverage cells) or "direct".
# AGENT_DAVID_WORKER_PATH=dispatch
# AGENT_DAVID_WORKER_MAX_TURNS=12
# Verify and file findings on the platform. On: a goal needs a platform finding.
# Off: the core's bound-traffic proof is enough.
# AGENT_DAVID_PUBLISH=true
# Wall-clock limit per run in seconds (0 = none). Extend a run with
# POST /agent/david/{session_id}/extend {"seconds": N}.
# AGENT_DAVID_TIME_LIMIT_SECONDS=3600
# Scheduler: "waves" (plan, run a wave, repeat) or "events" (continuous
# workers; the planner wakes on graph changes or every heartbeat seconds).
# AGENT_DAVID_SCHEDULER=waves
# AGENT_DAVID_PLANNER_HEARTBEAT_SECONDS=600
# Capability ledger: shadow (record gaps), enforce (hold intents) or off.
# AGENT_DAVID_CAPABILITY_MODE=shadow
# Cross-run lessons from earlier runs on the same host: off, shadow (select
# and log only) or inject (also show them to the planner and workers).
# AGENT_DAVID_LESSONS=shadow
# Coverage ledger (surface x risk class): off, track (record and report) or
# enforce (a coverage goal keeps the run open until every cell is examined,
# ruled out with a reason, or waived by the operator).
# AGENT_DAVID_COVERAGE=track
# Read-only target fingerprint (title, server, redirects, /login /signup /app
# /docs) recorded as a fact before the first plan.
# AGENT_DAVID_FINGERPRINT=true
# Folded-branch digests: llm (a background model call writes a synthesis)
# or deterministic (rule-based summary only).
# AGENT_DAVID_DIGESTS=llm
# Scope growth: subdomains (the planner may add up to 10 subdomains it found
# in this run's tool output, under an in-scope domain, resolving to public
# addresses only) or off.
# AGENT_DAVID_SCOPE_GROWTH=subdomains
# The run's persistent browser: workers drive it across turns; the operator
# can watch it live and take over to solve a CAPTCHA or enter a one-time code.
# AGENT_DAVID_BROWSER=true
# AGENT_DAVID_BROWSER_OPERATOR_TIMEOUT=900
# Connect-time egress guard: a scoped host name must resolve to public
# addresses (unless that exact IP is scoped, or the host is listed below);
# cloud metadata addresses are always refused; every redirect hop is
# scope-checked. david (David runs), all (all assessment traffic) or off.
# AGENT_DNS_GUARD=david
# AGENT_DNS_GUARD_PRIVATE_HOSTS=intranet.example.com,staging.corp.local
# Prowl's mapping steps (crawl, recon, brain sync) run before each plan.
# AGENT_DAVID_MAP_SURFACE=true
# AGENT_DAVID_MAP_MAX_STEPS=30

# Untrusted-data boundary: frame all target-derived text between nonce-tagged
# markers before any model reads it (agent, specialists, David's planner).
# AGENT_UNTRUSTED_BOUNDARY=true

# Chromium's sandbox is on for every assessment browser. Disable only for a
# container runtime that cannot support it (prefer fixing seccomp/userns).
# Processes running as root cannot sandbox and run without it, with a warning.
# AEGIS_BROWSER_DISABLE_SANDBOX=false

# Agent request timeout in seconds (default 3600). WebSocket hunts use this too —
# 11 minutes is too short for crawl + fireteam on a live app.
# AGENT_REQUEST_TIMEOUT_SECONDS=3600
# AGENT_TURN_BUDGET_SECONDS=1800

# Agent max iterations per REST request (default 15; increase for longer tool chains)
# AGENT_REST_MAX_ITERATIONS=15

# Where LangGraph keeps agent run checkpoints: memory (default; lost on restart)
# or postgres (stored in DATABASE_URL, so a run paused for approval/a question or
# cut off mid-run resumes after a backend restart). Tables are created at startup.
# AGENT_CHECKPOINTER=memory

# Prowl hunting behavior (on by default in docker-compose.yml; see
# docs/AGENT_RELIABILITY_ROLLOUT.md). Roll back with strict / false.
# AGENT_STEERING_MODE=advisory
# AGENT_STEERING_FREE_TURNS=2
# AGENT_HUNT_DISCIPLINE_PROMPT=true

# Model-written probe scripts: off (default) | isolated | inprocess (lab only).
# isolated needs `docker compose --profile probe-sandbox` and two random tokens
# (openssl rand -hex 24). See docs/AGENT_RELIABILITY_ROLLOUT.md.
# AGENT_CUSTOM_PROBE_MODE=off
# AGENT_PROBE_RUNNER_TOKEN=
# PROBE_RUNNER_TOKEN=

# =============================================================================
# Neo4j Graph Database (optional - for asset relationship modeling)
# =============================================================================

# Enable with: COMPOSE_PROFILES=graph docker compose up -d
# The backend also needs the Bolt URI; starting the profile alone is not enough.
NEO4J_URI=bolt://neo4j:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=neo4j_password
NEO4J_HTTP_PORT=7474
NEO4J_BOLT_PORT=7687

# =============================================================================
# GitHub Secret Scanning (optional)
# =============================================================================

# GitHub Personal Access Token for secret scanning
# Create at: https://github.com/settings/tokens
GITHUB_TOKEN=

# =============================================================================
# Scanner Performance Tuning (optional)
# =============================================================================

# Max concurrent scans the worker can process (default 5)
# MAX_CONCURRENT_SCANS=5

# Scanner poll interval in seconds (default 10)
# POLL_INTERVAL=10

# Port scan rate for Masscan (packets/sec, default 2000)
# PORT_SCAN_RATE=2000

# Nuclei rate limit (requests/sec, default 300)
# NUCLEI_RATE_LIMIT=300

# Schedule check interval in seconds (default 60)
# SCHEDULE_CHECK_INTERVAL=60

```

## Production example (HTTPS + single domain)

For a deployment like `https://aegis.judahsecurity.io`:

```bash
# Database
POSTGRES_USER=asm_user
POSTGRES_PASSWORD=CHANGE_ME_SECURE_PASSWORD
POSTGRES_DB=asm_db

# Security - generate: openssl rand -hex 32
SECRET_KEY=your-generated-secret-key

# Frontend / API (use your real domain)
NEXT_PUBLIC_API_URL=https://aegis.judahsecurity.io
CORS_ORIGINS=["https://aegis.judahsecurity.io"]

# Auth hardening — enable CAPTCHA to stop credential brute-forcing.
# Keys from Cloudflare dashboard → Turnstile (see main config block above).
CAPTCHA_ENABLED=true
CAPTCHA_PROVIDER=turnstile
CAPTCHA_SITE_KEY=0x4AAAAAAA_your_site_key
CAPTCHA_SECRET_KEY=0x4AAAAAAA_your_secret_key

# Ports
BACKEND_PORT=8000
FRONTEND_PORT=80

# AWS (one entry each)
SQS_QUEUE_URL=https://sqs.us-east-1.amazonaws.com/YOUR_ACCOUNT_ID/asm-scan-jobs
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=your_iam_access_key
AWS_SECRET_ACCESS_KEY=your_iam_secret_key

# ProjectDiscovery Cloud (one entry)
PDCP_API_KEY=your-pdcp-key

# AI Agent
AI_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-ant-api03-your-key-from-console-anthropic

# Neo4j (if using graph)
NEO4J_URI=bolt://neo4j:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=your_neo4j_password
```

- No duplicate variables (e.g. only one `SQS_QUEUE_URL`, one `PDCP_API_KEY`).
- `CORS_ORIGINS` must be valid JSON (one string or list of strings).
- After editing `.env`, run `docker compose restart backend` (or `sudo docker compose restart backend` on the server).

---

## Quick Setup

Use the auto-configure script instead:

```bash
chmod +x scripts/quick-deploy.sh
./scripts/quick-deploy.sh
```

This automatically:
- Detects your public IP
- Generates secure passwords
- Configures CORS
- Builds and starts all services

---

## Troubleshooting: 401 invalid x-api-key (Anthropic/Claude)

If the AI agent returns **Error code: 401 - invalid x-api-key**:

1. **Use the correct key**  
   The app needs an **Anthropic API key** from [console.anthropic.com](https://console.anthropic.com) → **API Keys** (create/copy there).  
   Do **not** use a key from Cursor, “Claude for Code,” or other products — those are not valid for the Claude API.

2. **Check key format**  
   The key must start with `sk-ant-` (e.g. `sk-ant-api03-...`). If it doesn’t, you’re likely using the wrong type of key.

3. **Fix .env**  
   In the project root `.env` (same folder as `docker-compose.yml`):
   - Use one line: `ANTHROPIC_API_KEY=sk-ant-api03-your-key-here`
   - No space after `=`, no extra quotes unless the key contains spaces
   - No leading/trailing spaces or line breaks in the key

4. **Restart backend**  
   After changing `.env`: `docker compose restart backend` (or on AWS: `sudo docker compose restart backend`).

5. **Create a new key**  
   In [Anthropic Console](https://console.anthropic.com) → API Keys, create a new key and replace the value in `.env` in case the previous one was revoked or incorrect.

---

## Troubleshooting: Agent not running when key is configured

If you set `ANTHROPIC_API_KEY` (or `OPENAI_API_KEY`) but the Agent page still shows "Agent is not available":

1. **Restart the backend after adding the key**  
   The backend reads env vars only at startup. After editing `.env`, run:
   ```bash
   docker compose up -d backend
   ```
   On AWS (EC2): `cd /opt/asm` then the same command with `sudo` if needed.

2. **Use the correct `.env` and variable name**  
   - The `.env` file must be in the **same directory as `docker-compose.yml`** (e.g. project root or `/opt/asm` on the server).
   - Variable must be exactly: `ANTHROPIC_API_KEY=sk-ant-api03-...` (no space around `=`; no typo like `ANTHROPIC_KEY`).

3. **Use an Anthropic API key, not Cursor/Claude Code**  
   Get the key from [Anthropic Console → API Keys](https://console.anthropic.com). Keys from Cursor or "Claude Code" are not valid for this API. Valid keys start with `sk-ant-`.

4. **Confirm the key is in the container**  
   On the server:
   ```bash
   sudo docker exec asm_backend env | grep ANTHROPIC
   ```
   You should see `ANTHROPIC_API_KEY=sk-ant-...` (the value is shown). If it’s missing or empty, fix `.env` and restart the backend.

5. **Check the Agent page message**  
   After the latest frontend/backend updates, the Agent page shows a hint when the agent is unavailable (e.g. "Set ANTHROPIC_API_KEY in .env and restart the backend") or the error from the status request (e.g. network or auth). Use that to narrow down the issue.

---

## Troubleshooting: 504 Gateway Timeout (Agent)

If the agent shows **Request failed with status code 504**:

- **Cause:** A reverse proxy (nginx, ALB, Cloudflare, etc.) in front of the backend stopped waiting for the response. Agent requests can take a long time (LLM calls plus tool runs). Many proxies default to 60 seconds.
- **What to do:** Increase the proxy’s timeout for the API (or at least for agent paths).

  **Nginx** (in the `location` that proxies to the backend):
  ```nginx
  proxy_connect_timeout 300s;
  proxy_send_timeout 300s;
  proxy_read_timeout 300s;
  ```
  Use 300–600 seconds for the agent; you can use a longer timeout only for `/api/v1/agent/` if you prefer.

  **AWS Application Load Balancer:**  
  ALB idle timeout defaults to 60 seconds. Increase it (e.g. to 300 seconds):
  - Console: EC2 → Load Balancers → your ALB → Attributes → Idle timeout.
  - CLI: `aws elbv2 modify-load-balancer-attributes --load-balancer-arn <ARN> --attributes Key=idle_timeout.timeout_seconds,Value=300`

  **Cloudflare / other CDN:**  
  Increase the proxy timeout in the dashboard (e.g. 300s) or use a “stream”/passthrough so the CDN doesn’t time out long requests.

  After changing the proxy, reload nginx or wait for ALB changes to apply, then try the agent again.

---

## Troubleshooting: 529 / Overloaded (Agent)

If the agent shows **Error code: 529** or **overloaded_error / "Overloaded"**:

- **Cause:** Anthropic’s API is temporarily overloaded and is rejecting requests.
- **What to do:** Wait a few minutes and try again. The app now shows a friendly message: *"The AI provider (Anthropic/Claude) is temporarily overloaded. Please try again in a few minutes."*
- **Optional:** You can switch to OpenAI by setting `AI_PROVIDER=openai` and `OPENAI_API_KEY` in `.env` so the agent uses GPT instead when Claude is overloaded.
