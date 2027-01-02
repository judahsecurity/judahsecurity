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

# --- Agent org scope ---
# On by default: agent scanner tools may only target hosts registered as the
# calling org's assets (hosts, URL hosts, root domains, IP_RANGE assets and
# in-scope netblocks). Register a target as an asset before testing it.
# Turn off only on a single-tenant lab host doing ad-hoc recon.
# AGENT_ENFORCE_ORG_SCOPE=false

# --- Rate limiting ---
# On by default. Uses in-process memory storage (fine for a single backend
# worker). For multiple workers/instances, point at Redis so limits are shared.
RATE_LIMIT_ENABLED=true
# RATE_LIMIT_STORAGE_URI=redis://redis:6379
RATE_LIMIT_LOGIN=5/minute
RATE_LIMIT_REGISTER=5/hour
RATE_LIMIT_REFRESH=20/minute
# Per-IP ceiling across the whole API. Empty disables it.
RATE_LIMIT_GLOBAL=1200/minute
# Proxies whose X-Forwarded-For header is believed (IPs/CIDRs, comma-separated).
# The default covers loopback and private networks. Behind a CDN such as
# Cloudflare, append its published ranges, or all its visitors share one limit.
# TRUSTED_PROXIES=127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8
# Serve the interactive API docs at /api/docs (anonymous access; keep off in production)
ENABLE_API_DOCS=false

# --- Dashboard cache ---
# Seconds the prioritization funnel is cached in Redis, per organization. 0 = off.
FUNNEL_CACHE_SECONDS=60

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
# DEEPSEEK_MODEL=deepseek-v4-pro  (deepseek-chat is retired; deepseek-flash is the cheaper model)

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

# Telegram notifications (agent run finished / new finding). Create a bot with
# @BotFather, put the token in your secret store (never commit it). Each org then
# enables Telegram and lists its chat IDs under Settings -> Telegram Notifications.
# TELEGRAM_BOT_TOKEN=
# Web app URL used for links in notifications (optional)
# PUBLIC_APP_URL=https://prowl.example.com

# Planner tool docs: "index" (default, one line per tool, ~3.6k tokens; the
# agent calls describe_tools for details) or "full" (~15k tokens/step). The
# fixed prompt prefix is cached on Anthropic either way. Tools the agent reads
# with describe_tools keep their full docs in the prompt for the rest of the run.
# AGENT_TOOL_DOCS_MODE=index

# Lean run: code drives the pipeline (recon), then the hunt engine while it has
# something new, then verification and the report. The planner model runs only
# for operator steers. Needs AGENT_HUNT_ENGINE=true. Off by default.
# AGENT_LEAN_RUN=false
# Close coverage cells from recorded traffic (3+ distinct attack values of the
# cell's class sent to that parameter, no candidate) at most every N seconds;
# 0 turns it off and leaves coverage to record_surface_coverage.
# AGENT_COVERAGE_FROM_TRAFFIC_SECONDS=30
# Leads from recorded traffic, zero requests (passive_signals.py); leads only, never findings.
# AGENT_PASSIVE_SIGNALS=true

# Planner decisions through native tool calling (a forced submit_decision call
# checked against the decision schema) instead of JSON parsed out of text.
# Models that cannot bind tools keep answering in text.
# AGENT_NATIVE_DECISION=false
# Planner reads each tool's output in its next decision instead of a separate
# analysis model call: one model call per tool step instead of two. On by
# default; pilot mode keeps its separate analysis. Set false to restore the
# separate analysis call.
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

# Model-written probes and sandbox_shell: isolated (compose default) | off |
# inprocess (lab only). isolated runs probe-egress + probe-runner and needs two
# random tokens (openssl rand -hex 24); push-to-ec2.sh and quick-deploy.sh
# generate them when missing. See docs/AGENT_RELIABILITY_ROLLOUT.md.
# AGENT_CUSTOM_PROBE_MODE=isolated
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

## David (Rust agent) on the /agent page

David runs as its own service on the internal network. The backend starts its
runs and receives their events and findings, filed under the user's
organization.

On the production server, `scripts/update-server.sh` sets all of this up and
starts him whenever `.env` has a model key (`ANTHROPIC_API_KEY`,
`DEEPSEEK_API_KEY` or `OPENAI_API_KEY`). `DAVID_ENABLED=false` keeps him off. By hand, add to `.env`:

```bash
DAVID_SERVICE_URL=http://david:8790
DAVID_SERVICE_TOKEN=<24 or more random characters, e.g. openssl rand -hex 24>
```

then start it with `docker compose --profile david up -d david backend`.
Runs are saved in `./data/david-runs`, which is what lets them resume after a
restart, so keep that directory. David runs as user 10001 and must be able to
write there. Before the first start:

```bash
mkdir -p data/david-runs && sudo chown 10001 data/david-runs
```

`ANTHROPIC_API_KEY` is shared with the backend. Optional: `DAVID_MODEL`,
`DAVID_DECISION_MODEL`, `DAVID_LLM_CONFIG`, `DAVID_MAX_RUNS` (default 4).
See `david/README.md`.

To run David on DeepSeek instead of Claude, set all four:

```bash
DEEPSEEK_API_KEY=<your key>
DAVID_LLM_CONFIG=/etc/david/deepseek.json
DAVID_MODEL=deepseek-v4-pro
DAVID_DECISION_MODEL=deepseek-flash
```

On OpenAI:

```bash
OPENAI_API_KEY=<your key>
DAVID_LLM_CONFIG=/etc/david/openai.json
DAVID_MODEL=gpt-6.2-sol
DAVID_DECISION_MODEL=gpt-6-luna
```

On a local Ollama server (`OLLAMA_BASE_URL`, by default the Compose one). The
model must support tools and be pulled already; see `david/README.md` for the
memory it needs:

```bash
DAVID_LLM_CONFIG=/etc/david/ollama.json
DAVID_MODEL=<a model from "ollama list">
DAVID_DECISION_MODEL=<the same, or a smaller one>
```

To find blind vulnerabilities (SSRF, XXE or command injection that show nothing
in the response), give David an address targets can contact. nginx passes `/oob/`
on ports 80 and 443 to it:

```bash
DAVID_OOB_URL=http://<your domain>/oob
```

The targets under test must be able to reach that domain, and it must not be in
a run's scope. DNS callbacks: see "Callback server" in `david/README.md`.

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
