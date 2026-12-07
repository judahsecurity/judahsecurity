"""Fixed limits for agent runs.

These were settings once. They are tuned for the production deployment and are
not meant to be changed per install; deployment wiring (probe runner, source
root, price limit, org scope, extra guard rules) stays in app.core.config.
"""

# Planner loop
MAX_ITERATIONS = 100            # default ReAct iterations for a run
WS_MAX_ITERATIONS = 160         # interactive (WebSocket) runs
REST_MAX_ITERATIONS = 15        # REST requests stay under proxy timeouts
MAX_OUTPUT_TOKENS = 4096        # model response cap
PLAN_TIMEOUT_SECONDS = 90       # bound a queued planning call
PROMPT_CACHE_TTL = "5m"         # Anthropic prompt-cache lifetime

# Wall clock
REQUEST_TIMEOUT_SECONDS = 7200  # hard limit for one agent turn
TURN_BUDGET_SECONDS = 6900      # graceful wrap-up before the hard limit
FINAL_REPORT_RESERVE_SECONDS = 90
FINAL_REPORT_TIMEOUT_SECONDS = 60

# Tool output
TOOL_OUTPUT_MAX_CHARS = 20000   # truncation for model context
ANALYZE_MAX_CHARS = 8000        # output read by the per-step analysis
ANALYZE_TIMEOUT_SECONDS = 90    # per-step analysis must not stall a run
COMPACT_TRACE_STEPS = 24        # compact the trace past this many steps

# Tools
TOOL_HARD_TIMEOUT_SECONDS = 600
TOOL_WAIT_SECONDS = 120         # wait for a background tool before moving on
SPECIALIST_TURN_MULTIPLIER = 1.0

# External MCP servers (Burp/Caido)
MCP_CONNECT_TIMEOUT_SECONDS = 8.0
MCP_MAX_CONCURRENT_PER_SERVER = 4
MCP_MAX_CONCURRENT_TOTAL = 16
MCP_QUEUE_TIMEOUT_SECONDS = 30.0
MCP_BREAKER_FAILURES = 5
MCP_BREAKER_COOLDOWN_SECONDS = 60.0
