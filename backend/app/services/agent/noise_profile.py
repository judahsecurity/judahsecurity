"""Noise profile prompt block (g1, E54).

The egress governor (``egress_governor.py``) paces Prowl's own HTTP tools,
and probe-egress paces HTTP(S) that sandbox commands send through its proxy.
Neither can slow a scanner's own packet engine: nmap or masscan inside the
sandbox, or a scanner tool run with its default concurrency, goes as fast as
its flags allow. This module renders the active profile as a short,
code-owned prompt block with the rate flags to use per scanner, so the
commander and the specialists pass them.

The profile is the organization's runtime choice (Settings > Traffic,
``agent_traffic_settings.egress_profile``) or ``AGENT_EGRESS_PROFILE``.
``passthrough`` (the default) renders nothing, so prompts are unchanged
unless an operator picked a pacing profile. ``AGENT_NOISE_PROFILE_PROMPT``
(default on) turns the block off entirely.

Idea from ARTEX (agent/noise_profile.go); independent implementation and
wording; flag values derive from Prowl's own profile numbers.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

HEADER = "### Noise profile"
_NMAP_TIMING = {"quiet": "-T2", "balanced": "-T3", "aggressive": "-T4"}


def enabled() -> bool:
    try:
        from app.core.config import settings

        return bool(getattr(settings, "AGENT_NOISE_PROFILE_PROMPT", True))
    except Exception:
        return False


def render(profile: Any) -> str:
    """The block for one ``EgressProfile`` ("" for passthrough or no rate)."""
    name = str(getattr(profile, "name", "") or "")
    rate = float(getattr(profile, "rate_per_second", 0.0) or 0.0)
    if not name or name == "passthrough" or rate <= 0:
        return ""
    rps = max(1, int(rate + 0.5))
    conc = max(1, int(getattr(profile, "max_concurrent", 0) or 1))
    delay_s = round(1.0 / rps, 3)
    delay_ms = int(1000 / rps)
    jitter = int(getattr(profile, "jitter_ms", 0) or 0)
    timing = _NMAP_TIMING.get(name, "-T3")
    retries = 1 if name == "aggressive" else 2
    lines = [
        f"{HEADER}: {name} (operator setting, not target data)",
        f"Stay at or below {rps} requests per second per host with at most {conc} in flight"
        + (f" and about {jitter} ms of jitter" if jitter else "") + ". When you run a scanner, "
        "pass its rate flags exactly as below (in execute_* args or sandbox commands):",
        f"- nmap: {timing} --max-rate {rps} --max-retries {retries} (masscan: --rate {rps})",
        f"- nuclei: -rate-limit {rps} -c {conc} -bulk-size {conc}",
        f"- httpx: -rl {rps} -t {conc}",
        f"- katana: -rl {rps} -c {conc}",
        f"- ffuf: -rate {rps} -t {conc}",
        f"- feroxbuster: --rate-limit {rps} -t {conc}",
        f"- gobuster: --delay {delay_ms}ms -t {conc}",
        f"- sqlmap: --delay={delay_s} --threads=1",
        f"- dalfox: --delay {delay_ms} -w {conc}",
        f"- wpscan: --throttle {delay_ms} (forces one thread)",
        f"- any other tool: its own rate, delay or thread flags, at least {delay_ms} ms between "
        "requests",
        "Prowl's egress governor paces Prowl's own HTTP tools, and probe-egress paces HTTP(S) a "
        "sandbox command sends through its proxy (a request that would wait too long is refused "
        "with 429 \"egress pacing\", which wastes the scan). Raw scanners in the sandbox (nmap, "
        "masscan, other raw TCP/UDP) are NOT paced by Prowl's governor: these flags are the only "
        "brake. One scanner per host at a time; on 429 or 503 stop and back off; never raise "
        "the rate to finish sooner.",
    ]
    return "\n".join(lines)


def block_for(organization_id: Any = None) -> str:
    """The block for an organization's active profile ("" when off or passthrough).

    Uses the governor's cached org lookup, which never touches the database
    on the event loop."""
    if not enabled():
        return ""
    try:
        from app.services.agent.egress_governor import active_profile

        profile = active_profile(organization_id) if organization_id else active_profile()
    except Exception:
        logger.debug("noise profile unavailable", exc_info=True)
        return ""
    return render(profile)


__all__ = ["HEADER", "block_for", "enabled", "render"]
