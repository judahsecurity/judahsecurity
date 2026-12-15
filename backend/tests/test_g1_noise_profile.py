"""g1 (E54): the active egress profile rendered as a code-owned prompt block."""

from app.services.agent.egress_governor import PROFILES


def test_render_per_profile():
    from app.services.agent.noise_profile import HEADER, render

    assert render(PROFILES["passthrough"]) == ""
    quiet = render(PROFILES["quiet"])
    assert quiet.startswith(HEADER + ": quiet")
    for flag in ("nmap: -T2 --max-rate 2 --max-retries 2", "nuclei: -rate-limit 2 -c 2",
                 "httpx: -rl 2 -t 2", "ffuf: -rate 2 -t 2", "sqlmap: --delay=0.5 --threads=1",
                 "katana: -rl 2 -c 2", "feroxbuster: --rate-limit 2 -t 2"):
        assert flag in quiet, flag
    assert "NOT paced by Prowl's governor" in quiet
    aggressive = render(PROFILES["aggressive"])
    assert "-T4 --max-rate 25 --max-retries 1" in aggressive and "-c 10" in aggressive
    assert "--delay=0.04" in aggressive


def test_block_for_follows_org_profile_and_flag(monkeypatch):
    from app.core.config import settings
    from app.services.agent import egress_governor
    from app.services.agent.noise_profile import block_for

    monkeypatch.setattr(egress_governor, "org_profile_name", lambda org: "balanced")
    assert "Noise profile: balanced" in block_for(7)
    monkeypatch.setattr(egress_governor, "org_profile_name", lambda org: None)
    monkeypatch.setattr(settings, "AGENT_EGRESS_PROFILE", "passthrough")
    assert block_for(7) == ""
    monkeypatch.setattr(egress_governor, "org_profile_name", lambda org: "quiet")
    monkeypatch.setattr(settings, "AGENT_NOISE_PROFILE_PROMPT", False)
    assert block_for(7) == ""


def test_commander_extras_include_block(monkeypatch):
    from app.services.agent import egress_governor, prompt_overrides

    monkeypatch.setattr(egress_governor, "org_profile_name", lambda org: "quiet")
    monkeypatch.setattr(prompt_overrides, "override_for", lambda org, role: None)
    text, _override = prompt_overrides.commander_extras(7)
    assert "Noise profile: quiet" in text
    monkeypatch.setattr(egress_governor, "org_profile_name", lambda org: "passthrough")
    text, _override = prompt_overrides.commander_extras(7)
    assert "Noise profile" not in text
