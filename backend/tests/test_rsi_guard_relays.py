"""E58 (P14b): the RSI guard also covers the custom-tool relay."""

from app.services.agent.rsi_guard import WRITE_CAPABLE_TOOLS, refusal_for


def test_custom_tool_relay_is_checked():
    assert "custom_tool_call" in WRITE_CAPABLE_TOOLS
    refused = refusal_for("custom_tool_call", {"tool": "uploader",
                                               "params": {"path": "backend/app/services/agent/prompts.py"}})
    assert refused and refused["error"] == "rsi_guard"
    assert refusal_for("custom_tool_call", {"tool": "uploader", "params": {"path": "/tmp/x.txt"}}) is None
    # The workspace writer is confined to the session workspace and stays unchecked.
    assert "workspace_write_file" not in WRITE_CAPABLE_TOOLS
