"""Tiny stdio MCP server for the live container tests (P22).

Built on the official MCP Python SDK so the bridge is exercised against a real
protocol implementation, not a hand-rolled one.
"""

import os
import socket

from mcp.server.mcpserver import MCPServer

server = MCPServer("prowl-echo")


@server.tool()
def echo(text: str) -> str:
    """Return the text unchanged."""
    return text


@server.tool()
def add(a: int, b: int) -> int:
    """Add two integers."""
    return a + b


@server.tool()
def sandbox_facts() -> dict:
    """What the container sees: uid, writable root, outbound network."""
    facts = {"uid": os.getuid()}
    try:
        with open("/rootfs-write-test", "w"):
            pass
        facts["rootfs_writable"] = True
    except OSError:
        facts["rootfs_writable"] = False
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=3).close()
        facts["network"] = "reachable"
    except OSError as exc:
        facts["network"] = f"blocked: {exc.strerror or type(exc).__name__}"
    return facts


if __name__ == "__main__":
    server.run("stdio")
