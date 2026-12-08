"""How the planner and specialists learn to call each registered tool.

Every tool gets a call signature generated from its code, so the arguments
the model sees always match what the function accepts, and a one-line
purpose taken from its prompt doc or docstring. Tools without a prompt doc
are still listed, so none is invisible to the planner.
"""

from __future__ import annotations

import inspect
from typing import Any, Callable, Dict, Iterable, Optional

PURPOSE_CHARS = 160


def _is_mcp_wrapper(fn: Any) -> bool:
    return getattr(fn, "__name__", "") == "execute_mcp_tool"


def _cli_name(tool_name: str) -> str:
    for prefix in ("execute_",):
        if tool_name.startswith(prefix):
            return tool_name[len(prefix):]
    return tool_name[: -len("_help")] if tool_name.endswith("_help") else tool_name


def tool_signature(tool_name: str, fn: Optional[Callable]) -> str:
    """``name(arg, optional?)`` from the registered callable; required args have no ``?``."""
    if tool_name == "execute_browser":
        # The adapter takes an actions list and serializes it itself; asking the
        # model to hand-escape JSON produced invalid browser calls.
        return 'execute_browser(actions=[{"action":"navigate","url":"..."},{"action":"get_source"}])'
    if tool_name == "execute_curl":
        from aegis_praetorium.censor import curl_arg_contract

        return f"execute_curl(args: {curl_arg_contract()})"
    if not callable(fn):
        return tool_name
    if _is_mcp_wrapper(fn):
        return f"{tool_name}()" if tool_name.endswith("_help") else f"{tool_name}(args)"
    try:
        parameters = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return tool_name
    names = []
    for parameter in parameters:
        if parameter.name == "self" or parameter.kind in (
            inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD,
        ):
            continue
        optional = "?" if parameter.default is not inspect.Parameter.empty else ""
        names.append(f"{parameter.name}{optional}")
    return f"{tool_name}({', '.join(names)})"


def _first_sentence(text: str) -> str:
    text = " ".join((text or "").split())
    for end in (". ", "! ", "? "):
        cut = text.find(end)
        if 0 < cut < PURPOSE_CHARS:
            return text[: cut + 1]
    return text[:PURPOSE_CHARS].rstrip() + ("…" if len(text) > PURPOSE_CHARS else "")


def tool_purpose(tool_name: str, fn: Optional[Callable], doc_line: str = "") -> str:
    """One sentence saying what the tool is for."""
    if doc_line:
        from app.services.agent.prompts import _TOOL_LINE

        first = doc_line.splitlines()[0].strip()
        match = _TOOL_LINE.match(first)
        if match and match.group(2).strip():
            return _first_sentence(match.group(2))
    if callable(fn) and _is_mcp_wrapper(fn):
        cli = _cli_name(tool_name)
        if tool_name.endswith("_help"):
            return f"Show {cli} usage and flags before calling execute_{cli}."
        return f"Run {cli} against in-scope targets; pass its CLI flags as one args string."
    doc = inspect.getdoc(fn) if callable(fn) else ""
    first = (doc or "").split("\n\n")[0]
    return _first_sentence(first) if first.strip() else ""


def tool_contract_line(tool_name: str, fn: Optional[Callable], doc_line: str = "") -> str:
    purpose = tool_purpose(tool_name, fn, doc_line)
    signature = tool_signature(tool_name, fn)
    return f"{signature}: {purpose}" if purpose else signature


def tool_signatures(registry: Dict[str, Callable]) -> Dict[str, str]:
    return {name: tool_signature(name, fn) for name, fn in (registry or {}).items()}


def undocumented_tool_index(
    registry: Dict[str, Callable], names: Iterable[str], documented: Iterable[str],
) -> str:
    """Index lines for allowed tools that have no prompt doc, so none is hidden."""
    documented = set(documented)
    lines = [
        f"- {tool_contract_line(name, registry.get(name))}"
        for name in sorted(set(names))
        if name not in documented and name in (registry or {})
        # <cli>_help tools share one doc line: "every execute_<cli> has <cli>_help()".
        and not name.endswith("_help")
    ]
    if not lines:
        return ""
    return "\n\n### More tools (call describe_tools for details)\n" + "\n".join(lines)
