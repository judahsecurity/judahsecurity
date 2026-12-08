"""The agent can find every registered tool and call it with the right arguments."""

import asyncio
import inspect
import re

import pytest

from app.services.agent.fireteam_service import _tool_contract
from app.services.agent.prompts import (
    CORE_TOOL_NAMES,
    TOOL_PHASE_MAP,
    all_tool_docs,
    get_phase_tools,
    render_tool_docs,
    tool_doc_entries,
)
from app.services.agent.tool_contracts import (
    tool_purpose,
    tool_signature,
    tool_signatures,
    undocumented_tool_index,
)
from app.services.agent.tools import ASMToolsManager

# Registered only when an optional API key is configured.
CONDITIONAL_TOOLS = {"web_search", "search_vulnx", "vulnx_query"}


@pytest.fixture(scope="module")
def registry():
    manager = ASMToolsManager.__new__(ASMToolsManager)
    return ASMToolsManager._register_tools(manager)


def _params(fn):
    params = inspect.signature(fn).parameters.values()
    return ({p.name for p in params},
            any(p.kind == p.VAR_KEYWORD for p in params))


def test_every_tool_says_what_it_is_for(registry):
    docs = all_tool_docs()
    missing = [name for name, fn in registry.items()
               if not tool_purpose(name, fn, docs.get(name, ""))]
    assert missing == []


def test_doc_examples_use_real_argument_names(registry):
    wrong = {}
    for name, doc in all_tool_docs().items():
        fn = registry.get(name)
        if fn is None or getattr(fn, "__name__", "") == "execute_mcp_tool":
            continue
        names, var_kw = _params(fn)
        used = set()
        for call in re.findall(rf"\b{re.escape(name)}\(([^)]*)\)", doc):
            used |= set(re.findall(r"(?:^|,)\s*([a-z_][a-z0-9_]*)\s*=", call))
        bad = sorted(u for u in used if u not in names and not var_kw)
        if bad:
            wrong[name] = bad
    assert wrong == {}


def test_phase_map_and_docs_name_only_real_tools(registry):
    assert sorted(set(TOOL_PHASE_MAP) - set(registry) - CONDITIONAL_TOOLS) == []
    assert sorted(set(all_tool_docs()) - set(registry) - CONDITIONAL_TOOLS) == []
    assert sorted(CORE_TOOL_NAMES - set(registry)) == []


def test_every_tool_is_callable_in_some_phase(registry):
    assert sorted(set(registry) - set(TOOL_PHASE_MAP)) == []


def test_signature_marks_required_arguments(registry):
    assert tool_signature("update_hypothesis", registry["update_hypothesis"]).startswith(
        "update_hypothesis(hypothesis_id, status"
    )
    assert tool_signature("execute_nuclei", registry["execute_nuclei"]) == "execute_nuclei(args)"
    assert tool_signature("nuclei_help", registry["nuclei_help"]) == "nuclei_help()"


def test_planner_index_shows_signatures_and_hidden_tools(registry):
    docs = get_phase_tools("exploitation")
    rendered = render_tool_docs(docs, "core", signatures=tool_signatures(registry))
    assert "- search_cve(cve_id" in rendered
    assert "  Call: update_hypothesis(hypothesis_id, status" in rendered
    hidden = undocumented_tool_index(
        registry, [n for n in registry if "exploitation" in TOOL_PHASE_MAP.get(n, [])],
        tool_doc_entries(docs),
    )
    assert "- scoped_csrf_assigned(" in hidden
    assert "token-less form POST" in hidden


def test_specialists_see_signature_and_purpose(registry):
    manager = ASMToolsManager.__new__(ASMToolsManager)
    manager.tools = registry
    line = _tool_contract(manager, "scoped_cors_probe_assigned")
    assert line.startswith("  - scoped_cors_probe_assigned(")
    assert "CORS origin reflection" in line


def test_describe_tools_adds_the_real_signature(registry):
    manager = ASMToolsManager.__new__(ASMToolsManager)
    manager.tools = registry
    out = asyncio.run(manager.describe_tools(["replay_http_request", "scoped_assessment_probe"]))
    assert "Call: replay_http_request(method?, url?" in out
    assert "sample_index" not in out
    assert "Call: scoped_assessment_probe(operation, body?)" in out
    assert "http_sqli_boolean" in out
