"""Tool RAG: rank the planner's tools by relevance; nothing becomes unreachable."""

import asyncio

from app.services.agent import tool_rag
from app.services.agent.prompts import (
    CORE_TOOL_NAMES, TOOL_RAG_REST_HEADING, all_tool_docs, get_phase_tools, render_tool_docs,
    tool_doc_entries,
)


def test_bm25_prefers_the_tool_named_for_the_task():
    docs = {
        "test_jwt": "Probe JWT tokens: alg none, weak HMAC secret, kid injection.",
        "execute_sqlmap": "Run sqlmap against one parameter for SQL injection.",
        "query_ports": "Query open ports and services.",
    }
    ranked = [name for name, _ in tool_rag.rank("jwt alg none token", docs)]
    assert ranked[0] == "test_jwt"
    assert tool_rag.rank("", docs) == []
    assert tool_rag.select("sql injection parameter", docs, 1, always={"query_ports"}) == \
        frozenset({"execute_sqlmap", "query_ports"})


def test_index_keeps_selected_tools_and_names_the_rest():
    phase_docs = get_phase_tools("exploitation")
    entries = tool_doc_entries(phase_docs)
    keep = tool_rag.select("graphql introspection schema", entries, 5,
                           always=CORE_TOOL_NAMES)
    full_index = render_tool_docs(phase_docs, "index")
    rag_index = render_tool_docs(phase_docs, "index", keep_index=keep)
    assert len(rag_index) < len(full_index)
    assert TOOL_RAG_REST_HEADING in rag_index
    # Every tool is still named somewhere in the prompt.
    for name in entries:
        assert name in rag_index, name
    assert render_tool_docs(phase_docs, "index", keep_index=None) == full_index


def test_run_query_reads_objective_phase_and_latest_steps():
    steps = [{"thought": "old", "tool_name": "x"}] * 3 + [
        {"thought": "the login returns a JWT", "tool_name": "execute_curl"}]
    query = tool_rag.run_query("Assess app.test", "exploitation", steps, max_steps=1)
    assert "JWT" in query and "exploitation" in query and "old" not in query


def test_search_tools_reaches_the_whole_catalog():
    from app.services.agent.tools import ASMToolsManager

    out = asyncio.run(ASMToolsManager.search_tools(None, query="screenshot vision"))
    assert "analyze_screenshot" in out.splitlines()[0]
    assert "No tool matches" in asyncio.run(ASMToolsManager.search_tools(None, query="zzzqqq"))
    assert all(line.startswith("- ") for line in out.splitlines())
    assert len(all_tool_docs()) > 100


def test_search_tools_is_registered_free_and_phased():
    from app.services.agent.confirmation_service import READONLY_TOOLS
    from app.services.agent.prompts import TOOL_PHASE_MAP

    assert TOOL_PHASE_MAP["search_tools"] == ["informational", "exploitation", "post_exploitation"]
    assert "search_tools" in READONLY_TOOLS
