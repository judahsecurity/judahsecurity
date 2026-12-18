"""s4: scope close-out (services with no unscoped fallback, legacy discovery
assets re-checked, nuclei network templates on pinned addresses)."""

import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"


def _calls_inside_with(tree, func_name, ctx_marker):
    """Calls to ``func_name`` and whether each sits inside a ``with`` whose
    context expression mentions ``ctx_marker``."""
    out = []

    def visit(node, held):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            text = " ".join(ast.unparse(i.context_expr) for i in node.items)
            held = held or ctx_marker in text
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == func_name:
            out.append((node.lineno, held))
        for child in ast.iter_child_nodes(node):
            visit(child, held)

    visit(tree, False)
    return out


def test_worker_llm_red_team_scan_runs_under_the_org_scope():
    tree = ast.parse((APP / "workers" / "scanner_worker.py").read_text())
    handler = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)
                   and n.name == "handle_llm_red_team")
    calls = _calls_inside_with(handler, "run_scan", "_org_platform_scope")
    assert calls and all(held for _line, held in calls), calls


def test_agent_llm_red_team_tool_runs_under_the_run_policy():
    tree = ast.parse((APP / "services" / "agent" / "tools.py").read_text())
    tool = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef)
                and n.name == "execute_llm_red_team")
    calls = _calls_inside_with(tool, "run_scan", "_platform_fetch_policy")
    assert calls and all(held for _line, held in calls), calls
