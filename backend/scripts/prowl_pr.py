#!/usr/bin/env python3
"""Headless, diff-scoped Prowl source scan for pull requests.

Scans only the files a pull request changes, maps each hit to the HTTP route
that reaches it where the code declares one, and writes SARIF for GitHub code
scanning. Runs without the platform (no database, broker or model key).

Exit codes, for gating a merge:
  0  no lead at or above --fail-on
  1  fatal error (semgrep missing, git diff failed, bad arguments)
  2  at least one lead at or above --fail-on

Example (GitHub Actions, after a checkout with fetch-depth: 0):
  python backend/scripts/prowl_pr.py --source . --base origin/${{ github.base_ref }} \\
      --sarif prowl.sarif --fail-on high

Results are static leads. A source-aware agent run (source_ref plus the live
target) is what proves them; see docs/SOURCE_AWARE_PROWL.md.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.services.agent import source_leads  # noqa: E402

_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class _CIArgumentParser(argparse.ArgumentParser):
    """Keep CLI usage errors distinct from the findings exit code (2)."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def main(argv=None) -> int:
    parser = _CIArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", default=".", help="repository checkout (default: .)")
    parser.add_argument("--base", default="", help="diff base ref; omit to scan the whole tree")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--config", default="p/default", help="semgrep config (default: p/default)")
    parser.add_argument("--sarif", default="", help="write SARIF 2.1.0 here")
    parser.add_argument("--json", dest="json_out", default="", help="write raw leads JSON here")
    parser.add_argument("--fail-on", choices=sorted(_RANK, key=_RANK.get), default="high")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--whole-files", action="store_true",
                        help="with --base, report every lead in changed files, not only changed lines")
    args = parser.parse_args(argv)

    source_dir = str(Path(args.source).resolve())
    if not Path(source_dir).is_dir():
        print(f"prowl-pr: {source_dir} is not a directory", file=sys.stderr)
        return 1
    if not source_leads.semgrep_available():
        print("prowl-pr: semgrep is not installed (pip install semgrep)", file=sys.stderr)
        return 1

    paths = None
    ranges = None
    if args.base:
        try:
            paths = source_leads.changed_files(source_dir, args.base, head=args.head)
            if paths and not args.whole_files:
                ranges = source_leads.changed_lines(source_dir, args.base, head=args.head)
        except (RuntimeError, OSError) as exc:
            print(f"prowl-pr: {exc}", file=sys.stderr)
            return 1
        if not paths:
            print("prowl-pr: no changed files")
            _write(args, [])
            return 0

    result = source_leads.scan_source(source_dir, paths, config=args.config, timeout=args.timeout)
    if result.get("error"):
        print(f"prowl-pr: {result['error']}", file=sys.stderr)
        return 1
    leads = result["leads"]
    if ranges is not None:
        # A PR is answerable for the lines it adds or changes, not for
        # pre-existing issues elsewhere in a file it touches.
        leads = [lead for lead in leads if source_leads.in_changed_lines(lead, ranges)]
    _write(args, leads)

    threshold = _RANK[args.fail_on]
    blocking = [lead for lead in leads if _RANK.get(lead.get("severity"), 0) >= threshold]
    scope = ("the whole tree" if paths is None else
             f"{len(paths)} changed file(s)" + ("" if ranges is None else ", changed lines only"))
    print(f"prowl-pr: {len(leads)} lead(s) in {scope}; {len(blocking)} at or above {args.fail_on}")
    for lead in leads[:50]:
        route = f" via {lead['route']}" if lead.get("route") else ""
        print(f"  [{lead['severity']}] {lead['path']}:{lead['line']} "
              f"{lead['vulnerability_class']} ({lead['rule_id']}){route}")
    return 2 if blocking else 0


def _write(args, leads) -> None:
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(source_leads.leads_to_sarif(leads), indent=2))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(leads, indent=2))


if __name__ == "__main__":
    sys.exit(main())
