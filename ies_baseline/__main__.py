"""CLI entrypoint for ies-baseline."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from .profiles import scan_nist_sp1800_agent_id
from .reporters import render_html, render_json, render_sarif, render_terminal
from .scanners import SEVERITY_ORDER, scan_target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ies-baseline",
        description="Zero-telemetry offline security scanner for AI-era applications.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a directory or file offline")
    scan_p.add_argument("path", help="Target directory or file to scan")
    scan_p.add_argument("--host", action="store_true", help="Include local host port and VPN peer checks")
    scan_p.add_argument("--sarif", default="", help="Write SARIF 2.1.0 JSON to this path")
    scan_p.add_argument("--html", default="", help="Write Dual-Lens HTML report to this path")
    scan_p.add_argument("--json", default="", help="Write JSON report to this path")
    scan_p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit with status 2 if findings at or above this severity exist",
    )

    nhi_p = sub.add_parser(
        "nist-sp1800-agent-id",
        help="Audit agent/MCP descriptors against the NIST SP 1800 Non-Human Identity profile",
    )
    nhi_p.add_argument("path", help="Target directory or file to scan")
    nhi_p.add_argument("--json", default="", help="Write JSON report to this path")
    nhi_p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Exit with status 2 if findings at or above this severity exist",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "scan":
        target = Path(args.path)
        if not target.exists():
            print(f"Error: target path does not exist: {target}", file=sys.stderr)
            return 1

        report = scan_target(target, include_host=args.host)
        print(render_terminal(report))

        if args.sarif:
            Path(args.sarif).write_text(render_sarif(report), encoding="utf-8")
        if args.html:
            Path(args.html).write_text(render_html(report), encoding="utf-8")
        if args.json:
            Path(args.json).write_text(render_json(report), encoding="utf-8")

        if args.fail_on:
            threshold = SEVERITY_ORDER[args.fail_on]
            if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in report.findings):
                return 2
        return 0

    if args.command == "nist-sp1800-agent-id":
        target = Path(args.path)
        if not target.exists():
            print(f"Error: target path does not exist: {target}", file=sys.stderr)
            return 1
        report = scan_nist_sp1800_agent_id(target)
        print(render_terminal(report))
        if args.json:
            Path(args.json).write_text(render_json(report), encoding="utf-8")
        if args.fail_on:
            threshold = SEVERITY_ORDER[args.fail_on]
            if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in report.findings):
                return 2
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
