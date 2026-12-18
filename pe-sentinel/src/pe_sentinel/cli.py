from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .pe_analysis import analyse_pe


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pe-sentinel",
        description="Static PE analysis CLI (does not execute target binaries).",
    )
    parser.add_argument("target", type=Path, help="Path to a PE file to inspect")
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit full report as JSON",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.target.is_file():
        print(f"Error: file not found: {args.target}", file=sys.stderr)
        return 2

    data = args.target.read_bytes()
    report = analyse_pe(str(args.target), data)

    if args.as_json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print(f"Parser:    {report.get('parser')}")
        print(f"Format:    {report.get('format')} ({report.get('machine')})")
        print(f"Type:      {report.get('type')} | Subsystem: {report.get('subsystem')}")
        packing = report.get("packing") or {}
        print(
            f"Packing:   likely={packing.get('likely_packed')} "
            f"(confidence={packing.get('confidence', 0)}%)"
        )
        print(f"Findings:  {len(report.get('findings', []))}")
        for err in report.get("errors", []):
            print(f"Warning:   {err}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
