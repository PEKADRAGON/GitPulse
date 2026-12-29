import argparse
import json
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .analyzers import ANALYZERS
from .core import SEVERITY_ORDER
from .report import render


def run(root: Path, exclude=()):
    findings = [f for analyze in ANALYZERS for f in analyze(root, exclude)]
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))


def main():
    parser = argparse.ArgumentParser(prog="gitpulse", description="Check repository health.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument(
        "--exclude", action="append", default=[], metavar="PATTERN",
        help="skip matching files or folders (can be repeated)",
    )
    parser.add_argument("--json", metavar="FILE", help="also save the report as JSON")
    parser.add_argument("--html", metavar="FILE", help="also save the report as a web page")
    parser.add_argument(
        "--fail-on", choices=list(SEVERITY_ORDER),
        help="exit with code 1 if there is a finding of this severity or worse",
    )
    args = parser.parse_args()
    root = Path(args.path)
    if not root.is_dir():
        parser.error(f"not a folder: {root}")

    findings = run(root, args.exclude)
    for f in findings:
        print(f"[{f.severity.upper()}] {f.file}:{f.line} {f.message}")
    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[level]} {level}" for level in SEVERITY_ORDER)
    print(f"\n{len(findings)} finding(s): {summary}.")
    if args.json:
        report = json.dumps([asdict(f) for f in findings], indent=2)
        Path(args.json).write_text(report, encoding="utf-8")

    if args.html:
        page = render(findings, root.resolve().name)
        Path(args.html).write_text(page, encoding="utf-8")

    if args.fail_on:
        limit = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] <= limit for f in findings):
            sys.exit(1)


if __name__ == "__main__":
    main()
