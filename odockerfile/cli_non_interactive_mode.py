from __future__ import annotations

from pathlib import Path
from typing import List, Optional
import argparse
import json
import sys

from .identity_constants import __version__
from .colour_design_system import C, color, no_color, set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .discovery import scan_targets
from .dockerfile_rules import lint_dockerfile_text
from .exports import _FORMATTERS
from .finding_model import SEVERITIES, _SEV_COLOR
from .hardened_templates import _TEMPLATES, hardened_compose, hardened_dockerfile
from .interactive_modules import explain_rule, list_rules_text
from .rendering import render_report, render_summary
from .rule_catalogue import RULES
from .scoring import build_report, filter_report, gate
from .ui_primitives import table

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  ODockerFile --dockerfile Dockerfile                    lint one Dockerfile
  ODockerFile --compose docker-compose.yml               lint a compose file (+ build Dockerfiles)
  ODockerFile --root ./project --scan                    discover & lint a whole tree
  ODockerFile --scan                                     scan the current directory
  ODockerFile --root . --min-severity medium --fail-on high
  ODockerFile --root . --sarif results.sarif --json out.json --md report.md
  ODockerFile --list-rules                               rule catalogue (CIS / CWE)
  ODockerFile --explain DC030                            explain a single rule
  ODockerFile --template python > Dockerfile.hardened    hardened skeleton
  ODockerFile --demo                                     self-test (exit 3 on missed detection)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 self-test failure
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out and out != "-":
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ODockerFile", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="ODockerFile — offline Dockerfile & docker-compose security linter")
    parser.add_argument("--dockerfile", metavar="FILE", action="append", default=[],
                        help="Dockerfile to lint (repeatable, '-' = stdin)")
    parser.add_argument("--compose", metavar="FILE", action="append", default=[],
                        help="docker-compose file to lint (repeatable)")
    parser.add_argument("--root", metavar="DIR", action="append", default=[],
                        help="directory tree to discover & lint (repeatable)")
    parser.add_argument("--scan", action="store_true", help="run the scan (current dir if no target)")
    parser.add_argument("--min-severity", choices=SEVERITIES[:-1], help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=SEVERITIES[:-1] + ["none"],
                        help="exit 2 if any finding at/above this severity (default from config)")
    parser.add_argument("--disable", metavar="RULES", help="comma-separated rule ids to skip")
    parser.add_argument("--require-digest", action="store_true", help="treat missing @sha256 pin as medium")
    parser.add_argument("--no-healthcheck-rule", action="store_true", help="do not flag missing HEALTHCHECK")
    parser.add_argument("--txt", metavar="FILE", nargs="?", const="-", help="TXT report ('-' or omit = stdout)")
    parser.add_argument("--md", metavar="FILE", nargs="?", const="-", help="Markdown report")
    parser.add_argument("--json", metavar="FILE", nargs="?", const="-", help="JSON report")
    parser.add_argument("--csv", metavar="FILE", nargs="?", const="-", help="CSV report")
    parser.add_argument("--sarif", metavar="FILE", nargs="?", const="-", help="SARIF 2.1.0 report")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule")
    parser.add_argument("--template", choices=list(_TEMPLATES) + ["compose"],
                        help="print a hardened Dockerfile/compose template")
    parser.add_argument("--demo", action="store_true", help="self-test with weak & hardened fixtures")
    parser.add_argument("-q", "--quiet", action="store_true", help="summary only (no per-finding detail)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"ODockerFile {__version__}")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.disable:
        CONFIG["disabled_rules"] = args.disable
    if args.require_digest:
        CONFIG["require_digest"] = True
    if args.no_healthcheck_rule:
        CONFIG["require_healthcheck"] = False

    if args.list_rules:
        rows = list_rules_text()
        if args.json:
            return _emit(json.dumps(list(RULES.values()), indent=2), args.json)
        table(["Rule", "Severity", "Category", "CIS", "CWE", "Title"],
              [[color(r[0], C.CYAN), color(r[1], _SEV_COLOR.get(r[1], C.WHITE))] + r[2:] for r in rows],
              max_col=60)
        print("\n" + str(len(rows)) + " rules")
        return 0
    if args.explain:
        return 0 if explain_rule(args.explain) else 1
    if args.template:
        if args.template == "compose":
            print(hardened_compose(), end="")
        else:
            print(hardened_dockerfile(args.template), end="")
        return 0
    if args.demo:
        return run_demo()

    dfs = list(args.dockerfile)
    cps = list(args.compose)
    roots = list(args.root)
    if not (dfs or cps or roots):
        if args.scan:
            roots = ["."]
        else:
            parser.print_help()
            return 0
    stdin_text = None
    if "-" in dfs:
        stdin_text = sys.stdin.read()
        dfs = [d for d in dfs if d != "-"]
    for p in dfs + cps:
        if not Path(p).expanduser().is_file():
            print("[ERROR] not a file: " + p, file=sys.stderr)
            return 1
    for r in roots:
        if not Path(r).expanduser().is_dir():
            print("[ERROR] not a directory: " + r, file=sys.stderr)
            return 1
    live = sys.stderr.isatty() and not any([args.json, args.sarif, args.csv, args.md, args.txt])
    rep = scan_targets(dfs, cps, roots, live)
    if stdin_text is not None:
        rep = build_report(rep["results"] + [lint_dockerfile_text("<stdin>", stdin_text)])
    if rep["files"] == 0:
        print("[!] no Dockerfiles or compose files found", file=sys.stderr)
        return 0
    errs = [r for r in rep["results"] if r.get("error")]
    for r in errs:
        print("[ERROR] " + r["file"] + ": " + r["error"], file=sys.stderr)
    ms = args.min_severity or str(CONFIG.get("min_severity", "info"))
    view = filter_report(rep, ms)
    rc = 0
    exported = False
    for fmt in ("txt", "md", "json", "csv", "sarif"):
        dest = getattr(args, fmt)
        if dest:
            exported = True
            rc = max(rc, _emit(_FORMATTERS[fmt](view), dest))
    to_stdout = any(getattr(args, f) == "-" for f in ("txt", "md", "json", "csv", "sarif"))
    if not to_stdout:
        if args.quiet:
            render_summary(view)
        elif not exported or sys.stdout.isatty():
            render_report(view, verbose=True)
    fo = args.fail_on or str(CONFIG.get("fail_on", "high"))
    if gate(view, fo):
        print("[FAIL] findings at or above '" + fo + "' severity", file=sys.stderr)
        rc = max(rc, 2)
    if errs and rc == 0 and len(errs) == rep["files"]:
        rc = 1
    return rc
