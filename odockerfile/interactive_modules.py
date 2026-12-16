from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
import os
import re
import sys

from .identity_constants import __author__, __version__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, disabled_rules, save_config
from .demo_selftest import run_demo
from .discovery import discover, scan_targets, scan_text
from .exports import _EXT, _FORMATTERS
from .finding_model import CATEGORIES, SEVERITIES, _SEV_COLOR, sev_label
from .hardened_templates import _DOCKERIGNORE, hardened_compose, hardened_dockerfile
from .rendering import _short, render_report, render_summary
from .rule_catalogue import RULES
from .save_clipboard import offer_clipboard, offer_save
from .scoring import build_report, filter_report, gate
from .ui_primitives import ask, confirm, err, hint, info, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {"report": None}

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep

def offer_export(rep: Dict[str, Any], label: str = "") -> None:
    """Format picker → save chooser."""
    if not rep or not rep.get("results"):
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    opts = list(_FORMATTERS)
    for i, k in enumerate(opts, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k.upper()}")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    key = opts[int(fmt) - 1] if fmt.isdigit() and 1 <= int(fmt) <= len(opts) else "txt"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "odockerfile-" + (label or "report") + "-" + ts
    data = _FORMATTERS[key](rep)
    offer_save(data, base + _EXT[key], ask_first=False)
    if key in ("txt", "md"):
        offer_clipboard(data)

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[str]:
    p = ask(prompt).strip().strip("'\"")
    if not p:
        err("No path entered."); return None
    pp = Path(p).expanduser()
    if not pp.exists():
        err("Not found: " + str(pp)); return None
    if must_dir and not pp.is_dir():
        err("Not a directory: " + str(pp)); return None
    if not must_dir and not pp.is_file():
        err("Not a file: " + str(pp)); return None
    return str(pp)

def _show(rep: Dict[str, Any], label: str) -> None:
    ms = str(CONFIG.get("min_severity", "info"))
    view = filter_report(rep, ms)
    render_report(view, verbose=True)
    _remember(view)
    fo = str(CONFIG.get("fail_on", "high"))
    print()
    if gate(rep, fo):
        warn("CI gate: findings at or above '" + fo + "' present (would exit 2).")
    else:
        ok("CI gate: no findings at or above '" + fo + "'.")
    offer_export(view, label)

def module_dockerfile() -> None:
    print_header("Lint a Dockerfile")
    p = _ask_path("Path to Dockerfile")
    if not p:
        return
    rep = scan_targets([p], [], [])
    _show(rep, re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(p)))

def module_compose() -> None:
    print_header("Lint a docker-compose file")
    p = _ask_path("Path to docker-compose.yml")
    if not p:
        return
    rep = scan_targets([], [p], [])
    linked = [x for r in rep["results"] for x in r.get("linked", [])]
    if linked and confirm("Include linked build Dockerfiles in the report?", True):
        rep = build_report(rep["results"] + [x for x in linked
                                             if x["file"] not in {r["file"] for r in rep["results"]}])
    _show(rep, "compose")

def module_tree() -> None:
    print_header("Scan a project tree")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ds, cs = discover(p)
    info("Discovered " + str(len(ds)) + " Dockerfile(s) and " + str(len(cs)) + " compose file(s).")
    for x in (ds + cs)[:30]:
        print("  │ " + color(_short(x, 66), C.DIM))
    if not ds and not cs:
        warn("Nothing to scan."); return
    rep = scan_targets(ds, cs, [], live=sys.stderr.isatty())
    _show(rep, re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(p.rstrip("/")) or "tree"))

def list_rules_text(kind: str = "") -> List[List[str]]:
    rows = []
    for rid, r in sorted(RULES.items()):
        if kind and r["kind"] != kind:
            continue
        rows.append([rid, r["severity"], r["category"], r["cis"] or "-", r["cwe"] or "-", r["title"]])
    return rows

def module_rules() -> None:
    print_header("Rule Catalogue")
    k = ask("Filter: [D]ockerfile / [C]ompose / [A]ll", "A").upper()
    kind = {"D": "dockerfile", "C": "compose"}.get(k, "")
    rows = list_rules_text(kind)
    colored = [[color(r[0], C.CYAN), color(r[1], _SEV_COLOR.get(r[1], C.WHITE))] + r[2:] for r in rows]
    table(["Rule", "Severity", "Category", "CIS", "CWE", "Title"], colored, max_col=50)
    print()
    info(str(len(rows)) + " rules.  Disabled: " + (", ".join(disabled_rules()) or "none"))

def explain_rule(rid: str) -> bool:
    r = RULES.get(rid.upper())
    if not r:
        err("Unknown rule " + rid); return False
    print_header(r["id"] + " — " + r["title"])
    print()
    print("  " + color("Severity : ", C.DIM) + sev_label(r["severity"]))
    print("  " + color("Category : ", C.DIM) + CATEGORIES.get(r["category"], r["category"]))
    print("  " + color("Applies  : ", C.DIM) + r["kind"])
    print("  " + color("CIS      : ", C.DIM) + (r["cis"] or "-"))
    print("  " + color("CWE      : ", C.DIM) + (r["cwe"] or "-"))
    section("Why it matters")
    wrap_print(r["description"], indent=4, clr=C.WHITE)
    section("Remediation")
    wrap_print(r["fix"], indent=4, clr=C.GREEN)
    hint("Suppress with '# odockerfile:ignore=" + r["id"] + "' on the line above.")
    return True

def module_explain() -> None:
    rid = ask("Rule id (e.g. DF032, DC030)").upper()
    if rid:
        explain_rule(rid)

def module_templates() -> None:
    print_header("Hardened Template Generator")
    ch = ask("[D]ockerfile (Python multi-stage) or [C]ompose service", "D").upper()
    port_s = ask("Application port", "8080")
    port = int(port_s) if port_s.isdigit() and 0 < int(port_s) < 65536 else 8080
    if ch == "C":
        text = hardened_compose(ask("Service name", "app"), ask("Image reference", "registry.example.com/app:1.0.0"), port)
        fname = "docker-compose.hardened.yml"
    else:
        text, fname = hardened_dockerfile("python", port), "Dockerfile.hardened"
    print()
    for ln in text.splitlines():
        print("  " + color(ln, C.WHITE))
    rep = scan_text(text, "compose" if ch == "C" else "dockerfile", fname)
    print()
    info("Self-lint of template: score " + str(rep["score"]) + ", grade " + rep["grade"] +
         ", " + str(rep["total"]) + " finding(s) (mostly digest-pinning reminders).")
    offer_save(text, fname)
    if ch != "C":
        if confirm("Also save a matching .dockerignore?", False):
            offer_save(_DOCKERIGNORE, ".dockerignore", ask_first=False)

def module_last() -> None:
    rep = _LAST.get("report")
    if not rep:
        warn("No report in this session yet."); return
    render_summary(rep)
    offer_export(rep, "last")

def module_demo() -> None:
    rc = run_demo()
    print()
    (ok if rc == 0 else err)("Self-test exit code: " + str(rc))

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<20} {color(str(CONFIG[k])[:56], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if k in ("min_severity", "fail_on"):
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of " + ", ".join(SEVERITIES + ["none"]))
                    nv: Any = v
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About ODockerFile")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info("Rules   : " + str(sum(1 for r in RULES.values() if r["kind"] == "dockerfile")) + " Dockerfile, " +
         str(sum(1 for r in RULES.values() if r["kind"] == "compose")) + " Compose")
    hint("Penalties: critical 25 · high 12 · medium 6 · low 2; any critical caps the grade at D.")
    hint("ODockerFile is strictly read-only: it never builds, pulls or runs anything.")
