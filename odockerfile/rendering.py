from __future__ import annotations

from typing import Any, Dict, List
import os

from .colour_design_system import C, color
from .finding_model import SEVERITIES, _SEV_COLOR, _SEV_RANK, sev_label
from .scoring import all_findings, grade_color
from .ui_primitives import err, ok, print_header, section, table, wrap_print

# ═══════════════════════════════════════════════════════════════
# TERMINAL RENDERING
# ═══════════════════════════════════════════════════════════════


def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0.0, min(100.0, score)) / 100))
    clr = C.GREEN if score >= 75 else (C.YELLOW if score >= 50 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def _short(path: str, n: int = 52) -> str:
    try:
        rel = os.path.relpath(path)
        if not rel.startswith(".."):
            path = rel
    except ValueError:
        pass
    return path if len(path) <= n else "…" + path[-(n - 1):]

def render_finding(f: Dict[str, Any], verbose: bool = True) -> None:
    loc = _short(f["file"], 60) + (":" + str(f["line"]) if f["line"] else "")
    head = "  " + sev_label(f["severity"]) + " " + color(f["rule"], C.CYAN + C.BOLD) + "  " + color(f["title"], C.WHITE + C.BOLD)
    print(head)
    meta = "      " + color(loc, C.DIM)
    if f.get("target"):
        meta += color("  [" + f["target"] + "]", C.MAGENTA)
    refs = []
    if f.get("cis"):
        refs.append("CIS " + f["cis"])
    if f.get("cwe"):
        refs.append(f["cwe"])
    if refs:
        meta += color("  " + " · ".join(refs), C.BLUE)
    print(meta)
    if f.get("evidence"):
        print("      " + color("› ", C.YELLOW) + color(f["evidence"][:150], C.ORANGE))
    if verbose:
        if f.get("detail"):
            wrap_print(f["detail"], indent=6, clr=C.DIM)
        if f.get("fix"):
            wrap_print("Fix: " + f["fix"], indent=6, clr=C.GREEN)

def render_result(r: Dict[str, Any], verbose: bool = True) -> None:
    section(("Dockerfile" if r["type"] == "dockerfile" else "Compose") + " — " + _short(r["file"], 56))
    if r.get("error"):
        err(r["file"] + ": " + r["error"])
        return
    st = r.get("stats", {})
    if r["type"] == "dockerfile":
        print("  │ " + color("stages: ", C.DIM) + str(st.get("stages", 0)) +
              color("   instructions: ", C.DIM) + str(st.get("instructions", 0)) +
              color("   final image: ", C.DIM) + color(str(st.get("final_image", "")), C.CYAN) +
              color("   user: ", C.DIM) + color(str(st.get("final_user", "")),
                                               C.RED if "root" in str(st.get("final_user", "")) else C.GREEN))
    else:
        print("  │ " + color("services: ", C.DIM) + str(st.get("services", 0)) + "  " +
              color(", ".join(st.get("service_names", [])[:10]), C.CYAN))
        for lk in st.get("linked_dockerfiles", []):
            print("  │ " + color("build → ", C.DIM) + _short(lk, 60))
    print("  │ " + color("score: ", C.DIM) + score_bar(r.get("score", 0)) + " " +
          str(r.get("score", 0)) + "  " + color("grade ", C.DIM) + grade_color(r.get("grade", "?")))
    ff = r.get("findings", [])
    if not ff:
        ok("No findings at the selected severity.")
        return
    print()
    for f in ff:
        render_finding(f, verbose)
        print()

def render_summary(rep: Dict[str, Any]) -> None:
    print_header("ODockerFile Summary")
    c = rep.get("counts", {})
    print()
    print("  " + color("Files scanned : ", C.DIM) + str(rep.get("files", 0)) +
          (color("   errors: " + str(rep["errors"]), C.RED) if rep.get("errors") else ""))
    print("  " + color("Findings      : ", C.DIM) + str(rep.get("total", 0)))
    print("  " + color("Overall score : ", C.DIM) + score_bar(rep.get("score", 0), 30) + " " +
          str(rep.get("score", 0)) + "   " + color("Grade ", C.DIM) + grade_color(rep.get("grade", "?")))
    print()
    parts = []
    for s in ("critical", "high", "medium", "low", "info"):
        parts.append(color(s.upper() + " " + str(c.get(s, 0)), _SEV_COLOR[s]))
    print("  " + "   ".join(parts))
    rows = []
    for r in rep.get("results", []):
        cc = {s: 0 for s in SEVERITIES}
        for f in r.get("findings", []):
            cc[f["severity"]] += 1
        rows.append([_short(r["file"], 44), r["type"],
                     color("ERR", C.RED) if r.get("error") else grade_color(r.get("grade", "?")),
                     str(r.get("score", "")),
                     color(str(cc["critical"]), C.RED + C.BOLD) if cc["critical"] else "0",
                     color(str(cc["high"]), C.RED) if cc["high"] else "0",
                     color(str(cc["medium"]), C.ORANGE) if cc["medium"] else "0",
                     str(cc["low"]), str(cc["info"])])
    if rows:
        print()
        table(["File", "Type", "Grade", "Score", "Crit", "High", "Med", "Low", "Info"], rows, max_col=46)

def top_actions(rep: Dict[str, Any], n: int = 8) -> List[Dict[str, Any]]:
    ff = sorted(all_findings(rep), key=lambda f: (-_SEV_RANK[f["severity"]], f["rule"]))
    out, seen = [], set()
    for f in ff:
        if f["rule"] in seen or f["severity"] in ("info", "pass"):
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out

def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    for r in rep.get("results", []):
        render_result(r, verbose)
    render_summary(rep)
    top = top_actions(rep)
    if top:
        section("Top priority fixes")
        for i, f in enumerate(top, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + color(f["rule"], C.CYAN) + " " + f["title"])
            print("  │    " + color(f["fix"][:110], C.GREEN))
