from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List
import os

from .identity_constants import __version__
from .colour_design_system import C, color
from .finding_model import SEVERITIES, _SEV_PENALTY, sev_at_least
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# SCORING & REPORT MODEL
# ═══════════════════════════════════════════════════════════════


def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 85: return "A"
    if score >= 75: return "B"
    if score >= 62: return "C"
    if score >= 50: return "D"
    if score >= 35: return "E"
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return color(g, _GRADE_COLOR.get(g, C.WHITE))

def score_findings(ff: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    counts = {s: 0 for s in SEVERITIES}
    per_rule: Dict[str, int] = {}
    for f in ff:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        per_rule[f["rule"]] = per_rule.get(f["rule"], 0) + 1
        # diminishing penalty for repeats of the same rule
        n = per_rule[f["rule"]]
        pen += _SEV_PENALTY.get(f["severity"], 0) / (1 if n == 1 else (2 if n <= 3 else 4))
    score = max(0.0, 100.0 - pen)
    g = _letter(score)
    if counts["critical"] and g in ("A+", "A", "B", "C"):
        g = "D"
    elif counts["high"] >= 3 and g in ("A+", "A", "B"):
        g = "C"
    return {"score": round(score, 1), "grade": g, "counts": counts}

def build_report(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    for r in results:
        if "score" not in r:
            r.update(score_findings(r.get("findings", [])))
    allf = [f for r in results for f in r.get("findings", [])]
    tot = score_findings(allf)
    # overall: mean of file scores, capped by worst grade semantics
    if results:
        scores = [r["score"] for r in results if not r.get("error")]
        overall = round(sum(scores) / len(scores), 1) if scores else 0.0
    else:
        overall = 100.0
    g = _letter(overall)
    if tot["counts"]["critical"] and g in ("A+", "A", "B", "C"):
        g = "D"
    cats: Dict[str, int] = {}
    for f in allf:
        cats[f["category"]] = cats.get(f["category"], 0) + 1
    return {
        "tool": "ODockerFile", "version": __version__, "generated": stamp(),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": os.uname().nodename if hasattr(os, "uname") else "", "results": results, "score": overall, "grade": g,
        "counts": tot["counts"], "categories": cats, "total": len(allf),
        "files": len(results), "errors": sum(1 for r in results if r.get("error")),
    }

def filter_report(rep: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    """Return a shallow copy keeping only findings at or above min_sev."""
    out = dict(rep)
    res = []
    for r in rep["results"]:
        rr = dict(r)
        rr["findings"] = [f for f in r.get("findings", []) if sev_at_least(f["severity"], min_sev)]
        res.append(rr)
    out["results"] = res
    out["total"] = sum(len(r["findings"]) for r in res)
    out["min_severity"] = min_sev
    return out

def all_findings(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [f for r in rep.get("results", []) for f in r.get("findings", [])]

def gate(rep: Dict[str, Any], fail_on: str) -> bool:
    """True if the report contains a finding at or above fail_on (CI failure)."""
    if not fail_on or fail_on == "none":
        return False
    return any(sev_at_least(f["severity"], fail_on) for f in all_findings(rep))
