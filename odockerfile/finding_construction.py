from __future__ import annotations

from typing import Any, Dict

from .finding_model import _SEV_RANK
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# FINDING CONSTRUCTION
# ═══════════════════════════════════════════════════════════════


def finding(rid: str, file: str, line: int = 0, evidence: str = "", detail: str = "",
            target: str = "", severity: str = "", kind: str = "") -> Dict[str, Any]:
    r = RULES.get(rid, {})
    sev = severity or r.get("severity", "info")
    if sev not in _SEV_RANK:
        sev = "info"
    ev = evidence.strip()
    if len(ev) > 220:
        ev = ev[:217] + "..."
    return {
        "rule": rid, "severity": sev, "category": r.get("category", "style"),
        "title": r.get("title", rid), "file": file, "line": int(line or 0),
        "target": target, "evidence": ev, "detail": detail or r.get("description", ""),
        "fix": r.get("fix", ""), "cis": r.get("cis", ""), "cwe": r.get("cwe", ""),
        "kind": kind or r.get("kind", ""),
    }
