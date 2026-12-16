from __future__ import annotations

from typing import Dict, List

from .colour_design_system import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_RANK: Dict[str, int] = {"pass": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 25, "high": 12, "medium": 6, "low": 2, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "image":      "Base Image & Provenance",
    "user":       "User & Privileges",
    "secrets":    "Secrets & Credentials",
    "supply":     "Supply Chain / Remote Fetch",
    "packages":   "Package Manager Hygiene",
    "filesystem": "Filesystem & Permissions",
    "network":    "Network Exposure",
    "runtime":    "Runtime Hardening",
    "isolation":  "Namespace Isolation",
    "mounts":     "Volumes & Bind Mounts",
    "resources":  "Resource Limits",
    "health":     "Health & Lifecycle",
    "style":      "Build Best Practice",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
