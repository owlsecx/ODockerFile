from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import csv
import hashlib
import io
import json
import os
import re
import textwrap

from .identity_constants import __version__, __website__
from .finding_model import _SARIF_LEVEL
from .rule_catalogue import RULES
from .scoring import all_findings

# ═══════════════════════════════════════════════════════════════
# EXPORTS — TXT / MD / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════


def report_to_txt(rep: Dict[str, Any]) -> str:
    out = io.StringIO()
    w = out.write
    w("=" * 72 + "\n")
    w("ODockerFile v" + __version__ + " — Dockerfile & Compose Security Report\n")
    w("Generated : " + rep.get("generated", "") + "   Host: " + rep.get("host", "") + "\n")
    w("Score     : " + str(rep.get("score")) + " / 100   Grade: " + str(rep.get("grade")) + "\n")
    c = rep.get("counts", {})
    w("Findings  : " + str(rep.get("total")) + "  (" +
      ", ".join(s + "=" + str(c.get(s, 0)) for s in ("critical", "high", "medium", "low", "info")) + ")\n")
    w("=" * 72 + "\n")
    for r in rep.get("results", []):
        w("\n" + "-" * 72 + "\n")
        w("[" + r["type"].upper() + "] " + r["file"] + "\n")
        if r.get("error"):
            w("  ERROR: " + r["error"] + "\n"); continue
        w("  score " + str(r.get("score")) + "  grade " + str(r.get("grade")) + "  sha256 " + r.get("sha256", "")[:16] + "\n")
        for f in r.get("findings", []):
            loc = r["file"] + (":" + str(f["line"]) if f["line"] else "")
            w("\n  [" + f["severity"].upper() + "] " + f["rule"] + " " + f["title"] + "\n")
            w("    location : " + loc + ("  (" + f["target"] + ")" if f.get("target") else "") + "\n")
            if f.get("cis") or f.get("cwe"):
                w("    mapping  : CIS " + (f.get("cis") or "-") + " | " + (f.get("cwe") or "-") + "\n")
            if f.get("evidence"):
                w("    evidence : " + f["evidence"] + "\n")
            for ln in textwrap.wrap(f.get("detail", ""), 66):
                w("    " + ln + "\n")
            for i, ln in enumerate(textwrap.wrap("Fix: " + f.get("fix", ""), 66)):
                w("    " + ln + "\n")
    w("\n" + "=" * 72 + "\n" + __website__ + "\n")
    return out.getvalue()

def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(rep: Dict[str, Any]) -> str:
    L: List[str] = []
    c = rep.get("counts", {})
    L.append("# ODockerFile Security Report")
    L.append("")
    L.append("*Generated " + rep.get("generated", "") + " by ODockerFile v" + __version__ + " — " + __website__ + "*")
    L.append("")
    L.append("| Metric | Value |")
    L.append("|---|---|")
    L.append("| Files | " + str(rep.get("files")) + " |")
    L.append("| Score | " + str(rep.get("score")) + " / 100 |")
    L.append("| Grade | **" + str(rep.get("grade")) + "** |")
    for s in ("critical", "high", "medium", "low", "info"):
        L.append("| " + s.capitalize() + " | " + str(c.get(s, 0)) + " |")
    L.append("")
    for r in rep.get("results", []):
        L.append("## " + ("Dockerfile" if r["type"] == "dockerfile" else "Compose") + ": `" + r["file"] + "`")
        L.append("")
        if r.get("error"):
            L.append("> **Error:** " + r["error"]); L.append(""); continue
        L.append("Score **" + str(r.get("score")) + "** — grade **" + str(r.get("grade")) + "**")
        L.append("")
        if not r.get("findings"):
            L.append("_No findings._"); L.append(""); continue
        L.append("| Sev | Rule | Line | Target | Title | CIS | CWE |")
        L.append("|---|---|---|---|---|---|---|")
        for f in r["findings"]:
            L.append("| " + f["severity"].upper() + " | " + f["rule"] + " | " + str(f["line"] or "") + " | " +
                     _md_esc(f.get("target", "")) + " | " + _md_esc(f["title"]) + " | " + _md_esc(f.get("cis", "")) +
                     " | " + _md_esc(f.get("cwe", "")) + " |")
        L.append("")
        L.append("")
    return "\n".join(L) + "\n"

def report_to_json(rep: Dict[str, Any]) -> str:
    clean = dict(rep)
    clean["results"] = [{k: v for k, v in r.items() if k != "linked"} for r in rep.get("results", [])]
    return json.dumps(clean, indent=2, default=str)

def report_to_csv(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["file", "type", "line", "severity", "rule", "title", "category", "target",
                 "cis", "cwe", "evidence", "fix"])
    for r in rep.get("results", []):
        for f in r.get("findings", []):
            wr.writerow([f["file"], r["type"], f["line"], f["severity"], f["rule"], f["title"],
                         f["category"], f.get("target", ""), f.get("cis", ""), f.get("cwe", ""),
                         f.get("evidence", ""), f.get("fix", "")])
    return buf.getvalue()

def _sarif_uri(path: str) -> str:
    try:
        rel = os.path.relpath(path)
        if not rel.startswith(".."):
            return rel.replace(os.sep, "/")
    except ValueError:
        pass
    return Path(path).as_posix()

def report_to_sarif(rep: Dict[str, Any]) -> str:
    used = sorted({f["rule"] for f in all_findings(rep)})
    rules = []
    idx = {}
    for i, rid in enumerate(used):
        r = RULES.get(rid, {})
        idx[rid] = i
        tags = ["security", "docker", r.get("kind", "")]
        if r.get("cwe"):
            tags.append("external/cwe/" + r["cwe"].lower())
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", r.get("title", rid).title())[:60],
            "shortDescription": {"text": r.get("title", rid)},
            "fullDescription": {"text": r.get("description", "")},
            "help": {"text": r.get("fix", ""), "markdown": "**Remediation:** " + r.get("fix", "")},
            "helpUri": "https://" + __website__ + "/tools/odockerfile#" + rid.lower(),
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(r.get("severity", "info"), "note")},
            "properties": {"tags": [t for t in tags if t], "cis": r.get("cis", ""),
                           "security-severity": {"critical": "9.5", "high": "7.5", "medium": "5.0",
                                                 "low": "3.0", "info": "1.0"}.get(r.get("severity", "info"), "1.0")},
        })
    results = []
    for f in all_findings(rep):
        res = {
            "ruleId": f["rule"], "ruleIndex": idx.get(f["rule"], 0),
            "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f["title"] + (" — " + f["evidence"] if f.get("evidence") else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": _sarif_uri(f["file"])},
                "region": {"startLine": max(1, int(f["line"] or 1))}}}],
            "partialFingerprints": {"odockerfile/v1": hashlib.sha1(
                (f["rule"] + "|" + f["file"] + "|" + f.get("evidence", "")).encode()).hexdigest()},
            "properties": {"severity": f["severity"], "target": f.get("target", ""),
                           "cis": f.get("cis", ""), "cwe": f.get("cwe", "")},
        }
        results.append(res)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ODockerFile", "version": __version__,
                                "informationUri": "https://" + __website__, "rules": rules}},
            "invocations": [{"executionSuccessful": True,
                             "endTimeUtc": rep.get("generated_utc", "")}],
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)

_FORMATTERS = {"txt": report_to_txt, "md": report_to_md, "json": report_to_json,
               "csv": report_to_csv, "sarif": report_to_sarif}
_EXT = {"txt": ".txt", "md": ".md", "json": ".json", "csv": ".csv", "sarif": ".sarif"}
