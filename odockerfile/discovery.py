from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import fnmatch
import os
import re
import sys
import time

from .compose_rules import lint_compose_text
from .config import CONFIG
from .dockerfile_rules import lint_dockerfile_text
from .scoring import build_report
from .ui_primitives import progress_bar

# ═══════════════════════════════════════════════════════════════
# DISCOVERY & SCAN ORCHESTRATION
# ═══════════════════════════════════════════════════════════════


_DOCKERFILE_GLOBS = ["Dockerfile", "Dockerfile.*", "*.Dockerfile", "*.dockerfile", "Containerfile",
                     "Containerfile.*", "dockerfile", "*.containerfile"]
_COMPOSE_GLOBS = ["docker-compose.yml", "docker-compose.yaml", "docker-compose.*.yml",
                  "docker-compose.*.yaml", "compose.yml", "compose.yaml", "compose.*.yml",
                  "compose.*.yaml", "docker-compose-*.yml", "docker-compose-*.yaml"]
_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox",
              ".mypy_cache", ".pytest_cache", "vendor", "dist", "build", ".terraform", ".idea", ".cache"}

def classify_file(path: str) -> str:
    name = os.path.basename(path)
    if name.endswith(".dockerignore"):
        return ""
    for g in _COMPOSE_GLOBS:
        if fnmatch.fnmatch(name.lower(), g):
            return "compose"
    for g in _DOCKERFILE_GLOBS:
        if fnmatch.fnmatch(name, g) or fnmatch.fnmatch(name.lower(), g.lower()):
            return "dockerfile"
    return ""

def sniff_type(path: str, text: str) -> str:
    c = classify_file(path)
    if c:
        return c
    if re.search(r"^\s*services\s*:", text, re.M):
        return "compose"
    if re.search(r"^\s*FROM\s+\S+", text, re.M | re.I):
        return "dockerfile"
    if path.lower().endswith((".yml", ".yaml")):
        return "compose"
    return "dockerfile"

def discover(root: str) -> Tuple[List[str], List[str]]:
    dfs: List[str] = []
    cps: List[str] = []
    rootp = Path(root).expanduser()
    max_depth = int(CONFIG.get("max_depth", 12))
    follow = bool(CONFIG.get("follow_symlinks", False))
    base_depth = len(rootp.resolve().parts) if rootp.exists() else 0
    for dirpath, dirnames, filenames in os.walk(str(rootp), followlinks=follow):
        depth = len(Path(dirpath).resolve().parts) - base_depth
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not
                             (depth >= max_depth))
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            kind = classify_file(full)
            if kind == "dockerfile":
                dfs.append(full)
            elif kind == "compose":
                cps.append(full)
    return dfs, cps

def _read_text(path: str) -> Tuple[str, str]:
    try:
        p = Path(path).expanduser()
        if not p.exists():
            return "", "file not found"
        if not p.is_file():
            return "", "not a regular file"
        lim = int(CONFIG.get("max_file_kb", 1024)) * 1024
        if p.stat().st_size > lim:
            return "", "file larger than max_file_kb (" + str(CONFIG.get("max_file_kb")) + " KB)"
        data = p.read_bytes()
        if b"\x00" in data[:4096]:
            return "", "binary file"
        return data.decode("utf-8", errors="replace"), ""
    except PermissionError:
        return "", "permission denied"
    except OSError as e:
        return "", str(e)

def scan_file(path: str, kind: str = "", root: Optional[str] = None) -> Dict[str, Any]:
    text, e = _read_text(path)
    if e:
        return {"file": path, "type": kind or classify_file(path) or "unknown", "findings": [],
                "stats": {}, "error": e, "sha256": "", "elapsed": 0}
    k = kind or sniff_type(path, text)
    if k == "compose":
        return lint_compose_text(path, text, root)
    return lint_dockerfile_text(path, text, root)

def scan_targets(dockerfiles: List[str], composes: List[str], roots: List[str],
                 live: bool = False) -> Dict[str, Any]:
    t0 = time.time()
    jobs: List[Tuple[str, str, Optional[str]]] = []
    for d in dockerfiles:
        jobs.append((d, "dockerfile", None))
    for c in composes:
        jobs.append((c, "compose", None))
    for r in roots:
        if not Path(r).expanduser().is_dir():
            jobs.append((r, "", None))
            continue
        ds, cs = discover(r)
        jobs.extend((d, "dockerfile", r) for d in ds)
        jobs.extend((c, "compose", r) for c in cs)
    seen = set()
    results: List[Dict[str, Any]] = []
    for i, (path, kind, root) in enumerate(jobs, 1):
        try:
            key = str(Path(path).expanduser().resolve())
        except OSError:
            key = path
        if key in seen:
            continue
        seen.add(key)
        if live:
            sys.stderr.write("\r" + progress_bar(i, len(jobs), 30, os.path.basename(path)[:30]) + "   ")
            sys.stderr.flush()
        res = scan_file(path, kind, root)
        results.append(res)
    if live:
        sys.stderr.write("\r" + " " * 80 + "\r")
    rep = build_report(results)
    rep["elapsed"] = round(time.time() - t0, 3)
    return rep

def scan_text(text: str, kind: str = "", name: str = "<stdin>") -> Dict[str, Any]:
    k = kind or sniff_type(name, text)
    res = lint_compose_text(name, text) if k == "compose" else lint_dockerfile_text(name, text)
    return build_report([res])
