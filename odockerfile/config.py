from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import json
import re

from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════


_APP_DIR      = Path.home() / "ODockerFile"
_CONFIG_FILE  = _APP_DIR / "config.json"
_REPORT_DIR   = _APP_DIR / "reports"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "min_severity":     "info",
    "fail_on":          "high",
    "require_digest":   False,
    "require_healthcheck": True,
    "max_file_kb":      1024,
    "max_depth":        12,
    "follow_symlinks":  False,
    "disabled_rules":   "",
    "trusted_registries": "docker.io,ghcr.io,quay.io,gcr.io,registry.k8s.io,mcr.microsoft.com,public.ecr.aws",
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()

def disabled_rules() -> List[str]:
    raw = str(CONFIG.get("disabled_rules", "") or "")
    return [x.strip().upper() for x in re.split(r"[,\s]+", raw) if x.strip()]

def trusted_registries() -> List[str]:
    raw = str(CONFIG.get("trusted_registries", "") or "")
    return [x.strip().lower() for x in raw.split(",") if x.strip()]
