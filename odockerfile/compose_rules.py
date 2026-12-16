from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import hashlib
import json
import os
import re
import time

from .config import CONFIG
from .dockerfile_parser import _IGNORE_RE, split_image_ref
from .dockerfile_rules import _DOCKER_API_PORTS, _SENSITIVE_PORTS, _dedupe, lint_dockerfile_text
from .finding_construction import finding
from .finding_model import sev_at_least
from .rule_catalogue import is_secret_key, looks_like_secret_value, mask, secret_pattern_hits
from .yaml_parser import YamlError, parse_yaml

# ═══════════════════════════════════════════════════════════════
# COMPOSE RULES
# ═══════════════════════════════════════════════════════════════


_CAP_CRITICAL = {"SYS_ADMIN", "ALL"}
_CAP_HIGH = {"SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH", "SYS_RAWIO", "BPF",
             "SYS_BOOT", "SYS_TIME", "MAC_ADMIN", "MAC_OVERRIDE", "PERFMON", "SYSLOG",
             "DAC_OVERRIDE", "LINUX_IMMUTABLE", "SYS_CHROOT", "NET_RAW"}
_CAP_MEDIUM_DOWNGRADE = {"NET_RAW", "SYS_CHROOT", "DAC_OVERRIDE"}

_SENSITIVE_HOST_PATHS = ["/etc", "/proc", "/sys", "/boot", "/dev", "/root", "/var/lib/docker",
                         "/var/lib/kubelet", "/var/lib/containerd", "/run/containerd", "/home",
                         "/usr", "/lib", "/bin", "/sbin", "/var/log", "/var/run", "/run"]
_DOCKER_SOCKETS = ("/var/run/docker.sock", "/run/docker.sock", "/var/run/containerd/containerd.sock",
                   "/run/containerd/containerd.sock", "/var/run/crio/crio.sock", "/run/podman/podman.sock",
                   "/var/run/podman/podman.sock")
_DANGEROUS_DEVICES = ("/dev/mem", "/dev/kmem", "/dev/port", "/dev/sda", "/dev/nvme", "/dev/vd",
                      "/dev/xvd", "/dev/hd", "/dev/disk", "/dev/kvm", "/dev/fuse", "/dev/dri", "/dev/net/tun")

def _norm_cap(c: Any) -> str:
    s = str(c).strip().upper()
    return s[4:] if s.startswith("CAP_") else s

def _as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    if isinstance(v, dict):
        return [k + "=" + ("" if x is None else str(x)) for k, x in v.items()]
    return [v]

def _env_pairs(v: Any) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if isinstance(v, dict):
        for k, x in v.items():
            out.append((str(k), "" if x is None else str(x)))
    elif isinstance(v, list):
        for item in v:
            s = str(item)
            if "=" in s:
                k, x = s.split("=", 1)
                out.append((k, x))
            else:
                out.append((s, ""))
    return out

def parse_port(spec: Any) -> Dict[str, Any]:
    """Normalise a compose port entry (short or long syntax)."""
    if isinstance(spec, dict):
        tgt = spec.get("target")
        pub = spec.get("published")
        hip = spec.get("host_ip", "")
        return {"host_ip": str(hip or ""), "published": str(pub or ""), "target": str(tgt or ""),
                "raw": json.dumps(spec)}
    s = str(spec).strip().strip("'\"")
    proto = ""
    if "/" in s:
        s, proto = s.rsplit("/", 1)
    host_ip = ""
    m = re.match(r"^\[([0-9a-fA-F:]+)\]:(.*)$", s)
    if m:
        host_ip, s = m.group(1), m.group(2)
    parts = s.split(":")
    if len(parts) == 3:
        host_ip, pub, tgt = parts
    elif len(parts) == 2:
        pub, tgt = parts
    else:
        pub, tgt = "", parts[0]
    return {"host_ip": host_ip, "published": pub, "target": tgt, "proto": proto, "raw": str(spec)}

def _port_numbers(s: str) -> List[int]:
    s = str(s)
    m = re.fullmatch(r"(\d+)(?:-(\d+))?", s.strip())
    if not m:
        return []
    lo = int(m.group(1)); hi = int(m.group(2) or lo)
    return list(range(lo, min(hi, lo + 1024) + 1))

def parse_volume(spec: Any) -> Dict[str, Any]:
    if isinstance(spec, dict):
        src = str(spec.get("source", "") or "")
        tgt = str(spec.get("target", "") or "")
        typ = str(spec.get("type", "volume" if src and not src.startswith(("/", ".", "~")) else "bind"))
        ro = bool(spec.get("read_only", False))
        prop = ""
        b = spec.get("bind")
        if isinstance(b, dict):
            prop = str(b.get("propagation", "") or "")
        return {"source": src, "target": tgt, "type": typ, "ro": ro, "propagation": prop,
                "raw": json.dumps(spec)}
    s = str(spec).strip().strip("'\"")
    parts = s.split(":")
    if len(parts) >= 2 and len(parts[0]) == 1 and parts[0].isalpha():
        # windows drive letter
        parts = [parts[0] + ":" + parts[1]] + parts[2:]
    src, tgt, opts = "", "", ""
    if len(parts) == 1:
        tgt = parts[0]
    elif len(parts) == 2:
        src, tgt = parts
    else:
        src, tgt, opts = parts[0], parts[1], ":".join(parts[2:])
    is_bind = src.startswith(("/", ".", "~", "$")) or (len(src) > 1 and src[1] == ":")
    typ = "bind" if is_bind else ("volume" if src else "anonymous")
    optl = [o.strip() for o in opts.split(",") if o.strip()]
    prop = next((o for o in optl if o in ("shared", "rshared", "slave", "rslave", "private", "rprivate")), "")
    return {"source": src, "target": tgt, "type": typ, "ro": "ro" in optl or "readonly" in optl,
            "propagation": prop, "raw": s}

def _norm_host_path(p: str) -> str:
    p = p.strip()
    if p in ("/", "//"):
        return "/"
    p = re.sub(r"/+", "/", p)
    return p.rstrip("/") or "/"

class ComposeLinter:
    def __init__(self, path: str, text: str, root: Optional[str] = None,
                 lint_builds: bool = True) -> None:
        self.path = path
        self.text = text
        self.root = root
        self.lint_builds = lint_builds
        self.findings: List[Dict[str, Any]] = []
        self.data: Any = None
        self.lines: Dict[Tuple[Any, ...], int] = {}
        self.services: Dict[str, Any] = {}
        self.ignores: Dict[int, List[str]] = {}
        self.file_ignores: List[str] = []
        self.linked: List[Dict[str, Any]] = []
        for i, ln in enumerate(text.splitlines(), 1):
            m = _IGNORE_RE.search(ln)
            if m:
                ids = [x.strip().upper() for x in re.split(r"[,\s]+", m.group(1)) if x.strip()]
                if "ignore-file" in ln.lower():
                    self.file_ignores.extend(ids)
                else:
                    self.ignores.setdefault(i, []).extend(ids)
                    self.ignores.setdefault(i + 1, []).extend(ids)

    def ln(self, *path: Any) -> int:
        p = tuple(path)
        while p:
            if p in self.lines:
                return self.lines[p]
            p = p[:-1]
        return 0

    def add(self, rid: str, svc: str, line: int, evidence: str = "", detail: str = "",
            severity: str = "") -> None:
        if rid in self.file_ignores or rid in self.ignores.get(line, []):
            return
        self.findings.append(finding(rid, self.path, line, evidence, detail,
                                     ("service " + svc) if svc else "", severity, "compose"))

    def run(self) -> List[Dict[str, Any]]:
        try:
            self.data, self.lines, warns = parse_yaml(self.text)
        except (YamlError, RecursionError, ValueError, IndexError) as e:
            self.add("DC061", "", getattr(e, "line", 0), str(e))
            return self.findings
        for ln, w in warns[:5]:
            self.add("DC061", "", ln, w)
        if not isinstance(self.data, dict):
            self.add("DC061", "", 0, "top-level document is not a mapping")
            return self.findings
        if "version" in self.data:
            self.add("DC058", "", self.ln("version"), "version: " + str(self.data.get("version")))
        svcs = self.data.get("services")
        if not isinstance(svcs, dict):
            # legacy v1 file: services at top level
            svcs = {k: v for k, v in self.data.items()
                    if isinstance(v, dict) and ("image" in v or "build" in v)}
            prefix: Tuple[str, ...] = ()
        else:
            prefix = ("services",)
        self.services = svcs
        nets_defined = isinstance(self.data.get("networks"), dict) and bool(self.data.get("networks"))
        for name, svc in svcs.items():
            if not isinstance(svc, dict):
                continue
            self.check_service(str(name), svc, prefix + (name,), nets_defined)
        return self.findings

    # ── per-service ────────────────────────────────────────────
    def check_service(self, name: str, s: Dict[str, Any], p: Tuple[Any, ...], nets_defined: bool) -> None:
        L = lambda *k: self.ln(*(p + k))  # noqa: E731
        base = self.ln(*p)
        # privileged
        if s.get("privileged") is True or str(s.get("privileged")).lower() == "true":
            self.add("DC001", name, L("privileged"), "privileged: true")
        # capabilities
        caps = [_norm_cap(c) for c in _as_list(s.get("cap_add"))]
        for c in caps:
            if c in _CAP_CRITICAL:
                self.add("DC002", name, L("cap_add"), "cap_add: " + c)
            elif c in _CAP_HIGH:
                sev = "medium" if c in _CAP_MEDIUM_DOWNGRADE else ""
                self.add("DC003", name, L("cap_add"), "cap_add: " + c, severity=sev)
        drops = [_norm_cap(c) for c in _as_list(s.get("cap_drop"))]
        if "ALL" not in drops and s.get("privileged") is not True:
            self.add("DC004", name, L("cap_drop") or base, "cap_drop: " + (",".join(drops) or "(none)"))
        # security_opt
        sec = [str(x).replace("=", ":", 1) if "=" in str(x) and ":" not in str(x) else str(x)
               for x in _as_list(s.get("security_opt"))]
        secl = [x.lower().replace(" ", "") for x in sec]
        if not any(x.startswith("no-new-privileges") and not x.endswith(":false") for x in secl):
            self.add("DC005", name, L("security_opt") or base, "security_opt: " + (", ".join(sec) or "(none)"))
        for x in secl:
            if x in ("seccomp:unconfined", "apparmor:unconfined", "label:disable", "label=disable",
                     "seccomp=unconfined", "apparmor=unconfined"):
                self.add("DC006", name, L("security_opt"), x)
            if "systempaths" in x and "unconfined" in x:
                self.add("DC009", name, L("security_opt"), x)
        # user
        user = s.get("user")
        if user is not None:
            u = str(user).split(":")[0].strip()
            if u in ("root", "0"):
                self.add("DC007", name, L("user"), "user: " + str(user))
        # read-only rootfs
        if s.get("read_only") is not True:
            self.add("DC008", name, L("read_only") or base, "read_only: " + str(s.get("read_only", "(unset)")))
        if s.get("oom_kill_disable") is True:
            self.add("DC010", name, L("oom_kill_disable"), "oom_kill_disable: true")
        # namespaces
        nm = str(s.get("network_mode", "") or "")
        if nm == "host":
            self.add("DC020", name, L("network_mode"), "network_mode: host")
        if str(s.get("pid", "") or "") == "host":
            self.add("DC021", name, L("pid"), "pid: host")
        if str(s.get("ipc", "") or "") == "host":
            self.add("DC022", name, L("ipc"), "ipc: host")
        if str(s.get("uts", "") or "") == "host":
            self.add("DC023", name, L("uts"), "uts: host")
        if str(s.get("userns_mode", "") or "") == "host":
            self.add("DC024", name, L("userns_mode"), "userns_mode: host")
        if str(s.get("cgroup", "") or "") == "host":
            self.add("DC025", name, L("cgroup"), "cgroup: host")
        if s.get("cgroup_parent"):
            self.add("DC025", name, L("cgroup_parent"), "cgroup_parent: " + str(s.get("cgroup_parent")),
                     severity="low")
        for k, v in _env_pairs(s.get("sysctls")):
            if k.startswith("kernel.") or k in ("net.ipv4.ip_forward", "net.ipv4.conf.all.route_localnet",
                                                "net.ipv4.conf.all.send_redirects",
                                                "net.ipv4.conf.all.accept_redirects"):
                self.add("DC026", name, L("sysctls"), k + "=" + v)
        # volumes
        self.check_volumes(name, s, p)
        # devices
        for d in _as_list(s.get("devices")):
            ds = str(d.get("source", "") if isinstance(d, dict) else d)
            hostdev = ds.split(":")[0]
            if any(hostdev.startswith(x) for x in _DANGEROUS_DEVICES):
                sev = "" if hostdev in ("/dev/mem", "/dev/kmem", "/dev/port") or \
                    re.match(r"/dev/(sd|nvme|vd|xvd|hd)", hostdev) else "medium"
                self.add("DC035", name, L("devices"), "device: " + ds, severity=sev)
            else:
                self.add("DC035", name, L("devices"), "device: " + ds, severity="low")
        # ports
        self.check_ports(name, s, p)
        # environment
        envp = _env_pairs(s.get("environment"))
        for k, v in envp:
            hits = secret_pattern_hits(v)
            if (is_secret_key(k) and looks_like_secret_value(v)) or hits:
                why = ", ".join(hits) if hits else "secret-like variable name"
                self.add("DC050", name, L("environment"), k + "=" + mask(v),
                         "environment " + k + " holds a plaintext secret (" + why + ").")
            if k.upper() == "DOCKER_HOST" and re.match(r"tcp://", v) and (":2375" in v or ":" not in v[6:]):
                self.add("DC043", name, L("environment"), k + "=" + v)
            if k.upper() == "DOCKER_TLS_VERIFY" and v in ("0", "", "false"):
                self.add("DC043", name, L("environment"), k + "=" + v, severity="medium")
            if k.upper() in ("NODE_TLS_REJECT_UNAUTHORIZED",) and v == "0":
                self.add("DF038", name, L("environment"), k + "=" + v)
        # image
        img = s.get("image")
        if img and not s.get("build"):
            ref = split_image_ref(str(img))
            if "$" not in str(img) and not ref["digest"] and (not ref["tag"] or ref["tag"] == "latest"):
                self.add("DC052", name, L("image"), "image: " + str(img))
        # build
        b = s.get("build")
        if isinstance(b, dict):
            for k, v in _env_pairs(b.get("args")):
                if is_secret_key(k) or secret_pattern_hits(v):
                    self.add("DC051", name, L("build", "args") or L("build"),
                             k + ("=" + mask(v) if v else ""))
        if b and self.lint_builds:
            self.lint_build(name, b, L("build"))
        # resources
        dep = s.get("deploy") if isinstance(s.get("deploy"), dict) else {}
        res = dep.get("resources") if isinstance(dep.get("resources"), dict) else {}
        lim = res.get("limits") if isinstance(res.get("limits"), dict) else {}
        if not (s.get("mem_limit") or lim.get("memory")):
            self.add("DC053", name, L("mem_limit") or L("deploy") or base, "no mem_limit / deploy.resources.limits.memory")
        if not (s.get("pids_limit") or lim.get("pids")):
            self.add("DC054", name, L("pids_limit") or base, "no pids_limit")
        if not (s.get("cpus") or s.get("cpu_quota") or s.get("cpu_shares") or lim.get("cpus")):
            self.add("DC055", name, L("cpus") or base, "no cpus / cpu_shares limit")
        rs = str(s.get("restart", "") or "")
        if rs in ("always", "unless-stopped"):
            self.add("DC056", name, L("restart"), "restart: " + rs)
        hc = s.get("healthcheck")
        if isinstance(hc, dict) and (hc.get("disable") is True or
                                     (isinstance(hc.get("test"), list) and hc.get("test")[:1] == ["NONE"]) or
                                     hc.get("test") == "NONE"):
            self.add("DC057", name, L("healthcheck"), "healthcheck disabled")
        if not nets_defined and not s.get("networks") and nm == "" and len(self.services) > 1:
            self.add("DC060", name, base, "no networks: defined (default bridge)")

    def check_volumes(self, name: str, s: Dict[str, Any], p: Tuple[Any, ...]) -> None:
        vols = _as_list(s.get("volumes"))
        for idx, v in enumerate(vols):
            line = self.ln(*(p + ("volumes", idx))) or self.ln(*(p + ("volumes",)))
            pv = parse_volume(v)
            src = pv["source"]
            if pv["type"] != "bind" and not src.startswith("/"):
                continue
            hp = _norm_host_path(os.path.expanduser(src)) if src else ""
            raw = pv["raw"]
            if hp in _DOCKER_SOCKETS or hp.endswith("/docker.sock") or hp.endswith("containerd.sock") \
                    or hp.endswith("podman.sock"):
                sev = "" if not pv["ro"] else ""
                self.add("DC030", name, line, raw,
                         "Container runtime socket '" + hp + "' mounted" + (" (even ':ro' still allows full API use)" if pv["ro"] else "") + ".",
                         severity=sev)
                continue
            if hp == "/":
                self.add("DC031", name, line, raw)
                continue
            hit = next((sp for sp in _SENSITIVE_HOST_PATHS if hp == sp or hp.startswith(sp + "/")), "")
            if hit:
                sev = "medium" if pv["ro"] and hit not in ("/proc", "/sys", "/dev", "/var/lib/docker", "/root") else ""
                if hp in ("/etc/localtime", "/etc/timezone") and pv["ro"]:
                    sev = "info"
                self.add("DC032", name, line, raw, "Host path '" + hp + "' (" + hit + ") is mounted" +
                         (" read-only." if pv["ro"] else " read-write."), severity=sev)
            elif not pv["ro"]:
                self.add("DC033", name, line, raw)
            if pv["propagation"] in ("shared", "rshared"):
                self.add("DC034", name, line, raw)

    def check_ports(self, name: str, s: Dict[str, Any], p: Tuple[Any, ...]) -> None:
        for idx, spec in enumerate(_as_list(s.get("ports"))):
            line = self.ln(*(p + ("ports", idx))) or self.ln(*(p + ("ports",)))
            pp = parse_port(spec)
            all_if = pp["host_ip"] in ("", "0.0.0.0", "::")
            nums = _port_numbers(pp["target"]) + _port_numbers(pp["published"])
            if any(n in _DOCKER_API_PORTS for n in nums):
                self.add("DC040", name, line, pp["raw"])
                continue
            sens = [n for n in nums if n in _SENSITIVE_PORTS]
            if sens and all_if:
                self.add("DC041", name, line, pp["raw"],
                         "Port " + str(sens[0]) + " (" + _SENSITIVE_PORTS[sens[0]] + ") is published on all interfaces.")
            elif all_if and pp["published"]:
                self.add("DC042", name, line, pp["raw"])
            elif all_if and not pp["published"]:
                self.add("DC042", name, line, pp["raw"], "Random host port published on all interfaces.",
                         severity="info")

    def lint_build(self, name: str, b: Any, line: int) -> None:
        base = Path(self.path).parent
        if isinstance(b, str):
            ctx, dfn = b, "Dockerfile"
        elif isinstance(b, dict):
            ctx = str(b.get("context", ".") or ".")
            dfn = str(b.get("dockerfile", "Dockerfile") or "Dockerfile")
        else:
            return
        if re.match(r"^(https?|git)://|^git@|\.git(#.*)?$", ctx):
            return
        dpath = (base / ctx / dfn) if not os.path.isabs(dfn) else Path(dfn)
        try:
            if dpath.is_file() and dpath.stat().st_size <= int(CONFIG.get("max_file_kb", 1024)) * 1024:
                text = dpath.read_text(encoding="utf-8", errors="replace")
                rep = lint_dockerfile_text(str(dpath), text, str(base / ctx))
                self._link(name, rep, line)
        except OSError:
            pass

    def _link(self, name: str, rep: Dict[str, Any], line: int) -> None:
        self.linked.append(rep)
        bad = [f for f in rep["findings"] if sev_at_least(f["severity"], "high")]
        if bad:
            self.add("DC062", name, line, rep["file"],
                     str(len(bad)) + " high/critical finding(s) in build Dockerfile " + rep["file"] + ".")

def lint_compose_text(path: str, text: str, root: Optional[str] = None,
                      lint_builds: bool = True) -> Dict[str, Any]:
    t0 = time.time()
    cl = ComposeLinter(path, text, root, lint_builds)
    ff = _dedupe(cl.run())
    svc_names = list(cl.services.keys()) if isinstance(cl.services, dict) else []
    return {"file": path, "type": "compose", "findings": ff,
            "stats": {"services": len(svc_names), "service_names": svc_names,
                      "lines": len(text.splitlines()), "linked_dockerfiles": [r["file"] for r in cl.linked]},
            "linked": cl.linked,
            "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
            "elapsed": round(time.time() - t0, 4), "error": ""}
