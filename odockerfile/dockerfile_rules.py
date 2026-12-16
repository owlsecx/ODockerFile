from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import hashlib
import os
import re
import shlex
import time

from .config import CONFIG, disabled_rules, trusted_registries
from .dockerfile_parser import Dockerfile, Instruction, _SPLIT_OPS, _VAR_RE, has_pipe, parse_dockerfile, parse_kv_pairs, pipelines, resolve_image, run_script, shell_commands, split_image_ref, substitute
from .finding_construction import finding
from .finding_model import _SEV_RANK
from .rule_catalogue import is_secret_key, looks_like_secret_value, mask, secret_pattern_hits

# ═══════════════════════════════════════════════════════════════
# DOCKERFILE RULES
# ═══════════════════════════════════════════════════════════════


_EOL_IMAGES: List[Tuple[str, "re.Pattern[str]", str]] = [
    ("ubuntu",  re.compile(r"^(12\.04|14\.04|16\.04|18\.04|precise|trusty|xenial|bionic|19\.\d+|20\.10|21\.\d+|22\.10|23\.\d+|disco|eoan|groovy|hirsute|impish|kinetic|lunar|mantic)$"), "Ubuntu release EOL"),
    ("debian",  re.compile(r"^(6|7|8|9|10|squeeze|wheezy|jessie|stretch|buster)([.\-].*)?$"), "Debian release EOL"),
    ("centos",  re.compile(r".*"), "CentOS Linux is EOL (use Rocky/Alma/UBI)"),
    ("alpine",  re.compile(r"^3\.(\d|1[0-7])(\..*)?$"), "Alpine branch EOL"),
    ("python",  re.compile(r"^(2(\..*)?|3\.[0-8](\..*)?)(-.*)?$"), "Python version EOL"),
    ("node",    re.compile(r"^(0\..*|[4-9]|1[0-7]|19|21)(\..*)?(-.*)?$"), "Node.js version EOL"),
    ("php",     re.compile(r"^(5|7|8\.0)(\..*)?(-.*)?$"), "PHP version EOL"),
    ("ruby",    re.compile(r"^(1\.|2\.|3\.0)(.*)$"), "Ruby version EOL"),
    ("golang",  re.compile(r"^1\.([0-9]|1[0-9]|20)(\..*)?(-.*)?$"), "Go version EOL"),
    ("openjdk", re.compile(r".*"), "openjdk images are deprecated (use eclipse-temurin)"),
    ("fedora",  re.compile(r"^([0-9]|[1-3][0-9])$"), "Fedora release EOL"),
    ("postgres", re.compile(r"^(9\..*|1[0-2])(\..*)?(-.*)?$"), "PostgreSQL major EOL"),
    ("mysql",   re.compile(r"^(5\.[0-7])(\..*)?$"), "MySQL version EOL"),
    ("nginx",   re.compile(r"^1\.(1[0-9]|2[0-3])(\..*)?(-.*)?$"), "nginx branch EOL"),
]

_SENSITIVE_COPY = [
    (re.compile(r"(^|/)id_(rsa|dsa|ecdsa|ed25519)$"), "SSH private key"),
    (re.compile(r"(^|/)\.ssh(/|$)"), ".ssh directory"),
    (re.compile(r"(^|/)\.env(\.[A-Za-z0-9_-]+)?$"), ".env file"),
    (re.compile(r"\.(pem|key|p12|pfx|jks|keystore|ppk|kdbx|gpg|asc)$", re.I), "key / keystore"),
    (re.compile(r"(^|/)\.aws(/|$)|(^|/)credentials$"), "AWS credentials"),
    (re.compile(r"(^|/)\.docker/config\.json$"), "Docker registry auth"),
    (re.compile(r"(^|/)\.npmrc$|(^|/)\.pypirc$|(^|/)\.netrc$|(^|/)\.git-credentials$"), "package-registry credentials"),
    (re.compile(r"(^|/)\.kube(/|$)|kubeconfig", re.I), "kubeconfig"),
    (re.compile(r"(^|/)\.git(/|$)"), ".git directory"),
    (re.compile(r"(^|/)(secrets?|htpasswd|shadow)(\.[a-z]+)?$", re.I), "secrets file"),
    (re.compile(r"(^|/)terraform\.tfstate|\.tfvars$"), "Terraform state / vars"),
]

_SENSITIVE_PORTS = {
    21: "FTP", 23: "Telnet", 22: "SSH", 3389: "RDP", 5900: "VNC", 3306: "MySQL",
    5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle", 6379: "Redis", 27017: "MongoDB",
    9200: "Elasticsearch", 9300: "Elasticsearch", 11211: "Memcached", 5984: "CouchDB",
    8500: "Consul", 2379: "etcd", 2380: "etcd", 9000: "PHP-FPM/Portainer", 15672: "RabbitMQ admin",
    5601: "Kibana", 8086: "InfluxDB", 9090: "Prometheus", 10250: "kubelet", 4243: "Docker API",
}
_REMOTE_SHELL_PORTS = {22, 23, 3389, 5900}
_DOCKER_API_PORTS = {2375, 2376, 4243}

_SENSITIVE_VOLUMES = {"/", "/etc", "/root", "/var/run", "/run", "/proc", "/sys", "/dev",
                      "/boot", "/var/lib/docker", "/home", "/usr", "/bin", "/sbin", "/lib"}
_WORLD_WRITABLE_DIRS = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm", "/var/crash")

_TOOLS_ATTACK = {"netcat", "netcat-openbsd", "netcat-traditional", "ncat", "nmap", "tcpdump",
                 "telnet", "socat", "hping3", "gdb", "strace", "john", "hydra", "masscan"}
_TOOLS_SSHD = {"openssh-server", "ssh-server", "dropbear", "openssh"}
_TOOLS_SUDO = {"sudo", "doas", "su-exec"}

def _pkgs_after(tokens: List[str], verbs: Tuple[str, ...]) -> List[str]:
    out, seen = [], False
    for t in tokens[1:]:
        if not seen:
            if t in verbs:
                seen = True
            continue
        if t.startswith("-"):
            continue
        out.append(t)
    return out

def _tool(tokens: List[str]) -> str:
    return os.path.basename(tokens[0]) if tokens else ""

def _octal_world_writable(mode: str) -> bool:
    m = mode.strip()
    if re.fullmatch(r"[0-7]{3,4}", m):
        return int(m[-1]) & 2 == 2
    if re.search(r"(^|,)(o|a)?[+=][rwxXst]*w", m) and not re.search(r"(^|,)[ug]+[+=]", m.split(",")[0] if m else ""):
        return True
    if re.search(r"(^|,)(a|o)[+=][rwxXst]*w", m):
        return True
    return False

_TLS_ENV_BAD = {
    "NODE_TLS_REJECT_UNAUTHORIZED": lambda v: v == "0", "PYTHONHTTPSVERIFY": lambda v: v == "0",
    "GIT_SSL_NO_VERIFY": lambda v: v in ("1", "true"), "NPM_CONFIG_STRICT_SSL": lambda v: v == "false",
    "SSL_VERIFY": lambda v: v in ("0", "false"), "PIP_TRUSTED_HOST": lambda v: v != "",
    "GOINSECURE": lambda v: v != "", "GOFLAGS": lambda v: "-insecure" in v,
    "CURL_INSECURE": lambda v: v in ("1", "true"),
}

class DockerfileLinter:
    def __init__(self, df: Dockerfile, root: Optional[str] = None) -> None:
        self.df = df
        self.root = root
        self.findings: List[Dict[str, Any]] = []
        self.stats: Dict[str, Any] = {}

    # ── helpers ────────────────────────────────────────────────
    def add(self, rid: str, ins: Optional[Instruction], evidence: str = "", detail: str = "",
            severity: str = "", target: str = "") -> None:
        line = ins.line if ins else 0
        if ins and rid in ins.ignores:
            return
        if rid in self.df.file_ignores:
            return
        tgt = target
        if not tgt and ins is not None and 0 <= ins.stage < len(self.df.stages):
            st = self.df.stages[ins.stage]
            tgt = "stage " + str(st.index) + (" (" + st.name + ")" if st.name else "")
        ev = evidence or (ins.original if ins else "")
        self.findings.append(finding(rid, self.df.path, line, ev, detail, tgt, severity, "dockerfile"))

    def env_at(self, ins: Instruction) -> Dict[str, str]:
        env = dict(self.df.global_args)
        if ins.stage < 0:
            return env
        for x in self.df.stages[ins.stage].instructions:
            if x is ins:
                break
            if x.cmd in ("ARG", "ENV"):
                for k, v in parse_kv_pairs(x.args):
                    if v or k not in env:
                        env[k] = substitute(v, env)
        return env

    # ── entry point ────────────────────────────────────────────
    def run(self) -> List[Dict[str, Any]]:
        df = self.df
        if not df.stages:
            self.add("DF079", None, "no FROM instruction found",
                     "The file contains no FROM instruction — not a valid Dockerfile.")
        for ln, txt in df.parse_errors:
            fake = Instruction("UNKNOWN", txt, ln, ln, txt)
            self.add("DF079", fake, txt)
        self.check_instructions_known()
        self.check_from()
        self.check_user()
        self.check_secrets()
        self.check_add_copy()
        self.check_run()
        self.check_expose()
        self.check_volume_workdir()
        self.check_lifecycle()
        self.stats = {
            "instructions": len(df.instructions), "stages": len(df.stages),
            "final_image": resolve_image(df, df.stages[-1]) if df.stages else "",
            "final_user": self.final_user(), "lines": len(df.lines),
        }
        return self.findings

    def check_instructions_known(self) -> None:
        for ins in self.df.instructions:
            if ins.cmd.startswith("UNKNOWN:"):
                self.add("DF079", ins, ins.original,
                         "Unknown instruction '" + ins.cmd.split(":", 1)[1] + "'.")
            elif ins.cmd == "MAINTAINER":
                self.add("DF074", ins)
            elif ins.cmd == "ONBUILD":
                self.add("DF076", ins)

    # ── FROM ───────────────────────────────────────────────────
    def check_from(self) -> None:
        df = self.df
        aliases = set()
        seen_alias: Dict[str, int] = {}
        trusted = trusted_registries()
        for st in df.stages:
            ins = next((x for x in st.instructions if x.cmd == "FROM"), None)
            if st.name:
                if st.name in seen_alias:
                    self.add("DF078", ins, "AS " + st.name,
                             "Alias '" + st.name + "' already used at line " + str(seen_alias[st.name]) + ".")
                seen_alias[st.name] = st.line
            if st.platform and "$" not in st.platform:
                self.add("DF006", ins, "--platform=" + st.platform)
            raw = st.image
            if raw.lower() in aliases or raw.lower() == "scratch":
                aliases.add(st.name) if st.name else None
                continue
            img = resolve_image(df, st)
            if "$" in img:
                varnames = [m.group(1) or m.group(3) for m in _VAR_RE.finditer(raw)]
                missing = [v for v in varnames if not df.global_args.get(v)]
                if missing:
                    self.add("DF007", ins, raw, "ARG(s) without default: " + ", ".join(missing))
                if st.name:
                    aliases.add(st.name)
                continue
            ref = split_image_ref(img)
            tag, digest = ref["tag"], ref["digest"]
            if not digest and (not tag or tag == "latest"):
                self.add("DF001", ins, img,
                         "Image '" + img + "' resolves to " + ("implicit" if not tag else "explicit") + " :latest.")
            elif not digest:
                if CONFIG.get("require_digest", False):
                    self.add("DF002", ins, img, severity="medium")
                else:
                    self.add("DF002", ins, img)
                if re.fullmatch(r"\d+(\.\d+)?(-[a-z0-9.\-]+)?", tag) and tag.count(".") < 2 and \
                        not re.fullmatch(r"\d{2}\.\d{2}", tag):
                    self.add("DF005", ins, img)
            base = ref["repo"].split("/")[-1]
            ns = ref["repo"].split("/")[0] if "/" in ref["repo"] else "library"
            if ns in ("library", base) or ref["repo"] == base:
                for name, rx, why in _EOL_IMAGES:
                    if base == name and tag:
                        t = tag.split("-")[0] if name not in ("debian",) else tag.split("-")[0]
                        if rx.match(t) or rx.match(tag):
                            self.add("DF003", ins, img, why + " (" + img + ").")
                        break
                    if base == name and name in ("centos", "openjdk"):
                        self.add("DF003", ins, img, why + ".")
                        break
            if trusted and ref["registry"] not in trusted and ref["registry"] != "localhost":
                self.add("DF004", ins, img, "Registry '" + ref["registry"] + "' is not in trusted_registries.")
            if st.name:
                aliases.add(st.name)

    # ── USER ───────────────────────────────────────────────────
    def final_user(self) -> str:
        if not self.df.stages:
            return ""
        last = self.df.stages[-1]
        user = ""
        for ins in last.instructions:
            if ins.cmd == "USER":
                user = ins.args.strip()
        return user or "root (default)"

    def check_user(self) -> None:
        df = self.df
        if not df.stages:
            return
        last = df.stages[-1]
        if last.image.lower() == "scratch":
            users = [x for x in last.instructions if x.cmd == "USER"]
            if not users:
                self.add("DF010", last.instructions[0] if last.instructions else None,
                         "FROM scratch with no USER",
                         "Scratch image without USER runs as UID 0.", severity="medium")
            return
        users = [x for x in last.instructions if x.cmd == "USER"]
        any_user = [x for x in df.instructions if x.cmd == "USER"]
        if not users:
            frm = last.instructions[0] if last.instructions else None
            ev = "final stage FROM " + last.image + " has no USER"
            if any_user:
                ev += " (USER only set in an earlier stage)"
            self.add("DF010", frm, ev)
        else:
            u = users[-1].args.strip()
            name = u.split(":")[0].strip()
            env = self.env_at(users[-1])
            name = substitute(name, env)
            if name in ("root", "0"):
                self.add("DF011", users[-1], "USER " + u)
            elif not re.fullmatch(r"\d+", name) and "$" not in name:
                self.add("DF014", users[-1], "USER " + u)
        for ins in df.instructions:
            if ins.cmd == "USER" and ins is not (users[-1] if users else None):
                n = ins.args.strip().split(":")[0]
                if n in ("root", "0") and ins.stage == last.index:
                    later_user = [x for x in users if x.line > ins.line]
                    if not later_user:
                        self.add("DF011", ins, "USER " + ins.args.strip())

    # ── secrets in ENV / ARG / inline ──────────────────────────
    def check_secrets(self) -> None:
        for ins in self.df.instructions:
            if ins.cmd in ("ENV", "ARG"):
                for k, v in parse_kv_pairs(ins.args):
                    hits = secret_pattern_hits(v)
                    if ins.cmd == "ENV":
                        if (is_secret_key(k) and looks_like_secret_value(v)) or hits:
                            why = ", ".join(hits) if hits else "secret-like variable name"
                            self.add("DF020", ins, k + "=" + mask(v),
                                     "ENV " + k + " carries a hard-coded secret (" + why + ").")
                        vv = v.strip("'\"").lower()
                        chk = _TLS_ENV_BAD.get(k.upper())
                        if chk and chk(vv):
                            self.add("DF038", ins, k + "=" + v)
                    else:
                        if is_secret_key(k) or hits:
                            why = ", ".join(hits) if hits else "secret-like build-arg name"
                            ev = k + ("=" + mask(v) if v else "")
                            sev = "critical" if (v and looks_like_secret_value(v)) else ""
                            self.add("DF021", ins, ev, "ARG " + k + " (" + why + ") is recorded in image history.",
                                     severity=sev)
            elif ins.cmd == "LABEL":
                for k, v in parse_kv_pairs(ins.args):
                    if secret_pattern_hits(v) or (is_secret_key(k) and looks_like_secret_value(v)
                                                  and "authors" not in k):
                        self.add("DF020", ins, k + "=" + mask(v), "LABEL " + k + " contains a secret.")
            text = ins.original + ("\n" + "\n".join(ins.heredocs) if ins.heredocs else "")
            if "PRIVATE KEY" in text and re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY", text):
                self.add("DF024", ins, "-----BEGIN ... PRIVATE KEY-----")

    # ── ADD / COPY ─────────────────────────────────────────────
    def _src_dest(self, ins: Instruction) -> Tuple[List[str], str]:
        if ins.exec_form and ins.json_args:
            parts = list(ins.json_args)
        else:
            try:
                parts = shlex.split(ins.args)
            except ValueError:
                parts = ins.args.split()
        parts = [p for p in parts if not p.startswith("<<")]
        if len(parts) < 2:
            return parts, ""
        return parts[:-1], parts[-1]

    def check_add_copy(self) -> None:
        df = self.df
        aliases = {st.name for st in df.stages if st.name}
        indices = {str(st.index) for st in df.stages}
        for st in df.stages:
            workdir = "/"
            for ins in st.instructions:
                if ins.cmd == "WORKDIR":
                    w = ins.args.strip().strip("'\"")
                    workdir = w if w.startswith("/") else (workdir.rstrip("/") + "/" + w)
                if ins.cmd not in ("ADD", "COPY"):
                    continue
                srcs, dest = self._src_dest(ins)
                env = self.env_at(ins)
                dest_r = substitute(dest, env)
                if dest_r and not dest_r.startswith("/") and not dest_r.startswith("$"):
                    dest_abs = workdir.rstrip("/") + "/" + dest_r
                else:
                    dest_abs = dest_r
                frm = ins.flag("from")
                if ins.cmd == "COPY" and frm is not None:
                    f = frm.lower()
                    if f not in aliases and f not in indices and ":" not in f and "/" not in f and "$" not in f:
                        self.add("DF077", ins, "--from=" + frm)
                if ins.cmd == "ADD":
                    remote = [s for s in srcs if re.match(r"^(https?|ftp)://", s, re.I)]
                    gitsrc = [s for s in srcs if s.startswith("git@") or s.endswith(".git")]
                    if remote and not ins.flag("checksum"):
                        self.add("DF030", ins, " ".join(remote))
                    if any(s.lower().startswith("http://") for s in remote):
                        self.add("DF034", ins, " ".join(remote))
                    local = [s for s in srcs if s not in remote and s not in gitsrc]
                    archives = [s for s in local if re.search(r"\.(tar|tgz|tar\.gz|tar\.bz2|tar\.xz|txz|tbz2?)$", s)]
                    if local and not archives and not ins.heredocs:
                        self.add("DF031", ins, ins.original)
                for s in srcs:
                    if frm is not None:
                        continue
                    for rx, what in _SENSITIVE_COPY:
                        if rx.search(s.rstrip("/")):
                            self.add("DF022", ins, ins.original, "Copies " + what + " ('" + s + "') into the image.")
                            break
                if frm is None and any(s in (".", "./", "*", "./*") for s in srcs):
                    if not self._has_dockerignore():
                        self.add("DF025", ins, ins.original,
                                 "Whole build context copied and no .dockerignore found next to the Dockerfile.")
                chm = ins.flag("chmod")
                if chm and _octal_world_writable(chm):
                    self.add("DF051", ins, "--chmod=" + chm)
                for d in _WORLD_WRITABLE_DIRS:
                    if dest_abs == d or dest_abs.startswith(d + "/"):
                        self.add("DF052", ins, ins.original,
                                 "Destination '" + dest_abs + "' is inside world-writable " + d + ".")
                        break
    def _has_dockerignore(self) -> bool:
        try:
            p = Path(self.df.path)
            cands = [p.parent / ".dockerignore", p.parent / (p.name + ".dockerignore")]
            if self.root:
                cands.append(Path(self.root) / ".dockerignore")
            return any(c.exists() for c in cands)
        except (OSError, ValueError):
            return True

    # ── RUN ────────────────────────────────────────────────────
    def check_run(self) -> None:
        df = self.df
        for st in df.stages:
            shell_has_pipefail = False
            is_final = st.index == len(df.stages) - 1
            for ins in st.instructions:
                if ins.cmd == "SHELL" and ins.json_args:
                    joined = " ".join(ins.json_args)
                    shell_has_pipefail = "pipefail" in joined
                if ins.cmd != "RUN":
                    continue
                script = run_script(ins)
                self._run_remote_exec(ins, script)
                self._run_tls(ins, script)
                self._run_creds(ins, script)
                self._run_packages(ins, script, is_final)
                self._run_perms(ins, script)
                self._run_misc(ins, script)
                if has_pipe(script) and not shell_has_pipefail and "pipefail" not in script \
                        and not ins.exec_form:
                    self.add("DF075", ins)

    def _run_remote_exec(self, ins: Instruction, script: str) -> None:
        for pl in pipelines(script):
            for idx in range(len(pl) - 1):
                left = pl[idx]
                right = pl[idx + 1]
                ltool = left.split()[0] if left.split() else ""
                rtoks = right.split()
                rtool = os.path.basename(rtoks[0]) if rtoks else ""
                if rtool in ("sudo", "env") and len(rtoks) > 1:
                    rtool = os.path.basename(rtoks[1])
                if os.path.basename(ltool) in ("curl", "wget", "fetch", "iwr", "Invoke-WebRequest") and \
                        rtool in ("sh", "bash", "zsh", "dash", "ash", "ksh", "python", "python3",
                                  "perl", "ruby", "node", "php", "iex", "pwsh", "powershell"):
                    self.add("DF032", ins, left + " | " + right)
                    break
        for m in re.finditer(r"(?:bash|sh|zsh)\s+(?:-c\s+)?[\"']?\$\(\s*(curl|wget)[^)]*\)", script):
            self.add("DF032", ins, m.group(0))
        for m in re.finditer(r"(?:bash|sh)\s+<\(\s*(curl|wget)[^)]*\)", script):
            self.add("DF032", ins, m.group(0))
        for toks in shell_commands(script):
            t = _tool(toks)
            if t in ("curl", "wget"):
                for a in toks[1:]:
                    if a.lower().startswith("http://") and not re.match(r"http://(localhost|127\.|\[::1\])", a):
                        self.add("DF034", ins, " ".join(toks)[:160])
                        break

    def _run_tls(self, ins: Instruction, script: str) -> None:
        for toks in shell_commands(script):
            t = _tool(toks)
            args = toks[1:]
            bad = ""
            if t == "curl" and any(a in ("-k", "--insecure") or (re.fullmatch(r"-[a-zA-Z]*k[a-zA-Z]*", a) is not None)
                                   for a in args):
                bad = "curl --insecure"
            elif t == "wget" and "--no-check-certificate" in args:
                bad = "wget --no-check-certificate"
            elif t in ("pip", "pip3") or (t.startswith("python") and "pip" in args):
                if "--trusted-host" in args or any(a.startswith("--trusted-host=") for a in args):
                    bad = "pip --trusted-host"
            elif t == "git" and "config" in args and any("sslverify" in a.lower() for a in args) and \
                    any(a.lower() == "false" for a in args):
                bad = "git http.sslVerify false"
            elif t == "git" and any(a.lower().startswith("http.sslverify=false") for a in args):
                bad = "git -c http.sslVerify=false"
            elif t in ("npm", "yarn", "pnpm") and "config" in args and "strict-ssl" in args and "false" in args:
                bad = t + " strict-ssl false"
            elif t == "npm" and any(a == "--strict-ssl=false" for a in args):
                bad = "npm --strict-ssl=false"
            elif t in ("apk",) and "--allow-untrusted" in args:
                bad = "apk --allow-untrusted"
            elif t in ("gem",) and any("ssl_verify_mode" in a for a in args):
                bad = "gem ssl_verify_mode"
            elif t == "go" and ("-insecure" in args):
                bad = "go get -insecure"
            if bad:
                self.add("DF033", ins, " ".join(toks)[:160], "Detected: " + bad + ".")
        if re.search(r"(sslverify\s*=\s*(0|false|no)|ssl_verify\s*[:=]\s*(false|0)|"
                     r"check_certificate\s*=\s*off|insecure\s*=\s*true|verify\s*=\s*false)", script, re.I) \
                and ("echo" in script or "printf" in script or "tee" in script or ">>" in script):
            self.add("DF033", ins, "config written with TLS verification disabled")
        m = re.search(r"--allow-unauthenticated|--allow-insecure-repositories|--force-yes|--nogpgcheck|"
                      r"gpgcheck\s*=\s*0|\[\s*trusted\s*=\s*yes\s*\]|--no-gpg-check|AllowUnauthenticated|"
                      r"apt-key\s+add|--skip-signature|--insecure-skip-tls-verify", script, re.I)
        if m:
            self.add("DF035", ins, m.group(0))

    def _run_creds(self, ins: Instruction, script: str) -> None:
        hits = secret_pattern_hits(script)
        if hits:
            self.add("DF023", ins, mask(ins.original, 20), "Found: " + ", ".join(hits) + ".")
            return
        rx = [
            (r"(?:-u|--user)\s+['\"]?[^\s:'\"$]+:[^\s'\"$]{3,}", "curl basic-auth credentials"),
            (r"Authorization:\s*(Bearer|Basic|token)\s+[A-Za-z0-9._\-+/=]{12,}", "Authorization header"),
            (r"(?:--password|--passwd|-p)[= ]['\"]?[^\s'\"$-][^\s'\"$]{3,}", "password flag"),
            (r"(?:PRIVATE-TOKEN|X-Api-Key|X-Auth-Token):\s*[A-Za-z0-9._\-]{12,}", "API token header"),
            (r"echo\s+['\"]?[^\s|'\"]{6,}['\"]?\s*\|\s*(docker|podman|helm)\s+login\b[^\n]*--password-stdin",
             "registry password echoed"),
            (r"chpasswd|echo\s+['\"][a-z_][a-z0-9_-]*:[^'\"$]{3,}['\"]\s*\|\s*chpasswd", "hard-coded account password"),
        ]
        for pat, what in rx:
            m = re.search(pat, script, re.I)
            if m:
                tok = m.group(0)
                if "$" in tok or "/run/secrets" in script and what == "password flag":
                    continue
                if what == "password flag" and re.search(r"\b(mkdir|cp|install|ln|unzip|tar)\b", tok):
                    continue
                if what == "hard-coded account password" and "chpasswd" in tok and ":" not in script:
                    continue
                self.add("DF023", ins, mask(tok, 8), "Found " + what + " in RUN.")
                return

    def _run_packages(self, ins: Instruction, script: str, is_final: bool) -> None:
        cmds = shell_commands(script)
        cache_mount = any("type=cache" in v for v in ins.flags.get("mount", []))
        tools = [_tool(c) for c in cmds]
        apt_install = False
        installed: List[str] = []
        for toks in cmds:
            t = _tool(toks)
            args = toks[1:]
            if t in ("apt-get", "apt", "aptitude"):
                if "install" in args:
                    apt_install = True
                    pk = _pkgs_after(toks, ("install",))
                    installed.extend(pk)
                    if "--no-install-recommends" not in args and \
                            not re.search(r"APT::Install-Recommends\s*\"?(false|0)", script, re.I):
                        self.add("DF040", ins, " ".join(toks)[:160])
                    if not any(a in ("-y", "--yes", "-qy", "-yq", "--assume-yes", "-qqy", "-yqq")
                               or re.fullmatch(r"-[a-z]*y[a-z]*", a) for a in args):
                        self.add("DF043", ins, " ".join(toks)[:160])
                    unpinned = [p for p in pk if "=" not in p and not p.startswith("$")]
                    if unpinned and len(unpinned) == len(pk) and pk:
                        self.add("DF047", ins, "apt: " + " ".join(unpinned[:6]))
                if "upgrade" in args or "dist-upgrade" in args or "full-upgrade" in args:
                    self.add("DF042", ins, " ".join(toks)[:160])
            elif t == "apk":
                if "add" in args:
                    pk = _pkgs_after(toks, ("add",))
                    installed.extend(pk)
                    if "--no-cache" not in args and not cache_mount and \
                            "rm -rf /var/cache/apk" not in script:
                        self.add("DF044", ins, " ".join(toks)[:160])
                if "upgrade" in args:
                    self.add("DF042", ins, " ".join(toks)[:160])
            elif t in ("yum", "dnf", "microdnf", "zypper", "tdnf"):
                if "install" in args or "in" in args:
                    pk = _pkgs_after(toks, ("install", "in"))
                    installed.extend(pk)
                    if t != "zypper" and not any(a in ("-y", "--assumeyes") for a in args):
                        self.add("DF043", ins, " ".join(toks)[:160])
                    if t == "zypper" and not any(a in ("-n", "--non-interactive") for a in toks):
                        self.add("DF043", ins, " ".join(toks)[:160])
                    clean = re.search(r"(yum|dnf|microdnf|tdnf)\s+clean\s+all|zypper\s+(clean|cc)|"
                                      r"rm\s+-rf\s+/var/cache/(yum|dnf|zypp)", script)
                    if not clean and not cache_mount:
                        self.add("DF045", ins, " ".join(toks)[:160])
                if "update" in args or "upgrade" in args:
                    if t in ("yum", "dnf") and "update" in args and "install" not in args:
                        self.add("DF042", ins, " ".join(toks)[:160])
            elif t in ("pip", "pip3") or (t.startswith("python") and "-m" in args and "pip" in args):
                if "install" in args:
                    if "--no-cache-dir" not in args and not cache_mount and \
                            "PIP_NO_CACHE_DIR" not in script and not self._env_has("PIP_NO_CACHE_DIR", ins):
                        self.add("DF046", ins, " ".join(toks)[:160])
                    vcs = [a for a in args if re.match(r"^(git\+|hg\+|svn\+|https?://)", a)]
                    for v in vcs:
                        if not re.search(r"@[0-9a-f]{12,40}\b|#sha256=", v):
                            self.add("DF036", ins, v)
            elif t == "npm":
                if args[:1] == ["install"] or args[:1] == ["i"]:
                    if len([a for a in args[1:] if not a.startswith("-")]) == 0:
                        self.add("DF037", ins, " ".join(toks)[:160])
                    for a in args[1:]:
                        if re.match(r"^(git\+|https?://|github:)", a) and not re.search(r"#[0-9a-f]{12,40}$", a):
                            self.add("DF036", ins, a)
        if apt_install:
            if not re.search(r"rm\s+-r?f?r?\s*(-[a-z]+\s+)*/var/lib/apt/lists", script) and not cache_mount \
                    and "apt-get clean" not in script and "apt clean" not in script:
                self.add("DF041", ins, "apt-get install without rm -rf /var/lib/apt/lists/*")
        pkgs = {re.split(r"[=<>@]", p)[0].lower() for p in installed}
        if is_final:
            sshd = pkgs & _TOOLS_SSHD
            if sshd:
                self.add("DF048", ins, "installs " + ", ".join(sorted(sshd)))
            attack = pkgs & _TOOLS_ATTACK
            if attack:
                self.add("DF049", ins, "installs " + ", ".join(sorted(attack)))
        su = pkgs & _TOOLS_SUDO
        if su:
            self.add("DF013", ins, "installs " + ", ".join(sorted(su)))
        if re.search(r"NOPASSWD", script):
            self.add("DF013", ins, "NOPASSWD sudoers entry", severity="high")
        if "sudo" in [c[0] for c in [s.split() for s in _SPLIT_OPS.split(script)] if c]:
            self.add("DF012", ins)
        if "sshd" in tools and is_final:
            self.add("DF048", ins, "runs sshd")

    def _env_has(self, key: str, ins: Instruction) -> bool:
        return key in self.env_at(ins)

    def _run_perms(self, ins: Instruction, script: str) -> None:
        for toks in shell_commands(script):
            t = _tool(toks)
            if t == "chmod":
                modes = [a for a in toks[1:] if not a.startswith("-") or re.fullmatch(r"-[rwxXst]+", a)]
                if not modes:
                    continue
                mode = modes[0]
                targets = modes[1:]
                if _octal_world_writable(mode) or re.fullmatch(r"(a|o|ugo)?\+[rwxX]*w[rwxX]*", mode):
                    if re.fullmatch(r"[0-7]{4}", mode) and mode[0] in "1" and targets and \
                            all(x.startswith("/tmp") for x in targets):
                        continue
                    self.add("DF050", ins, " ".join(toks)[:160])
                if re.fullmatch(r"[0-7]{4}", mode) and int(mode[0]) & 6:
                    self.add("DF053", ins, " ".join(toks)[:160])
                elif re.search(r"[ug]*\+[rwx]*s", mode):
                    self.add("DF053", ins, " ".join(toks)[:160])
            elif t == "setcap":
                self.add("DF053", ins, " ".join(toks)[:160],
                         "File capabilities granted with setcap (comparable to setuid).", severity="low")

    def _run_misc(self, ins: Instruction, script: str) -> None:
        segs = [s.strip() for s in _SPLIT_OPS.split(script) if s.strip()]
        if segs and segs[0].startswith("cd ") and len(segs) > 1:
            self.add("DF056", ins, segs[0])

    # ── EXPOSE ─────────────────────────────────────────────────
    def check_expose(self) -> None:
        for ins in self.df.instructions:
            if ins.cmd != "EXPOSE":
                continue
            env = self.env_at(ins)
            for tok in substitute(ins.args, env).split():
                m = re.fullmatch(r"(\d+)(?:-(\d+))?(?:/(tcp|udp|sctp))?", tok, re.I)
                if not m:
                    if "$" not in tok:
                        self.add("DF064", ins, tok)
                    continue
                lo = int(m.group(1)); hi = int(m.group(2) or lo)
                if lo > 65535 or hi > 65535 or hi < lo:
                    self.add("DF064", ins, tok); continue
                ports = range(lo, min(hi, lo + 2048) + 1)
                for p in ports:
                    if p in _DOCKER_API_PORTS:
                        self.add("DF061", ins, tok, "Port " + str(p) + " is the Docker Engine API.")
                    elif p in _REMOTE_SHELL_PORTS:
                        self.add("DF060", ins, tok, "Port " + str(p) + " (" + _SENSITIVE_PORTS[p] + ").")
                    elif p in _SENSITIVE_PORTS:
                        self.add("DF062", ins, tok, "Port " + str(p) + " (" + _SENSITIVE_PORTS[p] + ").")
                if lo < 1024 and lo not in _SENSITIVE_PORTS and lo not in _DOCKER_API_PORTS:
                    self.add("DF063", ins, tok)

    # ── VOLUME / WORKDIR ───────────────────────────────────────
    def check_volume_workdir(self) -> None:
        for ins in self.df.instructions:
            if ins.cmd == "VOLUME":
                vols = ins.json_args if ins.exec_form else ins.args.split()
                for v in vols:
                    vv = v.strip("'\"").rstrip("/") or "/"
                    if vv in _SENSITIVE_VOLUMES or vv.startswith("/var/run/docker") or vv == "/var/run/docker.sock":
                        self.add("DF054", ins, "VOLUME " + v)
            elif ins.cmd == "WORKDIR":
                w = ins.args.strip().strip("'\"")
                if w and not w.startswith("/") and not w.startswith("$") and not re.match(r"^[A-Za-z]:[\\/]", w):
                    self.add("DF055", ins, "WORKDIR " + w)

    # ── CMD / ENTRYPOINT / HEALTHCHECK ─────────────────────────
    def check_lifecycle(self) -> None:
        df = self.df
        if not df.stages:
            return
        for st in df.stages:
            for kind in ("CMD", "ENTRYPOINT", "HEALTHCHECK"):
                xs = [x for x in st.instructions if x.cmd == kind]
                if len(xs) > 1:
                    self.add("DF073", xs[-1], kind + " defined " + str(len(xs)) + " times in stage")
        last = df.stages[-1]
        for ins in last.instructions:
            if ins.cmd in ("CMD", "ENTRYPOINT"):
                if not ins.exec_form and ins.args.strip():
                    self.add("DF072", ins)
                cmdtext = " ".join(ins.json_args) if ins.exec_form else ins.args
                first = os.path.basename(cmdtext.split()[0]) if cmdtext.split() else ""
                if first in ("systemd", "init", "/sbin/init", "supervisord") or \
                        re.search(r"\b(bash|sh)\s+-l\b|/usr/sbin/sshd\b|\bsshd\s+-D\b", cmdtext):
                    self.add("DF080", ins, cmdtext[:120])
        hcs = [x for x in df.instructions if x.cmd == "HEALTHCHECK"]
        final_hc = [x for x in last.instructions if x.cmd == "HEALTHCHECK"]
        if final_hc and final_hc[-1].args.strip().upper() == "NONE":
            self.add("DF071", final_hc[-1])
        elif not hcs and CONFIG.get("require_healthcheck", True):
            fr = last.instructions[0] if last.instructions else None
            self.add("DF070", fr, "final stage has no HEALTHCHECK")


def lint_dockerfile_text(path: str, text: str, root: Optional[str] = None) -> Dict[str, Any]:
    t0 = time.time()
    df = parse_dockerfile(path, text)
    lin = DockerfileLinter(df, root)
    ff = lin.run()
    ff = _dedupe(ff)
    return {"file": path, "type": "dockerfile", "findings": ff, "stats": lin.stats,
            "stages": [{"index": s.index, "image": resolve_image(df, s), "name": s.name, "line": s.line}
                       for s in df.stages],
            "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
            "elapsed": round(time.time() - t0, 4), "error": ""}

def _dedupe(ff: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    dis = set(disabled_rules())
    for f in ff:
        if f["rule"] in dis:
            continue
        key = (f["rule"], f["file"], f["line"], f["target"], f["evidence"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    out.sort(key=lambda x: (-_SEV_RANK.get(x["severity"], 0), x["line"], x["rule"]))
    return out
