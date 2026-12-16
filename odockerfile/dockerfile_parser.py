from __future__ import annotations

from typing import Dict, List, Optional, Tuple
import json
import re
import shlex

# ═══════════════════════════════════════════════════════════════
# DOCKERFILE PARSER
# ═══════════════════════════════════════════════════════════════


INSTRUCTIONS = {
    "FROM", "RUN", "CMD", "LABEL", "MAINTAINER", "EXPOSE", "ENV", "ADD", "COPY",
    "ENTRYPOINT", "VOLUME", "USER", "WORKDIR", "ARG", "ONBUILD", "STOPSIGNAL",
    "HEALTHCHECK", "SHELL",
}

_DIRECTIVE_RE = re.compile(r"^#\s*([a-zA-Z]+)\s*=\s*(\S+)\s*$")
_IGNORE_RE    = re.compile(r"#\s*(?:odockerfile|hadolint)\s*(?:ignore|disable)\s*[=:]\s*([A-Za-z0-9_,\s]+)", re.I)
_HEREDOC_RE   = re.compile(r"<<-?\s*([\"']?)([A-Za-z_][A-Za-z0-9_]*)\1")
_VAR_RE       = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-+?]([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))")

class Instruction:
    """One logical Dockerfile instruction."""
    __slots__ = ("cmd", "raw", "args", "line", "end_line", "flags", "exec_form",
                 "json_args", "stage", "ignores", "heredocs", "original")

    def __init__(self, cmd: str, args: str, line: int, end_line: int, original: str) -> None:
        self.cmd = cmd.upper()
        self.args = args
        self.raw = args
        self.line = line
        self.end_line = end_line
        self.original = original
        self.flags: Dict[str, List[str]] = {}
        self.exec_form = False
        self.json_args: List[str] = []
        self.stage = 0
        self.ignores: List[str] = []
        self.heredocs: List[str] = []

    def flag(self, name: str) -> Optional[str]:
        v = self.flags.get(name)
        return v[-1] if v else None

    def __repr__(self) -> str:
        return "<" + self.cmd + " L" + str(self.line) + " " + self.args[:40] + ">"

class Stage:
    __slots__ = ("index", "image", "name", "line", "platform", "instructions")

    def __init__(self, index: int, image: str, name: str, line: int, platform: str) -> None:
        self.index = index
        self.image = image
        self.name = name
        self.line = line
        self.platform = platform
        self.instructions: List[Instruction] = []

class Dockerfile:
    def __init__(self, path: str, text: str) -> None:
        self.path = path
        self.text = text
        self.lines = text.splitlines()
        self.escape = "\\"
        self.syntax = ""
        self.instructions: List[Instruction] = []
        self.stages: List[Stage] = []
        self.global_args: Dict[str, str] = {}
        self.file_ignores: List[str] = []
        self.parse_errors: List[Tuple[int, str]] = []

def _split_flags(args: str) -> Tuple[Dict[str, List[str]], str]:
    """Extract leading --flag[=value] tokens from an instruction's arguments."""
    flags: Dict[str, List[str]] = {}
    rest = args.lstrip()
    while rest.startswith("--"):
        m = re.match(r"--([A-Za-z][A-Za-z0-9\-]*)(?:=(\"[^\"]*\"|'[^']*'|\S*))?\s*", rest)
        if not m:
            break
        val = m.group(2) if m.group(2) is not None else ""
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        flags.setdefault(m.group(1).lower(), []).append(val)
        rest = rest[m.end():]
    return flags, rest

def _try_json(args: str) -> Optional[List[str]]:
    s = args.strip()
    if not s.startswith("["):
        return None
    try:
        v = json.loads(s)
    except ValueError:
        return None
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return v
    return None

def substitute(text: str, env: Dict[str, str]) -> str:
    """Expand $VAR / ${VAR} / ${VAR:-default} with the known ARG/ENV values."""
    def rep(m: "re.Match[str]") -> str:
        name = m.group(1) or m.group(3)
        default = m.group(2)
        if name in env and env[name] != "":
            return env[name]
        if default is not None:
            return default
        return m.group(0)
    try:
        return _VAR_RE.sub(rep, text)
    except re.error:
        return text

def parse_kv_pairs(args: str) -> List[Tuple[str, str]]:
    """Parse ENV / ARG / LABEL style 'k=v k2="v 2"' or legacy 'KEY value'."""
    s = args.strip()
    if not s:
        return []
    first = s.split(None, 1)
    if "=" not in first[0]:
        # legacy form: ENV KEY value with spaces  /  ARG NAME
        if len(first) == 1:
            return [(first[0], "")]
        return [(first[0], first[1].strip())]
    try:
        toks = shlex.split(s, posix=True)
    except ValueError:
        toks = s.split()
    out: List[Tuple[str, str]] = []
    for t in toks:
        if "=" in t:
            k, v = t.split("=", 1)
            out.append((k, v))
        else:
            out.append((t, ""))
    return out

def parse_dockerfile(path: str, text: str) -> Dockerfile:
    df = Dockerfile(path, text)
    lines = df.lines
    n = len(lines)
    i = 0
    # parser directives (only at the very top, before any instruction/comment)
    while i < n:
        m = _DIRECTIVE_RE.match(lines[i].strip())
        if not m:
            break
        key, val = m.group(1).lower(), m.group(2)
        if key == "escape" and val in ("\\", "`"):
            df.escape = val
        elif key == "syntax":
            df.syntax = val
        i += 1
    esc = df.escape
    pending_ignores: List[str] = []
    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped:
            i += 1; continue
        if stripped.startswith("#"):
            m = _IGNORE_RE.search(stripped)
            if m:
                ids = [x.strip().upper() for x in re.split(r"[,\s]+", m.group(1)) if x.strip()]
                if "file" in stripped.lower().split("ignore")[0] or "ignore-file" in stripped.lower():
                    df.file_ignores.extend(ids)
                else:
                    pending_ignores.extend(ids)
            i += 1; continue
        start = i
        buf = []
        cur = raw.rstrip()
        while True:
            if cur.endswith(esc) and not cur.endswith(esc + esc):
                buf.append(cur[:-1])
                i += 1
                # skip comment / blank lines inside continuations
                while i < n and (lines[i].strip().startswith("#") or not lines[i].strip()):
                    m = _IGNORE_RE.search(lines[i])
                    if m:
                        pending_ignores.extend(x.strip().upper() for x in re.split(r"[,\s]+", m.group(1)) if x.strip())
                    i += 1
                if i >= n:
                    df.parse_errors.append((start + 1, "line continuation at end of file"))
                    break
                cur = lines[i].rstrip()
                continue
            buf.append(cur)
            break
        logical = " ".join(p.strip() for p in buf if p.strip() != "")
        end = i
        i += 1
        m = re.match(r"^([A-Za-z]+)(\s+(.*))?$", logical.strip())
        if not m:
            df.parse_errors.append((start + 1, logical[:80]))
            ins = Instruction("UNKNOWN", logical, start + 1, end + 1, logical)
            df.instructions.append(ins)
            continue
        cmd, args = m.group(1).upper(), (m.group(3) or "")
        ins = Instruction(cmd, args, start + 1, end + 1, logical)
        ins.ignores = pending_ignores
        pending_ignores = []
        # inline trailing ignore comment is not valid Dockerfile syntax but support it
        im = _IGNORE_RE.search(args)
        if im and cmd not in ("RUN",):
            ins.ignores.extend(x.strip().upper() for x in re.split(r"[,\s]+", im.group(1)) if x.strip())
        if cmd not in INSTRUCTIONS:
            ins.cmd = "UNKNOWN:" + cmd
        # heredocs (BuildKit): RUN <<EOF ... EOF
        if cmd in ("RUN", "COPY", "ADD"):
            for hm in _HEREDOC_RE.finditer(args):
                word = hm.group(2)
                body = []
                while i < n and lines[i].strip() != word:
                    body.append(lines[i])
                    i += 1
                if i < n:
                    ins.end_line = i + 1
                    i += 1
                else:
                    df.parse_errors.append((start + 1, "unterminated heredoc " + word))
                ins.heredocs.append("\n".join(body))
        if cmd in ("RUN", "COPY", "ADD", "FROM", "HEALTHCHECK"):
            ins.flags, ins.args = _split_flags(args)
        if cmd in ("RUN", "CMD", "ENTRYPOINT", "SHELL", "COPY", "ADD", "VOLUME"):
            j = _try_json(ins.args)
            if j is not None:
                ins.exec_form = True
                ins.json_args = j
        if cmd == "HEALTHCHECK":
            rest = ins.args
            if rest.upper().startswith("CMD"):
                inner = rest[3:].strip()
                j = _try_json(inner)
                if j is not None:
                    ins.exec_form = True
                    ins.json_args = j
        df.instructions.append(ins)
    _build_stages(df)
    return df

def _build_stages(df: Dockerfile) -> None:
    stage_idx = -1
    names: Dict[str, int] = {}
    for ins in df.instructions:
        if ins.cmd == "FROM":
            stage_idx += 1
            toks = ins.args.split()
            image = toks[0] if toks else ""
            name = ""
            if len(toks) >= 3 and toks[1].upper() == "AS":
                name = toks[2].lower()
            st = Stage(stage_idx, image, name, ins.line, ins.flag("platform") or "")
            if name:
                names.setdefault(name, stage_idx)
            df.stages.append(st)
        if stage_idx < 0:
            ins.stage = -1
            if ins.cmd == "ARG":
                for k, v in parse_kv_pairs(ins.args):
                    df.global_args[k] = v
            continue
        ins.stage = stage_idx
        df.stages[stage_idx].instructions.append(ins)

def resolve_image(df: Dockerfile, st: Stage) -> str:
    return substitute(st.image, df.global_args)

def split_image_ref(ref: str) -> Dict[str, str]:
    """Split [registry/]repo[:tag][@digest] into components."""
    out = {"registry": "", "repo": "", "tag": "", "digest": "", "ref": ref}
    r = ref.strip()
    if "@" in r:
        r, out["digest"] = r.split("@", 1)
    parts = r.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        out["registry"] = parts[0].lower()
        parts = parts[1:]
    last = parts[-1] if parts else ""
    if ":" in last:
        last, out["tag"] = last.rsplit(":", 1)
        parts[-1] = last
    out["repo"] = "/".join(parts)
    if not out["registry"]:
        out["registry"] = "docker.io"
    return out

# ── shell command analysis ─────────────────────────────────────

_SPLIT_OPS = re.compile(r"\s*(?:&&|\|\||;|\n)\s*")

def run_script(ins: Instruction) -> str:
    """Return the shell text executed by a RUN instruction."""
    if ins.exec_form:
        return " ".join(ins.json_args)
    body = ins.args
    if ins.heredocs:
        body = body + "\n" + "\n".join(ins.heredocs)
    return body

def shell_commands(script: str) -> List[List[str]]:
    """Split a shell script into simple commands (list of tokens)."""
    out: List[List[str]] = []
    for seg in _SPLIT_OPS.split(script):
        for pipe_part in re.split(r"(?<!\|)\|(?!\|)", seg):
            p = pipe_part.strip().strip("()").strip()
            if not p:
                continue
            try:
                toks = shlex.split(p, posix=True)
            except ValueError:
                toks = p.split()
            # strip leading env assignments and common wrappers
            while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
                toks = toks[1:]
            while toks and toks[0] in ("sudo", "exec", "time", "nohup", "command", "env"):
                if toks[0] == "sudo":
                    toks = [t for t in toks[1:]]
                    while toks and toks[0].startswith("-"):
                        toks = toks[1:]
                else:
                    toks = toks[1:]
            if toks:
                out.append(toks)
    return out

def has_pipe(script: str) -> bool:
    s = re.sub(r"'[^']*'|\"[^\"]*\"", "", script)
    return bool(re.search(r"(?<!\|)\|(?!\|)", s))

def pipelines(script: str) -> List[List[str]]:
    """Return each pipeline as list of raw command strings."""
    out = []
    for seg in _SPLIT_OPS.split(script):
        parts = [p.strip() for p in re.split(r"(?<!\|)\|(?!\|)", seg) if p.strip()]
        if len(parts) > 1:
            out.append(parts)
    return out
