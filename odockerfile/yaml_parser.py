from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import json
import re

# ═══════════════════════════════════════════════════════════════
# MINIMAL YAML (compose subset) PARSER — stdlib only
# ═══════════════════════════════════════════════════════════════


class YamlError(Exception):
    def __init__(self, msg: str, line: int = 0) -> None:
        super().__init__(msg)
        self.line = line

def _strip_comment(s: str) -> str:
    """Remove a trailing '# comment' that is not inside quotes."""
    out = []
    q = ""
    prev = " "
    i = 0
    while i < len(s):
        ch = s[i]
        if q:
            out.append(ch)
            if ch == q:
                if q == "'" and i + 1 < len(s) and s[i + 1] == "'":
                    out.append("'"); i += 2; continue
                q = ""
            elif ch == "\\" and q == '"' and i + 1 < len(s):
                out.append(s[i + 1]); i += 2; continue
        else:
            if ch == "#" and prev in " \t":
                break
            if ch in "'\"" and (prev in " \t:[{,-" or i == 0):
                q = ch
            out.append(ch)
        prev = ch
        i += 1
    return "".join(out).rstrip()

def _split_key(s: str) -> Optional[Tuple[str, str]]:
    """Split 'key: value' respecting quotes; return None if not a mapping entry."""
    if s.startswith(("'", '"')):
        q = s[0]
        j = 1
        while j < len(s):
            if s[j] == q:
                if q == "'" and j + 1 < len(s) and s[j + 1] == "'":
                    j += 2; continue
                break
            if s[j] == "\\" and q == '"':
                j += 1
            j += 1
        rest = s[j + 1:]
        if rest.startswith(":") and (len(rest) == 1 or rest[1] in " \t"):
            return _unquote(s[:j + 1]), rest[1:].strip()
        return None
    if s.startswith(("[", "{")):
        return None
    m = re.match(r"^([^\s:#][^:#]*?|<<)\s*:(\s+|$)(.*)$", s)
    if not m:
        m2 = re.match(r"^([^\s#][^#]*?):(\s+|$)(.*)$", s)
        if not m2 or "://" in m2.group(1):
            return None
        m = m2
    return m.group(1).strip(), m.group(3).strip()

def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if len(s) >= 2 and s[0] == s[-1] == '"':
        inner = s[1:-1]
        try:
            return json.loads('"' + inner.replace('\t', '\\t') + '"')
        except ValueError:
            return inner.replace('\\"', '"')
    return s

class _FlowParser:
    """Parse YAML flow collections: [a, b, {c: d}] / {a: 1, b: [x]}."""
    def __init__(self, text: str, owner: "YamlParser") -> None:
        self.s = text
        self.i = 0
        self.owner = owner

    def ws(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t\r\n":
            self.i += 1

    def parse(self) -> Any:
        self.ws()
        if self.i >= len(self.s):
            return None
        ch = self.s[self.i]
        if ch == "[":
            self.i += 1
            out: List[Any] = []
            while True:
                self.ws()
                if self.i < len(self.s) and self.s[self.i] == "]":
                    self.i += 1; return out
                out.append(self.parse())
                self.ws()
                if self.i < len(self.s) and self.s[self.i] == ",":
                    self.i += 1; continue
                if self.i < len(self.s) and self.s[self.i] == "]":
                    self.i += 1; return out
                raise YamlError("bad flow sequence")
        if ch == "{":
            self.i += 1
            d: Dict[str, Any] = {}
            while True:
                self.ws()
                if self.i < len(self.s) and self.s[self.i] == "}":
                    self.i += 1; return d
                k = self.scalar(stop=":,}")
                self.ws()
                v: Any = None
                if self.i < len(self.s) and self.s[self.i] == ":":
                    self.i += 1
                    v = self.parse()
                d[str(k)] = v
                self.ws()
                if self.i < len(self.s) and self.s[self.i] == ",":
                    self.i += 1; continue
                if self.i < len(self.s) and self.s[self.i] == "}":
                    self.i += 1; return d
                raise YamlError("bad flow mapping")
        return self.scalar(stop=",]}")

    def scalar(self, stop: str) -> Any:
        self.ws()
        if self.i < len(self.s) and self.s[self.i] in "'\"":
            q = self.s[self.i]
            j = self.i + 1
            while j < len(self.s):
                if self.s[j] == q:
                    if q == "'" and j + 1 < len(self.s) and self.s[j + 1] == "'":
                        j += 2; continue
                    break
                if self.s[j] == "\\" and q == '"':
                    j += 1
                j += 1
            tok = self.s[self.i:j + 1]
            self.i = j + 1
            return _unquote(tok)
        j = self.i
        while j < len(self.s) and self.s[j] not in stop:
            if self.s[j] == ":" and ":" in stop and (j + 1 >= len(self.s) or self.s[j + 1] in " \t,}"):
                break
            if self.s[j] == ":" and ":" in stop and j + 1 < len(self.s) and self.s[j + 1] not in " \t":
                j += 1; continue
            j += 1
        tok = self.s[self.i:j].strip()
        self.i = j
        return self.owner.scalar(tok)

class YamlParser:
    """Indentation-based parser for the YAML subset used by docker-compose files.

    Records the source line of every mapping key in ``self.lines`` keyed by
    the tuple path, e.g. ('services', 'web', 'privileged') -> 12.
    """
    def __init__(self, text: str) -> None:
        self.raw_lines = text.replace("\t", "    ").splitlines()
        self.toks: List[List[Any]] = []          # [indent, content, lineno]
        self.anchors: Dict[str, Any] = {}
        self.lines: Dict[Tuple[Any, ...], int] = {}
        self.warnings: List[Tuple[int, str]] = []
        self._tokenize()

    def _tokenize(self) -> None:
        i = 0
        n = len(self.raw_lines)
        while i < n:
            raw = self.raw_lines[i]
            st = raw.strip()
            if not st or st.startswith("#") or st in ("---", "...") or st.startswith("%"):
                i += 1; continue
            indent = len(raw) - len(raw.lstrip(" "))
            content = _strip_comment(raw.strip())
            lineno = i + 1
            # join multi-line flow collections
            depth = self._bracket_depth(content)
            while depth > 0 and i + 1 < n:
                i += 1
                content += " " + _strip_comment(self.raw_lines[i].strip())
                depth = self._bracket_depth(content)
            # block scalars
            if re.search(r"(^|[:\-]\s+)[|>][+\-0-9]*$", content):
                block: List[str] = []
                j = i + 1
                bind = None
                while j < n:
                    r2 = self.raw_lines[j]
                    if not r2.strip():
                        block.append(""); j += 1; continue
                    ind2 = len(r2) - len(r2.lstrip(" "))
                    if ind2 <= indent and not (content.startswith("- ") and ind2 > indent):
                        break
                    if bind is None:
                        bind = ind2
                    if ind2 < bind:
                        break
                    block.append(r2[bind:])
                    j += 1
                folded = content.rstrip().endswith(">") or re.search(r">[+\-0-9]*$", content) is not None
                text = (" " if folded else "\n").join(block).strip("\n")
                content = re.sub(r"[|>][+\-0-9]*$", "", content).rstrip() + " " + json.dumps(text)
                self.toks.append([indent, content.strip(), lineno])
                i = j
                continue
            self.toks.append([indent, content, lineno])
            i += 1

    @staticmethod
    def _bracket_depth(s: str) -> int:
        d = 0
        q = ""
        for ch in s:
            if q:
                if ch == q:
                    q = ""
                continue
            if ch in "'\"":
                q = ch
            elif ch in "[{":
                d += 1
            elif ch in "]}":
                d -= 1
        return d

    # ── scalars ────────────────────────────────────────────────
    def scalar(self, tok: str) -> Any:
        t = tok.strip()
        if t == "" or t in ("~", "null", "Null", "NULL"):
            return None
        if t[0] in "'\"":
            return _unquote(t)
        if t.startswith("*"):
            name = t[1:].strip()
            if name in self.anchors:
                return self.anchors[name]
            self.warnings.append((0, "unknown alias *" + name))
            return None
        if t.startswith("!!"):
            parts = t.split(None, 1)
            return self.scalar(parts[1]) if len(parts) > 1 else None
        if t.startswith("!"):
            parts = t.split(None, 1)
            return self.scalar(parts[1]) if len(parts) > 1 else ""
        if t.startswith(("[", "{")):
            try:
                return _FlowParser(t, self).parse()
            except YamlError:
                return t
        low = t.lower()
        if low in ("true", "yes", "on"):
            return True
        if low in ("false", "no", "off"):
            return False
        if re.fullmatch(r"[-+]?\d+", t) and not (len(t) > 1 and t.lstrip("+-").startswith("0")):
            try:
                return int(t)
            except ValueError:
                return t
        if re.fullmatch(r"[-+]?\d+\.\d+", t):
            try:
                return float(t)
            except ValueError:
                return t
        return t

    def _anchor(self, val: str) -> Tuple[Optional[str], str]:
        m = re.match(r"^&([A-Za-z0-9_\-.]+)\s*(.*)$", val)
        if m:
            return m.group(1), m.group(2)
        return None, val

    # ── blocks ─────────────────────────────────────────────────
    def parse(self) -> Any:
        if not self.toks:
            return {}
        val, idx = self._block(0, self.toks[0][0], ())
        if idx < len(self.toks):
            self.warnings.append((self.toks[idx][2], "trailing content ignored"))
        return val

    def _block(self, idx: int, indent: int, path: Tuple[Any, ...]) -> Tuple[Any, int]:
        if idx >= len(self.toks):
            return None, idx
        content = self.toks[idx][1]
        if content == "-" or content.startswith("- "):
            return self._seq(idx, indent, path)
        if _split_key(content) is not None:
            return self._map(idx, indent, path)
        return self.scalar(content), idx + 1

    def _value_after(self, idx: int, indent: int, rest: str, path: Tuple[Any, ...],
                     line: int) -> Tuple[Any, int]:
        """Resolve the value of 'key: rest' or '- rest' (rest may be empty → nested block)."""
        anchor, rest = self._anchor(rest)
        if rest == "":
            if idx < len(self.toks) and (self.toks[idx][0] > indent or
                                         (self.toks[idx][0] == indent and
                                          (self.toks[idx][1] == "-" or self.toks[idx][1].startswith("- "))
                                          and path and not isinstance(path[-1], int))):
                val, idx = self._block(idx, self.toks[idx][0], path)
            else:
                val = None
        else:
            val = self.scalar(rest)
        if anchor:
            self.anchors[anchor] = val
        return val, idx

    def _map(self, idx: int, indent: int, path: Tuple[Any, ...]) -> Tuple[Dict[str, Any], int]:
        out: Dict[str, Any] = {}
        while idx < len(self.toks):
            ind, content, line = self.toks[idx]
            if ind < indent:
                break
            if ind > indent:
                self.warnings.append((line, "unexpected indentation"))
                idx += 1
                continue
            if content == "-" or content.startswith("- "):
                break
            kv = _split_key(content)
            if kv is None:
                self.warnings.append((line, "not a key/value: " + content[:40]))
                idx += 1
                continue
            key, rest = kv
            key = _unquote(key)
            idx += 1
            val, idx = self._value_after(idx, indent, rest, path + (key,), line)
            if key == "<<":
                merges = val if isinstance(val, list) else [val]
                for mv in merges:
                    if isinstance(mv, dict):
                        for mk, mval in mv.items():
                            out.setdefault(mk, mval)
                            self.lines.setdefault(path + (mk,), line)
                continue
            out[key] = val
            self.lines[path + (key,)] = line
        return out, idx

    def _seq(self, idx: int, indent: int, path: Tuple[Any, ...]) -> Tuple[List[Any], int]:
        out: List[Any] = []
        while idx < len(self.toks):
            ind, content, line = self.toks[idx]
            if ind < indent or ind > indent:
                if ind > indent:
                    self.warnings.append((line, "unexpected indentation in sequence"))
                    idx += 1
                    continue
                break
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].strip()
            ipath = path + (len(out),)
            self.lines[ipath] = line
            anchor, rest2 = self._anchor(rest)
            if rest2 and _split_key(rest2) is not None and not rest2.startswith(("[", "{")):
                # inline mapping start: "- key: value" → rewrite token as nested map
                sub_indent = ind + (len(content) - len(content[1:].lstrip())) 
                self.toks[idx] = [sub_indent, rest2, line]
                val, idx = self._map(idx, sub_indent, ipath)
                if anchor:
                    self.anchors[anchor] = val
            elif rest2.startswith("- "):
                sub_indent = ind + 2
                self.toks[idx] = [sub_indent, rest2, line]
                val, idx = self._seq(idx, sub_indent, ipath)
            else:
                idx += 1
                val, idx = self._value_after(idx, indent, rest, ipath, line)
            out.append(val)
        return out, idx

def parse_yaml(text: str) -> Tuple[Any, Dict[Tuple[Any, ...], int], List[Tuple[int, str]]]:
    s = text.strip()
    if s.startswith("{"):
        try:
            return json.loads(s), {}, []
        except ValueError:
            pass
    p = YamlParser(text)
    data = p.parse()
    return data, p.lines, p.warnings
