"""Where things are defined in a kernel tree, for "go to definition" in the
source view. Plain pattern matching over the files (no compiler needed, so it
works in replays too); good enough for xv6's style, where a function's name
starts a line:

    int
    fork(void)
    {
"""

from __future__ import annotations

import os
import re

KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "do", "else", "case", "goto", "struct",
            "union", "enum", "static", "extern", "const", "volatile", "void", "int", "char", "long",
            "short", "unsigned", "signed", "typedef", "inline", "register"}
FORWARD_DECL = re.compile(r"^(?:struct|union|enum)\s+\w+\s*;")
ENUM_ONE_LINE = re.compile(r"^(?:typedef\s+)?enum\b[^{]*\{([^}]*)\}")

C_FUNC = re.compile(r"^(?:[A-Za-z_][\w \t*]*?[\s*])?([A-Za-z_]\w*)\s*\([^;]*$")
C_TYPE = re.compile(r"^(?:typedef\s+)?(struct|union|enum)\s+([A-Za-z_]\w*)\s*\{")
C_TYPEDEF = re.compile(r"^typedef\b[^;{]*?\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*;")
C_TYPEDEF_END = re.compile(r"^\}\s*([A-Za-z_]\w*)\s*;")
C_DEFINE = re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)")
C_GLOBAL = re.compile(r"^(?:static\s+|extern\s+)?(?:const\s+|volatile\s+)*"
                      r"(?:struct\s+\w+|union\s+\w+|enum\s+\w+|unsigned\s+\w+|\w+)[\s*]+"
                      r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:=|;|\{)")
C_ENUM_ITEM = re.compile(r"^\s+([A-Z_][A-Z0-9_]*)\s*(?:=[^,]*)?,")
ASM_LABEL = re.compile(r"^([A-Za-z_][\w.]*):")

KIND_RANK = {"function": 0, "struct": 1, "union": 1, "enum": 1, "typedef": 2, "macro": 3,
             "variable": 4, "label": 5, "enumerator": 6}


def _scan(path: str, rel: str) -> list[tuple[str, str, int]]:
    """(name, kind, line) for every definition in one file."""
    out = []
    try:
        with open(path, errors="replace") as f:
            lines = f.read().split("\n")
    except OSError:
        return out
    asm = rel.endswith((".S", ".s"))
    in_enum = False
    in_typedef = False
    for i, line in enumerate(lines, 1):
        if asm:
            m = ASM_LABEL.match(line)
            if m:
                out.append((m.group(1), "label", i))
            m = C_DEFINE.match(line)
            if m:
                out.append((m.group(1), "macro", i))
            continue
        m = C_DEFINE.match(line)
        if m:
            out.append((m.group(1), "macro", i))
            continue
        if not line or line[0] in " \t#/*}{":
            if in_enum:
                m = C_ENUM_ITEM.match(line)
                if m:
                    out.append((m.group(1), "enumerator", i))
                if line.startswith("}"):
                    in_enum = False
            m = C_TYPEDEF_END.match(line)
            if m:  # "} name;" ends a typedef, or an anonymous struct variable (xv6's ptable)
                out.append((m.group(1), "typedef" if in_typedef else "variable", i))
            if line.startswith("}"):
                in_typedef = False
            continue
        if FORWARD_DECL.match(line):
            continue
        m = ENUM_ONE_LINE.match(line)
        if m:
            for item in m.group(1).split(","):
                name = item.split("=")[0].strip()
                if re.fullmatch(r"[A-Za-z_]\w*", name):
                    out.append((name, "enumerator", i))
        if line.startswith("typedef") and "{" in line:
            in_typedef = True
        m = C_TYPE.match(line)
        if m:
            out.append((m.group(2), m.group(1), i))
            in_enum = m.group(1) == "enum"
            continue
        if line.startswith("enum") and "{" in line:
            in_enum = True
            continue
        m = C_TYPEDEF.match(line)
        if m:
            out.append((m.group(1), "typedef", i))
            continue
        m = C_FUNC.match(line)
        if m and m.group(1) not in KEYWORDS and not line.rstrip().endswith(";"):
            # a definition, not a prototype: the body follows
            nxt = next((l for l in lines[i:i + 4] if l.strip()), "")
            if "{" in line or nxt.lstrip().startswith("{") or line.rstrip().endswith(","):
                out.append((m.group(1), "function", i))
                continue
        m = C_GLOBAL.match(line)
        if m and m.group(1) not in KEYWORDS:
            out.append((m.group(1), "variable", i))
    return out


class SourceIndex:
    def __init__(self, root: str):
        self.root = root
        self._files: dict[str, tuple[float, list[tuple[str, str, int]]]] = {}

    def find(self, name: str, files: list[str]) -> list[dict]:
        if not re.fullmatch(r"[A-Za-z_][\w.]*", name or ""):
            return []
        hits = []
        for rel in files:
            path = os.path.join(self.root, rel)
            try:
                mt = os.path.getmtime(path)
            except OSError:
                continue
            cached = self._files.get(rel)
            if not cached or cached[0] != mt:
                cached = (mt, _scan(path, rel))
                self._files[rel] = cached
            for n, kind, line in cached[1]:
                if n == name:
                    hits.append({"file": rel, "line": line, "kind": kind})
        # definitions before declarations, .c before .h
        hits.sort(key=lambda h: (KIND_RANK.get(h["kind"], 9), h["file"].endswith(".h"), h["file"], h["line"]))
        return hits
