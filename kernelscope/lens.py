"""Lenses: per-assignment presets written by course staff.

A lens is a small TOML (Python 3.11+) or JSON file. Put lenses in the kernel
tree under ``.kscope/lenses/`` (for example on each assignment branch), and
students pick one from the toolbar or with ``kscope --lens hw3``.

    title = "HW3: copy-on-write"
    description = "What to look at while you build COW fork."
    tabs = ["overview", "cpu", "pagetable", "physmem", "crash"]   # visible tabs
    default_tab = "physmem"
    disable = ["pagetable.tree"]          # features to hide (see FEATURES)
    trace = ["traps"]                     # trace groups to turn on
    breakpoints = ["copyonwrite"]         # set when the lens is applied
    watch = ["kmem.freelist", "*proc"]    # gdb expressions shown at every stop
    checklist = ["fork a child and find the shared frames (pink)", "..."]
    [[hints]]                             # extra panic explanations
    match = "^remap$"
    text = "..."

``disable`` hides things that would hand students the answer (e.g. the page
table tree while they write vmprint). It is a nudge, not a security boundary:
students run kscope on their own machines.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field

TABS = ["overview", "cpu", "userstack", "pagetable", "physmem", "fs", "timeline", "crash"]
FEATURES = {
    "pagetable.tree": "the page-table tree view",
    "pagetable.translate": "the VA -> PA translator",
    "physmem.owners": "who owns each physical frame",
    "timeline.syscalls": "system-call tracing",
    "timeline.switches": "context-switch tracing",
    "timeline.traps": "trap tracing",
    "fs.contents": "file contents and block lists in the file-system view",
    "cpu.eval": "the gdb expression box",
}


class LensError(ValueError):
    pass


@dataclass
class Lens:
    id: str
    title: str = ""
    description: str = ""
    profile: str | None = None
    tabs: list[str] | None = None
    default_tab: str | None = None
    disable: list[str] = field(default_factory=list)
    trace: list[str] = field(default_factory=list)
    breakpoints: list[str] = field(default_factory=list)
    watch: list[str] = field(default_factory=list)
    checklist: list[str] = field(default_factory=list)
    hints: list[dict] = field(default_factory=list)
    path: str = ""

    def to_json(self) -> dict:
        return asdict(self)

    def disabled(self, feature: str) -> bool:
        return feature in self.disable


def _read(path: str) -> dict:
    if path.endswith(".json"):
        with open(path) as f:
            return json.load(f)
    try:
        import tomllib  # Python 3.11+
    except ImportError as e:
        raise LensError(f"{os.path.basename(path)}: TOML lenses need Python 3.11+; use a .json lens") from e
    with open(path, "rb") as f:
        return tomllib.load(f)


def load_lens(path: str) -> Lens:
    try:
        data = _read(path)
    except (OSError, ValueError) as e:
        raise LensError(f"cannot read lens {path}: {e}") from e
    lid = os.path.splitext(os.path.basename(path))[0]
    known = {f for f in Lens.__dataclass_fields__} - {"id", "path"}
    unknown = set(data) - known
    if unknown:
        raise LensError(f"{os.path.basename(path)}: unknown keys {sorted(unknown)}")
    lens = Lens(id=lid, path=path, **{k: v for k, v in data.items() if k in known})
    lens.title = lens.title or lid
    for k in ("disable", "trace", "breakpoints", "watch", "checklist"):
        v = getattr(lens, k)
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise LensError(f"{lid}: '{k}' must be a list of strings")
    bad = [f for f in lens.disable if f not in FEATURES]
    if bad:
        raise LensError(f"{lid}: unknown features in 'disable': {bad} (known: {sorted(FEATURES)})")
    if lens.tabs is not None:
        bad = [t for t in lens.tabs if t not in TABS]
        if bad:
            raise LensError(f"{lid}: unknown tabs {bad} (known: {TABS})")
    if lens.default_tab and lens.default_tab not in TABS:
        raise LensError(f"{lid}: unknown default_tab {lens.default_tab!r}")
    bad = [t for t in lens.trace if t not in ("syscalls", "switches", "traps")]
    if bad:
        raise LensError(f"{lid}: unknown trace groups {bad}")
    for h in lens.hints:
        if not isinstance(h, dict) or "match" not in h or "text" not in h:
            raise LensError(f"{lid}: each [[hints]] needs 'match' and 'text'")
        try:
            re.compile(h["match"])
        except re.error as e:
            raise LensError(f"{lid}: bad hint regex {h['match']!r}: {e}") from e
    for w in lens.watch:
        if "\n" in w or "$_shell" in w:
            raise LensError(f"{lid}: watch expressions may not contain line breaks or $_shell")
    return lens


def lens_dirs(src: str) -> list[str]:
    return [os.path.join(src, ".kscope", "lenses")]


def discover(src: str) -> dict[str, str]:
    """id -> path for every lens file found for this kernel tree."""
    out: dict[str, str] = {}
    for d in lens_dirs(src):
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for n in names:
            if n.endswith((".toml", ".json")) and not n.startswith("."):
                out.setdefault(os.path.splitext(n)[0], os.path.join(d, n))
    return out


def resolve(src: str, name_or_path: str) -> Lens:
    if os.path.exists(name_or_path):
        return load_lens(name_or_path)
    found = discover(src)
    if name_or_path in found:
        return load_lens(found[name_or_path])
    raise LensError(f"no lens {name_or_path!r} (looked in {', '.join(lens_dirs(src))}; "
                    f"available: {', '.join(found) or 'none'})")
