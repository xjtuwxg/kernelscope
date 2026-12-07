"""A process's user stack, word by word, read through its own page table.

This is what signal delivery (CS 461 hw5, the MIT alarm lab) is about: the
kernel pushes a copy of the user's registers and a return path onto the user
stack, points the trap frame at the handler, and later restores everything.
The view labels each word: return addresses into user code, saved frame
pointers, pointers into the stack, and any copy of a ``struct trapframe``
(recognised by its contents), so students can check what their kernel built.

Architecture details come from the profile (see ``UserABI``).
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from ..elfsyms import SymbolTable
from ..memview import BadAddress
from . import pagetables as pt

PGSIZE = 4096
BELOW_SP = 12        # words shown below sp (free space the next push will use)
MAX_WORDS = 1024


@dataclass
class UserABI:
    """How one architecture lays out a user context."""
    pc: str            # trapframe / register name of the user pc
    sp: str
    fp: str
    pc_reg: str        # gdb register names (when the CPU is stopped in user mode)
    sp_reg: str
    fp_reg: str
    fp_layout: str     # "x86" ([fp]=prev fp, [fp+8]=ret) or "riscv" ([fp-16]=prev, [fp-8]=ra)


class UserMem:
    """Read user virtual memory through a page table (one translation per page)."""

    def __init__(self, fmt, mem, root: int):
        self.fmt, self.mem, self.root = fmt, mem, root
        self._pages: dict[int, dict | None] = {}

    def page(self, va: int) -> dict | None:
        pg = va & ~(PGSIZE - 1)
        if pg not in self._pages:
            try:
                w = pt.translate(self.fmt, self.mem, self.root, pg)
            except BadAddress:
                w = {"ok": False}
            self._pages[pg] = w if w.get("ok") and w["perms"].get("user") else None
        return self._pages[pg]

    def mapped(self, va: int) -> bool:
        return self.page(va) is not None

    def read(self, va: int, n: int) -> bytes:
        out = b""
        while n > 0:
            w = self.page(va)
            if w is None:
                raise BadAddress(f"user address 0x{va:x} is not mapped")
            off = va & (PGSIZE - 1)
            k = min(n, PGSIZE - off)
            out += self.mem.read(w["pa"] - (w["pa"] & (PGSIZE - 1)) + off, k)
            va, n = va + k, n - k
        return out

    def u64(self, va: int) -> int:
        return struct.unpack("<Q", self.read(va, 8))[0]


_elf_cache: dict[str, tuple[float, SymbolTable]] = {}


def user_symbols(path: str | None) -> SymbolTable | None:
    if not path or not os.path.exists(path):
        return None
    mt = os.path.getmtime(path)
    hit = _elf_cache.get(path)
    if hit and hit[0] == mt:
        return hit[1]
    try:
        st = SymbolTable(path)
    except (OSError, ValueError, IndexError, struct.error):
        return None
    _elf_cache[path] = (mt, st)
    return st


def _text_range(syms: SymbolTable | None) -> tuple[int, int] | None:
    if not syms:
        return None
    funcs = [(a, s) for a, s, n, k in syms.entries if k == "func"]
    if not funcs:
        return None
    return min(a for a, _ in funcs), max(a + s for a, s in funcs)


def is_return_address(arch: str, um: UserMem, ra: int) -> bool:
    """Is the instruction just before ``ra`` a call? (Then ra is a return address.)"""
    try:
        if arch == "x86":
            b = um.read(ra - 7, 7)                    # b[7 - k] is the byte at ra - k
            if b[7 - 5] == 0xE8:                       # call rel32
                return True
            for k in (2, 3, 6, 7):                     # call *r/m64 (ff /2), any length
                if b[7 - k] == 0xFF and (b[8 - k] >> 3) & 7 == 2:
                    return True
            return False
        else:
            w = struct.unpack("<I", um.read(ra - 4, 4))[0]
            if w & 0x7F in (0x6F, 0x67) and (w >> 7) & 0x1F == 1:  # jal/jalr ra, ...
                return True
            h = struct.unpack("<H", um.read(ra - 2, 2))[0]
            return (h & 0xF07F) == 0x9002 and (h >> 7) & 0x1F != 0    # c.jalr
    except BadAddress:
        return False


def build_view(profile, pid: int, name: str, root: int, ctx: dict, ctx_source: str,
               tf_layout: dict | None, elf_path: str | None, limit: int = MAX_WORDS) -> dict:
    """Annotate the user stack of one process.

    ``ctx`` has the user pc/sp/fp (and, from a trap frame, every field);
    ``tf_layout`` is the DWARF layout of struct trapframe, used to recognise
    and decode saved copies of it on the stack.
    """
    abi: UserABI = profile.user_abi
    arch = abi.fp_layout
    um = UserMem(profile.fmt, profile.mem, root)
    syms = user_symbols(elf_path)
    text = _text_range(syms)
    sp, pc, fp = ctx.get("sp"), ctx.get("pc"), ctx.get("fp")
    out: dict = {"pid": pid, "name": name, "ctx_source": ctx_source, "pc": pc, "sp": sp, "fp": fp,
                 "elf": os.path.relpath(elf_path, profile.src) if elf_path else None,
                 "words": [], "regions": [], "frames": [], "notes": []}
    if pc is not None:
        out["pc_sym"] = _sym(syms, pc)
    if sp is None:
        out["error"] = "no user stack pointer"
        return out
    if not um.mapped(sp - 8 if sp % PGSIZE == 0 else sp):
        out["error"] = f"sp 0x{sp:x} is not in a mapped user page"
        return out
    page_lo = (sp - 1 if sp % PGSIZE == 0 else sp) & ~(PGSIZE - 1)
    hi = page_lo + PGSIZE
    # a stack may span several pages: keep going while the next page is mapped,
    # writable, user, and we are below the program's break (sz)
    sz = ctx.get("sz") or 0
    while hi < sz and um.mapped(hi) and (hi - sp) // 8 < limit:
        w = um.page(hi)
        if not w["perms"].get("write"):
            break
        hi += PGSIZE
    lo = max(page_lo, sp - BELOW_SP * 8)
    lo -= lo % 8
    out.update({"lo": lo, "hi": hi, "stack_page": page_lo})
    n = min((hi - lo) // 8, limit)
    try:
        raw = um.read(lo, n * 8)
    except BadAddress as e:
        out["error"] = str(e)
        return out
    vals = struct.unpack(f"<{n}Q", raw)
    addr_of = lambda i: lo + 8 * i
    words = []
    for i, v in enumerate(vals):
        a = addr_of(i)
        words.append({"addr": a, "value": v, "off": a - sp, "tags": [], "note": "",
                      "free": a < sp})

    def in_text(v):
        if text:
            return text[0] <= v < text[1]
        w = um.page(v) if 0 < v < (1 << 47) else None
        return bool(w and w["perms"].get("exec", True) and not w["perms"].get("write", False))

    def in_stack(v):
        return page_lo <= v <= hi

    # 1. saved trap frames
    if tf_layout:
        fields = {f["name"]: f["offset"] for f in tf_layout["fields"]}
        size = tf_layout["size"]
        nw = size // 8
        pc_f, sp_f = profile.user_abi.pc, profile.user_abi.sp
        i = 0
        while i + nw <= len(vals):
            a = addr_of(i)
            if a < sp:
                i += 1
                continue
            rec = {f: struct.unpack_from("<Q", raw, 8 * i + off)[0] for f, off in fields.items()
                   if off + 8 <= size}
            if (in_text(rec.get(pc_f, 0)) and sp < rec.get(sp_f, 0) <= hi + PGSIZE
                    and rec.get(sp_f, 0) > a and profile.looks_like_saved_tf(rec)):
                rid = len(out["regions"])
                resume = profile.saved_tf_resume(rec)
                out["regions"].append({
                    "id": rid, "kind": "trapframe", "start": a, "end": a + size,
                    "label": f"saved struct trapframe ({size} bytes)",
                    "detail": (f"Restoring it resumes the program at {_sym(syms, resume)} with "
                               f"{sp_f}=0x{rec[sp_f]:x}"),
                    "pc": resume, "sp": rec[sp_f]})
                by_off = {off: f for f, off in fields.items()}
                for k in range(nw):
                    w = words[i + k]
                    w["region"] = rid
                    f = by_off.get(8 * k)
                    if f:
                        w["field"] = f
                i += nw
                continue
            i += 1

    # 2. frame-pointer chain (user backtrace)
    frames = []
    if pc is not None:
        frames.append({"pc": pc, "sym": _sym(syms, pc), "fp": fp, "where": "resume point"})
    ra = ctx.get("ra")
    if arch != "x86" and ra and in_text(ra) and is_return_address(arch, um, ra) and pc is not None \
            and not (syms and syms.lookup(pc) and syms.lookup(pc)[1] == 0):
        frames.append({"pc": ra, "sym": _sym(syms, ra), "fp": None, "where": "ra register"})
    cur = fp
    seen = set()
    while cur and in_stack(cur) and cur not in seen and len(frames) < 32:
        seen.add(cur)
        try:
            if arch == "x86":
                prev, ra = um.u64(cur), um.u64(cur + 8)
                fp_slot, ra_slot = cur, cur + 8
            else:
                prev, ra = um.u64(cur - 16), um.u64(cur - 8)
                fp_slot, ra_slot = cur - 16, cur - 8
        except BadAddress:
            break
        if not in_text(ra) or not is_return_address(arch, um, ra):
            break
        frames.append({"pc": ra, "sym": _sym(syms, ra), "fp": prev, "where": "return address",
                       "slot": ra_slot})
        for w in words:
            if w["addr"] == fp_slot:
                w["tags"].append("saved fp")
                w["note"] = w["note"] or "saved frame pointer (the caller's frame)"
            elif w["addr"] == ra_slot:
                w["tags"].append("ret")
        if prev <= cur:
            break
        cur = prev
    out["frames"] = frames

    # 3. at a function's first instruction, [sp] (x86) or ra (RISC-V) is where it returns:
    #    after signal delivery that is the kernel-made return path into sigreturn
    entry = syms.lookup(pc) if (syms and pc is not None) else None
    at_entry = bool(entry and entry[1] == 0)
    if at_entry:
        ret = None
        if arch == "x86" and words and lo <= sp < lo + 8 * len(words):
            ret = vals[(sp - lo) // 8]
            w = words[(sp - lo) // 8]
            w["tags"].append("ret")
            w["note"] = f"return address of {entry[0]}()"
        elif arch != "x86" and ctx.get("ra") is not None:
            ret = ctx["ra"]
        if ret is not None:
            where = ("the stack: code stored on the stack (a sigreturn trampoline?)" if in_stack(ret)
                     else _sym(syms, ret) if in_text(ret) else f"0x{ret:x}, which is not user code")
            out["notes"].append(f"{entry[0]}() is about to start; when it returns it goes to {where}.")
            if in_stack(ret):
                try:
                    out["notes"].append(f"Bytes at 0x{ret:x}: {um.read(ret, 16).hex(' ')}")
                except BadAddress:
                    pass
            frames.insert(1, {"pc": ret, "sym": "stack" if in_stack(ret) else _sym(syms, ret),
                              "fp": None, "where": "return address of " + entry[0]})

    # 4. every other word
    for w in words:
        v = w["value"]
        if w.get("field"):
            f = w["field"]
            w["note"] = f"{f} = {_sym(syms, v)}" if (f == abi.pc or (v and in_text(v))) else f
            continue
        if w["note"]:
            continue
        if "ret" in w["tags"] or (v and in_text(v) and is_return_address(arch, um, v)):
            if "ret" not in w["tags"]:
                w["tags"].append("ret")
            w["note"] = f"return address → {_sym(syms, v)}"
        elif v and in_text(v):
            w["tags"].append("code")
            w["note"] = f"points into code: {_sym(syms, v)}"
        elif v and in_stack(v):
            if "saved fp" not in w["tags"]:
                w["tags"].append("stack")
            w["note"] = w["note"] or f"points into this stack (sp{v - sp:+d})"
        elif v == 0xFFFFFFFFFFFFFFFF:
            w["note"] = "fake return pc pushed by exec()"
        elif max(0x1000, text[1] if text else 0) <= v < sz and um.mapped(v):
            w["tags"].append("data")
            w["note"] = "points into the program's memory"
        elif 0x20 <= (v & 0xFF) < 0x7F:
            s = v.to_bytes(8, "little").split(b"\0", 1)[0]
            if len(s) >= 3 and all(0x20 <= c < 0x7F for c in s):
                w["note"] = f'text "{s.decode()}"'
    if pc is not None and in_stack(pc):
        out["notes"].append("The program counter is inside the stack: the CPU will execute bytes "
                            "stored on the stack.")
    out["words"] = words
    return out


def _sym(syms: SymbolTable | None, a: int | None) -> str:
    if a is None:
        return "?"
    return syms.fmt(a) if syms else f"0x{a:x}"
