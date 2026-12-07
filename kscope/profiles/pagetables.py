"""Radix page-table formats and a generic walker.

A format describes one MMU: level names, index shifts, and how to decode an
entry (present? leaf? next physical address? permission bits?). The walker
and translator work for any format, so x86-64 (4-level) and RISC-V Sv39
(3-level) share the same code and the same UI.
"""

from __future__ import annotations

from ..memview import BadAddress, PhysMem


class PTFormat:
    name = "?"
    levels: list[str] = []
    shifts: list[int] = []
    va_bits = 48

    def present(self, e: int) -> bool: ...
    def is_leaf(self, e: int, lvl: int) -> bool: ...
    def next_pa(self, e: int) -> int: ...
    def flags(self, e: int) -> str: ...
    def user(self, e: int) -> bool: ...
    def writable(self, e: int) -> bool: ...

    def user_indices(self) -> range:
        """Top-level indices that cover user space (the lower half)."""
        return range(256)

    def canonical(self, va: int) -> int:
        if va & (1 << (self.va_bits - 1)):
            va |= ~((1 << self.va_bits) - 1) & 0xFFFFFFFFFFFFFFFF
        return va

    def effective_perms(self, entries: list[int]) -> dict:
        """Access rights of a mapping, given the entries on its walk (root first)."""
        raise NotImplementedError

    def leaf_pa(self, e: int, lvl: int, va: int) -> tuple[int, int]:
        size = 1 << self.shifts[lvl]
        return (self.next_pa(e) & ~(size - 1)) | (va & (size - 1)), size


class X86_64(PTFormat):
    name = "x86-64 4-level paging"
    levels = ["PML4", "PDPT", "PD", "PT"]
    shifts = [39, 30, 21, 12]
    va_bits = 48
    _FLAGS = [(0x001, "P"), (0x002, "W"), (0x004, "U"), (0x008, "PWT"), (0x010, "PCD"),
              (0x020, "A"), (0x040, "D"), (0x080, "PS"), (0x100, "G")]

    def present(self, e): return bool(e & 1)
    def is_leaf(self, e, lvl): return lvl == 3 or (lvl in (1, 2) and bool(e & 0x80))
    def next_pa(self, e): return e & 0x000FFFFFFFFFF000
    def user(self, e): return bool(e & 4)
    def writable(self, e): return bool(e & 2)

    def flags(self, e):
        s = [n for bit, n in self._FLAGS if e & bit]
        if e & (1 << 63):
            s.append("NX")
        return " ".join(s)

    def effective_perms(self, entries):
        # x86: a right is granted only if every level grants it
        w = all(e & 2 for e in entries)
        u = all(e & 4 for e in entries)
        x = not any(e & (1 << 63) for e in entries)
        return {"write": w, "user": u, "exec": x,
                "text": ("writable" if w else "read-only") + ", " + ("user-accessible" if u else "kernel-only")}


class Sv39(PTFormat):
    name = "RISC-V Sv39"
    levels = ["L2", "L1", "L0"]
    shifts = [30, 21, 12]
    va_bits = 39
    _FLAGS = [(1 << 0, "V"), (1 << 1, "R"), (1 << 2, "W"), (1 << 3, "X"), (1 << 4, "U"),
              (1 << 5, "G"), (1 << 6, "A"), (1 << 7, "D")]

    def present(self, e): return bool(e & 1)
    # a valid PTE with any of R/W/X set is a leaf; otherwise it points to the next level
    def is_leaf(self, e, lvl): return lvl == 2 or bool(e & 0xE)
    def next_pa(self, e): return ((e >> 10) & ((1 << 44) - 1)) << 12
    def user(self, e): return bool(e & 0x10)
    def writable(self, e): return bool(e & 0x4)
    def flags(self, e): return " ".join(n for bit, n in self._FLAGS if e & bit)

    def effective_perms(self, entries):
        # RISC-V: only the leaf PTE's R/W/X/U bits count
        e = entries[-1]
        r, w, x, u = bool(e & 2), bool(e & 4), bool(e & 8), bool(e & 0x10)
        rwx = ("r" if r else "-") + ("w" if w else "-") + ("x" if x else "-")
        return {"write": w, "user": u, "exec": x, "read": r,
                "text": f"{rwx}, " + ("user-accessible" if u else "kernel-only")}


def walk(fmt: PTFormat, mem: PhysMem, root_pa: int, user_only: bool = False,
         max_leaves: int = 20000) -> dict:
    """All present entries of a page table, as a tree."""
    leaves = [0]
    nlev = len(fmt.levels)

    def level(table_pa: int, lvl: int, va_base: int) -> list:
        try:
            raw = mem.u64s(table_pa, 512)
        except BadAddress:
            return [{"error": f"table at PA 0x{table_pa:x} is outside RAM"}]
        out = []
        rng = fmt.user_indices() if (lvl == 0 and user_only) else range(512)
        for i in rng:
            e = raw[i]
            if not fmt.present(e):
                continue
            va = va_base | (i << fmt.shifts[lvl])
            if lvl == 0:
                va = fmt.canonical(va)
            node = {"i": i, "e": e, "flags": fmt.flags(e), "va": va, "pa": fmt.next_pa(e)}
            if fmt.is_leaf(e, lvl):
                node["leaf"] = True
                node["size"] = 1 << fmt.shifts[lvl]
                leaves[0] += 1
            elif lvl == nlev - 1:
                node["leaf"] = True  # malformed: non-leaf at the last level
                node["size"] = 1 << fmt.shifts[lvl]
            elif leaves[0] < max_leaves:
                node["children"] = level(node["pa"], lvl + 1, va)
            else:
                node["truncated"] = True
            out.append(node)
        return out

    return {"root": root_pa, "levels": fmt.levels, "format": fmt.name,
            "entries": level(root_pa, 0, 0), "leaves": leaves[0]}


def translate(fmt: PTFormat, mem: PhysMem, root_pa: int, va: int) -> dict:
    """Step-by-step VA -> PA translation, the way the MMU does it."""
    steps = []
    table = root_pa
    for lvl, lname in enumerate(fmt.levels):
        idx = (va >> fmt.shifts[lvl]) & 0x1FF
        step = {"level": lname, "table": table, "index": idx}
        try:
            e = mem.u64(table + idx * 8)
        except BadAddress as ex:
            step["error"] = str(ex)
            steps.append(step)
            return {"va": va, "steps": steps, "ok": False, "fault": "page table outside RAM",
                    "levels": fmt.levels, "shifts": fmt.shifts}
        step["entry"] = e
        step["flags"] = fmt.flags(e)
        step["present"] = fmt.present(e)
        steps.append(step)
        if not fmt.present(e):
            return {"va": va, "steps": steps, "ok": False, "levels": fmt.levels, "shifts": fmt.shifts,
                    "fault": f"{lname}[{idx}] is not present ({'V' if isinstance(fmt, Sv39) else 'P'}=0)"}
        if fmt.is_leaf(e, lvl):
            pa, size = fmt.leaf_pa(e, lvl, va)
            return {"va": va, "steps": steps, "ok": True, "pa": pa, "page_size": size,
                    "perms": fmt.effective_perms([s["entry"] for s in steps]),
                    "levels": fmt.levels, "shifts": fmt.shifts}
        table = fmt.next_pa(e)
    return {"va": va, "steps": steps, "ok": False, "fault": "walk did not end in a leaf",
            "levels": fmt.levels, "shifts": fmt.shifts}


def user_leaves(fmt: PTFormat, mem: PhysMem, root_pa: int, max_tables: int = 4096):
    """Yield ('table', pa, level, va) for page-table pages and ('leaf', pa, entry, va)
    for user-half mappings."""
    yield ("table", root_pa, 0, 0)
    stack = [(root_pa, 0, 0)]
    seen = 0
    while stack and seen < max_tables:
        table_pa, lvl, va_base = stack.pop()
        seen += 1
        try:
            raw = mem.u64s(table_pa, 512)
        except BadAddress:
            continue
        rng = fmt.user_indices() if lvl == 0 else range(512)
        for i in rng:
            e = raw[i]
            if not fmt.present(e):
                continue
            va = va_base | (i << fmt.shifts[lvl])
            if fmt.is_leaf(e, lvl):
                yield ("leaf", fmt.next_pa(e), e, va)
            elif lvl + 1 < len(fmt.levels):
                yield ("table", fmt.next_pa(e), lvl + 1, va)
                stack.append((fmt.next_pa(e), lvl + 1, va))
