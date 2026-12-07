"""Helpers for following a kernel through its boot code.

On x86-64, gdb cannot step by source line through 16- and 32-bit code: it
decodes everything as 64-bit and its frame unwinding is wrong there. kscope
therefore keeps its own line table for the boot code and steps it one
instruction at a time (see Session._boot_step_go).
"""

from __future__ import annotations

import bisect
import os
import struct

MAX_LINE_SPAN = 64  # an address this far past a line-table row is not that line


class LineMap:
    """Address -> (file, line) for code gdb cannot map itself."""

    def __init__(self):
        self._rows: list[tuple[int, str, int, int]] = []  # (pc, file, line, delta)
        self._pcs: list[int] = []
        self.files: list[str] = []
        self.notes: list[str] = []

    def add(self, file: str, rows: list[tuple[int, int]], delta: int = 0,
            only: tuple[int, int] | None = None) -> None:
        """rows: (pc, line) as the ELF has them; delta is added to every pc
        (code that runs at a different address than it was linked for);
        only: keep just the rows with lo <= pc < hi (before adding delta)."""
        rows = [(pc, line) for pc, line in rows if line > 0 and (only is None or only[0] <= pc < only[1])]
        if not rows:
            return
        self.files.append(file)
        for pc, line in rows:
            self._rows.append(((pc + delta) & (2**64 - 1), file, line, delta))
        self._rows.sort()
        self._pcs = [r[0] for r in self._rows]

    def __len__(self) -> int:
        return len(self._rows)

    def lookup(self, pc: int) -> tuple[str, int, int] | None:
        """(file, line, delta) for pc, or None."""
        i = bisect.bisect_right(self._pcs, pc) - 1
        if i < 0:
            return None
        start, file, line, delta = self._rows[i]
        if pc - start > MAX_LINE_SPAN:
            return None
        return file, line, delta

    def address_of(self, file: str, line: int) -> int | None:
        """The first address of a source line, where it runs."""
        pcs = [pc for pc, f, ln, _d in self._rows if ln == line and (f == file or f.endswith("/" + file)
                                                                      or file.endswith("/" + f))]
        return min(pcs) if pcs else None

    def line_at(self, pc: int) -> tuple[str, int] | None:
        r = self.lookup(pc)
        return (r[0], r[1]) if r else None


def _modrm_extra(b: bytes, i: int, bits: int) -> int | None:
    """Bytes after the ModRM byte at b[i] (SIB and displacement)."""
    if i >= len(b):
        return None
    modrm = b[i]
    mod, rm = modrm >> 6, modrm & 7
    if mod == 3:
        return 0
    if bits == 16:
        if mod == 0:
            return 2 if rm == 6 else 0
        return 1 if mod == 1 else 2
    n = 0
    if rm == 4:  # SIB
        n += 1
        if i + 1 >= len(b):
            return None
        if mod == 0 and b[i + 1] & 7 == 5:
            n += 4
    elif mod == 0 and rm == 5:
        n += 4
    if mod == 1:
        n += 1
    elif mod == 2:
        n += 4
    return n


def x86_call_len(code: bytes, bits: int) -> int | None:
    """Length of the call instruction at the start of code, or None if it is
    not a call. bits is the CPU's current code size (16, 32 or 64)."""
    i = 0
    opsize = bits
    while i < len(code) and code[i] in (0x66, 0x67, 0x2E, 0x3E, 0x26, 0x36, 0x64, 0x65, 0xF2, 0xF3):
        if code[i] == 0x66 and bits != 64:
            opsize = 32 if bits == 16 else 16
        i += 1
    if bits == 64 and i < len(code) and 0x40 <= code[i] <= 0x4F:
        i += 1  # REX
    if i >= len(code):
        return None
    op = code[i]
    if op == 0xE8:  # call rel16/rel32
        return i + 1 + (2 if opsize == 16 else 4)
    if op == 0xFF and i + 1 < len(code) and (code[i + 1] >> 3) & 7 in (2, 3):  # call r/m, call far m
        extra = _modrm_extra(code, i + 1, 16 if (bits == 16 and opsize == 16) else 32)
        return None if extra is None else i + 2 + extra
    if op == 0x9A and bits != 64:  # call far ptr16:16/32
        return i + 1 + (4 if opsize == 16 else 6)
    return None


def elf_text_addr(path: str) -> int | None:
    """Address of the .text section of an ELF32/ELF64 file."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if data[:4] != b"\x7fELF":
        return None
    is64 = data[4] == 2
    try:
        if is64:
            shoff = struct.unpack_from("<Q", data, 0x28)[0]
            shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        else:
            shoff = struct.unpack_from("<I", data, 0x20)[0]
            shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x2E)
        secs = []
        for k in range(shnum):
            off = shoff + k * shentsize
            if is64:
                name, _t, _fl, addr, offset, size = struct.unpack_from("<IIQQQQ", data, off)
            else:
                name, _t, _fl, addr, offset, size = struct.unpack_from("<IIIIII", data, off)
            secs.append((name, addr, offset, size))
        stroff = secs[shstrndx][2]
        for name, addr, _o, _s in secs:
            end = data.index(b"\0", stroff + name)
            if data[stroff + name:end] == b".text":
                return addr
    except (struct.error, IndexError, ValueError):
        return None
    return None


def newer(path: str, than: list[str]) -> bool:
    """True if path exists and is at least as new as every file in than."""
    try:
        t = os.path.getmtime(path)
    except OSError:
        return False
    return all(not os.path.exists(p) or os.path.getmtime(p) <= t for p in than)
