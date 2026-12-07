"""Tiny ELF64 symbol-table reader: map addresses to ``symbol+offset``."""

from __future__ import annotations

import bisect
import struct


class SymbolTable:
    def __init__(self, path: str):
        self.addrs: list[int] = []
        self.entries: list[tuple[int, int, str, str]] = []  # (addr, size, name, kind)
        self.by_name: dict[str, tuple[int, int, str]] = {}
        with open(path, "rb") as f:
            data = f.read()
        if data[:4] != b"\x7fELF" or data[4] != 2:
            return
        shoff = struct.unpack_from("<Q", data, 0x28)[0]
        shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
        sections = []
        for i in range(shnum):
            off = shoff + i * shentsize
            name, stype, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from(
                "<IIQQQQIIQQ", data, off)
            sections.append((stype, offset, size, link, entsize))
        syms = []
        for stype, offset, size, link, entsize in sections:
            if stype != 2:  # SHT_SYMTAB
                continue
            str_off = sections[link][1]
            for j in range(size // entsize):
                st_name, st_info, _o, shndx, st_value, st_size = struct.unpack_from(
                    "<IBBHQQ", data, offset + j * entsize)
                kind = st_info & 0xF
                if kind not in (1, 2, 0) or st_name == 0 or shndx == 0 or shndx >= 0xFF00:
                    continue  # objects, functions, untyped (asm labels); defined, not absolute
                if st_value == 0 and kind != 2:
                    continue  # main is at 0 in xv6-riscv user programs; other zeros are noise
                end = data.index(b"\0", str_off + st_name)
                name = data[str_off + st_name:end].decode("latin-1")
                if name.startswith(".") or name.endswith(".c") or name.endswith(".S"):
                    continue
                syms.append((st_value, st_size, name, {1: "object", 2: "func", 0: "label"}[kind]))
        syms.sort()
        self.entries = syms
        self.addrs = [s[0] for s in syms]
        for a, s, n, k in syms:
            self.by_name.setdefault(n, (a, s, k))

    def lookup(self, addr: int) -> tuple[str, int] | None:
        i = bisect.bisect_right(self.addrs, addr) - 1
        if i < 0:
            return None
        a, size, name, _k = self.entries[i]
        if size and addr >= a + size:
            return None
        if not size and addr - a > 0x10000:
            return None
        return name, addr - a

    def fmt(self, addr: int) -> str:
        r = self.lookup(addr)
        if not r:
            return f"0x{addr:x}"
        name, off = r
        return name if off == 0 else f"{name}+0x{off:x}"
