"""Typed access to guest physical memory.

QEMU is started with its RAM backed by a shared file
(``-object memory-backend-file,...,share=on``), which we mmap read-only.
That gives the server zero-cost access to all of guest RAM, *even while the
guest is running*, without going through gdb. Struct layouts come from DWARF
(exported once by the gdb helper), so decoding follows the student's actual
kernel, including fields they added.
"""

from __future__ import annotations

import mmap
import os
import struct
from typing import Any, Callable


class BadAddress(Exception):
    pass


class PhysMem:
    """Guest RAM, by physical address. ``base`` is where RAM starts in the guest's
    physical address space (0 on a PC, 0x80000000 on RISC-V virt)."""

    def __init__(self, path: str, size: int, base: int = 0):
        self._f = open(path, "rb")
        self.size = size
        self.base = base
        self.m = mmap.mmap(self._f.fileno(), size, access=mmap.ACCESS_READ)

    def _off(self, pa: int, n: int) -> int:
        off = pa - self.base
        if off < 0 or off + n > self.size:
            raise BadAddress(f"physical address 0x{pa:x} is outside RAM")
        return off

    def contains(self, pa: int) -> bool:
        return self.base <= pa < self.base + self.size

    def read(self, pa: int, n: int) -> bytes:
        off = self._off(pa, n)
        return self.m[off:off + n]

    def u64(self, pa: int) -> int:
        return struct.unpack_from("<Q", self.m, self._off(pa, 8))[0]

    def u64s(self, pa: int, count: int) -> tuple:
        return struct.unpack_from(f"<{count}Q", self.m, self._off(pa, 8 * count))

    def close(self) -> None:
        try:
            self.m.close()
            self._f.close()
        except Exception:
            pass


class FileMem:
    """A read-only byte image (e.g. a disk image) with the PhysMem interface."""

    def __init__(self, path: str):
        self.path = path
        self._f = open(path, "rb")
        self.size = os.fstat(self._f.fileno()).st_size
        self.base = 0

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or off + n > self.size:
            raise BadAddress(f"offset 0x{off:x} is outside {os.path.basename(self.path)}")
        self._f.seek(off)
        return self._f.read(n)

    def u64(self, off: int) -> int:
        return struct.unpack("<Q", self.read(off, 8))[0]

    def close(self) -> None:
        self._f.close()


_INT_FMT = {1: "B", 2: "H", 4: "I", 8: "Q"}


class Layout:
    """Struct layouts + symbol table exported from DWARF."""

    def __init__(self, data: dict):
        self.types: dict = data.get("types", {})
        self.symbols: dict = data.get("symbols", {})

    def struct(self, name: str) -> dict | None:
        return self.types.get(name)

    def field(self, sname: str, fname: str) -> dict | None:
        st = self.types.get(sname)
        if not st:
            return None
        for f in st["fields"]:
            if f["name"] == fname:
                return f
        return None

    def sizeof(self, tref: dict) -> int:
        if "size" in tref:
            return tref["size"]
        if tref["k"] == "struct":
            return self.types[tref["name"]]["size"]
        return 8

    def sym(self, name: str) -> dict | None:
        return self.symbols.get(name)


class Obj:
    """A typed object in guest memory, addressed by kernel virtual address."""

    __slots__ = ("mem", "layout", "t", "va", "v2p")

    def __init__(self, mem: PhysMem, layout: Layout, tref: dict, va: int, v2p: Callable[[int], int]):
        self.mem, self.layout, self.t, self.va, self.v2p = mem, layout, tref, va, v2p

    # -- navigation
    def __getitem__(self, key: str | int) -> "Obj":
        k = self.t["k"]
        if isinstance(key, int):
            if k == "array":
                if not 0 <= key < self.t["len"]:
                    raise IndexError(key)
                elem = self.t["elem"]
                return Obj(self.mem, self.layout, elem, self.va + key * self.layout.sizeof(elem), self.v2p)
            if k == "ptr":
                tgt = self.t["target"]
                return Obj(self.mem, self.layout, tgt, self.int() + key * self.layout.sizeof(tgt), self.v2p)
            raise TypeError(f"cannot index {k}")
        if k == "ptr":
            return self.deref()[key]
        if k != "struct":
            raise TypeError(f"no field {key!r} in {k}")
        st = self.layout.struct(self.t["name"])
        if st is None:
            raise KeyError(f"layout for {self.t['name']} not exported")
        for f in st["fields"]:
            if f["name"] == key:
                return Obj(self.mem, self.layout, f["type"], self.va + f["offset"], self.v2p)
        raise KeyError(key)

    def has(self, key: str) -> bool:
        st = self.layout.struct(self.t.get("name", "")) if self.t["k"] == "struct" else None
        return bool(st and any(f["name"] == key for f in st["fields"]))

    def deref(self) -> "Obj":
        if self.t["k"] != "ptr":
            raise TypeError("not a pointer")
        return Obj(self.mem, self.layout, self.t["target"], self.int(), self.v2p)

    def __len__(self) -> int:
        return self.t.get("len", 0)

    # -- values
    def raw(self, n: int | None = None) -> bytes:
        n = n if n is not None else self.layout.sizeof(self.t)
        return self.mem.read(self.v2p(self.va), n)

    def int(self) -> int:
        size = self.t.get("size", 8)
        fmt = _INT_FMT.get(size, "Q")
        if self.t.get("signed"):
            fmt = fmt.lower()
        return struct.unpack("<" + fmt, self.raw(size))[0]

    def str(self) -> str:
        if self.t["k"] == "array":
            data = self.raw(self.t["len"])
        else:  # char* : read up to 256 bytes
            data = Obj(self.mem, self.layout, {"k": "array", "len": 256, "elem": {"k": "char", "size": 1}},
                       self.int(), self.v2p).raw(256)
        return data.split(b"\0", 1)[0].decode("latin-1")

    def enum(self) -> str:
        v = self.int()
        return self.t.get("values", {}).get(str(v), str(v))

    def value(self) -> Any:
        """Best-effort conversion to plain Python (for JSON)."""
        k = self.t["k"]
        if k in ("int", "ptr"):
            return self.int()
        if k == "enum":
            return self.enum()
        if k == "char":
            return self.int()
        if k == "array":
            if self.t["elem"]["k"] == "char":
                return self.str()
            return [self[i].value() for i in range(min(len(self), 64))]
        if k == "struct":
            st = self.layout.struct(self.t["name"]) or {"fields": []}
            return {f["name"]: self[f["name"]].value() for f in st["fields"]}
        return None


def sym_obj(mem: PhysMem, layout: Layout, name: str, v2p: Callable[[int], int]) -> Obj | None:
    s = layout.sym(name)
    if not s or s.get("addr") is None or s.get("type") is None:
        return None
    return Obj(mem, layout, s["type"], s["addr"], v2p)
