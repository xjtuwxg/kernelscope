"""Record a debugging session to one file, and read it back.

A recording (``.kscope``, a zip file) holds everything the web UI was sent
(console output, process snapshots, stops, trace events, crashes), and at
every stop a copy of guest RAM and the disk image, stored page by page and
deduplicated, so a recording of many stops stays small. Replaying it needs
only Python: no QEMU, gdb, compiler or kernel tree. The page tables,
physical memory map, file system and user stacks are recomputed from the
saved memory, exactly as in a live session.

Use it to send a bug to a TA, to keep a lecture demo, or to step back and
forth through what already happened.

Layout of the zip::

    meta.json          format, profile, RAM size and base, counts
    layout.json        struct layouts from DWARF
    messages.jsonl     [t, message] per line, in order
    captures.json      per stop: the message index, and changed pages and disk blocks
    pages/<sha1>       4 KiB RAM pages (all-zero pages are not stored)
    blocks/<sha1>      disk blocks
    tree/<path>        kernel and user sources, the kernel ELF, user program ELFs
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import zipfile
import zlib

from . import __version__

FORMAT = "kscope-recording"
VERSION = 1
PAGE = 4096
_ZERO = bytes(PAGE)
_ZERO_SUM = (zlib.crc32(_ZERO), zlib.adler32(_ZERO))


def _key(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


_FILLS = {b: bytes([b]) * (PAGE - 8) for b in range(256)}


def _fill_key(page) -> str | None:
    """Pages that are one byte repeated after their first 8 bytes (xv6 fills free
    pages with junk and keeps the free-list pointer in the first word) are stored
    as a short key, not a blob: '=BB:XXXXXXXXXXXXXXXX'."""
    b = page[8]
    if page[8:] == _FILLS[b]:
        return f"={b:02x}:{bytes(page[:8]).hex()}"
    return None


def _from_fill_key(k: str) -> bytes:
    return bytes.fromhex(k[4:]) + _FILLS[int(k[1:3], 16)]


class Recorder:
    def __init__(self, path: str, session):
        self.path = path
        self.session = session
        self.t0 = time.time()
        self.lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.zf = zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6)
        self.msg_path = path + ".messages.tmp"
        self.msg_f = open(self.msg_path, "w")
        self.nmsgs = 0
        self.stored: set[str] = set()
        self.files: set[str] = set()
        self.page_sums: dict[int, tuple[int, int]] = {}
        self.page_keys: dict[int, str] = {}
        self.block_keys: dict[int, str] = {}
        self.captures: list[dict] = []
        self.bytes_stored = 0
        self.closed = False
        prof = session.profile
        self.meta = {
            "format": FORMAT, "version": VERSION, "kscope": __version__,
            "profile": prof.name, "title": prof.title, "src_name": os.path.basename(prof.src),
            "created": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ram_size": session.mem.size if session.mem else None,
            "ram_base": prof.ram_base, "block_size": prof.bsize, "ncpus_hint": prof.ncpus_hint,
            "lens": session.lens.to_json() if session.lens else None,
        }
        if session.layout:
            self.zf.writestr("layout.json", json.dumps({"types": session.layout.types,
                                                        "symbols": session.layout.symbols}))
        for rel in prof.source_files():
            self._add_file(rel)
        self._add_file(os.path.relpath(prof.kernel_elf, prof.src))
        self._add_file("Makefile")  # which files are user programs, for the file tree
        hello = session.hello()
        hello["recording"] = None
        self.on_msg(hello)

    # ------------------------------------------------------------ writing
    def _add_file(self, rel: str) -> None:
        if rel in self.files:
            return
        path = os.path.join(self.session.profile.src, rel)
        if not os.path.isfile(path) or os.path.getsize(path) > (64 << 20):
            return
        self.files.add(rel)
        with self.lock:
            self.zf.write(path, "tree/" + rel)
            self.bytes_stored += os.path.getsize(path)

    def _store(self, folder: str, data: bytes) -> str:
        k = _key(data)
        if k not in self.stored:
            self.stored.add(k)
            with self.lock:
                self.zf.writestr(f"{folder}/{k}", data)
            self.bytes_stored += len(data)
        return k

    def on_msg(self, msg: dict) -> None:
        if self.closed:
            return
        line = json.dumps([round(time.time() - self.t0, 3), msg], default=str)
        self.msg_f.write(line + "\n")
        self.nmsgs += 1

    def capture(self, session, msg_index: int) -> None:
        """Save RAM and the disk image as they are at this stop (runs in a thread).
        ``msg_index`` is the index of the 'stopped' message this belongs to."""
        if self.closed:
            return
        cap: dict = {"msg": msg_index, "t": round(time.time() - self.t0, 3), "pages": [], "blocks": []}
        mem = session.mem
        if mem is not None:
            with memoryview(mem.m) as mv:
                for pfn in range(mem.size // PAGE):
                    page = mv[pfn * PAGE:(pfn + 1) * PAGE]
                    s = (zlib.crc32(page), zlib.adler32(page))
                    if self.page_sums.get(pfn) == s:
                        continue
                    self.page_sums[pfn] = s
                    if s == _ZERO_SUM and page == _ZERO:
                        k = ""
                    else:
                        k = _fill_key(page) or self._store("pages", bytes(page))
                    if self.page_keys.get(pfn, "") != k:
                        cap["pages"].append([pfn, k])
                        if k:
                            self.page_keys[pfn] = k
                        else:
                            self.page_keys.pop(pfn, None)
                    page.release()
        img = session.profile.fs_image
        bs = session.profile.bsize
        try:
            with open(img, "rb") as f:
                disk = f.read()
            for b in range(len(disk) // bs):
                k = self._store("blocks", disk[b * bs:(b + 1) * bs])
                if self.block_keys.get(b) != k:
                    self.block_keys[b] = k
                    cap["blocks"].append([b, k])
            cap["disk_blocks"] = len(disk) // bs
        except OSError:
            pass
        # user programs, so their stacks can be symbolized in the replay
        for p in (session.last_snapshot or {}).get("procs", []):
            elf = session.profile.user_elf(p.get("name") or "")
            if elf:
                self._add_file(os.path.relpath(elf, session.profile.src))
        self.captures.append(cap)

    def info(self) -> dict:
        return {"path": self.path, "name": os.path.basename(self.path), "stops": len(self.captures),
                "messages": self.nmsgs, "bytes": self.bytes_stored, "since": self.t0}

    def close(self) -> dict:
        if self.closed:
            return self.info()
        self.closed = True
        self.msg_f.close()
        meta = dict(self.meta, duration=round(time.time() - self.t0, 3), messages=self.nmsgs,
                    stops=len(self.captures))
        with self.lock:
            self.zf.write(self.msg_path, "messages.jsonl")
            self.zf.writestr("captures.json", json.dumps(self.captures))
            self.zf.writestr("meta.json", json.dumps(meta, indent=1, default=str))
            self.zf.close()
        try:
            os.unlink(self.msg_path)
        except OSError:
            pass
        return self.info()


# ================================================================ reading

class RecordingError(ValueError):
    pass


class Recording:
    def __init__(self, path: str):
        self.path = path
        try:
            self.zf = zipfile.ZipFile(path)
            self.meta = json.loads(self.zf.read("meta.json"))
        except (OSError, zipfile.BadZipFile, KeyError, ValueError) as e:
            raise RecordingError(f"{path} is not a kscope recording ({e})") from e
        if self.meta.get("format") != FORMAT:
            raise RecordingError(f"{path} is not a kscope recording")
        if self.meta.get("version", 0) > VERSION:
            raise RecordingError(f"{path} needs a newer kscope (format {self.meta['version']})")
        names = set(self.zf.namelist())
        self.layout = json.loads(self.zf.read("layout.json")) if "layout.json" in names else None
        self.messages = [json.loads(l) for l in self.zf.read("messages.jsonl").splitlines() if l.strip()]
        self.captures = json.loads(self.zf.read("captures.json"))
        self._cache: dict[str, bytes] = {}
        self._maps: dict[int, tuple[dict, dict]] = {}

    def tree_files(self) -> list[str]:
        return [n[5:] for n in self.zf.namelist() if n.startswith("tree/") and not n.endswith("/")]

    def extract_tree(self, dest: str) -> None:
        for rel in self.tree_files():
            out = os.path.normpath(os.path.join(dest, rel))
            if not out.startswith(os.path.abspath(dest) + os.sep):
                continue  # no path tricks
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, "wb") as f:
                f.write(self.zf.read("tree/" + rel))

    def blob(self, folder: str, key: str) -> bytes:
        k = f"{folder}/{key}"
        if k not in self._cache:
            self._cache[k] = self.zf.read(k)
        return self._cache[k]

    def maps_at(self, ci: int) -> tuple[dict, dict]:
        """(page map, block map) after applying captures 0..ci."""
        if ci in self._maps:
            return self._maps[ci]
        start = max((k for k in self._maps if k < ci), default=-1)
        pages, blocks = ({}, {}) if start < 0 else (dict(self._maps[start][0]), dict(self._maps[start][1]))
        for c in self.captures[start + 1:ci + 1]:
            for pfn, k in c["pages"]:
                if k:
                    pages[pfn] = k
                else:
                    pages.pop(pfn, None)
            for b, k in c["blocks"]:
                blocks[b] = k
        self._maps[ci] = (pages, blocks)
        return pages, blocks

    def disk_image(self, ci: int) -> bytes:
        _, blocks = self.maps_at(ci)
        n = self.captures[ci].get("disk_blocks") or (max(blocks) + 1 if blocks else 0)
        bs = self.meta.get("block_size") or 512
        return b"".join(self.blob("blocks", blocks[b]) if b in blocks else bytes(bs) for b in range(n))


class SnapMem:
    """Guest RAM as saved at one stop, with the PhysMem interface."""

    def __init__(self, rec: Recording, ci: int):
        self.rec = rec
        self.pages, _ = rec.maps_at(ci)
        self.size = rec.meta["ram_size"]
        self.base = rec.meta.get("ram_base", 0)

    def contains(self, pa: int) -> bool:
        return self.base <= pa < self.base + self.size

    def _page(self, pfn: int) -> bytes:
        k = self.pages.get(pfn)
        if not k:
            return _ZERO
        if k[0] == "=":
            return _from_fill_key(k)
        return self.rec.blob("pages", k)

    def read(self, pa: int, n: int) -> bytes:
        from .memview import BadAddress
        off = pa - self.base
        if off < 0 or off + n > self.size:
            raise BadAddress(f"physical address 0x{pa:x} is outside RAM")
        out = []
        while n > 0:
            pfn, o = divmod(off, PAGE)
            k = min(n, PAGE - o)
            out.append(self._page(pfn)[o:o + k])
            off, n = off + k, n - k
        return b"".join(out)

    def u64(self, pa: int) -> int:
        return int.from_bytes(self.read(pa, 8), "little")

    def u64s(self, pa: int, count: int) -> tuple:
        import struct
        return struct.unpack(f"<{count}Q", self.read(pa, 8 * count))

    def close(self) -> None:
        pass
