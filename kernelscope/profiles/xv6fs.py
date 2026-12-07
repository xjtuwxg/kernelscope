"""The xv6 file system, seen from both sides.

* On disk: read straight from fs.img (QEMU writes through to the file, so this
  is what the disk holds right now): superblock, block map, inodes, block
  pointers (direct / indirect / double-indirect), directory tree, plus a small
  fsck that finds the kind of bugs students make (bad block pointers, blocks
  claimed twice, bitmap disagreements).
* In memory: buffer cache in LRU order, inode cache, log, open-file table,
  read from guest RAM.

All struct layouts come from DWARF, and both xv6-x86_64 and xv6-riscv use this
module (they differ in field names such as buf.flags vs buf.valid/disk).
"""

from __future__ import annotations

import os
import struct
from typing import Any

from ..memview import BadAddress, FileMem, Obj

T_NAMES = {1: "dir", 2: "file", 3: "device"}
ROOTINO = 1


class Xv6FS:
    def __init__(self, profile):
        self.p = profile

    # ------------------------------------------------------------ disk
    def _disk(self) -> FileMem:
        path = self.p.fs_image
        if not os.path.exists(path):
            raise FileNotFoundError(f"{os.path.basename(path)} not found (build the kernel first)")
        return FileMem(path)

    def _geometry(self, disk: FileMem) -> dict:
        L = self.p.layout
        bsize = self.p.bsize
        sbt = {"k": "struct", "name": "struct superblock"}
        if not L.struct("struct superblock"):
            raise ValueError("struct superblock not found in kernel debug info")
        sb = Obj(disk, L, sbt, bsize * 1, lambda a: a).value()
        dsize = L.struct("struct dinode")["size"]
        addrs = L.field("struct dinode", "addrs")["type"]
        g = {
            "bsize": bsize, "sb": sb, "dinode_size": dsize, "ipb": bsize // dsize,
            "naddrs": addrs["len"], "ndirect": self.p.ndirect, "nindirect": bsize // 4,
            "nblocks_img": disk.size // bsize,
        }
        size = sb["size"]
        g["datastart"] = size - sb["nblocks"]
        g["regions"] = [
            {"name": "boot", "start": 0, "end": 1},
            {"name": "super", "start": 1, "end": 2},
            {"name": "log", "start": sb["logstart"], "end": sb["logstart"] + sb["nlog"]},
            {"name": "inodes", "start": sb["inodestart"], "end": sb["bmapstart"]},
            {"name": "bitmap", "start": sb["bmapstart"], "end": g["datastart"]},
            {"name": "data", "start": g["datastart"], "end": size},
        ]
        return g

    def _u32s(self, disk: FileMem, block: int, g: dict) -> tuple:
        return struct.unpack(f"<{g['nindirect']}I", disk.read(block * g["bsize"], g["bsize"]))

    def _dinode(self, disk: FileMem, g: dict, inum: int) -> dict:
        sb = g["sb"]
        off = (sb["inodestart"] + inum // g["ipb"]) * g["bsize"] + (inum % g["ipb"]) * g["dinode_size"]
        return Obj(disk, self.p.layout, {"k": "struct", "name": "struct dinode"}, off, lambda a: a).value()

    def _blocks(self, disk: FileMem, g: dict, ino: dict) -> dict:
        """Block pointers of an inode: direct, indirect, double-indirect (hw7)."""
        size = g["sb"]["size"]
        nd, ni = g["ndirect"], g["nindirect"]
        addrs = ino["addrs"]
        bad = []

        def ok(b, where):
            if b and not (g["datastart"] <= b < size):
                bad.append({"where": where, "block": b})
                return False
            return bool(b)

        for i, b in enumerate(addrs[:nd]):
            ok(b, f"addrs[{i}]")
        out: dict[str, Any] = {"direct": list(addrs[:nd])}
        data = [b for b in addrs[:nd] if b and g["datastart"] <= b < size]
        meta = []
        if len(addrs) > nd and addrs[nd]:
            b = addrs[nd]
            if ok(b, f"addrs[{nd}] (indirect)"):
                ents = list(self._u32s(disk, b, g))
                out["indirect"] = {"block": b, "entries": ents}
                meta.append(b)
                for k, x in enumerate(ents):
                    if ok(x, f"indirect[{k}]"):
                        data.append(x)
        if len(addrs) > nd + 1 and addrs[nd + 1]:
            b = addrs[nd + 1]
            if ok(b, f"addrs[{nd + 1}] (double-indirect)"):
                kids = []
                meta.append(b)
                for k, x in enumerate(self._u32s(disk, b, g)):
                    if not x:
                        continue
                    if ok(x, f"double[{k}]"):
                        ents = list(self._u32s(disk, x, g))
                        meta.append(x)
                        kids.append({"index": k, "block": x, "entries": ents})
                        for j, y in enumerate(ents):
                            if ok(y, f"double[{k}][{j}]"):
                                data.append(y)
                out["double"] = {"block": b, "children": kids}
        out["data"] = data
        out["meta"] = meta
        out["bad"] = bad
        return out

    def _read_file(self, disk, g, blocks, size, limit):
        out = bytearray()
        for b in blocks["data"]:
            if len(out) >= min(size, limit):
                break
            out += disk.read(b * g["bsize"], g["bsize"])
        return bytes(out[:min(size, limit)])

    def disk_view(self) -> dict:
        disk = self._disk()
        try:
            g = self._geometry(disk)
            sb = g["sb"]
            size = sb["size"]
            # bitmap
            bmap = disk.read(sb["bmapstart"] * g["bsize"], (g["datastart"] - sb["bmapstart"]) * g["bsize"])
            used = lambda b: bool(bmap[b // 8] >> (b % 8) & 1) if b // 8 < len(bmap) else False
            # inodes
            inodes = {}
            for inum in range(1, sb["ninodes"]):
                d = self._dinode(disk, g, inum)
                if d["type"] != 0:
                    inodes[inum] = d
            owner: dict[int, list] = {}
            problems = []
            blocks_of = {}
            for inum, d in inodes.items():
                bl = self._blocks(disk, g, d)
                blocks_of[inum] = bl
                for b in bl["data"]:
                    owner.setdefault(b, []).append([inum, "data"])
                for b in bl["meta"]:
                    owner.setdefault(b, []).append([inum, "indirect"])
                for x in bl["bad"]:
                    problems.append(f"inode {inum}: {x['where']} = {x['block']} is outside the data area")
                need = (d["size"] + g["bsize"] - 1) // g["bsize"]
                if len(bl["data"]) < need:
                    problems.append(f"inode {inum}: size {d['size']} needs {need} blocks but only "
                                    f"{len(bl['data'])} are mapped")
            # directory tree
            paths, tree = self._tree(disk, g, inodes, blocks_of)
            # block classes: region / used data / free data
            kinds = ["boot", "super", "log", "inodes", "bitmap", "data (used)", "data (free)",
                     "indirect", "problem"]
            K = {k: i for i, k in enumerate(kinds)}
            cls = bytearray(size)
            for r in g["regions"][:5]:
                for b in range(r["start"], min(r["end"], size)):
                    cls[b] = K[r["name"]]
            for b in range(g["datastart"], size):
                cls[b] = K["data (used)"] if used(b) else K["data (free)"]
            for b, own in owner.items():
                if b >= size:
                    continue
                if any(o[1] == "indirect" for o in own):
                    cls[b] = K["indirect"]
                if len(own) > 1:
                    problems.append(f"block {b} is claimed by more than one inode: "
                                    + ", ".join(f"inode {i} ({w})" for i, w in own))
                    cls[b] = K["problem"]
                if not used(b):
                    problems.append(f"block {b} is used by inode {own[0][0]} but free in the bitmap")
                    cls[b] = K["problem"]
            for b in range(g["datastart"], size):
                if used(b) and b not in owner:
                    problems.append(f"block {b} is marked used in the bitmap but no inode points to it")
            import base64
            return {
                "geometry": {k: v for k, v in g.items() if k != "sb"}, "sb": sb,
                "kinds": kinds, "map": base64.b64encode(bytes(cls)).decode(),
                "owners": {str(b): [[i, w, paths.get(i, "")] for i, w in o] for b, o in owner.items()},
                "inodes": [{"inum": i, "type": T_NAMES.get(d["type"], str(d["type"])), "nlink": d["nlink"],
                            "size": d["size"], "nblocks": len(blocks_of[i]["data"]), "path": paths.get(i, ""),
                            "major": d["major"], "minor": d["minor"]} for i, d in sorted(inodes.items())],
                "tree": tree,
                "problems": problems[:200],
            }
        finally:
            disk.close()

    def _tree(self, disk, g, inodes, blocks_of):
        paths = {ROOTINO: "/"}
        seen = set()

        def walk(inum, path, depth):
            node = {"inum": inum, "name": path.rsplit("/", 1)[-1] or "/", "path": path, "children": []}
            d = inodes.get(inum)
            if not d:
                node["missing"] = True
                return node
            node["type"] = T_NAMES.get(d["type"], str(d["type"]))
            node["size"] = d["size"]
            if d["type"] != 1 or inum in seen or depth > 16:
                return node
            seen.add(inum)
            data = self._read_file(disk, g, blocks_of[inum], d["size"], 1 << 20)
            for off in range(0, len(data) - 15, 16):
                ent_inum = struct.unpack_from("<H", data, off)[0]
                name = data[off + 2:off + 16].split(b"\0")[0].decode("latin-1")
                if not ent_inum or name in (".", ".."):
                    continue
                child = f"{path.rstrip('/')}/{name}"
                paths.setdefault(ent_inum, child)
                node["children"].append(walk(ent_inum, child, depth + 1))
            return node

        tree = walk(ROOTINO, "/", 0)
        return paths, tree

    def inode_detail(self, inum: int) -> dict:
        disk = self._disk()
        try:
            g = self._geometry(disk)
            if not 0 < inum < g["sb"]["ninodes"]:
                raise ValueError(f"no inode {inum}")
            d = self._dinode(disk, g, inum)
            bl = self._blocks(disk, g, d)
            content = self._read_file(disk, g, bl, d["size"], 1024)
            nd = g["ndirect"]
            return {
                "inum": inum, "dinode": d, "type": T_NAMES.get(d["type"], str(d["type"])),
                "ndirect": nd, "naddrs": g["naddrs"], "bsize": g["bsize"], "blocks": bl,
                "block_of_inode": g["sb"]["inodestart"] + inum // g["ipb"],
                "preview": content.decode("latin-1"),
                "binary": any(c < 9 or 13 < c < 32 for c in content[:256]),
                "max_file_blocks": nd + (g["nindirect"] if g["naddrs"] > nd else 0)
                                   + (g["nindirect"] ** 2 if g["naddrs"] > nd + 1 else 0),
            }
        finally:
            disk.close()

    # ------------------------------------------------------------ memory
    def _first(self, *names):
        for n in names:
            o = self.p.obj(n)
            if o is not None:
                return n, o
        return None, None

    def _sleeplock(self, o: Obj) -> dict:
        try:
            lk = o["lock"]
            return {"locked": bool(lk["locked"].int()), "pid": lk["pid"].int() if lk.has("pid") else None}
        except (KeyError, BadAddress):
            return {"locked": None, "pid": None}

    def memory_view(self, block_kind=None) -> dict:
        out: dict[str, Any] = {}
        # buffer cache, most recently used first
        _, bc = self._first("bcache")
        if bc is not None:
            bufs = bc["buf"]
            esize = self.p.layout.sizeof(bufs.t["elem"])
            index = lambda a: (a - bufs.va) // esize if bufs.va <= a < bufs.va + esize * len(bufs) else None
            order = []
            try:
                head = bc["head"]
                cur = head["next"].int()
                for _ in range(len(bufs) + 1):
                    if cur == head.va or index(cur) is None:
                        break
                    order.append(index(cur))
                    cur = bufs[index(cur)]["next"].int()
            except (KeyError, BadAddress):
                order = []
            rest = [i for i in range(len(bufs)) if i not in order]
            items = []
            for i in order + rest:
                b = bufs[i]
                e = {"slot": i, "lru": order.index(i) if i in order else None,
                     "dev": b["dev"].int(), "blockno": b["blockno"].int(), "refcnt": b["refcnt"].int()}
                if b.has("flags"):
                    f = b["flags"].int()
                    e["valid"], e["dirty"] = bool(f & 2), bool(f & 4)
                else:
                    e["valid"] = bool(b["valid"].int())
                    e["dirty"] = bool(b["disk"].int()) if b.has("disk") else None
                e.update(self._sleeplock(b))
                if block_kind and e["valid"]:
                    e["kind"] = block_kind(e["blockno"])
                items.append(e)
            out["bcache"] = items
        # inode cache
        name, ic = self._first("itable", "icache")
        if ic is not None:
            rows = []
            arr = ic["inode"]
            for i in range(len(arr)):
                ino = arr[i]
                ref = ino["ref"].int()
                valid = ino["valid"].int() if ino.has("valid") else (ino["flags"].int() & 2 if ino.has("flags") else 0)
                if not ref and not valid:
                    continue
                e = {"slot": i, "dev": ino["dev"].int(), "inum": ino["inum"].int(), "ref": ref,
                     "valid": bool(valid), "type": T_NAMES.get(ino["type"].int(), str(ino["type"].int())),
                     "nlink": ino["nlink"].int(), "size": ino["size"].int()}
                e.update(self._sleeplock(ino))
                rows.append(e)
            out["icache"] = {"name": name, "inodes": rows, "capacity": len(arr)}
        # log
        lg = self.p.obj("log")
        if lg is not None and lg.t["k"] == "struct":
            info = {}
            for f in self.p.layout.struct(lg.t["name"])["fields"]:
                if f["type"]["k"] == "int":
                    info[f["name"]] = lg[f["name"]].int()
            lh = lg["lh"]
            n = lh["n"].int()
            blk = lh["block"]
            info["pending"] = [blk[k].int() for k in range(max(0, min(n, len(blk))))]
            if block_kind:
                info["pending_kinds"] = [block_kind(b) for b in info["pending"]]
            out["log"] = info
        # open files
        ft = self.p.obj("ftable")
        if ft is not None:
            holders: dict[int, list] = {}
            for pr in self.p.proc_objs():
                try:
                    of = pr["ofile"]
                    for fd in range(len(of)):
                        a = of[fd].int()
                        if a:
                            holders.setdefault(a, []).append(f"pid {pr['pid'].int()} fd {fd}")
                except BadAddress:
                    continue
            files = []
            arr = ft["file"]
            for i in range(len(arr)):
                f = arr[i]
                if not f["ref"].int():
                    continue
                e = {"slot": i, "type": f["type"].enum().replace("FD_", "").lower(), "ref": f["ref"].int(),
                     "readable": bool(f["readable"].int()), "writable": bool(f["writable"].int()),
                     "off": f["off"].int(), "holders": holders.get(f.va, [])}
                ip = f["ip"].int()
                if ip:
                    try:
                        e["inum"] = f["ip"].deref()["inum"].int()
                    except BadAddress:
                        pass
                if f.has("major") and e["type"] == "device":
                    e["major"] = f["major"].int()
                files.append(e)
            out["files"] = files
        return out
