"""Everything xv6-x86_64 and xv6-riscv have in common.

Subclasses provide the architecture: page-table format, how to find each CPU's
current process, address translation, registers, and how traps are reported.
All struct access goes through DWARF layouts, so student changes to structs
are picked up automatically, and every pointer is bounds-checked because
student kernels are often corrupted.
"""

from __future__ import annotations

import ast
import base64
import operator
import os
import re
import shutil
import subprocess
from typing import Any

from ..elfsyms import SymbolTable
from ..memview import BadAddress, Layout, Obj, PhysMem, sym_obj
from . import pagetables as pt
from .userstack import UserABI, build_view
from .xv6fs import Xv6FS

PGSIZE = 4096

# ---------------------------------------------------------------- #defines

_OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
        ast.FloorDiv: operator.floordiv, ast.Div: operator.floordiv, ast.LShift: operator.lshift,
        ast.RShift: operator.rshift, ast.BitOr: operator.or_, ast.BitAnd: operator.and_}


def _safe_eval(expr: str) -> int:
    def ev(n):
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return n.value
        if isinstance(n, ast.BinOp) and type(n.op) in _OPS:
            return _OPS[type(n.op)](ev(n.left), ev(n.right))
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            return -ev(n.operand)
        raise ValueError(expr)
    return ev(ast.parse(expr, mode="eval").body)


def parse_defines(paths: list[str]) -> dict[str, int]:
    """Integer #defines from C headers, including simple expressions such as
    ``(KERNBASE + 128*1024*1024)``. Function-like macros are skipped."""
    raw: dict[str, str] = {}
    for path in paths:
        try:
            with open(path, errors="replace") as f:
                for line in f:
                    m = re.match(r"\s*#\s*define\s+([A-Za-z_]\w*)\s+([^/\n]+)", line)
                    if m and "(" not in m.group(1):
                        raw.setdefault(m.group(1), m.group(2).strip())
        except OSError:
            continue
    out: dict[str, int] = {}

    def resolve(name, depth=0):
        if name in out:
            return out[name]
        if name not in raw or depth > 10:
            raise KeyError(name)
        expr = raw[name]
        expr = re.sub(r"\b(0[xX][0-9a-fA-F]+|\d+)[uUlL]+\b", r"\1", expr)
        expr = re.sub(r"\(\s*(uint64|addr_t|unsigned long|long|uint)\s*\)", "", expr)
        # identifiers only: not the "x80000000" inside a hex literal
        expr = re.sub(r"(?<!\w)[A-Za-z_]\w*", lambda m: str(resolve(m.group(0), depth + 1)), expr)
        out[name] = _safe_eval(expr)
        return out[name]

    for name in raw:
        try:
            resolve(name)
        except (KeyError, ValueError, SyntaxError, TypeError, RecursionError, ZeroDivisionError):
            pass
    return out


class Xv6Base:
    name = "xv6"
    title = "xv6"
    kernel_subdir = ""          # where kernel sources live, relative to the tree
    user_subdir = ""            # where user programs (_name) and their sources live
    user_abi: UserABI
    fmt: pt.PTFormat
    ram_base = 0
    reg_names: list[str] = []
    gdb_candidates = ["gdb", "gdb-multiarch"]
    arg0_reg = "rdi"            # first argument register (panic message)
    f_pgdir = "pgdir"           # struct proc field names that differ
    f_tf = "tf"
    proc_array = ("ptable", "proc")  # symbol, field ("" = the symbol itself)
    known_proc_fields = {"sz", "pgdir", "pagetable", "kstack", "state", "pid", "parent", "tf",
                         "trapframe", "context", "chan", "killed", "xstate", "ofile", "cwd", "name", "lock"}
    panic_hints: list[tuple[str, str]] = []
    has_triple_fault = False

    def __init__(self, src: str):
        self.src = os.path.abspath(src)
        self.kdir = os.path.join(self.src, self.kernel_subdir)
        self.defs = parse_defines([os.path.join(self.kdir, h) for h in
                                   ("memlayout.h", "param.h", "fs.h", "mmu.h", "riscv.h")])
        self.bsize = self.defs.get("BSIZE", 512)
        self.ndirect = self.defs.get("NDIRECT", 12)
        self.mem: PhysMem | None = None
        self.layout: Layout | None = None
        self.syms: SymbolTable | None = None
        self.ncpus_hint: int | None = None
        self.extra_hints: list[tuple[str, str]] = []
        self.syscall_names = self._syscall_names()
        self.fs = Xv6FS(self)

    # ------------------------------------------------------------ paths & build
    @property
    def kernel_elf(self) -> str:
        return os.path.join(self.kdir, "kernel")

    @property
    def fs_image(self) -> str:
        return os.path.join(self.src, "fs.img")

    def source_files(self) -> list[str]:
        out = []
        dirs = [self.kernel_subdir] + ([self.user_subdir] if self.user_subdir != self.kernel_subdir else [])
        for sub in dirs:
            d = os.path.join(self.src, sub)
            if not os.path.isdir(d):
                continue
            for n in sorted(os.listdir(d)):
                if n.endswith((".c", ".h", ".S")) and not n.startswith("vectors"):
                    out.append(os.path.join(sub, n) if sub else n)
        return out

    boot_files: list[str] = []  # sources of the boot sequence, in order

    def _makefile_programs(self) -> tuple[set[str], set[str]]:
        """User program names (UPROGS) and user library sources (ULIB) from the Makefile."""
        try:
            with open(os.path.join(self.src, "Makefile"), errors="replace") as f:
                mk = f.read()
        except OSError:
            return set(), set()
        progs: set[str] = set()
        m = re.search(r"^UPROGS\s*[+:]?=((?:.*\\\n)*.*)$", mk, re.M)
        if m:
            progs = set(re.findall(r"_(\w+)", m.group(1)))
        libs: set[str] = set()
        m = re.search(r"^ULIB\s*[+:]?=(.*)$", mk, re.M)
        if m:
            libs = set(re.findall(r"(\w+)\.o", m.group(1)))
        return progs, libs

    def source_groups(self) -> list[dict]:
        """The source files in groups for the file tree: boot, kernel, headers, user."""
        files = self.source_files()
        progs, libs = self._makefile_programs()
        groups: dict[str, list[str]] = {"Boot": [], "Kernel": [], "Kernel headers": [],
                                        "User programs": [], "User library": [], "Other": []}
        usub = self.user_subdir
        for f in files:
            d, base = os.path.split(f)
            stem = os.path.splitext(base)[0]
            in_user = bool(usub) and usub != self.kernel_subdir and d == usub
            if f in self.boot_files:
                g = "Boot"
            elif stem in libs or base == "user.h" or (in_user and (base.endswith(".h") or base.endswith(".S"))):
                g = "User library"
            elif stem in progs or in_user:
                g = "User programs"
            elif base.endswith(".h"):
                g = "Kernel headers"
            elif d == self.kernel_subdir and base.endswith((".c", ".S")) and stem != "mkfs":
                g = "Kernel"
            else:
                g = "Other"
            groups[g].append(f)
        groups["Boot"].sort(key=lambda f: self.boot_files.index(f))
        return [{"title": t, "files": fs} for t, fs in groups.items() if fs]

    def user_elf(self, name: str) -> str | None:
        """The built user program for a process name (xv6 names binaries _name)."""
        if not name or "/" in name or name.startswith("."):
            return None
        path = os.path.join(self.src, self.user_subdir, "_" + name)
        return path if os.path.isfile(path) else None

    def _make_qemu_line(self, cpus: int | None) -> list[str] | None:
        """The QEMU command from the course Makefile, so local changes are respected."""
        if not shutil.which("make"):
            return None
        extra = [f"CPUS={cpus}"] if cpus else []
        try:
            out = subprocess.run(
                ["make", "-s", "--eval", "kscope-print-qemu: ; @echo $(QEMU) $(QEMUOPTS)",
                 *extra, "kscope-print-qemu"],
                cwd=self.src, capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            return None
        line = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else ""
        return line.split() if out.returncode == 0 and "qemu" in line else None

    def _make_vars(self, names: list[str]) -> dict[str, str]:
        """Values of Makefile variables (CC, LD, ...), so a course toolchain prefix is respected."""
        if not shutil.which("make"):
            return {}
        expr = "|".join(f"$({n})" for n in names)
        try:
            out = subprocess.run(["make", "-s", "--eval", f"kscope-print-vars: ; @echo '{expr}'",
                                  "kscope-print-vars"],
                                 cwd=self.src, capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            return {}
        line = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else ""
        vals = line.split("|")
        return dict(zip(names, vals)) if out.returncode == 0 and len(vals) == len(names) else {}

    def _syscall_names(self) -> dict[int, str]:
        names = {}
        try:
            with open(os.path.join(self.kdir, "syscall.h")) as f:
                for line in f:
                    m = re.match(r"\s*#define\s+SYS_(\w+)\s+(\d+)", line)
                    if m:
                        names[int(m.group(2))] = m.group(1)
        except OSError:
            pass
        return names

    # ------------------------------------------------------------ layout
    base_types = ["struct proc", "struct cpu", "struct context", "struct spinlock", "enum procstate",
                  "struct superblock", "struct dinode", "struct dirent", "struct buf", "struct inode",
                  "struct file", "struct sleeplock"]
    base_symbols = ["cpus", "kmem", "end", "ticks", "panicked", "bcache", "icache", "itable",
                    "ftable", "log"]

    def layout_request(self) -> dict:
        syms = list(self.base_symbols) + [self.proc_array[0]]
        if self.syms:
            # every global object, so we can find all spinlocks generically
            syms += [n for (a, s, n, k) in self.syms.entries if k == "object"]
        return {"types": self.base_types + self.extra_types(), "symbols": sorted(set(syms)), "depth": 2}

    def extra_types(self) -> list[str]:
        return []

    def load_symbols(self) -> None:
        self.syms = SymbolTable(self.kernel_elf)

    def attach(self, mem: PhysMem, layout: Layout) -> None:
        self.mem, self.layout = mem, layout

    def v2p(self, va: int) -> int:
        raise NotImplementedError

    def obj(self, name: str) -> Obj | None:
        return sym_obj(self.mem, self.layout, name, self.v2p) if self.mem and self.layout else None

    # ------------------------------------------------------------ processes
    def _procs(self) -> Obj | None:
        sym, field = self.proc_array
        o = self.obj(sym)
        if o is None:
            return None
        return o[field] if field else o

    def proc_objs(self) -> list[Obj]:
        arr = self._procs()
        out = []
        if arr is None:
            return out
        for i in range(len(arr)):
            try:
                if arr[i]["state"].enum() != "UNUSED":
                    out.append(arr[i])
            except BadAddress:
                continue
        return out

    def proc_by_addr(self, addr: int) -> Obj | None:
        arr = self._procs()
        if arr is None:
            return None
        size = self.layout.sizeof(arr.t["elem"])
        if addr < arr.va or addr >= arr.va + size * len(arr) or (addr - arr.va) % size:
            return None
        return arr[(addr - arr.va) // size]

    def ncpus(self) -> int:
        n = self.obj("ncpu")
        cpus = self.obj("cpus")
        cap = len(cpus) if cpus is not None else 0
        if n is not None:
            return max(0, min(n.int(), cap))
        return min(self.ncpus_hint or cap, cap)

    def current_procs(self) -> list[int]:
        """Address of the struct proc running on each CPU (0 = scheduler)."""
        raise NotImplementedError

    def describe_chan(self, chan: int) -> str:
        if not chan:
            return ""
        p = self.proc_by_addr(chan)
        if p is not None:
            return f"proc pid {p['pid'].int()} (wait() for a child)"
        ticks = self.layout.sym("ticks") if self.layout else None
        if ticks and ticks["addr"] == chan:
            return "ticks (sleep() system call)"
        if self.syms and self.syms.lookup(chan):
            return self.syms.fmt(chan)
        return f"heap object 0x{chan:x}"

    def state_names(self) -> list[str]:
        st = self.layout.types.get("enum procstate") if self.layout else None
        f = self.layout.field("struct proc", "state") if self.layout else None
        vals = (f or {}).get("type", {}).get("values", {})
        return [vals[k] for k in sorted(vals, key=int)] if vals else []

    def snapshot(self) -> dict:
        snap: dict[str, Any] = {"ok": True, "procs": [], "cpus": [], "locks": []}
        try:
            t = self.obj("ticks")
            snap["ticks"] = t.int() if t else None
            pn = self.obj("panicked") or self.obj("panicking")
            snap["panicked"] = bool(pn.int()) if pn else False
            current = self.current_procs()
            procs = self.proc_objs()
            pid_of = {}
            for p in procs:
                try:
                    pid_of[p.va] = p["pid"].int()
                except BadAddress:
                    pass
            for p in procs:
                try:
                    state = p["state"].enum()
                    chan = p["chan"].int()
                    tf = p[self.f_tf].int()
                    entry = {
                        "slot": None, "addr": p.va, "pid": p["pid"].int(), "name": p["name"].str(),
                        "state": state, "sz": p["sz"].int(), "killed": p["killed"].int(),
                        "parent": pid_of.get(p["parent"].int()), "chan": chan,
                        "chan_desc": self.describe_chan(chan) if state == "SLEEPING" else "",
                        "kstack": p["kstack"].int(), "pgdir": p[self.f_pgdir].int(), "tf": tf,
                        "cpu": current.index(p.va) if p.va in current else None,
                        "nofile": 0,
                    }
                    if p.has("xstate") and state == "ZOMBIE":
                        entry["xstate"] = p["xstate"].int()
                    of = p["ofile"]
                    entry["nofile"] = sum(1 for k in range(len(of)) if of[k].int())
                    extra = {}
                    for f in self.layout.struct(p.t["name"])["fields"]:
                        if f["name"] not in self.known_proc_fields and f["type"]["k"] in ("int", "enum"):
                            try:
                                extra[f["name"]] = p[f["name"]].value()
                            except Exception:
                                pass
                    if extra:
                        entry["extra"] = extra
                    snap["procs"].append(entry)
                except BadAddress as e:
                    snap["procs"].append({"error": str(e)})
            cpus = self.obj("cpus")
            for i in range(self.ncpus()):
                c = cpus[i]
                cur = current[i] if i < len(current) else 0
                entry = {"id": i, "proc": cur, "pid": pid_of.get(cur)}
                for a, b in (("ncli", "ncli"), ("noff", "ncli"), ("intena", "intena"), ("started", "started")):
                    if c.has(a):
                        entry[b] = c[a].int()
                snap["cpus"].append(entry)
            snap["locks"] = self.locks()
            snap["mem"] = self.mem_summary()
        except BadAddress as e:
            snap["ok"] = False
            snap["error"] = str(e)
        return snap

    # ------------------------------------------------------------ locks
    def _spinlocks(self):
        for name, s in self.layout.symbols.items():
            t = s.get("type")
            if not t or s.get("addr") is None:
                continue
            if t["k"] == "struct" and t["name"] == "struct spinlock":
                yield name, Obj(self.mem, self.layout, t, s["addr"], self.v2p)
            elif t["k"] == "struct":
                for f in (self.layout.struct(t["name"]) or {}).get("fields", []):
                    ft = f["type"]
                    if ft["k"] == "struct" and ft.get("name") == "struct spinlock":
                        yield f"{name}.{f['name']}", Obj(self.mem, self.layout, ft, s["addr"] + f["offset"], self.v2p)

    def locks(self) -> list[dict]:
        out = []
        cpus = self.layout.sym("cpus")
        csize = self.layout.sizeof(cpus["type"]["elem"]) if cpus and cpus.get("type") else 0
        for name, lk in self._spinlocks():
            try:
                locked = lk["locked"].int()
                entry = {"name": name, "lname": lk["name"].str() if lk["name"].int() else "",
                         "locked": bool(locked), "cpu": None, "pcs": []}
                if locked:
                    c = lk["cpu"].int()
                    if c and cpus and csize:
                        entry["cpu"] = (c - cpus["addr"]) // csize
                    if lk.has("pcs"):
                        pcs = lk["pcs"]
                        for k in range(len(pcs)):
                            pc = pcs[k].int()
                            if not pc:
                                break
                            entry["pcs"].append({"pc": pc, "sym": self.syms.fmt(pc) if self.syms else hex(pc)})
                out.append(entry)
            except (BadAddress, KeyError):
                continue
        out.sort(key=lambda e: (not e["locked"], e["name"]))
        return out

    # ------------------------------------------------------------ memory
    def managed_range(self) -> tuple[int, int]:
        """Physical range the page allocator manages (for the frame map)."""
        raise NotImplementedError

    def freelist(self, limit: int) -> list[int]:
        km = self.obj("kmem")
        if km is None:
            return []
        out, seen = [], set()
        try:
            r = km["freelist"].int()
        except (BadAddress, KeyError):
            return []
        while r and len(out) < limit:
            try:
                pa = self.v2p(r)
            except BadAddress:
                break
            if pa % PGSIZE or not self.mem.contains(pa) or pa in seen:
                break
            seen.add(pa)
            out.append(pa)
            r = self.mem.u64(pa)
        return out

    def mem_summary(self) -> dict:
        lo, hi = self.managed_range()
        end = self.layout.sym("end")
        first = (self.v2p(end["addr"]) + PGSIZE - 1) // PGSIZE if end else lo // PGSIZE
        free = len(self.freelist(limit=(hi - lo) // PGSIZE + 1))
        return {"free_pages": free, "managed_pages": hi // PGSIZE - first}

    def walk(self, root_pa: int, user_only: bool = False) -> dict:
        return pt.walk(self.fmt, self.mem, root_pa, user_only)

    def translate(self, root_pa: int, va: int) -> dict:
        return pt.translate(self.fmt, self.mem, root_pa, va)

    def pgdir_root(self, p: Obj) -> int | None:
        """Physical address of a process's top-level page table."""
        v = p[self.f_pgdir].int()
        if not v:
            return None
        try:
            return self.v2p(v)
        except BadAddress:
            return None

    def pgdir_for_pid(self, pid: int) -> int | None:
        for p in self.proc_objs():
            if p["pid"].int() == pid:
                return self.pgdir_root(p)
        return None

    def kernel_known_pages(self) -> list[tuple[int, str]]:
        """(pa, description) of kernel-allocated pages we can name."""
        return []

    def physmap(self) -> dict:
        lo, hi = self.managed_range()
        npages = (hi - lo) // PGSIZE
        KINDS = ["reserved", "kernel image", "free", "page table", "user", "user (shared)",
                 "kernel stack", "kernel (known)", "kernel (other)"]
        K = {k: i for i, k in enumerate(KINDS)}
        cls = bytearray([K["kernel (other)"]]) * npages
        owners: dict[int, list[str]] = {}
        idx = lambda pa: (pa - lo) // PGSIZE if lo <= pa < hi else None

        def mark(pa, kind, what=None):
            i = idx(pa)
            if i is None:
                return None
            cls[i] = K[kind]
            if what:
                owners.setdefault(i, []).append(what)
            return i

        end = self.layout.sym("end")
        kend = self.v2p(end["addr"]) if end else lo
        image_start = self.kernel_image_start()
        for pa in range(lo, min(image_start, hi), PGSIZE):
            mark(pa, "reserved")
        for pa in range(image_start, min(kend + PGSIZE - 1, hi), PGSIZE):
            mark(pa, "kernel image")
        for pa in self.freelist(limit=npages):
            mark(pa, "free")
        for pa, what in self.kernel_known_pages():
            mark(pa, "kernel (known)", what)
        refs: dict[int, int] = {}
        for p in self.proc_objs():
            try:
                pid = p["pid"].int()
                for pa, what in self.proc_kernel_pages(p):
                    mark(pa, "kernel stack" if "kstack" in what else "kernel (known)", f"{what} of pid {pid}")
                root = self.pgdir_root(p)
                if root is None:
                    continue
                for kind, pa, x, va in pt.user_leaves(self.fmt, self.mem, root):
                    if kind == "table":
                        mark(pa, "page table", f"pid {pid} {self.fmt.levels[x]} table"
                             + (f" for va 0x{va:x}" if x else ""))
                    elif self.fmt.user(x):
                        i = mark(pa, "user", f"pid {pid} va 0x{va:x} [{self.fmt.flags(x)}]")
                        if i is not None:
                            refs[i] = refs.get(i, 0) + 1
                    elif not (image_start <= pa < kend):
                        mark(pa, "kernel (known)", f"pid {pid} va 0x{va:x} [{self.fmt.flags(x)}] (no U bit)")
            except BadAddress:
                continue
        for i, n in refs.items():
            if n > 1:
                cls[i] = K["user (shared)"]
        counts = [0] * len(KINDS)
        for c in cls:
            counts[c] += 1
        return {
            "npages": npages, "pgsize": PGSIZE, "base": lo, "kinds": KINDS,
            "counts": dict(zip(KINDS, counts)), "map": base64.b64encode(bytes(cls)).decode(),
            "owners": {str(k): v[:8] for k, v in owners.items()},
            "refs": {str(k): v for k, v in refs.items() if v > 1},
        }

    def kernel_image_start(self) -> int:
        return self.ram_base

    def proc_kernel_pages(self, p: Obj) -> list[tuple[int, str]]:
        ks = p["kstack"].int()
        try:
            return [(self.v2p(ks), "kstack")] if ks else []
        except BadAddress:
            return []

    # ------------------------------------------------------------ file system
    def fs_disk(self) -> dict:
        return self.fs.disk_view()

    def fs_memory(self) -> dict:
        kind = None
        try:
            disk = self.fs.disk_view()
            regions = disk["geometry"]["regions"]
            owners = disk["owners"]

            def kind(b):
                for r in regions:
                    if r["start"] <= b < r["end"]:
                        if r["name"] != "data":
                            return r["name"]
                        o = owners.get(str(b))
                        if o:
                            inum, what, path = o[0]
                            return f"{what} of {path or 'inode %d' % inum}"
                        return "data"
                return "?"
        except Exception:
            pass
        return self.fs.memory_view(kind)

    # ------------------------------------------------------------ user stacks
    user_return_sites: list[tuple[str, str]] = []   # (symbol, instruction) that enter user mode
    user_entry_reg: str | None = None   # register holding the user pc at that instruction, if
                                        # gdb cannot single-step it (None: just step)

    def map_return_site(self, addr: int, sym: str) -> int:
        """Where a return-to-user instruction found at ``addr`` actually executes."""
        return addr

    def root_condition(self, root_pa: int) -> str:
        """A gdb condition that is true while this page table is active."""
        raise NotImplementedError

    def user_mode(self, regs: dict) -> bool:
        """Is a CPU with these registers executing user code?"""
        return False

    def looks_like_saved_tf(self, rec: dict) -> bool:
        """Do these words (laid out as a struct trapframe) look like a saved user context?"""
        return True

    def saved_tf_resume(self, rec: dict) -> int:
        return rec.get(self.user_abi.pc, 0)

    def resume_info(self, tf: dict) -> tuple[int | None, list[str]]:
        """Where a process with this trap frame resumes in user mode, plus notes."""
        return tf.get(self.user_abi.pc), []

    def user_stack(self, pid: int, threads: list[dict] | None = None) -> dict:
        p = next((q for q in self.proc_objs() if q["pid"].int() == pid), None)
        if p is None:
            raise ValueError(f"no process with pid {pid}")
        name = p["name"].str()
        root = self.pgdir_root(p)
        if root is None:
            raise ValueError(f"pid {pid} has no page table")
        abi = self.user_abi
        ctx: dict[str, Any] = {"sz": p["sz"].int()}
        tf: dict = {}
        notes: list[str] = []
        tfp = p[self.f_tf]
        if tfp.int():
            tf = tfp.deref().value()
            pc, notes = self.resume_info(tf)
            ctx.update({"pc": pc, "sp": tf.get(abi.sp), "fp": tf.get(abi.fp), "ra": tf.get("ra")})
        source = "trap frame: where the process resumes when it returns to user mode"
        current = self.current_procs()
        for t in threads or []:
            regs = t.get("regs") or {}
            cpu = t.get("cpu", 0)
            if cpu < len(current) and current[cpu] == p.va and self.user_mode(regs):
                rv = lambda k: int(regs[k].split()[0], 16) if regs.get(k) else None
                ctx.update({"pc": rv(abi.pc_reg), "sp": rv(abi.sp_reg),
                            "fp": rv(abi.fp_reg) if regs.get(abi.fp_reg) else rv("fp"),
                            "ra": rv("ra") if "ra" in regs else None})
                source = f"CPU {cpu} registers: stopped in user mode"
                notes = []
                break
        tf_layout = self.layout.struct("struct trapframe") if self.layout else None
        view = build_view(self, pid, name, root, ctx, source, tf_layout, self.user_elf(name))
        view["notes"] = notes + view["notes"]
        view["tf"] = {k: v for k, v in tf.items() if isinstance(v, int)}
        view["state"] = p["state"].enum()
        return view

    # ------------------------------------------------------------ boot
    def _syms_now(self) -> SymbolTable | None:
        """The kernel symbols, read now if the kernel is built but they were not loaded yet."""
        if self.syms is None and os.path.exists(self.kernel_elf):
            try:
                self.load_symbols()
            except (OSError, ValueError, IndexError):
                pass
        return self.syms

    def boot_stops(self) -> list[dict]:
        """Where "reboot and stop at ..." can stop: id, label, gdb location
        (None: the very first instruction, before anything runs)."""
        return [{"id": "main", "label": "main()", "location": "main"}]

    def boot_mode(self, regs: dict) -> bool:
        """Is this CPU in boot code that gdb cannot step by source line?"""
        return False

    def boot_pc(self, regs: dict) -> int | None:
        return None

    def boot_bits(self, regs: dict) -> int:
        return 64

    def boot_debug(self, tmp: str) -> dict:
        """Extra line information for boot code: {"symbol_files": [paths for
        add-symbol-file], "line_files": [(source, pc delta, (lo, hi) or None)], "notes": [...]}"""
        return {"symbol_files": [], "line_files": [], "notes": []}

    def cpu_mode(self, regs: dict) -> dict | None:
        """The CPU's operating mode, decoded for students."""
        return None

    def boot_stage(self, regs: dict, funcs: list[str]) -> dict | None:
        """Which step of the boot sequence this CPU is in: {"stages": [...], "current": id}."""
        return None

    # ------------------------------------------------------------ crashes
    def panic_hint(self, msg: str) -> str | None:
        for pat, hint in self.extra_hints + self.panic_hints:
            try:
                if re.search(pat, msg.strip()):
                    return hint
            except re.error:
                continue
        return None

    def pt_root_from_regs(self, regs: dict) -> int | None:
        return None

    def reg_notes(self, regs: dict, procs: list[dict]) -> dict:
        return {}

    def _owner_of_root(self, root: int | None, procs: list[dict]) -> str | None:
        if root is None:
            return None
        for p in procs:
            try:
                if p.get("pgdir") and self.v2p(int(p["pgdir"])) == root:
                    return f"page table of {p['name']} (pid {p['pid']})"
            except (BadAddress, ValueError, TypeError):
                continue
        return "kernel page table"

    async def panic_trap(self, bt: list[dict], regs: dict, ev) -> dict | None:
        """Decode the trap that led to a panic. ``ev(expr, frame_level)`` evaluates a
        gdb expression. Returns a trap explanation (with 'pc' of the fault) or None."""
        return None

    def parse_console_fault(self, text: str) -> dict | None:
        return None
