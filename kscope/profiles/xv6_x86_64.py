"""OS profile: xv6 for x86-64 (the 64-bit port used in UIC CS 461).

A profile maps kscope's OS-neutral concepts (CPUs, processes, address spaces,
physical pages, crashes) onto one kernel's data structures. Everything here
reads guest RAM through ``memview`` using DWARF layouts, so it keeps working
when students add fields or change code, and it never trusts a pointer
without checking bounds (student kernels are often corrupted).
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
from typing import Any

from ..elfsyms import SymbolTable
from ..memview import BadAddress, Layout, Obj, PhysMem, sym_obj

PGSIZE = 4096
PTE_FLAGS = [(0x001, "P"), (0x002, "W"), (0x004, "U"), (0x008, "PWT"), (0x010, "PCD"),
             (0x020, "A"), (0x040, "D"), (0x080, "PS"), (0x100, "G")]
NX_BIT = 1 << 63
ADDR_MASK = 0x000FFFFFFFFFF000
LEVELS = ["PML4", "PDPT", "PD", "PT"]
LEVEL_SHIFT = [39, 30, 21, 12]

TRAP_NAMES = {
    0: "divide error", 1: "debug", 2: "NMI", 3: "breakpoint", 4: "overflow", 5: "bounds check",
    6: "invalid opcode", 7: "device not available", 8: "double fault", 10: "invalid TSS",
    11: "segment not present", 12: "stack fault", 13: "general protection fault",
    14: "page fault", 16: "x87 FPU error", 17: "alignment check", 18: "machine check",
    19: "SIMD FP exception",
}

# Instructor-editable explanations for common panics. Keys are regexes matched
# against the panic message. Course staff can extend these per assignment.
PANIC_HINTS: list[tuple[str, str]] = [
    (r"^acquire$", "acquire() found this CPU already holds the lock: a re-entrant acquire, or a "
                   "missing release() on an earlier path. Check the backtrace for the second acquire "
                   "and the lock's pcs[] (where it was first taken)."),
    (r"^release$", "release() of a lock this CPU does not hold: a double release, or releasing on a "
                   "path that never acquired."),
    (r"^sched locks$", "sched() was called while holding locks other than ptable.lock (ncli != 1). "
                       "A sleep/yield path is holding an extra spinlock."),
    (r"^sched running$", "sched() was called while proc->state is still RUNNING. Set the state "
                         "(RUNNABLE/SLEEPING/ZOMBIE) before switching away."),
    (r"^sched interruptible$", "Interrupts are enabled inside sched(); some code re-enabled them "
                               "while holding a spinlock."),
    (r"^sched ptable.lock$", "sched() requires ptable.lock to be held."),
    (r"^kfree$", "kfree() got an address that is not page-aligned, below the kernel's end, or above "
                 "PHYSTOP. Typical causes: double free, freeing a physical address instead of a "
                 "kernel virtual one (use P2V), or freeing a pointer into the middle of a page."),
    (r"^remap$", "mappages() found a PTE that is already present. You mapped the same virtual "
                 "address twice. Common in copy-on-write/dedup work: update the existing PTE "
                 "instead of calling mappages again."),
    (r"^trap$", "The kernel itself took an unexpected exception (not a user process). See the trap "
                "decoding below; for a page fault the CR2 walk shows exactly which level is missing."),
    (r"^Out of memory", "kalloc() ran out of free pages. Look for a leak: pages allocated but never "
                        "freed (the Physical Memory view shows who owns every page)."),
    (r"^init exiting$", "The first user process (init) exited or was killed. Often a crash in init "
                        "or sh caused by a broken system call or exec."),
    (r"^zombie exit$", "exit() returned to the scheduler; the process was scheduled again after "
                       "becoming a ZOMBIE."),
    (r"^log_write outside of trans$", "A file system write happened outside begin_op()/end_op()."),
    (r"^ilock", "ilock() on an invalid inode: refcount 0 or a corrupt on-disk inode."),
    (r"switchuvm: no pgdir", "A process without a page table was scheduled."),
    (r"freevm: no pgdir", "freevm() called with a null page table."),
]

USER_FAULT_RE = re.compile(
    r"pid (\d+) (\S*): trap (\d+) err (\d+) on cpu (\d+) rip 0x([0-9a-fA-F]+) addr 0x([0-9a-fA-F]+)--kill proc")
KERNEL_TRAP_RE = re.compile(
    r"unexpected trap (\d+) from cpu (\d+) rip ([0-9a-fA-Fx]+) \(cr2=0x([0-9a-fA-F]+)\)")


def decode_pf_err(err: int) -> dict:
    return {
        "present": bool(err & 1),
        "write": bool(err & 2),
        "user": bool(err & 4),
        "reserved": bool(err & 8),
        "fetch": bool(err & 16),
        "text": "%s on a %s page, %s mode%s" % (
            "write" if err & 2 else ("instruction fetch" if err & 16 else "read"),
            "present (protection violation)" if err & 1 else "not-present",
            "user" if err & 4 else "kernel",
            ", reserved bit set in a PTE" if err & 8 else ""),
    }


def flag_str(e: int) -> str:
    s = [n for bit, n in PTE_FLAGS if e & bit]
    if e & NX_BIT:
        s.append("NX")
    return " ".join(s)


def _parse_define(path: str, name: str) -> int | None:
    try:
        with open(path) as f:
            for line in f:
                m = re.match(r"\s*#define\s+%s\s+\(?\s*(0x[0-9a-fA-F]+|\d+)" % name, line)
                if m:
                    return int(m.group(1), 0)
    except OSError:
        pass
    return None


class Xv6X86_64:
    name = "xv6-x86_64"
    title = "xv6 (x86-64)"

    def __init__(self, src: str):
        self.src = os.path.abspath(src)
        self.kernbase = _parse_define(os.path.join(self.src, "memlayout.h"), "KERNBASE") or 0xFFFF800000000000
        self.phystop = _parse_define(os.path.join(self.src, "memlayout.h"), "PHYSTOP") or 0xE000000
        self.extmem = _parse_define(os.path.join(self.src, "memlayout.h"), "EXTMEM") or 0x100000
        self.mem: PhysMem | None = None
        self.layout: Layout | None = None
        self.syms: SymbolTable | None = None
        self.syscall_names = self._syscall_names()

    # ------------------------------------------------------------ detection
    @staticmethod
    def detect(src: str) -> bool:
        need = ["proc.h", "swtch.S", "memlayout.h", "Makefile"]
        if not all(os.path.exists(os.path.join(src, n)) for n in need):
            return False
        with open(os.path.join(src, "Makefile")) as f:
            mk = f.read()
        return "x86_64" in mk or "-m64" in mk

    # ------------------------------------------------------------ build/run
    @property
    def kernel_elf(self) -> str:
        return os.path.join(self.src, "kernel")

    def build_cmd(self) -> list[str]:
        return ["make", "xv6.img", "fs.img"]

    def qemu_argv(self, cpus: int | None) -> list[str]:
        """QEMU command from the course Makefile (so local changes are respected)."""
        argv = None
        if shutil.which("make"):
            extra = [f"CPUS={cpus}"] if cpus else []
            try:
                out = subprocess.run(
                    ["make", "-s", "--eval", "kscope-print-qemu: ; @echo $(QEMU) $(QEMUOPTS)",
                     *extra, "kscope-print-qemu"],
                    cwd=self.src, capture_output=True, text=True, timeout=20)
                line = out.stdout.strip().splitlines()[-1] if out.stdout.strip() else ""
                if out.returncode == 0 and "qemu" in line:
                    argv = line.split()
            except Exception:
                argv = None
        if not argv:
            n = cpus or 2
            argv = ["qemu-system-x86_64", "-cpu", "qemu64,+rdtscp", "-nic", "none",
                    "-hda", "xv6.img", "-hdb", "fs.img", "-smp", f"sockets={n}", "-m", "512"]
        # make raw images explicit (silences QEMU's probing warning)
        fixed = []
        i = 0
        while i < len(argv):
            a = argv[i]
            if a in ("-hda", "-hdb") and i + 1 < len(argv):
                idx = 0 if a == "-hda" else 1
                fixed += ["-drive", f"file={argv[i+1]},index={idx},media=disk,format=raw"]
                i += 2
                continue
            fixed.append(a)
            i += 1
        return fixed

    def source_files(self) -> list[str]:
        out = []
        for n in sorted(os.listdir(self.src)):
            if n.endswith((".c", ".h", ".S")) and not n.startswith("vectors"):
                out.append(n)
        return out

    # ------------------------------------------------------------ layout
    def layout_request(self) -> dict:
        syms = ["ptable", "kmem", "cpus", "ncpu", "end", "ticks", "kpgdir", "kpml4", "kpdpt",
                "idt", "tickslock", "panicked"]
        if self.syms:
            # every global object, so we can find all spinlocks generically
            syms += [n for (a, s, n, k) in self.syms.entries if k == "object"]
        return {"types": ["struct proc", "struct cpu", "struct trapframe", "struct context",
                          "struct spinlock", "enum procstate"],
                "symbols": sorted(set(syms)), "depth": 2}

    def load_symbols(self) -> None:
        self.syms = SymbolTable(self.kernel_elf)

    def attach(self, mem: PhysMem, layout: Layout) -> None:
        self.mem, self.layout = mem, layout

    def v2p(self, va: int) -> int:
        if va >= self.kernbase:
            return va - self.kernbase
        raise BadAddress(f"0x{va:x} is not a kernel direct-map address")

    def p2v(self, pa: int) -> int:
        return pa + self.kernbase

    def obj(self, name: str) -> Obj | None:
        assert self.mem and self.layout
        return sym_obj(self.mem, self.layout, name, self.v2p)

    def _syscall_names(self) -> dict[int, str]:
        names = {}
        try:
            with open(os.path.join(self.src, "syscall.h")) as f:
                for line in f:
                    m = re.match(r"\s*#define\s+SYS_(\w+)\s+(\d+)", line)
                    if m:
                        names[int(m.group(2))] = m.group(1)
        except OSError:
            pass
        return names

    # ------------------------------------------------------------ snapshot
    def _ptable_range(self):
        pt = self.obj("ptable")
        if pt is None:
            return None, 0, 0
        procs = pt["proc"]
        size = self.layout.sizeof(procs.t["elem"])
        return procs, procs.va, size

    def proc_by_addr(self, addr: int) -> Obj | None:
        procs, base, size = self._ptable_range()
        if procs is None or addr < base or addr >= base + size * len(procs):
            return None
        if (addr - base) % size:
            return None
        return procs[(addr - base) // size]

    def describe_chan(self, chan: int) -> str:
        if not chan:
            return ""
        p = self.proc_by_addr(chan)
        if p is not None:
            return f"proc pid {p['pid'].int()} (wait() for a child)"
        ticks = self.layout.sym("ticks") if self.layout else None
        if ticks and ticks["addr"] == chan:
            return "ticks (sleep() system call)"
        if self.syms:
            r = self.syms.lookup(chan)
            if r:
                return self.syms.fmt(chan)
        if chan >= self.kernbase:
            return f"heap object 0x{chan:x}"
        return f"0x{chan:x}"

    def current_procs(self) -> list[int]:
        """Address of the struct proc running on each CPU (0 = scheduler)."""
        out = []
        cpus = self.obj("cpus")
        ncpu = self.obj("ncpu")
        if cpus is None or ncpu is None:
            return out
        n = max(0, min(ncpu.int(), len(cpus)))
        for i in range(n):
            try:
                local = cpus[i]["local"].int() if cpus[i].has("local") else 0
                # proc is the __thread at %fs:-8, and %fs = local + 2048 (vm.c seginit)
                out.append(self.mem.u64(self.v2p(local + 2048 - 8)) if local else 0)
            except BadAddress:
                out.append(0)
        return out

    def snapshot(self) -> dict:
        snap: dict[str, Any] = {"ok": True, "procs": [], "cpus": [], "locks": []}
        try:
            t = self.obj("ticks")
            snap["ticks"] = t.int() if t else None
            pn = self.obj("panicked")
            snap["panicked"] = bool(pn.int()) if pn else False
            procs, base, psize = self._ptable_range()
            current = self.current_procs()
            slot_pid = {}
            if procs is not None:
                for i in range(len(procs)):
                    p = procs[i]
                    try:
                        state = p["state"].enum()
                        if state == "UNUSED":
                            continue
                        slot_pid[p.va] = p["pid"].int()
                    except BadAddress:
                        continue
                for i in range(len(procs)):
                    p = procs[i]
                    try:
                        state = p["state"].enum()
                        if state == "UNUSED":
                            continue
                        chan = p["chan"].int()
                        parent = p["parent"].int()
                        tf = p["tf"].int()
                        entry = {
                            "slot": i, "addr": p.va, "pid": p["pid"].int(), "name": p["name"].str(),
                            "state": state, "sz": p["sz"].int(), "killed": p["killed"].int(),
                            "parent": slot_pid.get(parent), "chan": chan,
                            "chan_desc": self.describe_chan(chan) if state == "SLEEPING" else "",
                            "kstack": p["kstack"].int(), "pgdir": p["pgdir"].int(), "tf": tf,
                            "cpu": current.index(p.va) if p.va in current else None,
                            "nofile": 0,
                        }
                        if p.has("ofile"):
                            of = p["ofile"]
                            entry["nofile"] = sum(1 for k in range(len(of)) if of[k].int())
                        if tf:
                            try:
                                tfo = p["tf"].deref()
                                entry["user_rip"] = tfo["rip"].int()
                                entry["user_rsp"] = tfo["rsp"].int()
                            except BadAddress:
                                pass
                        # any extra integer fields students added (e.g. alarm ticks, trace mask)
                        extra = {}
                        st = self.layout.struct(p.t["name"])
                        known = {"sz", "pgdir", "kstack", "state", "pid", "parent", "tf", "context",
                                 "chan", "killed", "ofile", "cwd", "name"}
                        for f in st["fields"]:
                            if f["name"] not in known and f["type"]["k"] in ("int", "enum"):
                                try:
                                    extra[f["name"]] = p[f["name"]].value()
                                except Exception:
                                    pass
                        if extra:
                            entry["extra"] = extra
                        snap["procs"].append(entry)
                    except BadAddress as e:
                        snap["procs"].append({"slot": i, "error": str(e)})
            cpus = self.obj("cpus")
            ncpu = self.obj("ncpu")
            if cpus is not None and ncpu is not None:
                for i in range(max(0, min(ncpu.int(), len(cpus)))):
                    c = cpus[i]
                    cur = current[i] if i < len(current) else 0
                    snap["cpus"].append({
                        "id": i, "apicid": c["apicid"].int() if c.has("apicid") else i,
                        "started": c["started"].int() if c.has("started") else None,
                        "ncli": c["ncli"].int() if c.has("ncli") else None,
                        "intena": c["intena"].int() if c.has("intena") else None,
                        "proc": cur, "pid": slot_pid.get(cur),
                    })
            snap["locks"] = self.locks()
            snap["mem"] = self.mem_summary()
        except BadAddress as e:
            snap["ok"] = False
            snap["error"] = str(e)
        return snap

    def mem_summary(self) -> dict:
        free = len(self.freelist(limit=200000))
        end = self.layout.sym("end")
        first = (self.v2p(end["addr"]) + PGSIZE - 1) // PGSIZE if end else 0
        total = self.phystop // PGSIZE - first
        return {"free_pages": free, "managed_pages": total}

    # ------------------------------------------------------------ locks
    def _spinlocks(self):
        """Yield (name, Obj) for every global spinlock (direct or one level deep)."""
        if not self.layout:
            return
        for name, s in self.layout.symbols.items():
            t = s.get("type")
            if not t or s.get("addr") is None:
                continue
            if t["k"] == "struct" and t["name"] == "struct spinlock":
                yield name, Obj(self.mem, self.layout, t, s["addr"], self.v2p)
            elif t["k"] == "struct":
                st = self.layout.struct(t["name"])
                for f in (st or {}).get("fields", []):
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
    def freelist(self, limit: int) -> list[int]:
        km = self.obj("kmem")
        if km is None:
            return []
        out = []
        seen = set()
        try:
            r = km["freelist"].int()
        except (BadAddress, KeyError):
            return []
        while r and len(out) < limit:
            if r % PGSIZE or r < self.kernbase:
                break
            pa = r - self.kernbase
            if pa >= self.mem.size or pa in seen:
                break
            seen.add(pa)
            out.append(pa)
            r = self.mem.u64(pa)
        return out

    def walk(self, root_pa: int, user_only: bool = False, max_leaves: int = 20000) -> dict:
        """Walk a 4-level page table. Returns a tree of present entries."""
        leaves = [0]

        def level(table_pa: int, lvl: int, va_base: int) -> list:
            entries = []
            try:
                raw = self.mem.u64s(table_pa, 512)
            except BadAddress:
                return [{"error": f"table at PA 0x{table_pa:x} is outside RAM"}]
            rng = range(256) if (lvl == 0 and user_only) else range(512)
            for i in rng:
                e = raw[i]
                if not e & 1:
                    continue
                va = va_base | (i << LEVEL_SHIFT[lvl])
                if lvl == 0 and va & (1 << 47):
                    va |= 0xFFFF000000000000  # sign-extend canonical address
                pa = e & ADDR_MASK
                node = {"i": i, "e": e, "flags": flag_str(e), "va": va, "pa": pa}
                huge = lvl in (1, 2) and e & 0x80
                if lvl == 3 or huge:
                    node["leaf"] = True
                    node["size"] = 1 << LEVEL_SHIFT[lvl]
                    leaves[0] += 1
                elif leaves[0] < max_leaves:
                    node["children"] = level(pa, lvl + 1, va)
                else:
                    node["truncated"] = True
                entries.append(node)
            return entries

        tree = level(root_pa, 0, 0)
        return {"root": root_pa, "levels": LEVELS, "entries": tree, "leaves": leaves[0]}

    def translate(self, root_pa: int, va: int) -> dict:
        """Step-by-step VA -> PA translation, the way the MMU does it."""
        steps = []
        table = root_pa
        for lvl in range(4):
            idx = (va >> LEVEL_SHIFT[lvl]) & 0x1FF
            step = {"level": LEVELS[lvl], "table": table, "index": idx}
            try:
                e = self.mem.u64(table + idx * 8)
            except BadAddress as ex:
                step["error"] = str(ex)
                steps.append(step)
                return {"va": va, "steps": steps, "ok": False, "fault": "page table outside RAM"}
            step["entry"] = e
            step["flags"] = flag_str(e)
            steps.append(step)
            if not e & 1:
                return {"va": va, "steps": steps, "ok": False,
                        "fault": f"{LEVELS[lvl]}[{idx}] is not present (P=0)"}
            if lvl in (1, 2) and e & 0x80 or lvl == 3:
                size = 1 << LEVEL_SHIFT[lvl]
                pa = (e & ADDR_MASK & ~(size - 1)) | (va & (size - 1))
                perms = self._effective_perms(steps)
                return {"va": va, "steps": steps, "ok": True, "pa": pa, "page_size": size, "perms": perms}
            table = e & ADDR_MASK
        return {"va": va, "steps": steps, "ok": False, "fault": "walk did not terminate"}

    @staticmethod
    def _effective_perms(steps) -> dict:
        w = all(s["entry"] & 2 for s in steps)
        u = all(s["entry"] & 4 for s in steps)
        return {"write": w, "user": u,
                "text": ("writable" if w else "read-only") + ", " + ("user-accessible" if u else "kernel-only")}

    def physmap(self) -> dict:
        """Classify every physical page frame below PHYSTOP by owner."""
        npages = self.phystop // PGSIZE
        KINDS = ["reserved", "kernel image", "free", "page table", "user", "user (shared)",
                 "kernel stack", "kernel (known)", "kernel (other)"]
        K = {k: i for i, k in enumerate(KINDS)}
        cls = bytearray([K["kernel (other)"]]) * npages
        owners: dict[int, list[str]] = {}
        end = self.layout.sym("end")
        kend = (self.v2p(end["addr"]) + PGSIZE - 1) // PGSIZE if end else self.extmem // PGSIZE
        for pfn in range(0, self.extmem // PGSIZE):
            cls[pfn] = K["reserved"]
        for pfn in range(self.extmem // PGSIZE, min(kend, npages)):
            cls[pfn] = K["kernel image"]
        for pa in self.freelist(limit=npages):
            if pa // PGSIZE < npages:
                cls[pa // PGSIZE] = K["free"]

        def own(pfn, what):
            owners.setdefault(pfn, []).append(what)

        # known kernel singletons
        for name in ("kpml4", "kpdpt", "idt"):
            o = self.obj(name)
            try:
                if o is not None and o.t["k"] == "ptr" and o.int() >= self.kernbase:
                    pfn = self.v2p(o.int()) // PGSIZE
                    if pfn < npages:
                        cls[pfn] = K["kernel (known)"]
                        own(pfn, name)
            except BadAddress:
                pass
        cpus = self.obj("cpus")
        ncpu = self.obj("ncpu")
        if cpus is not None and ncpu is not None:
            for i in range(max(0, min(ncpu.int(), len(cpus)))):
                if cpus[i].has("local"):
                    loc = cpus[i]["local"].int()
                    if loc >= self.kernbase:
                        pfn = self.v2p(loc) // PGSIZE
                        if pfn < npages:
                            cls[pfn] = K["kernel (known)"]
                            own(pfn, f"cpu{i} GDT/TSS/per-CPU page")

        user_refs: dict[int, int] = {}
        procs, _b, _s = self._ptable_range()
        if procs is not None:
            for i in range(len(procs)):
                p = procs[i]
                try:
                    if p["state"].enum() == "UNUSED":
                        continue
                    pid = p["pid"].int()
                    ks = p["kstack"].int()
                    if ks >= self.kernbase:
                        pfn = self.v2p(ks) // PGSIZE
                        if pfn < npages:
                            cls[pfn] = K["kernel stack"]
                            own(pfn, f"kstack of pid {pid}")
                    pg = p["pgdir"].int()
                    if pg < self.kernbase:
                        continue
                    root = self.v2p(pg)
                    self._classify_user(root, pid, npages, cls, K, owners, user_refs)
                except BadAddress:
                    continue
        for pfn, n in user_refs.items():
            if n > 1:
                cls[pfn] = K["user (shared)"]
        counts = [0] * len(KINDS)
        for c in cls:
            counts[c] += 1
        return {
            "npages": npages, "pgsize": PGSIZE, "kinds": KINDS,
            "counts": dict(zip(KINDS, counts)),
            "map": base64.b64encode(bytes(cls)).decode(),
            "owners": {str(k): v[:8] for k, v in owners.items()},
            "refs": {str(k): v for k, v in user_refs.items() if v > 1},
        }

    def _classify_user(self, root_pa, pid, npages, cls, K, owners, user_refs):
        def mark(pa, kind, what):
            pfn = pa // PGSIZE
            if pfn < npages:
                cls[pfn] = K[kind]
                owners.setdefault(pfn, []).append(what)
            return pfn

        mark(root_pa, "page table", f"pid {pid} PML4")

        def rec(table_pa, lvl, va_base):
            try:
                raw = self.mem.u64s(table_pa, 512)
            except BadAddress:
                return
            for i in range(256 if lvl == 0 else 512):
                e = raw[i]
                if not e & 1:
                    continue
                va = va_base | (i << LEVEL_SHIFT[lvl])
                pa = e & ADDR_MASK
                if lvl == 3:
                    pfn = mark(pa, "user", f"pid {pid} va 0x{va:x} [{flag_str(e)}]")
                    user_refs[pfn] = user_refs.get(pfn, 0) + 1
                elif lvl in (1, 2) and e & 0x80:
                    continue  # huge pages are not used for user memory in xv6
                else:
                    mark(pa, "page table", f"pid {pid} {LEVELS[lvl + 1]} for va 0x{va:x}")
                    rec(pa, lvl + 1, va)

        rec(root_pa, 0, 0)

    def pgdir_for_pid(self, pid: int) -> int | None:
        procs, _b, _s = self._ptable_range()
        if procs is None:
            return None
        for i in range(len(procs)):
            p = procs[i]
            if p["state"].enum() != "UNUSED" and p["pid"].int() == pid:
                pg = p["pgdir"].int()
                return self.v2p(pg) if pg >= self.kernbase else None
        return None

    # ------------------------------------------------------------ crashes
    def panic_hint(self, msg: str) -> str | None:
        for pat, hint in PANIC_HINTS:
            if re.search(pat, msg.strip()):
                return hint
        return None

    def explain_trap(self, trapno: int, err: int | None, cr2: int | None, root_pa: int | None) -> dict:
        out: dict[str, Any] = {"trapno": trapno, "name": TRAP_NAMES.get(trapno, f"trap {trapno}")}
        if trapno == 14 and err is not None:
            out["err"] = decode_pf_err(err)
            if cr2 is not None:
                out["cr2"] = cr2
                if cr2 < 0x1000:
                    out["hint"] = "CR2 is near 0: this is almost certainly a NULL pointer dereference."
                if root_pa is not None:
                    out["walk"] = self.translate(root_pa, cr2)
                    w = out["walk"]
                    if w["ok"] and err & 2 and not w["perms"]["write"]:
                        out["hint"] = ("The page is mapped but read-only (W=0). In copy-on-write this is the "
                                       "fault your handler must catch: copy the page, then map it writable.")
                    elif w["ok"] and err & 4 and not w["perms"]["user"]:
                        out["hint"] = "The page is mapped but kernel-only (U=0) and user code touched it."
        elif trapno == 13:
            out["hint"] = ("General protection fault: commonly a non-canonical address (garbage pointer), "
                           "a bad segment selector, or a privileged instruction in user mode.")
        elif trapno == 6:
            out["hint"] = "Invalid opcode: execution jumped into data or garbage (corrupt return address or function pointer)."
        elif trapno == 0:
            out["hint"] = "Divide by zero."
        return out

    def parse_console_fault(self, text: str) -> dict | None:
        m = USER_FAULT_RE.search(text)
        if m:
            pid, name, trapno, err, cpu, rip, addr = m.groups()
            trapno, err = int(trapno), int(err)
            info = {"kind": "user-fault", "pid": int(pid), "name": name, "cpu": int(cpu),
                    "rip": int(rip, 16), "addr": int(addr, 16)}
            info["trap"] = self.explain_trap(trapno, err, int(addr, 16), None)
            return info
        return None
