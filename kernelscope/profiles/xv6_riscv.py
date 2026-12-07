"""OS profile: xv6-riscv (MIT 6.1810 / 6.S081 and most xv6 courses)."""

from __future__ import annotations

import os
import re
from typing import Any

from ..memview import BadAddress
from . import pagetables as pt
from .userstack import UserABI
from .xv6_common import PGSIZE, Xv6Base

SCAUSE = {
    0: "instruction address misaligned", 1: "instruction access fault", 2: "illegal instruction",
    3: "breakpoint", 4: "load address misaligned", 5: "load access fault",
    6: "store/AMO address misaligned", 7: "store/AMO access fault", 8: "environment call from U-mode",
    9: "environment call from S-mode", 12: "instruction page fault", 13: "load page fault",
    15: "store/AMO page fault",
}
INTERRUPTS = {1: "supervisor software interrupt", 5: "supervisor timer interrupt", 9: "supervisor external interrupt"}

PANIC_HINTS: list[tuple[str, str]] = [
    (r"^kerneltrap$", "The kernel itself took an exception (not a user process). The trap decoding "
                      "below shows scause, the faulting instruction (sepc) and address (stval); for a "
                      "page fault the walk shows which level of the kernel page table is missing."),
    (r"^acquire$", "acquire() found this CPU already holds the lock: a re-entrant acquire, or a "
                   "missing release() on an earlier path."),
    (r"^release$", "release() of a lock this CPU does not hold."),
    (r"^sched locks$", "sched() was called while holding locks other than p->lock (noff != 1)."),
    (r"^sched RUNNING$", "sched() was called while p->state is still RUNNING."),
    (r"^sched interruptible$", "Interrupts are enabled inside sched()."),
    (r"^sched p->lock$", "sched() requires p->lock to be held."),
    (r"^kfree$", "kfree() got an address that is not page-aligned, below the kernel's end, or at or "
                 "above PHYSTOP. Typical causes: double free, or freeing a pointer into the middle "
                 "of a page. With copy-on-write, check your reference counts."),
    (r"remap", "mappages() found a PTE that is already valid: the same virtual address was mapped "
               "twice. In copy-on-write, update the existing PTE instead of mapping again."),
    (r"^uvmunmap: not mapped$", "uvmunmap() was asked to unmap a page that has no valid PTE. "
                                "Often the result of a lazy/COW mapping that was never created."),
    (r"^uvmunmap: walk$", "uvmunmap() could not find the page-table page for an address."),
    (r"^uvmunmap: not a leaf$", "uvmunmap() found a PTE pointing to another table, not a page."),
    (r"^freewalk: leaf$", "freewalk() found a leaf PTE still mapped while freeing the page table: "
                          "some user page was not unmapped before the table was freed."),
    (r"^init exiting$", "The first user process (init) exited or was killed."),
    (r"^log_write outside of trans$", "A file system write happened outside begin_op()/end_op()."),
    (r"^ilock", "ilock() on an invalid inode: refcount 0 or a corrupt on-disk inode."),
    (r"^bmap: out of range$", "bmap() was asked for a block beyond the largest file the inode can "
                              "address (MAXFILE). For large files, check the double-indirect math."),
    (r"usertrap: not from user mode", "usertrap() ran for a trap from supervisor mode: stvec was "
                                      "not switched back to kernelvec."),
]

USER_FAULT_RE = re.compile(
    r"usertrap\(\): unexpected scause (0x[0-9a-fA-F]+) pid=(\d+)\s+sepc=(0x[0-9a-fA-F]+) stval=(0x[0-9a-fA-F]+)\r?\n")

SSTATUS = [(1, "SIE"), (5, "SPIE"), (8, "SPP"), (18, "SUM"), (19, "MXR")]


def scause_name(v: int) -> str:
    if v >> 63:
        return INTERRUPTS.get(v & 0xFF, f"interrupt {v & 0xFF}")
    return SCAUSE.get(v, f"exception {v}")


class Xv6RiscV(Xv6Base):
    name = "xv6-riscv"
    title = "xv6 (RISC-V)"
    kernel_subdir = "kernel"
    user_subdir = "user"
    user_abi = UserABI(pc="epc", sp="sp", fp="s0", pc_reg="pc", sp_reg="sp", fp_reg="s0",
                       fp_layout="riscv")
    fmt = pt.Sv39()
    ram_base = 0x80000000
    reg_names = ["pc", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "fp", "s0", "s1", "a0", "a1", "a2", "a3",
                 "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
                 "t3", "t4", "t5", "t6", "sstatus", "sepc", "scause", "stval", "satp", "stvec", "priv"]
    gdb_candidates = ["gdb-multiarch", "riscv64-unknown-elf-gdb", "riscv64-elf-gdb",
                      "riscv64-linux-gnu-gdb", "gdb"]
    arg0_reg = "a0"
    f_pgdir, f_tf = "pagetable", "trapframe"
    proc_array = ("proc", "")
    panic_hints = PANIC_HINTS
    base_symbols = Xv6Base.base_symbols + ["proc", "kernel_pagetable", "panicking", "tickslock"]

    def __init__(self, src: str):
        super().__init__(src)
        self.kernbase = self.defs.get("KERNBASE", 0x80000000)
        self.phystop = self.defs.get("PHYSTOP", self.kernbase + (128 << 20))

    @staticmethod
    def detect(src: str) -> bool:
        k = os.path.join(src, "kernel")
        if not all(os.path.exists(os.path.join(k, n)) for n in ("riscv.h", "proc.h", "trap.c")):
            return False
        return os.path.exists(os.path.join(src, "Makefile"))

    def extra_types(self) -> list[str]:
        return ["struct trapframe"]

    # ------------------------------------------------------------ build/run
    def build_cmd(self) -> list[str]:
        return ["make", "kernel/kernel", "fs.img"]

    def qemu_argv(self, cpus: int | None) -> list[str]:
        argv = self._make_qemu_line(cpus) or [
            "qemu-system-riscv64", "-machine", "virt", "-bios", "none", "-kernel", "kernel/kernel",
            "-m", "128M", "-smp", str(cpus or 3), "-global", "virtio-mmio.force-legacy=false",
            "-drive", "file=fs.img,if=none,format=raw,id=x0",
            "-device", "virtio-blk-device,drive=x0,bus=virtio-mmio-bus.0"]
        # kscope wires up the console and display itself
        return [a for a in argv if a not in ("-nographic",)]

    # ------------------------------------------------------------ memory model
    def _kernel_root(self) -> int | None:
        kp = self.obj("kernel_pagetable")
        try:
            v = kp.int() if kp is not None else 0
        except BadAddress:
            return None
        return v if v and self.mem.contains(v) else None

    def v2p(self, va: int) -> int:
        # the kernel maps RAM at its physical address; everything else (kernel
        # stacks, trampoline) goes through the kernel page table
        if self.mem.contains(va):
            return va
        root = self._kernel_root()
        if root is not None:
            w = pt.translate(self.fmt, self.mem, root, va)
            if w["ok"]:
                return w["pa"]
        raise BadAddress(f"0x{va:x} is not mapped in the kernel page table")

    def managed_range(self):
        return self.kernbase, self.phystop

    def current_procs(self) -> list[int]:
        cpus = self.obj("cpus")
        out = []
        for i in range(self.ncpus()):
            try:
                out.append(cpus[i]["proc"].int())
            except BadAddress:
                out.append(0)
        return out

    def kernel_known_pages(self):
        root = self._kernel_root()
        out = []
        if root is None:
            return out
        stack = [(root, 0)]
        while stack and len(out) < 4096:
            table, lvl = stack.pop()
            out.append((table, f"kernel page table ({self.fmt.levels[lvl]})"))
            try:
                raw = self.mem.u64s(table, 512)
            except BadAddress:
                continue
            for e in raw:
                if self.fmt.present(e) and not self.fmt.is_leaf(e, lvl) and lvl + 1 < 3:
                    stack.append((self.fmt.next_pa(e), lvl + 1))
        return out

    def proc_kernel_pages(self, p):
        out = super().proc_kernel_pages(p)
        tf = p["trapframe"].int()
        if tf and self.mem.contains(tf):
            out.append((tf, "trapframe page"))
        return out

    # ------------------------------------------------------------ registers
    def pt_root_from_regs(self, regs):
        try:
            satp = int(regs["satp"], 16)
        except (KeyError, ValueError):
            return None
        if satp >> 60 != 8:  # Sv39
            return None
        return (satp & ((1 << 44) - 1)) << 12

    def reg_notes(self, regs, procs):
        notes = {}
        val = lambda k: int(regs[k], 16) if k in regs and regs[k].startswith("0x") else None
        if (v := val("sstatus")) is not None:
            bits = [n for b, n in SSTATUS if v >> b & 1]
            notes["sstatus"] = " ".join(bits) + ("  (trap came from S-mode)" if v >> 8 & 1 else "  (trap came from U-mode)")
        if (v := val("scause")) is not None:
            notes["scause"] = scause_name(v)
        if "satp" in regs:
            root = self.pt_root_from_regs(regs)
            notes["satp"] = "paging off" if root is None else (self._owner_of_root(root, procs) or "")
        if (v := val("stval")) is not None and v:
            notes["stval"] = "faulting address or instruction of the last trap"
        return notes

    # ------------------------------------------------------------ user stacks
    user_return_sites = [("userret", "sret")]
    user_entry_reg = "sepc"

    def map_return_site(self, addr, sym):
        # trampoline.S is linked into the kernel image but runs at TRAMPOLINE
        # (the same page is mapped at the top of every address space)
        tramp = self.syms.by_name.get("trampoline") if self.syms else None
        top = self.defs.get("TRAMPOLINE")
        if tramp and top and tramp[0] <= addr < tramp[0] + PGSIZE:
            return top + (addr - tramp[0])
        return addr

    def root_condition(self, root_pa):
        return f"($satp & 0xfffffffffff) == 0x{root_pa >> 12:x}"

    def user_mode(self, regs):
        v = regs.get("priv")
        try:
            return v is not None and int(v.split()[0], 16) == 0
        except ValueError:
            return False

    def looks_like_saved_tf(self, rec):
        return rec.get("kernel_satp", 0) >> 60 in (0, 8)

    def resume_info(self, tf):
        return tf.get("epc"), ["The process resumes at trapframe->epc when it returns to user mode "
                               "(userret ends with sret)."]

    # ------------------------------------------------------------ boot
    BOOT_STAGES = [
        {"id": "rom", "title": "Boot ROM", "file": None,
         "text": "QEMU's reset code at 0x1000 runs first, in machine mode. It loads the hart id into a0 "
                 "and the device-tree address into a1, then jumps to 0x80000000, where the kernel was loaded."},
        {"id": "entry", "title": "entry.S", "file": "kernel/entry.S",
         "text": "Machine mode, paging off. Each hart (CPU) gets its own 4 KB boot stack (stack0 + "
                 "hartid*4096) and calls start()."},
        {"id": "start", "title": "start()", "file": "kernel/start.c",
         "text": "Still machine mode. start() hands traps and interrupts to supervisor mode, sets up the "
                 "timer, puts main's address in mepc and executes mret, which 'returns' into main() in "
                 "supervisor mode."},
        {"id": "kernel", "title": "main()", "file": "kernel/main.c",
         "text": "Supervisor mode. Hart 0 sets up the page allocator, the kernel page table (and turns on "
                 "paging with satp), traps, devices and the first process; the other harts wait for it, "
                 "then turn on paging themselves. All of them end in scheduler()."},
    ]

    boot_files = ["kernel/entry.S", "kernel/start.c", "kernel/main.c"]

    def boot_stops(self):
        stops = [{"id": "first", "label": "the first instruction (boot ROM)", "location": None}]
        syms = self._syms_now()
        if syms and "_entry" in syms.by_name:
            stops.append({"id": "entry", "label": "the kernel entry (entry.S)", "location": "_entry"})
        if syms and "start" in syms.by_name:
            stops.append({"id": "start", "label": "start() (machine mode)", "location": "start"})
        return stops + [{"id": "main", "label": "main()", "location": "main"}]

    @staticmethod
    def _r(regs, k):
        try:
            return int(regs[k].split()[0], 16)
        except (KeyError, ValueError, AttributeError):
            return None

    def cpu_mode(self, regs):
        priv, satp = self._r(regs, "priv"), self._r(regs, "satp")
        if priv is None:
            return None
        name = {3: "Machine mode", 1: "Supervisor mode", 0: "User mode"}.get(priv, f"privilege {priv}")
        paging = satp is not None and satp >> 60 == 8
        text = {3: "The most privileged level: the firmware's mode. Paging is never used in machine mode.",
                1: "The kernel's mode.", 0: "User code: it cannot touch privileged registers."}.get(priv, "")
        if priv != 3:
            text += " Paging " + ("on (Sv39)." if paging else "off: addresses are physical.")
        flags = [("M", priv == 3, "machine mode"), ("S", priv == 1, "supervisor mode"),
                 ("U", priv == 0, "user mode"), ("satp Sv39", paging, "paging enabled")]
        return {"name": name, "bits": 64, "paging": paging and priv != 3, "text": text,
                "flags": [{"name": n, "on": o, "what": w} for n, o, w in flags]}

    def boot_stage(self, regs, funcs):
        pc, priv = self._r(regs, "pc"), self._r(regs, "priv")
        if pc is None or priv == 0:
            return None
        stage = None
        if pc < self.kernbase:
            stage = "rom"
        elif priv == 3:
            stage = "entry" if (funcs[:1] == ["_entry"] or not funcs) else ("start" if "start" in funcs else None)
        elif "main" in funcs and "scheduler" not in funcs:
            stage = "kernel"
        if stage is None:
            return None
        return {"stages": self.BOOT_STAGES, "current": stage, "note": None}

    # ------------------------------------------------------------ crashes
    def explain_trap(self, scause: int, stval: int | None, root_pa: int | None, user: bool) -> dict:
        out: dict[str, Any] = {"trapno": scause, "name": scause_name(scause), "scause": scause}
        if scause in (12, 13, 15, 1, 5, 7) and stval is not None:
            out["addr"] = stval
            out["addr_label"] = "stval (faulting address)"
            kind = {12: "instruction fetch", 13: "load", 15: "store", 1: "instruction fetch", 5: "load", 7: "store"}[scause]
            out["err"] = {"text": f"{kind} from {'user' if user else 'kernel'} mode"}
            if stval < 0x1000:
                out["hint"] = "stval is near 0: this is almost certainly a NULL pointer dereference."
            if root_pa is not None:
                w = self.translate(root_pa, stval)
                out["walk"] = w
                if w["ok"] and scause == 15 and not w["perms"]["write"]:
                    out["hint"] = ("The page is mapped but not writable (W=0). In copy-on-write this is "
                                   "the fault your handler must catch: copy the page, then map it writable.")
                elif w["ok"] and user and not w["perms"]["user"]:
                    out["hint"] = "The page is mapped but has no U bit: user code may not touch it."
        elif scause == 2:
            out["hint"] = "Illegal instruction: execution jumped into data or garbage (corrupt ra or function pointer)."
        return out

    async def panic_trap(self, bt, regs, ev):
        for f in bt:
            if f.get("func") != "kerneltrap":
                continue
            lvl = int(f["level"])
            scause = await ev("scause", lvl)
            sepc = await ev("sepc", lvl)
            if scause is None:
                return None
            stval = int(regs["stval"], 16) if "stval" in regs else None
            out = self.explain_trap(scause, stval, self.pt_root_from_regs(regs), user=False)
            out["tf"] = {"scause": scause, "sepc": sepc, "stval": stval}
            out["pc"] = sepc
            return out
        return None

    def parse_console_fault(self, text: str) -> dict | None:
        m = USER_FAULT_RE.search(text)
        if not m:
            return None
        scause, pid, sepc, stval = int(m.group(1), 16), int(m.group(2)), int(m.group(3), 16), int(m.group(4), 16)
        name = ""
        for p in self.proc_objs() if self.mem else []:
            try:
                if p["pid"].int() == pid:
                    name = p["name"].str()
            except BadAddress:
                pass
        info = {"kind": "user-fault", "pid": pid, "name": name, "cpu": None, "pc": sepc,
                "addr": stval, "end": m.end()}
        info["trap"] = self.explain_trap(scause, stval, None, user=True)
        return info

    def user_fault_walk(self, fault: dict, root: int) -> None:
        if "addr" in fault["trap"]:
            fault["trap"]["walk"] = self.translate(root, fault["addr"])
