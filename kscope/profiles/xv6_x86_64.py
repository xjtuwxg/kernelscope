"""OS profile: xv6 for x86-64 (the 64-bit port used in UIC CS 461)."""

from __future__ import annotations

import os
import re
from typing import Any

from ..memview import BadAddress
from . import pagetables as pt
from .userstack import UserABI
from .xv6_common import PGSIZE, Xv6Base

TRAP_NAMES = {
    0: "divide error", 1: "debug", 2: "NMI", 3: "breakpoint", 4: "overflow", 5: "bounds check",
    6: "invalid opcode", 7: "device not available", 8: "double fault", 10: "invalid TSS",
    11: "segment not present", 12: "stack fault", 13: "general protection fault",
    14: "page fault", 16: "x87 FPU error", 17: "alignment check", 18: "machine check",
    19: "SIMD FP exception",
}

# Instructor-editable explanations for common panics (regex -> text).
# Lenses can add more for a specific assignment.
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
    (r"^bmap: out of range", "bmap() was asked for a block beyond the largest file the inode "
                             "can address (MAXFILE). For large files, check the double-indirect math."),
    (r"switchuvm: no pgdir", "A process without a page table was scheduled."),
    (r"freevm: no pgdir", "freevm() called with a null page table."),
]

USER_FAULT_RE = re.compile(
    r"pid (\d+) (\S*): trap (\d+) err (\d+) on cpu (\d+) rip 0x([0-9a-fA-F]+) addr 0x([0-9a-fA-F]+)--kill proc")


def decode_pf_err(err: int) -> dict:
    return {
        "present": bool(err & 1), "write": bool(err & 2), "user": bool(err & 4),
        "reserved": bool(err & 8), "fetch": bool(err & 16),
        "text": "%s on a %s page, %s mode%s" % (
            "write" if err & 2 else ("instruction fetch" if err & 16 else "read"),
            "present (protection violation)" if err & 1 else "not-present",
            "user" if err & 4 else "kernel",
            ", reserved bit set in a PTE" if err & 8 else ""),
    }


def flag_str(e: int) -> str:
    return pt.X86_64().flags(e)


EFLAGS = [(0, "CF"), (2, "PF"), (4, "AF"), (6, "ZF"), (7, "SF"), (8, "TF"), (9, "IF"), (10, "DF"), (11, "OF")]


class Xv6X86_64(Xv6Base):
    name = "xv6-x86_64"
    title = "xv6 (x86-64)"
    fmt = pt.X86_64()
    reg_names = ["rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10",
                 "r11", "r12", "r13", "r14", "r15", "eflags", "cs", "ss", "fs_base", "gs_base",
                 "cr0", "cr2", "cr3", "cr4", "efer"]
    gdb_candidates = ["gdb", "gdb-multiarch", "x86_64-elf-gdb"]
    arg0_reg = "rdi"
    f_pgdir, f_tf = "pgdir", "tf"
    proc_array = ("ptable", "proc")
    panic_hints = PANIC_HINTS
    has_triple_fault = True
    user_abi = UserABI(pc="rip", sp="rsp", fp="rbp", pc_reg="rip", sp_reg="rsp", fp_reg="rbp",
                       fp_layout="x86")
    base_symbols = Xv6Base.base_symbols + ["ncpu", "kpgdir", "kpml4", "kpdpt", "idt", "tickslock"]

    def __init__(self, src: str):
        super().__init__(src)
        self.kernbase = self.defs.get("KERNBASE", 0xFFFF800000000000)
        self.phystop = self.defs.get("PHYSTOP", 0xE000000)
        self.extmem = self.defs.get("EXTMEM", 0x100000)

    @staticmethod
    def detect(src: str) -> bool:
        need = ["proc.h", "swtch.S", "memlayout.h", "Makefile"]
        if not all(os.path.exists(os.path.join(src, n)) for n in need):
            return False
        with open(os.path.join(src, "Makefile")) as f:
            mk = f.read()
        return "x86_64" in mk or "-m64" in mk

    def extra_types(self) -> list[str]:
        return ["struct trapframe"]

    # ------------------------------------------------------------ build/run
    def build_cmd(self) -> list[str]:
        return ["make", "xv6.img", "fs.img"]

    def qemu_argv(self, cpus: int | None) -> list[str]:
        argv = self._make_qemu_line(cpus) or [
            "qemu-system-x86_64", "-cpu", "qemu64,+rdtscp", "-nic", "none", "-hda", "xv6.img",
            "-hdb", "fs.img", "-smp", f"sockets={cpus or 2}", "-m", "512"]
        fixed, i = [], 0
        while i < len(argv):  # make raw images explicit (silences QEMU's probing warning)
            a = argv[i]
            if a in ("-hda", "-hdb") and i + 1 < len(argv):
                fixed += ["-drive", f"file={argv[i+1]},index={0 if a == '-hda' else 1},media=disk,format=raw"]
                i += 2
                continue
            fixed.append(a)
            i += 1
        return fixed

    # ------------------------------------------------------------ memory model
    def v2p(self, va: int) -> int:
        if va >= self.kernbase:
            return va - self.kernbase
        raise BadAddress(f"0x{va:x} is not a kernel direct-map address")

    def managed_range(self):
        return 0, self.phystop

    def kernel_image_start(self) -> int:
        return self.extmem

    def current_procs(self) -> list[int]:
        out = []
        cpus = self.obj("cpus")
        if cpus is None:
            return out
        for i in range(self.ncpus()):
            try:
                local = cpus[i]["local"].int() if cpus[i].has("local") else 0
                # proc is the __thread at %fs:-8, and %fs = local + 2048 (vm.c seginit)
                out.append(self.mem.u64(self.v2p(local + 2048 - 8)) if local else 0)
            except BadAddress:
                out.append(0)
        return out

    def kernel_known_pages(self):
        out = []
        for name in ("kpml4", "kpdpt", "idt"):
            o = self.obj(name)
            try:
                if o is not None and o.t["k"] == "ptr" and o.int() >= self.kernbase:
                    out.append((self.v2p(o.int()), name))
            except BadAddress:
                pass
        cpus = self.obj("cpus")
        if cpus is not None:
            for i in range(self.ncpus()):
                if cpus[i].has("local"):
                    loc = cpus[i]["local"].int()
                    if loc >= self.kernbase:
                        out.append((self.v2p(loc), f"cpu{i} GDT/TSS/per-CPU page"))
        return out

    # ------------------------------------------------------------ registers
    def pt_root_from_regs(self, regs):
        try:
            return int(regs["cr3"], 16) & 0x000FFFFFFFFFF000
        except (KeyError, ValueError):
            return None

    def reg_notes(self, regs, procs):
        notes = {}
        val = lambda k: int(regs[k], 16) if k in regs else None
        if (v := val("eflags")) is not None:
            notes["eflags"] = " ".join(n for b, n in EFLAGS if v >> b & 1)
        if (v := val("cr0")) is not None:
            notes["cr0"] = " ".join(n for b, n in ((0, "PE"), (16, "WP"), (31, "PG")) if v >> b & 1)
        if (v := val("cs")) is not None:
            notes["cs"] = "user mode (CPL 3)" if v & 3 == 3 else f"kernel mode (CPL {v & 3})"
        if "cr3" in regs:
            owner = self._owner_of_root(self.pt_root_from_regs(regs), procs)
            if owner:
                notes["cr3"] = owner if owner != "kernel page table" else "kernel page table (kpml4)"
        if (v := val("cr2")) is not None and v:
            notes["cr2"] = "last page-fault address"
        return notes

    # ------------------------------------------------------------ user stacks
    user_return_sites = [("trapret", "iretq"), ("syscall_trapret", "sysretq")]

    def root_condition(self, root_pa):
        return f"($cr3 & 0xffffffffff000) == 0x{root_pa:x}"

    def user_mode(self, regs):
        try:
            return int(regs["cs"], 16) & 3 == 3
        except (KeyError, ValueError):
            return False

    def looks_like_saved_tf(self, rec):
        fl = rec.get("rflags", 0)
        return bool(fl & 2) and fl < (1 << 22) and rec.get("trapno", 0) < 256 and rec.get("err", 0) < (1 << 32)

    def resume_info(self, tf):
        # syscall_entry pushes 0 for cs: such a frame goes back with sysretq,
        # which loads rip from %rcx and rflags from %r11; tf->rip is ignored
        if tf.get("cs", 0) & 3 != 3 and "rcx" in tf:
            rip, rcx = tf.get("rip"), tf["rcx"]
            notes = [f"This process is in a system call. It returns with sysretq, which jumps to "
                     f"%rcx = tf->rcx (0x{rcx:x}) and loads rflags from tf->r11; tf->rip is not used."]
            if rip != rcx:
                notes.append(f"tf->rip (0x{rip:x}) and tf->rcx (0x{rcx:x}) differ: the process will "
                             f"resume at tf->rcx. To redirect it (e.g. into a signal handler), set rcx.")
            return rcx, notes
        return tf.get("rip"), ["This process entered the kernel through an interrupt or exception; "
                               "it returns with iretq to tf->rip and tf->rsp."]

    # ------------------------------------------------------------ crashes
    def explain_trap(self, trapno: int, err: int | None, cr2: int | None, root_pa: int | None) -> dict:
        out: dict[str, Any] = {"trapno": trapno, "name": TRAP_NAMES.get(trapno, f"trap {trapno}")}
        if trapno == 14 and err is not None:
            out["err"] = decode_pf_err(err)
            out["err"]["code"] = err
            if cr2 is not None:
                out["addr"] = cr2
                out["addr_label"] = "CR2 (faulting address)"
                if cr2 < 0x1000:
                    out["hint"] = "CR2 is near 0: this is almost certainly a NULL pointer dereference."
                if root_pa is not None:
                    w = self.translate(root_pa, cr2)
                    out["walk"] = w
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

    async def panic_trap(self, bt, regs, ev):
        for f in bt:
            if f.get("func") != "trap":
                continue
            lvl = int(f["level"])
            vals = {}
            for fld in ("trapno", "err", "rip", "cs", "rsp"):
                v = await ev(f"tf->{fld}", lvl)
                if v is not None:
                    vals[fld] = v
            if "trapno" not in vals:
                return None
            cr2 = int(regs["cr2"], 16) if "cr2" in regs else None
            out = self.explain_trap(vals["trapno"], vals.get("err"), cr2, self.pt_root_from_regs(regs))
            out["tf"] = vals
            out["pc"] = vals.get("rip")
            return out
        return None

    def parse_console_fault(self, text: str) -> dict | None:
        m = USER_FAULT_RE.search(text)
        if not m:
            return None
        pid, name, trapno, err, cpu, rip, addr = m.groups()
        info = {"kind": "user-fault", "pid": int(pid), "name": name, "cpu": int(cpu),
                "pc": int(rip, 16), "addr": int(addr, 16), "end": m.end()}
        info["trap"] = self.explain_trap(int(trapno), int(err), int(addr, 16), None)
        return info

    def user_fault_walk(self, fault: dict, root: int) -> None:
        if fault["trap"].get("trapno") == 14:
            fault["trap"]["walk"] = self.translate(root, fault["addr"])
