"""OS profile: xv6 for x86-64 (the 64-bit port used in UIC CS 461)."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from typing import Any

from ..memview import BadAddress
from . import boot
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
            if "cr0" in regs and not int(regs["cr0"], 16) >> 31 & 1:
                return None  # paging is off (boot code)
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
        if "cr3" in regs and not (val("cr0") or 0) >> 31 & 1:
            notes["cr3"] = "not used: paging is off"
        elif "cr3" in regs:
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

    # ------------------------------------------------------------ boot
    BOOT_STAGES = [
        {"id": "bios", "title": "BIOS", "file": None,
         "text": "Firmware in ROM runs first, in 16-bit real mode. It sets up the hardware, copies the "
                 "first sector of the boot disk (the 512-byte boot block) to 0x7c00, and jumps there."},
        {"id": "real", "title": "Boot loader, real mode", "file": "bootasm.S",
         "text": "16-bit code, like an 8086: an address is segment*16 + offset and only 1 MB is reachable. "
                 "bootasm.S turns off interrupts, enables the A20 line, loads a GDT (lgdt) and sets "
                 "CR0.PE to enter protected mode."},
        {"id": "prot", "title": "Boot loader, protected mode", "file": "bootmain.c",
         "text": "32-bit code, paging off: addresses are physical. bootmain() reads the kernel from the "
                 "disk, finds its multiboot header, copies it to 1 MB (0x100000) and calls its entry."},
        {"id": "entry", "title": "Kernel entry, to 64-bit", "file": "entry.S",
         "text": "Still 32-bit and still at physical addresses. entry.S builds a tiny page table that maps "
                 "both 0 and KERNBASE to the first 1 GB, sets CR3, CR4.PAE, EFER.LME and CR0.PG to turn on "
                 "long mode with paging, then jumps into 64-bit code and up to KERNBASE."},
        {"id": "kernel", "title": "main()", "file": "main.c",
         "text": "64-bit C code at KERNBASE + physical address. main() sets up the physical page allocator, "
                 "the kernel page table, interrupts, devices and the other CPUs, then creates the first "
                 "process (userinit) and enters the scheduler."},
    ]

    boot_files = ["bootasm.S", "bootmain.c", "entry.S", "entryother.S", "main.c"]

    def boot_stops(self):
        stops = [{"id": "first", "label": "the first instruction (BIOS)", "location": None},
                 {"id": "loader", "label": "the boot loader (bootasm.S)", "location": "*0x7c00"}]
        syms = self._syms_now()
        e = syms.by_name.get("mboot_entry") if syms else None
        if e and e[0] >= self.kernbase:
            stops.append({"id": "entry", "label": "the kernel entry (entry.S)",
                          "location": f"*0x{e[0] - self.kernbase:x}"})
        return stops + [{"id": "main", "label": "main()", "location": "main"}]

    @staticmethod
    def _r(regs, k):
        try:
            return int(regs[k].split()[0], 16)
        except (KeyError, ValueError, AttributeError):
            return None

    def boot_mode(self, regs):
        rip, cs = self._r(regs, "rip"), self._r(regs, "cs")
        return rip is not None and cs is not None and cs & 3 != 3 and rip < self.kernbase

    def boot_pc(self, regs):
        rip, cs, cr0 = self._r(regs, "rip"), self._r(regs, "cs"), self._r(regs, "cr0")
        if rip is None:
            return None
        if cr0 is not None and not cr0 & 1 and cs is not None:
            return (cs << 4) + (rip & 0xFFFF)  # real mode: segment*16 + offset
        return rip

    def boot_debug(self, tmp):
        """Build a copy of the boot block with debug information (the course
        Makefile builds it without -g) and check it matches the real one."""
        syms = self._syms_now()
        lo = syms.by_name.get("mboot_header") if syms else None
        hi = syms.by_name.get("entry64high") if syms else None
        only = (lo[0], hi[0]) if lo and hi else None  # entry.S code that runs below KERNBASE
        out = {"symbol_files": [], "line_files": [("entry.S", -self.kernbase, only)], "notes": []}
        src = self.src
        asm, cmain, real = (os.path.join(src, n) for n in ("bootasm.S", "bootmain.c", "bootblock"))
        if os.path.exists(asm) and os.path.exists(cmain):
            d = os.path.join(tmp, "boot")
            os.makedirs(d, exist_ok=True)
            elf = os.path.join(d, "bootblock.elf")
            v = self._make_vars(["CC", "LD", "OBJCOPY"])
            cc, ld, objcopy = v.get("CC") or "gcc", v.get("LD") or "ld", v.get("OBJCOPY") or "objcopy"
            cmds = [
                f"{cc} -fno-builtin -fno-pic -m32 -nostdinc -g -c bootasm.S -o {d}/bootasm.o",
                f"{cc} -fno-builtin -fno-pic -m32 -O -nostdinc -g -c bootmain.c -o {d}/bootmain.o",
                f"{ld} -m elf_i386 -nostdlib -n -N -e start -Ttext 0x7C00 -o {elf} {d}/bootasm.o {d}/bootmain.o",
                f"{objcopy} -S -O binary -j .text {elf} {d}/bootblock.bin",
            ]
            ok = True
            if boot.newer(f"{d}/bootblock.bin", [asm, cmain, real]):
                cmds = []  # built by an earlier boot of this session and still current
            for c in cmds:
                try:
                    r = subprocess.run(shlex.split(c), cwd=src, capture_output=True, text=True, timeout=60)
                except (OSError, subprocess.SubprocessError) as e:
                    r, ok = None, False
                    out["notes"].append(f"boot loader debug build failed: {e}")
                    break
                if r.returncode != 0:
                    ok = False
                    out["notes"].append(f"boot loader debug build failed: {c}: {r.stderr.strip()[:300]}")
                    break
            if ok:
                try:
                    with open(f"{d}/bootblock.bin", "rb") as f:
                        mine = f.read()
                    with open(real, "rb") as f:
                        theirs = f.read(len(mine))
                except OSError:
                    mine, theirs = b"", b"?"
                if mine and mine == theirs:
                    out["symbol_files"].append(elf)
                    out["line_files"] += [("bootasm.S", 0, None), ("bootmain.c", 0, None)]
                else:
                    out["notes"].append("the boot loader in xv6.img differs from a fresh build of "
                                        "bootasm.S/bootmain.c, so it has no source lines (rebuild first)")
        other = os.path.join(src, "entryothertmp.o")
        if os.path.exists(other):  # the other CPUs start here, at 0x7000, in real mode
            out["symbol_files"].append(other)
            out["line_files"].append(("entryother.S", 0, None))
        return out

    def cpu_mode(self, regs):
        cr0, cr4, efer, cs = (self._r(regs, k) for k in ("cr0", "cr4", "efer", "cs"))
        if cr0 is None:
            return None
        pe, pg = bool(cr0 & 1), bool(cr0 >> 31 & 1)
        pae = bool((cr4 or 0) >> 5 & 1)
        lme, lma = bool((efer or 0) >> 8 & 1), bool((efer or 0) >> 10 & 1)
        if not pe:
            name, bits, text = "Real mode", 16, ("16-bit, as on an 8086: address = segment*16 + offset, at most "
                                                 "1 MB, no protection and no paging.")
        elif lma and self._compat(regs):
            name, bits, text = "Long mode, compatibility", 32, (
                "Long mode is on (EFER.LMA) but this is still 32-bit code: the CPU runs 64-bit code only "
                "after a far jump loads a code segment with the L bit set.")
        elif lma:
            user = cs is not None and cs & 3 == 3
            name, bits, text = "Long mode", 64, ("64-bit with 4-level paging. " +
                                                 ("CPL 3: user code." if user else "CPL 0: kernel code."))
        elif pg:
            name, bits, text = "Protected mode with paging", 32, "32-bit with paging."
        else:
            name, bits, text = "Protected mode", 32, ("32-bit, segments described by the GDT, paging off: "
                                                      "every address is a physical address.")
        flags = [("CR0.PE", pe, "protection enabled"), ("CR0.PG", pg, "paging"),
                 ("CR4.PAE", pae, "64-bit page-table entries"), ("EFER.LME", lme, "long mode enabled"),
                 ("EFER.LMA", lma, "long mode active")]
        return {"name": name, "bits": bits, "paging": pg, "text": text,
                "flags": [{"name": n, "on": o, "what": w} for n, o, w in flags]}

    def _compat(self, regs) -> bool:
        """32-bit code in long mode: entry.S between turning on paging and its far jump."""
        syms = self.syms
        lo = syms.by_name.get("mboot_entry") if syms else None
        hi = syms.by_name.get("entry64low") if syms else None
        pc = self.boot_pc(regs)
        if not (lo and hi) or pc is None:
            return False
        return lo[0] - self.kernbase <= pc < hi[0] - self.kernbase

    def boot_bits(self, regs):
        cr0, efer = self._r(regs, "cr0") or 0, self._r(regs, "efer") or 0
        if not cr0 & 1:
            return 16
        return 64 if efer >> 10 & 1 and not self._compat(regs) else 32

    def boot_stage(self, regs, funcs):
        rip, cs, cr0, efer = (self._r(regs, k) for k in ("rip", "cs", "cr0", "efer"))
        if rip is None or cs is None or cs & 3 == 3:
            return None
        pc = self.boot_pc(regs)
        pe, lma = bool((cr0 or 0) & 1), bool((efer or 0) >> 10 & 1)
        stage, note = None, None
        if 0x7000 <= pc < 0x7400:
            stage, note = "entry", ("This is another CPU starting up: entryother.S takes it from real mode "
                                    "to protected mode and into entry.S (entry32mp).")
        elif not pe:
            stage = "real" if 0x7c00 <= pc < 0x7e00 else "bios"
        elif pc < self.kernbase:
            stage = "prot" if (0x7c00 <= pc < 0x7e00 and not lma) else "entry"
        elif funcs[:1] and funcs[0] in ("_start", "entry64high", "entry64mp"):
            stage = "entry"
        elif "main" in funcs and "scheduler" not in funcs:
            stage = "kernel"
        elif "mpenter" in funcs and "scheduler" not in funcs:
            stage, note = "kernel", "Another CPU finishing its setup (mpenter) before it joins the scheduler."
        if stage is None:
            return None
        return {"stages": self.BOOT_STAGES, "current": stage, "note": note}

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
