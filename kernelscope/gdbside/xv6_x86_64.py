"""xv6 (x86-64) trace points, loaded inside gdb after helper.py.

Design rule: everything here must work on a student's modified kernel, so
we only rely on symbols that every xv6 assignment keeps (syscall, swtch,
trap) and read current-process state through the per-CPU %fs segment,
exactly like the kernel does (proc is at %fs:-8, see vm.c).
"""

import gdb

from helper import TRACE_GROUPS, TracePoint, emit, reg, read_u64  # noqa: E402

# offsets come from DWARF so a student adding fields to struct proc is fine
_PROC = gdb.lookup_type("struct proc")
_TF = gdb.lookup_type("struct trapframe")


def _off(t, name):
    for f in t.fields():
        if f.name == name:
            return f.bitpos // 8
    raise KeyError(name)


OFF_PID = _off(_PROC, "pid")
OFF_TF = _off(_PROC, "tf")
OFF_NAME = _off(_PROC, "name")
OFF_STATE = _off(_PROC, "state")
TF_RAX = _off(_TF, "rax")
TF_RDI = _off(_TF, "rdi")
TF_RSI = _off(_TF, "rsi")
TF_RDX = _off(_TF, "rdx")
TF_TRAPNO = _off(_TF, "trapno")
TF_ERR = _off(_TF, "err")
TF_RIP = _off(_TF, "rip")
TF_CS = _off(_TF, "cs")

STATES = {int(f.enumval): f.name for f in gdb.lookup_type("enum procstate").fields()}


def cur_proc():
    """Address of the current struct proc on the selected CPU (0 if none)."""
    fs = reg("fs_base")
    if fs == 0:
        return 0
    return read_u64(fs - 8)


def proc_info(p):
    if not p:
        return {"pid": None, "name": None}
    inf = gdb.selected_inferior()
    pid = int.from_bytes(bytes(inf.read_memory(p + OFF_PID, 4)), "little", signed=True)
    name = bytes(inf.read_memory(p + OFF_NAME, 16)).split(b"\0")[0].decode("ascii", "replace")
    return {"pid": pid, "name": name}


def _u32(addr):
    return int.from_bytes(bytes(gdb.selected_inferior().read_memory(addr, 4)), "little")


# ---------------------------------------------------------------- syscalls

def _ret_addrs(fn):
    """Addresses of every `ret` in function fn (to catch syscall return)."""
    block = gdb.block_for_pc(int(gdb.parse_and_eval("(unsigned long)&%s" % fn)))
    while block and not block.function:
        block = block.superblock
    arch = gdb.selected_frame().architecture() if gdb.selected_thread() else None
    if not block or arch is None:
        return []
    out = []
    for insn in arch.disassemble(block.start, block.end - 1):
        if insn["asm"].split()[0].startswith("ret"):
            out.append(insn["addr"])
    return out


def _syscall_enter():
    tf = int(gdb.parse_and_eval("(unsigned long)tf"))
    p = cur_proc()
    num = read_u64(tf + TF_RAX)
    emit("syscall", num=num,
         args=[read_u64(tf + TF_RDI), read_u64(tf + TF_RSI), read_u64(tf + TF_RDX)],
         **proc_info(p))
    return False


def _syscall_exit():
    p = cur_proc()
    if not p:
        return False
    tf = read_u64(p + OFF_TF)
    ret = read_u64(tf + TF_RAX)
    if ret >= 1 << 63:
        ret -= 1 << 64
    emit("sysret", ret=ret, **proc_info(p))
    return False


def _syscall_group():
    bps = [TracePoint("syscall", "syscalls", _syscall_enter)]
    for a in _ret_addrs("syscall"):
        bps.append(TracePoint("*0x%x" % a, "syscalls", _syscall_exit))
    return bps


# ---------------------------------------------------------------- switches

def _swtch():
    # swtch(struct context **old, struct context *new)
    p = cur_proc()
    info = proc_info(p)
    sched_ctx_slot = None
    try:
        # are we leaving the scheduler (old == &cpu->scheduler)?
        fs = reg("fs_base")
        cpu = read_u64(fs - 16)
        sched_ctx_slot = cpu + _off(gdb.lookup_type("struct cpu"), "scheduler")
    except Exception:
        pass
    old = reg("rdi")
    if sched_ctx_slot is not None and old == sched_ctx_slot:
        emit("switch", direction="in", **info)  # scheduler -> process
    else:
        state = STATES.get(_u32(p + OFF_STATE), "?") if p else "?"
        emit("switch", direction="out", state=state, **info)  # process -> scheduler
    return False


def _switch_group():
    return [TracePoint("swtch", "switches", _swtch)]


# ---------------------------------------------------------------- traps
# Break on the stubs for vectors 0-31 (exceptions) only: timer and device
# interrupts (32+) go through the same trap() and would cost a stop each.
# At the stub, the CPU has pushed [err,] rip, cs, rflags, rsp, ss.
HW_ERRCODE = {8, 10, 11, 12, 13, 14, 17, 21, 29, 30}


def _vector(n):
    def fn():
        sp = reg("rsp")
        base = sp + 8 if n in HW_ERRCODE else sp
        err = read_u64(sp) if n in HW_ERRCODE else 0
        rip, cs = read_u64(base), read_u64(base + 8)
        emit("trap", trapno=n, err=err, rip=rip, user=bool(cs & 3), cr2=reg("cr2") if n == 14 else 0,
             **proc_info(cur_proc()))
        return False
    return fn


def _trap_group():
    bps = []
    for n in range(32):
        try:
            addr = int(gdb.parse_and_eval("(unsigned long)&vector%d" % n))
        except gdb.error:
            continue
        bps.append(TracePoint("*0x%x" % addr, "traps", _vector(n)))
    return bps


TRACE_GROUPS["syscalls"] = _syscall_group
TRACE_GROUPS["switches"] = _switch_group
TRACE_GROUPS["traps"] = _trap_group


# ---------------------------------------------------------------- $myproc() / $mycpu()
# `proc` and `cpu` are __thread variables reached through %fs; gdb cannot read
# thread-local storage on a bare-metal target. These functions do what the
# kernel does: proc is at %fs:-8 and cpu at %fs:-16.

class _PerCpu(gdb.Function):
    def __init__(self, name, off, tname):
        super().__init__(name)
        self.off, self.tname = off, tname

    def invoke(self):
        ptr = gdb.lookup_type(self.tname).pointer()
        return gdb.Value(read_u64(reg("fs_base") - self.off)).cast(ptr)


_PerCpu("myproc", 8, "struct proc")
_PerCpu("mycpu", 16, "struct cpu")
