"""xv6-riscv trace points, loaded inside gdb after helper.py.

The current process is cpus[tp].proc, exactly as myproc() finds it (tp holds
the hart id while in the kernel). Offsets come from DWARF.
"""

import gdb

from helper import TRACE_GROUPS, TracePoint, emit, read_u64, reg  # noqa: E402


def _off(t, name):
    for f in t.fields():
        if f.name == name:
            return f.bitpos // 8
    raise KeyError(name)


_PROC = gdb.lookup_type("struct proc")
_CPU = gdb.lookup_type("struct cpu")
_TF = gdb.lookup_type("struct trapframe")
OFF_PID, OFF_NAME, OFF_STATE, OFF_TF = (_off(_PROC, n) for n in ("pid", "name", "state", "trapframe"))
CPU_SIZE = _CPU.sizeof
CPU_PROC, CPU_CTX = _off(_CPU, "proc"), _off(_CPU, "context")
TF_A0, TF_A1, TF_A2, TF_A7, TF_EPC = (_off(_TF, n) for n in ("a0", "a1", "a2", "a7", "epc"))
STATES = {int(f.enumval): f.name for f in gdb.lookup_type("enum procstate").fields()}
CPUS = int(gdb.parse_and_eval("(unsigned long)&cpus"))


def _u32(addr):
    return int.from_bytes(bytes(gdb.selected_inferior().read_memory(addr, 4)), "little")


def cur_cpu():
    return CPUS + reg("tp") * CPU_SIZE


def cur_proc():
    return read_u64(cur_cpu() + CPU_PROC)


def proc_info(p):
    if not p:
        return {"pid": None, "name": None}
    inf = gdb.selected_inferior()
    pid = int.from_bytes(bytes(inf.read_memory(p + OFF_PID, 4)), "little", signed=True)
    name = bytes(inf.read_memory(p + OFF_NAME, 16)).split(b"\0")[0].decode("ascii", "replace")
    return {"pid": pid, "name": name}


def _ret_addrs(fn):
    block = gdb.block_for_pc(int(gdb.parse_and_eval("(unsigned long)&%s" % fn)))
    while block and not block.function:
        block = block.superblock
    arch = gdb.selected_frame().architecture()
    out = []
    for insn in arch.disassemble(block.start, block.end - 1):
        if insn["asm"].split()[0] in ("ret", "c.jr") and ("ra" in insn["asm"] or insn["asm"].strip() == "ret"):
            out.append(insn["addr"])
    return out


def _syscall_enter():
    p = cur_proc()
    if not p:
        return False
    tf = read_u64(p + OFF_TF)
    emit("syscall", num=read_u64(tf + TF_A7),
         args=[read_u64(tf + TF_A0), read_u64(tf + TF_A1), read_u64(tf + TF_A2)], **proc_info(p))
    return False


def _syscall_exit():
    p = cur_proc()
    if not p:
        return False
    ret = read_u64(read_u64(p + OFF_TF) + TF_A0)
    if ret >= 1 << 63:
        ret -= 1 << 64
    emit("sysret", ret=ret, **proc_info(p))
    return False


def _syscall_group():
    bps = [TracePoint("syscall", "syscalls", _syscall_enter)]
    for a in _ret_addrs("syscall"):
        bps.append(TracePoint("*0x%x" % a, "syscalls", _syscall_exit))
    return bps


def _swtch():
    # swtch(struct context *old, struct context *new)
    c = cur_cpu()
    p = cur_proc()
    info = proc_info(p)
    if reg("a0") == c + CPU_CTX:
        emit("switch", direction="in", **info)  # scheduler -> process
    else:
        state = STATES.get(_u32(p + OFF_STATE), "?") if p else "?"
        emit("switch", direction="out", state=state, **info)
    return False


def _trap(user):
    def fn():
        scause = reg("scause")
        if scause >> 63 or scause == 8:  # interrupts and system calls are traced elsewhere
            return False
        p = cur_proc()
        emit("trap", trapno=scause, err=0, rip=reg("sepc"), user=user, cr2=reg("stval"), **proc_info(p))
        return False
    return fn


TRACE_GROUPS["syscalls"] = _syscall_group
TRACE_GROUPS["switches"] = lambda: [TracePoint("swtch", "switches", _swtch)]
TRACE_GROUPS["traps"] = lambda: [TracePoint("usertrap", "traps", _trap(True)),
                                 TracePoint("kerneltrap", "traps", _trap(False))]
