"""kscope helper, loaded *inside* gdb (``source helper.py``).

Runs in gdb's embedded Python, so it may only use the standard library.
It provides:

* ``kscope-layout IN OUT``: export struct layouts and symbol addresses from
  DWARF as JSON, so the kscope server can decode kernel memory itself, even
  while the guest is running.
* trace points: breakpoints that record an event and auto-continue
  (``stop()`` returns False). Events are appended as JSON lines to a file the
  server tails. Profiles add their own trace points with ``TracePoint``.
"""

import json
import os
import time

import gdb  # noqa: F401  (provided by gdb)

# ------------------------------------------------------------------ layout


def _typeref(t, out, depth):
    """Describe gdb.Type ``t``; export struct definitions into ``out``."""
    t = t.strip_typedefs()
    code = t.code
    if code == gdb.TYPE_CODE_PTR:
        target = t.target().strip_typedefs()
        ref = {"k": "ptr", "size": t.sizeof}
        if target.code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION) and target.tag:
            name = ("union " if target.code == gdb.TYPE_CODE_UNION else "struct ") + target.tag
            ref["target"] = {"k": "struct", "name": name}
            if depth > 0:
                _export_struct(target, name, out, depth - 1)
        elif target.code == gdb.TYPE_CODE_FUNC:
            ref["target"] = {"k": "func"}
        elif target.code == gdb.TYPE_CODE_VOID:
            ref["target"] = {"k": "void"}
        elif target.code == gdb.TYPE_CODE_PTR:
            ref["target"] = {"k": "ptr", "size": target.sizeof}
        else:
            ref["target"] = _typeref(target, out, 0)
        return ref
    if code == gdb.TYPE_CODE_ARRAY:
        lo, hi = t.range()
        elem = t.target()
        return {"k": "array", "len": hi - lo + 1, "size": t.sizeof, "elem": _typeref(elem, out, depth)}
    if code in (gdb.TYPE_CODE_STRUCT, gdb.TYPE_CODE_UNION):
        if t.tag:
            name = ("union " if code == gdb.TYPE_CODE_UNION else "struct ") + t.tag
        else:
            name = "anon@%d" % len(out)
        _export_struct(t, name, out, depth)
        return {"k": "struct", "name": name, "size": t.sizeof}
    if code == gdb.TYPE_CODE_ENUM:
        return {"k": "enum", "size": t.sizeof,
                "values": {str(f.enumval): f.name for f in t.fields()}}
    if code == gdb.TYPE_CODE_INT or code == gdb.TYPE_CODE_CHAR:
        name = str(t)
        signed = not name.startswith("unsigned") and name not in ("uchar", "uint", "ushort", "uint64", "addr_t")
        try:
            signed = t.is_signed  # gdb >= 12
        except AttributeError:
            pass
        return {"k": "char" if t.sizeof == 1 and "char" in name else "int", "size": t.sizeof, "signed": bool(signed)}
    if code == gdb.TYPE_CODE_BOOL:
        return {"k": "int", "size": t.sizeof, "signed": False}
    return {"k": "other", "size": t.sizeof, "name": str(t)}


def _export_struct(t, name, out, depth):
    if name in out:
        return
    out[name] = None  # placeholder: break recursion cycles
    fields = []
    for f in t.fields():
        if not hasattr(f, "bitpos") or f.name is None:
            continue
        entry = {"name": f.name, "offset": f.bitpos // 8, "type": _typeref(f.type, out, depth)}
        if f.bitsize:
            entry["bitsize"] = f.bitsize
            entry["bitpos"] = f.bitpos
        fields.append(entry)
    out[name] = {"size": t.sizeof, "fields": fields}


def _lookup_symbol(name):
    sym = gdb.lookup_global_symbol(name)
    if sym is None and hasattr(gdb, "lookup_static_symbol"):
        sym = gdb.lookup_static_symbol(name)
    if sym is None:
        try:
            sym = gdb.lookup_symbol(name)[0]
        except gdb.error:
            sym = None
    return sym


def export_layout(req):
    out_types = {}
    depth = int(req.get("depth", 3))
    for tname in req.get("types", []):
        try:
            _typeref(gdb.lookup_type(tname), out_types, depth)
        except gdb.error:
            pass
    symbols = {}
    for sname in req.get("symbols", []):
        sym = _lookup_symbol(sname)
        if sym is None:
            # fall back to minimal (ELF) symbols, e.g. linker-defined 'end'
            try:
                v = gdb.parse_and_eval("(unsigned long)&%s" % sname)
                symbols[sname] = {"addr": int(v), "type": None}
            except gdb.error:
                pass
            continue
        try:
            v = sym.value()
            addr = int(v.address) if v.address is not None else None
            symbols[sname] = {"addr": addr, "type": _typeref(sym.type, out_types, depth)}
        except gdb.error:
            pass
    # drop placeholders that never resolved
    out_types = {k: v for k, v in out_types.items() if v is not None}
    return {"types": out_types, "symbols": symbols}


class LayoutCommand(gdb.Command):
    """kscope-layout REQUEST.json OUT.json"""

    def __init__(self):
        super().__init__("kscope-layout", gdb.COMMAND_DATA)

    def invoke(self, arg, from_tty):
        src, dst = gdb.string_to_argv(arg)
        with open(src) as f:
            req = json.load(f)
        res = export_layout(req)
        with open(dst, "w") as f:
            json.dump(res, f)


LayoutCommand()

# ------------------------------------------------------------------ tracing

EVENT_PATH = os.environ.get("KSCOPE_EVENTS")
_event_file = None
_seq = [0]


def emit(kind, **data):
    global _event_file
    if not EVENT_PATH:
        return
    if _event_file is None:
        _event_file = open(EVENT_PATH, "a", buffering=1)
    _seq[0] += 1
    data["kind"] = kind
    data["seq"] = _seq[0]
    data["t"] = time.time()
    try:
        data["cpu"] = gdb.selected_thread().num - 1
    except Exception:
        data["cpu"] = None
    _event_file.write(json.dumps(data) + "\n")


def reg(name):
    return int(gdb.parse_and_eval("$" + name)) & 0xFFFFFFFFFFFFFFFF


def read_u64(addr):
    mem = gdb.selected_inferior().read_memory(addr, 8)
    return int.from_bytes(bytes(mem), "little")


# Set by `kscope-pause`. gdb can drop -exec-interrupt while it is auto-continuing
# from a trace point, so when the kernel is busy with traced events, the next
# trace point stops instead of continuing.
PAUSE = [False]


class PauseCommand(gdb.Command):
    """kscope-pause on|off: stop at the next trace point."""

    def __init__(self):
        super().__init__("kscope-pause", gdb.COMMAND_RUNNING)

    def invoke(self, arg, from_tty):
        PAUSE[0] = arg.strip() != "off"


PauseCommand()


class TracePoint(gdb.Breakpoint):
    """A breakpoint that calls ``fn()`` and never stops the target
    (unless ``fn`` returns True)."""

    def __init__(self, spec, group, fn, internal=True):
        super().__init__(spec, gdb.BP_BREAKPOINT, internal=internal)
        self.silent = True
        self.group = group
        self.fn = fn

    def stop(self):
        if PAUSE[0]:
            PAUSE[0] = False
            return True
        try:
            return bool(self.fn())
        except Exception as e:  # a bad read must not freeze the kernel
            emit("trace-error", group=self.group, error=str(e))
            return False


TRACE_GROUPS = {}  # group -> factory returning a list of TracePoints
_active = {}  # group -> [TracePoint]


def set_group(group, on):
    if on and group not in _active and group in TRACE_GROUPS:
        _active[group] = TRACE_GROUPS[group]()
    elif not on and group in _active:
        for bp in _active.pop(group):
            try:
                bp.delete()
            except Exception:
                pass


class TraceCommand(gdb.Command):
    """kscope-trace GROUP on|off   |   kscope-trace list"""

    def __init__(self):
        super().__init__("kscope-trace", gdb.COMMAND_RUNNING)

    def invoke(self, arg, from_tty):
        argv = gdb.string_to_argv(arg)
        if argv and argv[0] == "list":
            gdb.write(json.dumps({"available": sorted(TRACE_GROUPS), "active": sorted(_active)}) + "\n")
            return
        group, state = argv
        set_group(group, state == "on")
        gdb.write(json.dumps({"active": sorted(_active)}) + "\n")


TraceCommand()
