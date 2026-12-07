"""A debugging session: build -> QEMU (shared RAM) -> gdb/MI -> live state.

All UI-facing state changes are pushed through ``self.broadcast(msg)``.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import time
from typing import Any, Awaitable, Callable

from .memview import BadAddress, Layout, PhysMem
from .mi import GdbMI, MIError

HERE = os.path.dirname(os.path.abspath(__file__))
GDBSIDE = os.path.join(HERE, "gdbside")

REG_NAMES = ["rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10",
             "r11", "r12", "r13", "r14", "r15", "eflags", "cs", "ss", "fs_base", "gs_base",
             "cr0", "cr2", "cr3", "cr4", "efer"]


def _die_with_parent() -> None:
    """preexec_fn: on Linux, kill this child if kscope dies (no orphaned QEMU/gdb)."""
    if sys.platform.startswith("linux"):
        try:
            import ctypes
            import signal as _signal
            ctypes.CDLL("libc.so.6", use_errno=True).prctl(1, _signal.SIGKILL)  # PR_SET_PDEATHSIG
        except Exception:
            pass


def _sweep_stale_ram(shm_dir: str) -> None:
    """Remove RAM files left behind by kscope processes that no longer exist."""
    try:
        names = os.listdir(shm_dir)
    except OSError:
        return
    for n in names:
        m = re.fullmatch(r"kscope-(\d+)-ram", n)
        if not m:
            continue
        pid = int(m.group(1))
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            try:
                os.unlink(os.path.join(shm_dir, n))
            except OSError:
                pass
        except PermissionError:
            pass


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _mem_size_bytes(argv: list[str]) -> int:
    for i, a in enumerate(argv):
        if a == "-m" and i + 1 < len(argv):
            v = argv[i + 1].split(",")[0]
            if v.startswith("size="):
                v = v[5:]
            m = re.match(r"(\d+)([kKmMgG]?)", v)
            if m:
                n = int(m.group(1))
                unit = (m.group(2) or "M").upper()
                return n * {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}[unit]
    return 128 << 20  # QEMU default


class Session:
    def __init__(self, profile, cpus: int | None = None, build: bool = True,
                 gdb: str | None = None, stop_at_start: bool = False):
        self.profile = profile
        self.cpus = cpus
        self.do_build = build
        self.gdb_path = gdb or shutil.which("gdb") or shutil.which("gdb-multiarch") or "gdb"
        self.stop_at_start = stop_at_start
        self.state = "idle"  # idle|building|booting|running|stopped|exited|error
        self.broadcast: Callable[[dict], Awaitable[None]] = self._noop
        self.tmp = tempfile.mkdtemp(prefix="kscope-")
        if os.path.isdir("/dev/shm"):
            _sweep_stale_ram("/dev/shm")
        self.ram_path = ""  # chosen in _start_qemu, once the RAM size is known
        self.events_path = os.path.join(self.tmp, "events.jsonl")
        self.qemu_log = os.path.join(self.tmp, "qemu.log")
        self.qemu: asyncio.subprocess.Process | None = None
        self.gdb: GdbMI | None = None
        self.mem: PhysMem | None = None
        self.layout: Layout | None = None
        self.console_tail = ""
        self.events: list[dict] = []
        self.last_stop: dict | None = None
        self.last_snapshot: dict | None = None
        self.crash: dict | None = None
        self.breakpoints: dict[int, dict] = {}
        self.internal_bps: dict[int, str] = {}
        self.trace_groups: set[str] = set()
        self._stopped_evt = asyncio.Event()
        self._transient = 0
        self._tasks: list[asyncio.Task] = []
        self._gen = 0  # incremented on every (re)start; stale callbacks check it
        self._ops_lock = asyncio.Lock()

    async def _noop(self, msg: dict) -> None:
        pass

    # ================================================================ lifecycle
    async def start(self) -> None:
        self._gen += 1
        gen = self._gen
        self.crash = None
        self._log_size = -1
        self._tf_seen = False
        self.last_stop = None
        self.events = []
        self.console_tail = ""
        self.breakpoints.clear()
        self.internal_bps.clear()
        await self.broadcast({"type": "reset"})
        if self.do_build:
            await self._set_state("building")
            ok = await self._build()
            if not ok:
                await self._set_state("error", "build failed: see the console")
                return
        self.profile.load_symbols()
        await self._set_state("booting")
        try:
            await self._start_qemu()
            await self._start_gdb()
        except Exception as e:  # report instead of crashing the server
            await self._set_state("error", f"{type(e).__name__}: {e}")
            await self._console(f"\n[kscope] startup failed: {e}\n")
            return
        if gen != self._gen:
            return
        self._tasks.append(asyncio.create_task(self._poll_loop(gen)))
        self._tasks.append(asyncio.create_task(self._events_loop(gen)))
        if self.stop_at_start:
            await self.break_insert("main")
        await self._resume("-exec-continue")

    async def stop(self) -> None:
        self._gen += 1
        for t in self._tasks:
            t.cancel()
        self._tasks.clear()
        if self.gdb:
            g, self.gdb = self.gdb, None
            g.on_exit = None
            await g.close()
        if self.qemu and self.qemu.returncode is None:
            self.qemu.kill()
            try:
                await asyncio.wait_for(self.qemu.wait(), 3)
            except asyncio.TimeoutError:
                pass
        self.qemu = None
        if self.mem:
            self.mem.close()
            self.mem = None
        if self.ram_path:
            try:
                os.unlink(self.ram_path)
            except OSError:
                pass

    async def restart(self) -> None:
        await self.stop()
        await self.start()

    async def shutdown(self) -> None:
        await self.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def _set_state(self, state: str, detail: str = "") -> None:
        self.state = state
        await self.broadcast({"type": "state", "state": state, "detail": detail})

    async def _console(self, text: str) -> None:
        self.console_tail = (self.console_tail + text)[-200_000:]
        await self.broadcast({"type": "console", "data": text})

    # ================================================================ build
    async def _build(self) -> bool:
        cmd = self.profile.build_cmd()
        await self._console(f"[kscope] $ {' '.join(cmd)}\n")
        env = dict(os.environ)
        if self.cpus:
            env["CPUS"] = str(self.cpus)
        p = await asyncio.create_subprocess_exec(
            *cmd, cwd=self.profile.src, env=env,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        while True:
            line = await p.stdout.readline()
            if not line:
                break
            await self._console(line.decode("utf-8", "replace"))
        rc = await p.wait()
        await self._console(f"[kscope] build {'ok' if rc == 0 else 'FAILED (exit %d)' % rc}\n")
        return rc == 0

    # ================================================================ qemu
    async def _start_qemu(self) -> None:
        argv = self.profile.qemu_argv(self.cpus)
        size = _mem_size_bytes(argv)
        self.gdb_port = _free_port()
        # guest RAM lives in a file we can mmap: tmpfs if it has room (Docker's
        # default /dev/shm is only 64 MB), otherwise our temp directory
        shm_dir = self.tmp
        if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK):
            try:
                if shutil.disk_usage("/dev/shm").free > size + (64 << 20):
                    shm_dir = "/dev/shm"
            except OSError:
                pass
        self.ram_path = os.path.join(shm_dir, f"kscope-{os.getpid()}-ram")
        try:
            os.unlink(self.ram_path)
        except OSError:
            pass
        argv += [
            "-object", f"memory-backend-file,id=kscope-ram,size={size},mem-path={self.ram_path},share=on",
            "-machine", "memory-backend=kscope-ram",
            "-display", "none", "-serial", "stdio", "-monitor", "none",
            "-no-reboot", "-no-shutdown",
            "-d", "cpu_reset,guest_errors", "-D", self.qemu_log,
            "-gdb", f"tcp:127.0.0.1:{self.gdb_port}", "-S",
        ]
        self.qemu_argv = argv
        await self._console(f"[kscope] $ {' '.join(argv)}\n")
        self.qemu = await asyncio.create_subprocess_exec(
            *argv, cwd=self.profile.src,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT, preexec_fn=_die_with_parent)
        gen = self._gen
        self._tasks.append(asyncio.create_task(self._qemu_reader(gen)))
        for _ in range(100):  # wait for the RAM file and gdb port
            if os.path.exists(self.ram_path) and os.path.getsize(self.ram_path) >= size:
                break
            if self.qemu.returncode is not None:
                raise RuntimeError("QEMU exited during startup (see console)")
            await asyncio.sleep(0.05)
        self.mem = PhysMem(self.ram_path, size)

    async def _qemu_reader(self, gen: int) -> None:
        q = self.qemu
        buf = ""
        while True:
            data = await q.stdout.read(4096)
            if not data:
                break
            text = data.decode("utf-8", "replace")
            if "WARNING: Image format" in text or "write operations on block 0" in text:
                pass
            await self._console(text)
            buf = (buf + text)[-4096:]
            fault = self.profile.parse_console_fault(buf)
            if fault:
                buf = ""
                await self._on_user_fault(fault)
        await q.wait()
        if gen == self._gen:
            await self._on_qemu_exit(q.returncode)

    async def _on_qemu_exit(self, rc: int | None) -> None:
        log = ""
        try:
            with open(self.qemu_log, errors="replace") as f:
                log = f.read()[-20000:]
        except OSError:
            pass
        detail = f"QEMU exited (code {rc})"
        if self._triple_fault_logged() and not self.crash:
            self.crash = self._triple_fault_report(None)
            await self.broadcast({"type": "crash", "crash": self.crash})
            detail = "triple fault"
        await self._set_state("exited", detail)

    def _triple_fault_logged(self) -> bool:
        """QEMU logs 'Triple fault' (category cpu_reset). With -no-reboot -no-shutdown
        the VM then halts *without* resetting, so the faulting CPU state survives."""
        try:
            size = os.path.getsize(self.qemu_log)
        except OSError:
            return False
        if size == getattr(self, "_log_size", -1):
            return getattr(self, "_tf_seen", False)
        self._log_size = size
        with open(self.qemu_log, errors="replace") as f:
            self._tf_seen = "Triple fault" in f.read()
        return self._tf_seen

    def _triple_fault_report(self, threads: list[dict] | None, faulting_cpu: int | None = None) -> dict:
        cpus = []
        for t in threads or []:
            rip = t.get("regs", {}).get("rip")
            ripv = int(rip, 16) if rip else None
            f = t.get("frame", {})
            cpus.append({"cpu": t["cpu"], "rip": rip,
                         "sym": self.profile.syms.fmt(ripv) if (ripv is not None and self.profile.syms) else None,
                         "file": f.get("file"), "line": f.get("line"), "func": f.get("func"),
                         "regs": {k: t["regs"].get(k) for k in ("rsp", "cr2", "cr3", "cs") if k in t.get("regs", {})},
                         "bt": t.get("bt", [])})
        cpus.sort(key=lambda c: c["cpu"] != faulting_cpu)
        return {
            "kind": "triple-fault",
            "cpu": faulting_cpu,
            "title": "Triple fault: the CPU gave up",
            "summary": ("An exception happened while delivering an exception (a double fault), and then "
                        "delivering the double fault failed too. A real CPU would reset; QEMU halted it so "
                        "you can look. Usual causes: a broken IDT or GDT (lidt/lgdt with bad values), a kernel "
                        "stack overflow, or a broken page table (bad CR3) so even the handler cannot run."),
            "cpus": cpus,
        }

    async def console_input(self, data: str) -> None:
        if self.qemu and self.qemu.returncode is None and self.qemu.stdin:
            self.qemu.stdin.write(data.encode())
            await self.qemu.stdin.drain()

    # ================================================================ gdb
    async def _start_gdb(self) -> None:
        env = dict(os.environ)
        env["KSCOPE_EVENTS"] = self.events_path
        open(self.events_path, "w").close()
        self._events_pos = 0
        argv = [self.gdb_path, "-nx", "-q", "-i=mi3", self.profile.kernel_elf]
        g = GdbMI(argv, cwd=self.profile.src, env=env, preexec_fn=_die_with_parent)
        g.on_exec = self._on_exec
        g.on_stream = self._on_gdb_stream
        g.on_exit = lambda: asyncio.ensure_future(self._set_state("error", "gdb exited"))
        self.gdb = g
        await g.start()
        for c in ("-gdb-set mi-async on", "-gdb-set pagination off", "-gdb-set confirm off",
                  "-gdb-set print pretty off", "-gdb-set width 0", "-gdb-set height 0"):
            await g.cmd(c)
        # export struct layouts from DWARF before connecting
        req_path = os.path.join(self.tmp, "layout-req.json")
        out_path = os.path.join(self.tmp, "layout.json")
        with open(req_path, "w") as f:
            json.dump(self.profile.layout_request(), f)
        await g.console(f"python import sys; sys.path.insert(0, {GDBSIDE!r}); import helper")
        await g.console(f"kscope-layout {req_path} {out_path}", timeout=120)
        with open(out_path) as f:
            self.layout = Layout(json.load(f))
        self.profile.attach(self.mem, self.layout)
        for attempt in range(40):
            try:
                await g.cmd(f"-target-select remote 127.0.0.1:{self.gdb_port}", timeout=10)
                break
            except MIError:
                await asyncio.sleep(0.1)
        else:
            raise RuntimeError("could not connect gdb to QEMU")
        mod = self.profile.name.replace("-", "_")
        if os.path.exists(os.path.join(GDBSIDE, mod + ".py")):
            try:
                await g.console(f"python import {mod}")
            except MIError as e:
                await self._console(f"[kscope] trace support unavailable: {e}\n")
        rec = await g.cmd("-break-insert *panic")  # exact entry: the message is still in %rdi
        self.internal_bps[int(rec["results"]["bkpt"]["number"])] = "panic"
        for grp in sorted(self.trace_groups):
            await g.console(f"kscope-trace {grp} on")

    def _on_gdb_stream(self, kind: str, text: str) -> None:
        pass  # gdb's own chatter; useful for a debug log later

    def _on_exec(self, cls: str, res: dict) -> None:
        if cls == "running":
            if self._transient == 0 and self.state != "running":
                asyncio.ensure_future(self._set_state("running"))
                asyncio.ensure_future(self.broadcast({"type": "running"}))
        elif cls == "stopped":
            self._stopped_evt.set()
            if self._transient > 0:
                return
            asyncio.ensure_future(self._handle_stop(res, self._gen))

    async def _resume(self, cmd: str) -> None:
        self._stopped_evt.clear()
        self.crash = None if cmd == "-exec-continue" else self.crash
        await self.gdb.cmd(cmd)

    # ---------------------------------------------------------- run control
    async def run_control(self, action: str, thread: int | None = None) -> None:
        if not self.gdb:
            return
        if action == "pause":
            if self.state == "running":
                await self.gdb.cmd("-exec-interrupt")
            return
        if self.state != "stopped":
            return
        cmds = {"continue": "-exec-continue", "step": "-exec-step", "next": "-exec-next",
                "finish": "-exec-finish", "stepi": "-exec-step-instruction",
                "nexti": "-exec-next-instruction"}
        c = cmds.get(action)
        if not c:
            raise ValueError(f"unknown action {action}")
        if thread is not None and action != "continue":
            c += f" --thread {thread}"
        await self._resume(c)

    async def _with_stopped(self, fn: Callable[[], Awaitable[Any]]) -> Any:
        """Run fn with the target stopped, resuming afterwards if it was running."""
        async with self._ops_lock:
            if self.state != "running" or not self.gdb:
                return await fn()
            self._transient += 1
            try:
                self._stopped_evt.clear()
                await self.gdb.cmd("-exec-interrupt")
                await asyncio.wait_for(self._stopped_evt.wait(), 5)
                result = await fn()
                await self.gdb.cmd("-exec-continue")
                return result
            finally:
                # let the matching *running record arrive before un-suppressing
                await asyncio.sleep(0.05)
                self._transient -= 1

    # ---------------------------------------------------------- breakpoints
    async def break_insert(self, location: str) -> dict:
        async def go():
            esc = location.replace("\\", "\\\\").replace('"', '\\"')
            rec = await self.gdb.cmd(f'-break-insert "{esc}"')
            b = rec["results"]["bkpt"]
            bp = {"number": int(b["number"]), "location": location, "file": b.get("file"),
                  "line": int(b["line"]) if b.get("line") else None, "func": b.get("func"),
                  "addr": b.get("addr")}
            self.breakpoints[bp["number"]] = bp
            return bp
        bp = await self._with_stopped(go)
        await self.broadcast({"type": "breakpoints", "list": list(self.breakpoints.values())})
        return bp

    async def break_delete(self, number: int) -> None:
        async def go():
            await self.gdb.cmd(f"-break-delete {number}")
            self.breakpoints.pop(number, None)
        await self._with_stopped(go)
        await self.broadcast({"type": "breakpoints", "list": list(self.breakpoints.values())})

    TRACE_GROUPS = ("syscalls", "switches", "traps")

    async def set_trace(self, group: str, on: bool) -> list[str]:
        if group not in self.TRACE_GROUPS:
            raise ValueError(f"unknown trace group {group!r}")
        async def go():
            out = await self.gdb.console(f"kscope-trace {group} {'on' if on else 'off'}")
            return out
        await self._with_stopped(go)
        if on:
            self.trace_groups.add(group)
        else:
            self.trace_groups.discard(group)
        await self.broadcast({"type": "trace", "groups": sorted(self.trace_groups)})
        return sorted(self.trace_groups)

    # ---------------------------------------------------------- stop handling
    def _norm_frame(self, f: dict) -> dict:
        """Make frame file names relative to the kernel tree (gdb sometimes reports
        absolute paths, e.g. for inline functions in headers)."""
        if not isinstance(f, dict):
            return f
        path = f.get("fullname") or f.get("file")
        if path:
            ap = os.path.abspath(os.path.join(self.profile.src, path))
            if ap.startswith(self.profile.src + os.sep):
                f["file"] = os.path.relpath(ap, self.profile.src)
        return f

    async def _handle_stop(self, res: dict, gen: int) -> None:
        await self._set_state("stopped")
        thread = int(res.get("thread-id", 1) or 1)
        stop = {"reason": res.get("reason", "?"), "thread": thread,
                "frame": self._norm_frame(res.get("frame", {})), "bkptno": res.get("bkptno")}
        try:
            stop["threads"] = await self._threads_detail()
        except MIError as e:
            stop["threads"] = []
            stop["error"] = str(e)
        if gen != self._gen:
            return
        bk = int(stop["bkptno"]) if stop.get("bkptno") else None
        if self._triple_fault_logged():
            stop["reason"] = "triple-fault"
            self.crash = self._triple_fault_report(stop.get("threads"), thread - 1)
            await self.broadcast({"type": "crash", "crash": self.crash})
        elif bk in self.internal_bps and self.internal_bps[bk] == "panic":
            stop["reason"] = "kernel-panic"
            self.crash = await self._panic_report(thread, stop)
            await self.broadcast({"type": "crash", "crash": self.crash})
        self.last_stop = stop
        await self.broadcast({"type": "stopped", "stop": stop})
        await self._push_snapshot(force=True)

    async def _threads_detail(self) -> list[dict]:
        g = self.gdb
        rec = await g.cmd("-thread-info")
        threads = rec["results"].get("threads", [])
        names = (await g.cmd("-data-list-register-names"))["results"]["register-names"]
        want = {n: i for i, n in enumerate(names) if n in REG_NAMES}
        regnums = " ".join(str(i) for i in want.values())
        out = []
        for t in threads:
            tid = int(t["id"])
            entry = {"id": tid, "cpu": tid - 1, "frame": self._norm_frame(t.get("frame", {})), "regs": {}, "bt": []}
            try:
                r = await g.cmd(f"-data-list-register-values --thread {tid} --frame 0 x {regnums}")
                inv = {v: k for k, v in want.items()}
                for rv in r["results"]["register-values"]:
                    entry["regs"][inv[int(rv["number"])]] = rv["value"]
                bt = await g.cmd(f"-stack-list-frames --thread {tid} 0 24")
                frames = [self._norm_frame(f["frame"]) for f in bt["results"]["stack"]]
                try:
                    args = await g.cmd(f"-stack-list-arguments --thread {tid} --simple-values 0 24")
                    for fa in args["results"]["stack-args"]:
                        fr = fa["frame"]
                        lvl = int(fr["level"])
                        if lvl < len(frames):
                            frames[lvl]["args"] = fr.get("args", [])
                except MIError:
                    pass
                entry["bt"] = frames
            except MIError as e:
                entry["error"] = str(e)
            out.append(entry)
        return out

    async def _panic_report(self, thread: int, stop: dict) -> dict:
        g = self.gdb
        msg = "?"
        try:
            v = (await g.cmd(f'-data-evaluate-expression --thread {thread} --frame 0 "(char*)$rdi"'))["results"]["value"]
            m = re.search(r'"(.*)"', v)
            msg = m.group(1) if m else v
        except MIError:
            pass
        report: dict[str, Any] = {"kind": "panic", "title": f"panic: {msg}", "message": msg,
                                  "hint": self.profile.panic_hint(msg), "cpu": thread - 1}
        th = next((t for t in stop.get("threads", []) if t["id"] == thread), None)
        bt = th["bt"] if th else []
        if bt and bt[0].get("func") == "panic":
            bt[0]["args"] = [{"name": "s", "value": f'"{msg}"'}]
        report["bt"] = bt
        # if the panic came from trap(), decode the trap frame
        for f in bt:
            if f.get("func") == "trap":
                lvl = f["level"]
                vals = {}
                for fld in ("trapno", "err", "rip", "cs", "rsp"):
                    try:
                        r = await g.cmd(f'-data-evaluate-expression --thread {thread} --frame {lvl} "tf->{fld}"')
                        vals[fld] = int(r["results"]["value"].split()[0], 0)
                    except (MIError, ValueError):
                        pass
                regs = th["regs"] if th else {}
                cr2 = int(regs["cr2"], 16) if "cr2" in regs else None
                cr3 = int(regs["cr3"], 16) & 0x000FFFFFFFFFF000 if "cr3" in regs else None
                if "trapno" in vals:
                    report["trap"] = self.profile.explain_trap(vals["trapno"], vals.get("err"), cr2, cr3)
                    report["trap"]["tf"] = vals
                    if self.profile.syms and "rip" in vals:
                        report["trap"]["rip_sym"] = self.profile.syms.fmt(vals["rip"])
                    if "rip" in vals:
                        loc = await self._addr_to_line(vals["rip"])
                        if loc:
                            report["trap"]["rip_loc"] = loc
                            report["fault_origin"] = loc
                break
        # the first frame outside panic() is where the bug was detected; for a
        # kernel trap, the faulting instruction itself is the better origin
        report["origin"] = report.pop("fault_origin", None) or next(
            (f for f in bt if f.get("func") not in ("panic",)), None)
        if self.mem:
            try:
                report["held_locks"] = [l for l in self.profile.locks() if l["locked"]]
            except BadAddress:
                pass
        return report

    async def _addr_to_line(self, addr: int) -> dict | None:
        try:
            out = await self.gdb.console(f"info line *0x{addr:x}")
        except MIError:
            return None
        m = re.search(r'Line (\d+) of "([^"]+)"', out)
        if not m:
            return None
        func = None
        if self.profile.syms:
            r = self.profile.syms.lookup(addr)
            func = r[0] if r else None
        return self._norm_frame({"func": func, "file": m.group(2), "line": m.group(1), "addr": hex(addr), "level": None})

    async def _on_user_fault(self, fault: dict) -> None:
        # try to show the faulting process's page walk while it still exists
        try:
            root = self.profile.pgdir_for_pid(fault["pid"])
            if root is not None and fault.get("trap", {}).get("trapno") == 14:
                fault["trap"]["walk"] = self.profile.translate(root, fault["addr"])
        except (BadAddress, KeyError):
            pass
        if self.profile.syms is not None:
            fault["note"] = "rip is a user-space address; see the program's .asm file (e.g. _" + fault["name"] + ".asm / " + fault["name"] + ".asm)."
        fault["time"] = time.time()
        await self.broadcast({"type": "user-fault", "fault": fault})

    # ================================================================ polling
    async def _push_snapshot(self, force: bool = False) -> None:
        if not self.mem or not self.layout:
            return
        try:
            snap = await asyncio.to_thread(self.profile.snapshot)
        except Exception as e:
            snap = {"ok": False, "error": f"{type(e).__name__}: {e}"}
        snap["live"] = self.state == "running"
        key = json.dumps({k: v for k, v in snap.items() if k != "live"}, sort_keys=True, default=str)
        if force or key != getattr(self, "_last_snap_key", None):
            self._last_snap_key = key
            self.last_snapshot = snap
            await self.broadcast({"type": "snapshot", "snapshot": snap})

    async def _poll_loop(self, gen: int) -> None:
        while gen == self._gen:
            if self.state == "running":
                await self._push_snapshot()
            await asyncio.sleep(0.5)

    async def _events_loop(self, gen: int) -> None:
        names = self.profile.syscall_names
        while gen == self._gen:
            await asyncio.sleep(0.25)
            try:
                with open(self.events_path) as f:
                    f.seek(self._events_pos)
                    data = f.read()
                    # only consume complete lines
                    cut = data.rfind("\n")
                    if cut < 0:
                        continue
                    self._events_pos += len(data[:cut + 1].encode())
            except OSError:
                continue
            batch = []
            for line in data[:cut + 1].splitlines():
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if ev["kind"] == "syscall":
                    ev["sys"] = names.get(ev["num"], f"#{ev['num']}")
                batch.append(ev)
            if batch:
                self.events = (self.events + batch)[-20000:]
                await self.broadcast({"type": "events", "events": batch})

    # ================================================================ queries
    def source(self, name: str) -> dict:
        if name not in self.profile.source_files():
            raise ValueError("not a kernel source file")
        with open(os.path.join(self.profile.src, name), errors="replace") as f:
            return {"file": name, "text": f.read()}

    def pagetable(self, pid: int | None, cr3: int | None = None) -> dict:
        root = cr3 if cr3 is not None else self.profile.pgdir_for_pid(pid)
        if root is None:
            raise ValueError(f"no page table for pid {pid}")
        return self.profile.walk(root, user_only=False)

    def translate(self, pid: int | None, va: int, cr3: int | None = None) -> dict:
        root = cr3 if cr3 is not None else self.profile.pgdir_for_pid(pid)
        if root is None:
            raise ValueError(f"no page table for pid {pid}")
        return self.profile.translate(root, va)

    async def evaluate(self, expr: str, thread: int | None, frame: int | None) -> str:
        async def go():
            opts = ""
            if thread is not None:
                opts += f" --thread {thread}"
            if frame is not None:
                opts += f" --frame {frame}"
            esc = expr.replace("\\", "\\\\").replace('"', '\\"')
            r = await self.gdb.cmd(f'-data-evaluate-expression{opts} "{esc}"')
            return r["results"]["value"]
        if self.state != "stopped":
            raise ValueError("pause the kernel to evaluate expressions")
        if re.search(r"\$_shell\b", expr):
            raise ValueError("expressions may not run host commands")
        return await go()

    def hello(self) -> dict:
        """Everything a newly connected client needs."""
        return {
            "type": "hello",
            "profile": {"name": self.profile.name, "title": self.profile.title, "src": self.profile.src},
            "state": self.state,
            "files": self.profile.source_files(),
            "console": self.console_tail,
            "stop": self.last_stop,
            "snapshot": self.last_snapshot,
            "crash": self.crash,
            "events": self.events[-5000:],
            "breakpoints": list(self.breakpoints.values()),
            "trace": sorted(self.trace_groups),
            "trace_available": ["syscalls", "switches", "traps"],
            "syscall_names": self.profile.syscall_names,
        }
