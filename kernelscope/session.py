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

from . import lens as lensmod
from .memview import BadAddress, Layout, PhysMem
from .mi import GdbMI, MIError
from .profiles.boot import LineMap, x86_call_len
from .srcindex import SourceIndex

HERE = os.path.dirname(os.path.abspath(__file__))
GDBSIDE = os.path.join(HERE, "gdbside")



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


def _smp_count(argv: list[str]) -> int | None:
    for i, a in enumerate(argv):
        if a == "-smp" and i + 1 < len(argv):
            v = argv[i + 1]
            m = re.match(r"(\d+)", v) or re.search(r"(?:cpus|sockets)=(\d+)", v)
            if m:
                return int(m.group(1))
    return None


def _asm_context(src: str, name: str, pc: int) -> dict | None:
    """Find a user-space pc in the program's objdump -S listing (x.asm / user/x.asm)
    and return the source lines just above it."""
    for cand in (f"{name}.asm", f"_{name}.asm", f"user/{name}.asm", f"user/_{name}.asm"):
        path = os.path.join(src, cand)
        if not name or not os.path.exists(path):
            continue
        try:
            with open(path, errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            return None
        key = f"{pc:x}:"
        for i, line in enumerate(lines):
            if line.strip().startswith(key):
                is_insn = lambda l: re.match(r"\s*[0-9a-f]+:\s", l) is not None
                j = i - 1
                while j >= 0 and i - j < 60 and is_insn(lines[j]):  # skip back over instructions
                    j -= 1
                src_lines = []
                while j >= 0 and len(src_lines) < 6 and not is_insn(lines[j]):
                    src_lines.insert(0, lines[j])
                    j -= 1
                return {"file": cand, "source": [l for l in src_lines if l.strip()], "insn": line.strip()}
        return {"file": cand, "source": [], "insn": None}
    return None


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


class Queries:
    """Read-only views computed from guest memory. Shared by live sessions and
    by replays of a recording (both provide ``profile``, ``lens``, ``state`` and
    ``last_stop``)."""

    profile: Any
    lens: Any

    def _require(self, feature: str) -> None:
        if self.lens and self.lens.disabled(feature):
            raise ValueError(f"{lensmod.FEATURES[feature]} is turned off by the "
                             f"'{self.lens.title}' lens")

    def source(self, name: str) -> dict:
        if name not in self.profile.source_files():
            raise ValueError("not a kernel source file")
        with open(os.path.join(self.profile.src, name), errors="replace") as f:
            return {"file": name, "text": f.read()}

    def definition(self, name: str) -> list[dict]:
        """Where a function, type, macro, variable or label is defined."""
        if getattr(self, "_srcindex", None) is None or self._srcindex.root != self.profile.src:
            self._srcindex = SourceIndex(self.profile.src)
        return self._srcindex.find(name, self.profile.source_files())[:20]

    def pagetable(self, pid: int | None, cr3: int | None = None) -> dict:
        self._require("pagetable.tree")
        root = cr3 if cr3 is not None else self.profile.pgdir_for_pid(pid)
        if root is None:
            raise ValueError(f"no page table for pid {pid}")
        return self.profile.walk(root, user_only=False)

    def translate(self, pid: int | None, va: int, cr3: int | None = None) -> dict:
        self._require("pagetable.translate")
        root = cr3 if cr3 is not None else self.profile.pgdir_for_pid(pid)
        if root is None:
            raise ValueError(f"no page table for pid {pid}")
        return self.profile.translate(root, va)

    def physmap(self) -> dict:
        pm = self.profile.physmap()
        if self.lens and self.lens.disabled("physmem.owners"):
            pm["owners"], pm["refs"] = {}, {}
            pm["owners_hidden"] = True
        return pm

    def fs_disk(self) -> dict:
        d = self.profile.fs_disk()
        if self.lens and self.lens.disabled("fs.contents"):
            d["owners"] = {}
            d["contents_hidden"] = True
        return d

    def fs_inode(self, inum: int) -> dict:
        self._require("fs.contents")
        return self.profile.fs.inode_detail(inum)

    def fs_memory(self) -> dict:
        return self.profile.fs_memory()

    def user_stack(self, pid: int) -> dict:
        threads = (self.last_stop or {}).get("threads") if self.state == "stopped" else None
        return self.profile.user_stack(int(pid), threads)


class Session(Queries):
    def __init__(self, profile, cpus: int | None = None, build: bool = True,
                 gdb: str | None = None, stop_at_start: bool = False, lens: "lensmod.Lens | None" = None,
                 record: str | None = None):
        self.profile = profile
        self.lens = None
        self.lens_bps: set[int] = set()
        self.lens_notes: list[str] = []
        if lens is not None:
            self._adopt_lens(lens)
        self.cpus = cpus
        self.do_build = build
        self.gdb_path = gdb or next((p for p in map(shutil.which, profile.gdb_candidates) if p), "gdb")
        self.boot_stop: str | None = "main" if stop_at_start else None  # where a boot stops
        self._boot_tbp: int | None = None      # temporary breakpoint for that stop
        self._bootmap: LineMap | None = None   # source lines of boot code gdb cannot step
        self._boot_step: dict | None = None    # a source-line step in boot code, in progress
        self._bp_seq = 0                       # numbers for breakpoints waiting for a boot
        self.state = "idle"  # idle|building|booting|running|stopped|exited|error
        self._sink: Callable[[dict], Awaitable[None]] = self._noop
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
        self._stopped_evt_obj: asyncio.Event | None = None
        self._transient = 0
        self._tasks: list[asyncio.Task] = []
        self._gen = 0  # incremented on every (re)start; stale callbacks check it
        self._ops_lock_obj: asyncio.Lock | None = None
        self.user_faults: list[dict] = []
        self._to_user: dict | None = None      # pending "run until this process is in user mode"
        self._user_syms: str | None = None     # user program whose symbols gdb has loaded
        self._return_sites: list[int] | None = None
        self.recorder = None                   # a recorder.Recorder while recording
        self.record_path = record              # start recording at boot (--record)
        self._capture: asyncio.Future | None = None

    async def _noop(self, msg: dict) -> None:
        pass

    # Made on first use, inside the event loop: on Python 3.9 an Event or Lock
    # created before asyncio.run() belongs to a different loop.
    @property
    def _stopped_evt(self) -> asyncio.Event:
        if self._stopped_evt_obj is None:
            self._stopped_evt_obj = asyncio.Event()
        return self._stopped_evt_obj

    @property
    def _ops_lock(self) -> asyncio.Lock:
        if self._ops_lock_obj is None:
            self._ops_lock_obj = asyncio.Lock()
        return self._ops_lock_obj

    # Every message for the UI goes through here, so a recording sees all of them.
    @property
    def broadcast(self) -> Callable[[dict], Awaitable[None]]:
        return self._send

    @broadcast.setter
    def broadcast(self, fn: Callable[[dict], Awaitable[None]]) -> None:
        self._sink = fn

    async def _send(self, msg: dict) -> None:
        rec = self.recorder
        if rec is not None and msg.get("type") != "recording":
            rec.on_msg(msg)
        await self._sink(msg)

    # ================================================================ lifecycle
    async def start(self) -> None:
        self._gen += 1
        gen = self._gen
        self.crash = None
        self._log_size = -1
        self._tf_seen = False
        self.last_stop = None
        self.events = []
        self.user_faults = []
        self.console_tail = ""
        self._to_user = None
        self._user_syms = None
        self._return_sites = None
        self._boot_step = None
        self._boot_tbp = None
        self._bootmap = None
        self._regmap = None
        self._pend_all()  # user breakpoints are set again once gdb is up
        self.internal_bps.clear()
        await self.broadcast({"type": "reset"})
        await self._broadcast_bps()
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
        try:
            await self._boot_lines()  # so boot code takes breakpoints by line
        except Exception as e:  # never stop a boot over this
            await self._console(f"[kscope] boot code lines unavailable: {e}\n")
        await self._insert_pending()
        if self.lens:
            await self._apply_lens_gdb()
        if self.record_path and not self.recorder:
            await self.record(True, None if self.record_path == "auto" else self.record_path)
        where = next((b for b in self.profile.boot_stops() if b["id"] == self.boot_stop), None)
        if where and where["location"] is None:  # QEMU has not run a single instruction yet
            await self._console(f"[kscope] stopped at {where['label']}: nothing has run yet\n")
            await self._handle_stop({"reason": "boot", "thread-id": "1", "frame": {}}, gen)
            return
        if where:
            try:
                rec = await self.gdb.cmd(f'-break-insert -t "{where["location"]}"')
                self._boot_tbp = int(rec["results"]["bkpt"]["number"])
            except MIError as e:
                await self._console(f"[kscope] cannot stop at {where['label']}: {e}\n")
        await self._resume("-exec-continue")

    async def stop(self) -> None:
        self._gen += 1
        self._boot_step = None
        self._bootmap = None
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

    async def restart(self, stop_at: str | None = None) -> None:
        if stop_at is not None and stop_at not in [b["id"] for b in self.profile.boot_stops()]:
            raise ValueError(f"unknown boot stop {stop_at!r}")
        self.boot_stop = stop_at
        await self._capture_done()
        await self.stop()
        await self.start()

    async def poweroff(self) -> None:
        """Turn the machine off (QEMU and gdb exit). Breakpoints are kept for the next boot."""
        await self._capture_done()
        await self.stop()
        self.last_stop = None
        self.last_snapshot = None
        self.crash = None
        self._pend_all()
        await self.broadcast({"type": "reset"})
        await self._broadcast_bps()
        await self._console("\n[kscope] powered off\n")
        await self._set_state("off", "powered off: Build & boot starts it again")

    async def shutdown(self) -> None:
        if self.recorder:
            info = await self.record(False)
            print(f"kscope: recording saved to {info['path']}")
        await self.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def _set_state(self, state: str, detail: str = "") -> None:
        self.state = state
        await self.broadcast({"type": "state", "state": state, "detail": detail})

    async def _console(self, text: str) -> None:
        self.console_tail = (self.console_tail + text)[-200_000:]
        await self.broadcast({"type": "console", "data": text})

    # ================================================================ recording
    @property
    def recordings_dir(self) -> str:
        return os.path.join(self.profile.src, ".kscope", "recordings")

    async def record(self, on: bool, path: str | None = None) -> dict | None:
        from .recorder import Recorder
        if on:
            if self.recorder:
                return self.recorder.info()
            if not self.mem:
                raise ValueError("start the kernel first")
            if path is None:
                d = self.recordings_dir
                os.makedirs(d, exist_ok=True)
                gi = os.path.join(d, ".gitignore")
                if not os.path.exists(gi):
                    with open(gi, "w") as f:
                        f.write("# kscope recordings: not part of your code\n*\n")
                path = os.path.join(d, time.strftime("%Y%m%d-%H%M%S") + ".kscope")
            self.recorder = await asyncio.to_thread(Recorder, path, self)
            if self.state == "stopped":
                self._capture = asyncio.ensure_future(
                    asyncio.to_thread(self.recorder.capture, self, self.recorder.nmsgs - 1))
            info = self.recorder.info()
            await self._console(f"[kscope] recording to {path}\n")
            await self.broadcast({"type": "recording", "recording": info})
            return info
        rec = self.recorder
        if not rec:
            return None
        await self._capture_done()
        self.recorder = None
        info = await asyncio.to_thread(rec.close)
        if os.path.dirname(os.path.abspath(info["path"])) == os.path.abspath(self.recordings_dir):
            info["download"] = "/recordings/" + info["name"]
        await self._console(f"[kscope] recording saved: {info['path']} ({info['stops']} stops)\n")
        await self.broadcast({"type": "recording", "recording": None, "saved": info})
        return info

    async def refresh(self) -> None:
        await self._push_snapshot(force=True)

    async def seek(self, i: int):
        raise ValueError("seeking needs a recording (kscope replay FILE)")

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
        self.profile.ncpus_hint = _smp_count(argv)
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
        self.mem = PhysMem(self.ram_path, size, base=self.profile.ram_base)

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
                buf = buf[fault.pop("end", len(buf)):]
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
        if self.profile.has_triple_fault and self._triple_fault_logged() and not self.crash:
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
        rec = await g.cmd("-break-insert *panic")  # exact entry: the message is still in arg0
        self.internal_bps[int(rec["results"]["bkpt"]["number"])] = "panic"
        for grp in sorted(self.trace_groups):
            await g.console(f"kscope-trace {grp} on")

    def _on_gdb_stream(self, kind: str, text: str) -> None:
        pass  # gdb's own chatter; useful for a debug log later

    def _on_exec(self, cls: str, res: dict) -> None:
        if cls == "running":
            if self._transient == 0 and self.state != "running":
                self.state = "running"  # now: a stop record may follow at once
                asyncio.ensure_future(self._set_state("running"))
                asyncio.ensure_future(self.broadcast({"type": "running"}))
        elif cls == "stopped":
            self._stopped_evt.set()
            if self._transient > 0 or self.state == "booting":
                return  # internal stops, and the one from connecting at startup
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
                await self._interrupt()
            return
        if self.state != "stopped":
            return
        await self._capture_done()
        if action == "to_user":
            await self.run_to_user(thread)
            return
        if action in ("step", "next", "finish") and self._in_boot_code(thread):
            if action == "finish":
                raise ValueError("Finish does not work in boot code: there are no call frames to return "
                                 "through yet. Use Next, or set a breakpoint.")
            await self._boot_step_start(thread or 1, action)
            return
        cmds = {"continue": "-exec-continue", "step": "-exec-step", "next": "-exec-next",
                "finish": "-exec-finish", "stepi": "-exec-step-instruction",
                "nexti": "-exec-next-instruction"}
        c = cmds.get(action)
        if not c:
            raise ValueError(f"unknown action {action}")
        if thread is not None and action != "continue":
            c += f" --thread {thread}"
        try:
            await self._resume(c)
        except MIError as e:
            if action not in ("step", "next") or "Cannot find bounds" not in str(e):
                raise
            # no symbols here (firmware, boot ROM): one instruction is the best a step can do
            await self._resume("-exec-step-instruction" + (f" --thread {thread}" if thread is not None else ""))

    # ---------------------------------------------------------- kernel -> user
    async def _user_return_points(self) -> list[int]:
        """Addresses of the instructions that drop to user mode (iretq/sysretq, sret)."""
        if self._return_sites is None:
            sites = []
            for sym, insn in self.profile.user_return_sites:
                try:
                    out = await self.gdb.console(f"x/64i {sym}")
                except MIError:
                    continue
                for line in out.splitlines():
                    m = re.match(r"\s*(?:=>\s*)?0x([0-9a-f]+)\s*<[^>]*>:\s*(\w+)", line)
                    if m and m.group(2) == insn:
                        sites.append(self.profile.map_return_site(int(m.group(1), 16), sym))
                        break
            self._return_sites = sites
        return self._return_sites

    async def run_to_user(self, thread: int | None, pid: int | None = None) -> dict:
        """Continue until a process next returns to user mode, then step once more,
        so the stop is at its first user instruction (in user source, if built with -g)."""
        if self.state != "stopped" or not self.gdb:
            raise ValueError("pause the kernel first")
        cpu = (thread or 1) - 1
        if pid is None:
            cur = self.profile.current_procs()
            addr = cur[cpu] if cpu < len(cur) else 0
            p = self.profile.proc_by_addr(addr) if addr else None
            if p is None:
                raise ValueError(f"CPU {cpu} is in the scheduler, not running a process. Pick a "
                                 f"process in the User Stack tab instead.")
            pid = p["pid"].int()
        root = self.profile.pgdir_for_pid(pid)
        if root is None:
            raise ValueError(f"no page table for pid {pid}")
        sites = await self._user_return_points()
        if not sites:
            raise ValueError("could not find the kernel's return-to-user instructions")
        cond = self.profile.root_condition(root).replace('"', '\\"')
        nums = []
        try:
            for a in sites:
                rec = await self.gdb.cmd(f'-break-insert -c "{cond}" *0x{a:x}')
                nums.append(int(rec["results"]["bkpt"]["number"]))
        except MIError:
            for n in nums:
                await self.gdb.cmd(f"-break-delete {n}")
            raise
        self._to_user = {"bps": nums, "pid": pid, "cond": cond}
        await self._console(f"[kscope] running until pid {pid} returns to user mode\n")
        await self._resume("-exec-continue")
        return {"pid": pid}

    async def _clear_to_user(self) -> None:
        tu, self._to_user = self._to_user, None
        for n in (tu or {}).get("bps", []):
            try:
                await self.gdb.cmd(f"-break-delete {n}")
            except MIError:
                pass

    async def _load_user_symbols(self, thread: dict) -> bool:
        """Let gdb show user source: load the symbols of the program running on this CPU.
        Only one program at a time (they all live at the same addresses)."""
        cur = self.profile.current_procs()
        cpu = thread["cpu"]
        p = self.profile.proc_by_addr(cur[cpu]) if cpu < len(cur) and cur[cpu] else None
        path = self.profile.user_elf(p["name"].str()) if p is not None else None
        if not path or path == self._user_syms:
            return False
        try:
            q = lambda f: '"' + f.replace("\\", "\\\\").replace('"', '\\"') + '"'
            if self._user_syms:
                await self.gdb.console(f"remove-symbol-file {q(self._user_syms)}")
            self._user_syms = None
            await self.gdb.console(f"add-symbol-file {q(path)}")
            self._user_syms = path
            return True
        except MIError as e:
            await self._console(f"[kscope] could not load symbols of {path}: {e}\n")
            return False

    async def _capture_done(self) -> None:
        if self._capture is not None:
            try:
                await self._capture
            except Exception as e:
                await self._console(f"[kscope] recording: {e}\n")
            self._capture = None

    async def _interrupt(self) -> None:
        """Stop the target. gdb can drop an interrupt that arrives while it is
        auto-continuing from a trace breakpoint, so retry until it stops."""
        self._stopped_evt.clear()
        if self.trace_groups:
            await self.gdb.console("kscope-pause on")  # stop at the next trace point
        for attempt in range(5):
            await self.gdb.cmd("-exec-interrupt")
            try:
                await asyncio.wait_for(self._stopped_evt.wait(), 1.0 + attempt)
                if self.trace_groups:
                    await self.gdb.console("kscope-pause off")
                return
            except asyncio.TimeoutError:
                continue
        raise MIError("the target did not stop after repeated interrupts")

    async def _with_stopped(self, fn: Callable[[], Awaitable[Any]]) -> Any:
        """Run fn with the target stopped, resuming afterwards if it was running."""
        async with self._ops_lock:
            if self.state != "running" or not self.gdb:
                return await fn()
            self._transient += 1
            try:
                await self._interrupt()
                result = await fn()
                await self.gdb.cmd("-exec-continue")
                return result
            finally:
                # let the matching *running record arrive before un-suppressing
                await asyncio.sleep(0.05)
                self._transient -= 1

    # ---------------------------------------------------------- breakpoints
    # Breakpoints outlive a reboot: while the machine is off or booting they
    # are "pending" (negative numbers) and are set again once gdb is up.
    async def _broadcast_bps(self) -> None:
        await self.broadcast({"type": "breakpoints", "list": list(self.breakpoints.values())})

    def _live(self) -> bool:
        return self.gdb is not None and self.state in ("running", "stopped")

    def _pending_bp(self, location: str, old: dict | None = None) -> dict:
        self._bp_seq += 1
        file = line = None
        m = re.fullmatch(r"(.+):(\d+)", location.strip())
        if m:
            file, line = m.group(1), int(m.group(2))
        bp = {"number": -1000 - self._bp_seq, "location": location, "file": file, "line": line,
              "func": None, "addr": None, **({k: old.get(k) for k in ("file", "line", "func")} if old else {}),
              "pending": True}
        self.breakpoints[bp["number"]] = bp
        return bp

    def _pend_all(self) -> None:
        """Turn every user breakpoint into a pending one (lens ones are set by the lens)."""
        old = [b for n, b in self.breakpoints.items() if n not in self.lens_bps]
        self.breakpoints.clear()
        self.lens_bps.clear()
        for b in old:
            self._pending_bp(b["location"], b)

    async def _insert_bp(self, location: str) -> dict:
        where = location
        m = re.fullmatch(r"(.+):(\d+)", location.strip())
        boot_addr = self._bootmap.address_of(m.group(1), int(m.group(2))) if (m and self._bootmap) else None
        if boot_addr is not None:
            where = f"*0x{boot_addr:x}"  # boot code: where the line runs, not where it was linked
        esc = where.replace("\\", "\\\\").replace('"', '\\"')
        rec = await self.gdb.cmd(f'-break-insert "{esc}"')
        b = rec["results"]["bkpt"]
        bp = {"number": int(b["number"]), "location": location, "file": b.get("file"),
              "line": int(b["line"]) if b.get("line") else None, "func": b.get("func"),
              "addr": b.get("addr")}
        if boot_addr is not None:
            bp.update(file=m.group(1), line=int(m.group(2)))
        self.breakpoints[bp["number"]] = bp
        return bp

    async def _insert_pending(self) -> None:
        for n, b in list(self.breakpoints.items()):
            if not b.get("pending"):
                continue
            self.breakpoints.pop(n, None)
            try:
                await self._insert_bp(b["location"])
            except MIError as e:
                await self._console(f"[kscope] breakpoint {b['location']} could not be set again: {e}\n")
        await self._broadcast_bps()

    async def break_insert(self, location: str) -> dict:
        if not self._live():
            bp = self._pending_bp(location)
            await self._broadcast_bps()
            return bp
        bp = await self._with_stopped(lambda: self._insert_bp(location))
        await self._broadcast_bps()
        return bp

    async def break_delete(self, number: int) -> None:
        b = self.breakpoints.get(number)
        if b is not None and b.get("pending"):
            self.breakpoints.pop(number, None)
        elif self._live():
            async def go():
                await self.gdb.cmd(f"-break-delete {number}")
                self.breakpoints.pop(number, None)
            await self._with_stopped(go)
        else:
            self.breakpoints.pop(number, None)
        await self._broadcast_bps()

    # ---------------------------------------------------------- boot code
    def _thread_regs(self, thread: int | None) -> dict:
        for t in (self.last_stop or {}).get("threads", []):
            if t["id"] == (thread or 1):
                return t.get("regs") or {}
        return {}

    def _in_boot_code(self, thread: int | None) -> bool:
        return self.profile.boot_mode(self._thread_regs(thread))

    async def _read_regs(self, thread: int) -> dict:
        want = self._regmap
        r = await self.gdb.cmd(f"-data-list-register-values --thread {thread} --frame 0 x "
                               + " ".join(str(i) for i in want.values()))
        inv = {v: k for k, v in want.items()}
        return {inv[int(rv["number"])]: rv["value"] for rv in r["results"]["register-values"]}

    async def _boot_lines(self) -> LineMap:
        """Source lines for boot code, built the first time it is needed."""
        if self._bootmap is not None:
            return self._bootmap
        m = LineMap()
        self._bootmap = m
        info = await asyncio.to_thread(self.profile.boot_debug, self.tmp)
        notes = list(info.get("notes", []))
        for path in info.get("symbol_files", []):
            try:
                await self.gdb.console(f'add-symbol-file "{path}"')
            except MIError as e:
                notes.append(f"cannot load {os.path.basename(path)}: {e}")
        for f, delta, only in info.get("line_files", []):
            try:
                r = await self.gdb.cmd(f'-symbol-list-lines "{f}"')
                m.add(f, [(int(x["pc"], 16), int(x["line"])) for x in r["results"].get("lines", [])],
                      delta, only)
            except (MIError, KeyError, ValueError):
                notes.append(f"no line information for {f}")
        for n in notes:
            await self._console(f"[kscope] boot code: {n}\n")
        m.notes = notes
        return m

    async def _boot_frame(self, regs: dict, gdb_frame: dict) -> dict:
        pc = self.profile.boot_pc(regs)
        frame = {"level": "0", "addr": hex(pc) if pc is not None else gdb_frame.get("addr"), "func": None,
                 "boot": True}
        if pc is None:
            return frame
        loc = (await self._boot_lines()).lookup(pc)
        if loc:
            file, line, delta = loc
            frame.update(file=file, line=str(line))
            if delta and self.profile.syms:
                r = self.profile.syms.lookup(pc - delta)
                frame["func"] = r[0] if r else None
            else:
                frame["func"] = gdb_frame.get("func")
        return self._norm_frame(frame)

    BOOT_STEP_LIMIT = 3000

    async def _boot_step_start(self, thread: int, action: str) -> None:
        regs = self._thread_regs(thread)
        here = (await self._boot_lines()).line_at(self.profile.boot_pc(regs))
        self._boot_step = {"thread": thread, "action": action, "start": here, "n": 0, "tbp": None}
        await self._boot_step_go(regs)

    async def _boot_step_go(self, regs: dict) -> None:
        """One more instruction of a source-line step in boot code. "next" runs
        over a call by stopping at its return address."""
        bs = self._boot_step
        bs["n"] += 1
        self._stopped_evt.clear()
        if bs["action"] == "next":
            pc = self.profile.boot_pc(regs)
            try:
                r = await self.gdb.cmd(f"-data-read-memory-bytes 0x{pc:x} 16")
                code = bytes.fromhex(r["results"]["memory"][0]["contents"])
            except (MIError, KeyError, IndexError, ValueError):
                code = b""
            n = x86_call_len(code, self.profile.boot_bits(regs)) if code else None
            if n:
                rec = await self.gdb.cmd(f"-break-insert -t *0x{pc + n:x}")
                bs["tbp"] = int(rec["results"]["bkpt"]["number"])
                await self.gdb.cmd("-exec-continue")
                return
        await self.gdb.cmd(f"-exec-step-instruction --thread {bs['thread']}")

    async def _boot_step_more(self, res: dict, thread: int) -> bool:
        """Called at a stop during a boot step: keep going (True) or report it."""
        bs = self._boot_step
        bkpt = res.get("bkptno")
        ours = res.get("reason") == "end-stepping-range" or (
            bs["tbp"] is not None and bkpt is not None and int(bkpt) == bs["tbp"])
        if bs["tbp"] is not None and not (bkpt is not None and int(bkpt) == bs["tbp"]):
            try:
                await self.gdb.cmd(f"-break-delete {bs['tbp']}")
            except MIError:
                pass
        bs["tbp"] = None
        if not ours or thread != bs["thread"]:
            self._boot_step = None
            return False
        regs = await self._read_regs(thread)
        if bs["start"] is not None and bs["n"] < self.BOOT_STEP_LIMIT and self.profile.boot_mode(regs):
            here = (await self._boot_lines()).line_at(self.profile.boot_pc(regs))
            if here is None or here == bs["start"]:
                await self._boot_step_go(regs)
                return True
        bs["done"] = True
        return False

    TRACE_GROUPS = ("syscalls", "switches", "traps")

    # ---------------------------------------------------------- lenses
    def _adopt_lens(self, lens: "lensmod.Lens | None") -> None:
        self.lens = lens
        self.profile.extra_hints = [(h["match"], h["text"]) for h in (lens.hints if lens else [])]

    async def _apply_lens_gdb(self) -> None:
        """Set the lens's breakpoints and trace groups (target may be running)."""
        self.lens_notes = []
        for n in list(self.lens_bps):
            if n in self.breakpoints:
                try:
                    await self.break_delete(n)
                except MIError:
                    pass
        self.lens_bps.clear()
        if not self.lens:
            await self.broadcast({"type": "lens", **self.lens_info()})
            return
        for loc in self.lens.breakpoints:
            try:
                bp = await self.break_insert(loc)
                bp["lens"] = True
                self.lens_bps.add(bp["number"])
            except MIError as e:
                self.lens_notes.append(f"breakpoint {loc} not set yet: {e} (fine if you have not written it yet)")
        for g in self.lens.trace:
            if g not in self.trace_groups:
                try:
                    await self.set_trace(g, True)
                except (MIError, ValueError) as e:
                    self.lens_notes.append(f"trace {g}: {e}")
        await self.broadcast({"type": "lens", **self.lens_info()})

    async def set_lens(self, name: str | None) -> dict:
        lens = lensmod.resolve(self.profile.src, name) if name else None
        if lens and lens.profile and lens.profile != self.profile.name:
            raise ValueError(f"lens '{lens.title}' is for {lens.profile}, not {self.profile.name}")
        self._adopt_lens(lens)
        if self.gdb and self.state in ("running", "stopped"):
            await self._apply_lens_gdb()
        else:
            await self.broadcast({"type": "lens", **self.lens_info()})
        return self.lens_info()

    def lens_info(self) -> dict:
        try:
            available = sorted(lensmod.discover(self.profile.src))
        except OSError:
            available = []
        if self.lens and self.lens.id not in available:
            available.append(self.lens.id)
        return {"lens": self.lens.to_json() if self.lens else None, "available": available,
                "notes": self.lens_notes, "features": lensmod.FEATURES}

    async def _eval_watches(self, thread: int) -> list[dict]:
        if not self.lens or not self.lens.watch or not self.gdb:
            return []
        out = []
        for expr in self.lens.watch[:20]:
            try:
                out.append({"expr": expr, "value": await self._gdb_eval(expr, thread, 0)})
            except (MIError, ValueError) as e:
                out.append({"expr": expr, "error": str(e)})
        return out

    async def set_trace(self, group: str, on: bool) -> list[str]:
        if group not in self.TRACE_GROUPS:
            raise ValueError(f"unknown trace group {group!r}")
        if on:
            self._require(f"timeline.{group}")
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
        thread = int(res.get("thread-id", 1) or 1)
        bkpt = res.get("bkptno")
        boot_note = None
        if self._boot_step:
            try:
                if await self._boot_step_more(res, thread):
                    return
            except MIError:
                pass
            bs, self._boot_step = self._boot_step, None
            if bs and bs.get("done"):
                res = {**res, "reason": "end-stepping-range"}
                if bs["n"] >= self.BOOT_STEP_LIMIT:
                    boot_note = (f"stopped after {bs['n']} instructions without reaching another source "
                                 f"line (a loop?)")
        if self._boot_tbp is not None and bkpt is not None and int(bkpt) == self._boot_tbp:
            res = {**res, "reason": "boot"}
            self._boot_tbp = None
        entered_user, self._stepping_to_user = getattr(self, "_stepping_to_user", False), False
        if self._to_user:
            tu = self._to_user
            if bkpt and int(bkpt) in tu["bps"] and not tu.get("landing"):
                # at iretq/sysretq/sret of the right process: one more instruction
                await self._clear_to_user()
                self._stopped_evt.clear()
                reg = self.profile.user_entry_reg
                if reg is None:
                    self._stepping_to_user = True
                    await self.gdb.cmd(f"-exec-step-instruction --thread {thread}")
                    return
                # gdb single-steps RISC-V in software and cannot follow sret, so
                # stop at the user pc it will jump to (sepc) instead
                try:
                    v = (await self.gdb.cmd(f'-data-evaluate-expression --thread {thread} "${reg}"'))
                    target = int(v["results"]["value"].split()[0], 0)
                    rec = await self.gdb.cmd(f'-break-insert -c "{tu["cond"]}" *0x{target:x}')
                    self._to_user = {**tu, "bps": [int(rec["results"]["bkpt"]["number"])], "landing": True}
                    await self.gdb.cmd("-exec-continue")
                    return
                except (MIError, ValueError, IndexError):
                    pass  # fall through and report this stop
            else:
                entered_user = bool(bkpt and int(bkpt) in tu["bps"])
                await self._clear_to_user()
        await self._set_state("stopped")
        stop = {"reason": res.get("reason", "?"), "thread": thread,
                "frame": self._norm_frame(res.get("frame", {})), "bkptno": res.get("bkptno")}
        if boot_note:
            stop["note"] = boot_note
        try:
            stop["threads"] = await self._threads_detail()
            me = next((t for t in stop["threads"] if t["id"] == thread), None)
            if me and (me.get("boot_frame") or not stop["frame"].get("addr")):
                stop["frame"] = me["frame"]
            if me and self.profile.user_mode(me["regs"]) and await self._load_user_symbols(me):
                stop["threads"] = await self._threads_detail()  # again, now with user symbols
                stop["frame"] = next((t["frame"] for t in stop["threads"] if t["id"] == thread), stop["frame"])
        except MIError as e:
            stop["threads"] = []
            stop["error"] = str(e)
        if gen != self._gen:
            return
        await self._push_snapshot(force=True)
        procs = (self.last_snapshot or {}).get("procs", [])
        for t in stop["threads"]:
            t["pt_root"] = self.profile.pt_root_from_regs(t["regs"])
            t["reg_notes"] = self.profile.reg_notes(t["regs"], procs)
            t["user"] = self.profile.user_mode(t["regs"])
            t["mode"] = self.profile.cpu_mode(t["regs"])
            t["boot"] = self.profile.boot_stage(t["regs"], [f.get("func") for f in t.get("bt", [])])
        stop["watch"] = await self._eval_watches(thread)
        bk = int(stop["bkptno"]) if stop.get("bkptno") else None
        if bk is not None and bk < 0:  # an internal trace point stopped for a pause request
            stop["reason"] = "signal-received"
        if entered_user:
            stop["reason"] = "entered-user-mode"
        if self.profile.has_triple_fault and self._triple_fault_logged():
            stop["reason"] = "triple-fault"
            self.crash = self._triple_fault_report(stop.get("threads"), thread - 1)
            await self.broadcast({"type": "crash", "crash": self.crash})
        elif bk in self.internal_bps and self.internal_bps[bk] == "panic":
            stop["reason"] = "kernel-panic"
            self.crash = await self._panic_report(thread, stop)
            await self.broadcast({"type": "crash", "crash": self.crash})
        self.last_stop = stop
        await self.broadcast({"type": "stopped", "stop": stop})
        if self.recorder:
            self._capture = asyncio.ensure_future(
                asyncio.to_thread(self.recorder.capture, self, self.recorder.nmsgs - 1))

    async def _threads_detail(self) -> list[dict]:
        g = self.gdb
        rec = await g.cmd("-thread-info")
        threads = rec["results"].get("threads", [])
        if not getattr(self, "_regmap", None):
            names = (await g.cmd("-data-list-register-names"))["results"]["register-names"]
            order = {n: k for k, n in enumerate(self.profile.reg_names)}
            self._regmap = dict(sorted(((n, i) for i, n in enumerate(names) if n in order),
                                       key=lambda x: order[x[0]]))
        want = self._regmap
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
                if self.profile.boot_mode(entry["regs"]):
                    # gdb thinks this is 64-bit code and has no lines for it: use ours,
                    # and drop the backtrace (it cannot unwind 16/32-bit frames)
                    entry["frame"] = await self._boot_frame(entry["regs"], entry["frame"])
                    entry["bt"] = [entry["frame"]]
                    entry["boot_frame"] = True
            except MIError as e:
                entry["error"] = str(e)
            out.append(entry)
        return out

    async def _panic_report(self, thread: int, stop: dict) -> dict:
        g = self.gdb
        msg = "?"
        try:
            v = (await g.cmd(f'-data-evaluate-expression --thread {thread} --frame 0 '
                             f'"(char*)${self.profile.arg0_reg}"'))["results"]["value"]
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

        async def ev(expr: str, level: int):
            try:
                r = await g.cmd(f'-data-evaluate-expression --thread {thread} --frame {level} "{expr}"')
                return int(r["results"]["value"].split()[0], 0)
            except (MIError, ValueError, IndexError):
                return None

        trap = await self.profile.panic_trap(bt, th["regs"] if th else {}, ev)
        if trap:
            pc = trap.get("pc")
            if pc is not None:
                if self.profile.syms:
                    trap["pc_sym"] = self.profile.syms.fmt(pc)
                loc = await self._addr_to_line(pc)
                if loc:
                    trap["pc_loc"] = loc
                    report["fault_origin"] = loc
            report["trap"] = trap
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
            if root is not None:
                self.profile.user_fault_walk(fault, root)
        except (BadAddress, KeyError):
            pass
        fault["source"] = _asm_context(self.profile.src, fault.get("name") or "", fault["pc"])
        fault["time"] = time.time()
        self.user_faults = ([fault] + self.user_faults)[:20]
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

    async def _gdb_eval(self, expr: str, thread: int | None, frame: int | None) -> str:
        """Evaluate a gdb expression. If it uses a per-CPU (__thread) variable gdb
        cannot see, such as xv6-x86_64's `proc`, retry with $myproc()/$mycpu()."""
        if re.search(r"\$_shell\b", expr):
            raise ValueError("expressions may not run host commands")
        opts = (f" --thread {thread}" if thread is not None else "") + (f" --frame {frame}" if frame is not None else "")

        async def run(e: str) -> str:
            esc = e.replace("\\", "\\\\").replace('"', '\\"')
            return (await self.gdb.cmd(f'-data-evaluate-expression{opts} "{esc}"'))["results"]["value"]
        try:
            return await run(expr)
        except MIError as e:
            if "thread-local" not in str(e):
                raise
            alt = re.sub(r"(?<![\w.>$])(?<!struct )\b(proc|cpu)\b(?!\s*\()", r"$my\1()", expr)
            if alt == expr:
                raise
            return f"{await run(alt)}    [as {alt}: proc and cpu are per-CPU variables]"

    async def evaluate(self, expr: str, thread: int | None, frame: int | None) -> str:
        self._require("cpu.eval")
        if self.state != "stopped":
            raise ValueError("pause the kernel to evaluate expressions")
        return await self._gdb_eval(expr, thread, frame)

    def hello(self) -> dict:
        """Everything a newly connected client needs."""
        return {
            "type": "hello",
            "profile": {"name": self.profile.name, "title": self.profile.title, "src": self.profile.src,
                        "states": self.profile.state_names() if self.layout else [],
                        "pt_levels": self.profile.fmt.levels, "pt_format": self.profile.fmt.name,
                        "pt_shifts": self.profile.fmt.shifts, "va_bits": self.profile.fmt.va_bits},
            **self.lens_info(),
            "state": self.state,
            "boot_stops": [{"id": b["id"], "label": b["label"]} for b in self.profile.boot_stops()],
            "boot_stop": self.boot_stop,
            "files": self.profile.source_files(),
            "file_groups": self.profile.source_groups(),
            "console": self.console_tail,
            "stop": self.last_stop,
            "snapshot": self.last_snapshot,
            "crash": self.crash,
            "user_faults": self.user_faults,
            "recording": self.recorder.info() if self.recorder else None,
            "events": self.events[-5000:],
            "breakpoints": list(self.breakpoints.values()),
            "trace": sorted(self.trace_groups),
            "trace_available": ["syscalls", "switches", "traps"],
            "syscall_names": self.profile.syscall_names,
        }
