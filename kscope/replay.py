"""Replay a recording: the same web UI, driven by a saved session.

``ReplaySession`` offers the interface the server expects from a live
``Session``. Instead of running a kernel it moves a cursor through the
recorded "moments" (every stop, and every process-table change while the
kernel ran), rebuilds what the UI had been sent up to that point, and
serves memory views from the RAM saved at the most recent stop.
"""

from __future__ import annotations

import os
import re
import shutil
import struct
import tempfile
from typing import Any, Awaitable, Callable

from . import lens as lensmod
from .memview import Layout
from .profiles import PROFILES
from .recorder import Recording, RecordingError, SnapMem
from .session import Queries

NOT_LIVE = "this is a recording: there is no live kernel to {}"


def _fold(messages: list, upto: int) -> dict:
    """What a client would know after messages[0..upto]."""
    st: dict[str, Any] = {"state": "idle", "detail": "", "stop": None, "snapshot": None, "crash": None,
                          "events": [], "breakpoints": [], "trace": [], "console": "", "user_faults": [],
                          "lens": None}
    for _t, m in messages[:upto + 1]:
        k = m.get("type")
        if k == "hello":
            st.update(state=m.get("state", "idle"), stop=m.get("stop"), snapshot=m.get("snapshot"),
                      crash=m.get("crash"), events=list(m.get("events") or []),
                      breakpoints=m.get("breakpoints") or [], trace=m.get("trace") or [],
                      console=m.get("console") or "", user_faults=list(m.get("user_faults") or []),
                      lens={x: m.get(x) for x in ("lens", "available", "notes", "features")})
        elif k == "reset":
            st.update(stop=None, snapshot=None, crash=None, events=[], breakpoints=[], user_faults=[],
                      console="")
        elif k == "state":
            st["state"], st["detail"] = m.get("state"), m.get("detail", "")
        elif k == "stopped":
            st["stop"] = m.get("stop")
        elif k == "snapshot":
            st["snapshot"] = m.get("snapshot")
        elif k == "crash":
            st["crash"] = m.get("crash")
        elif k == "user-fault":
            st["user_faults"] = ([m.get("fault")] + st["user_faults"])[:20]
        elif k == "console":
            st["console"] = (st["console"] + m.get("data", ""))[-200_000:]
        elif k == "events":
            st["events"] = (st["events"] + m.get("events", []))[-20000:]
        elif k == "breakpoints":
            st["breakpoints"] = m.get("list", [])
        elif k == "trace":
            st["trace"] = m.get("groups", [])
        elif k == "lens":
            st["lens"] = {x: m.get(x) for x in ("lens", "available", "notes", "features")}
    return st


def _moments(messages: list) -> list[dict]:
    out = []
    t0 = messages[0][0] if messages else 0
    state = None

    def stop_label(s):
        f = (s or {}).get("frame") or {}
        where = f.get("func") or f.get("addr") or "?"
        if f.get("file"):
            where += f" at {f['file']}:{f.get('line')}"
        return f"{(s or {}).get('reason', 'stop')}: {where}"

    for i, (t, m) in enumerate(messages):
        k = m.get("type")
        if k in ("state", "hello"):
            state = m.get("state")
        if i == 0:
            if state == "stopped" and m.get("stop"):  # recording began while stopped
                out.append({"msg": 0, "t": 0, "kind": "stop", "label": stop_label(m["stop"])})
            else:
                out.append({"msg": 0, "t": 0, "kind": "start", "label": "start of recording"})
        elif k == "stopped":
            out.append({"msg": i, "t": round(t - t0, 3), "kind": "stop", "label": stop_label(m.get("stop"))})
        elif k == "snapshot" and state == "running":
            sn = m.get("snapshot") or {}
            procs = [p for p in sn.get("procs", []) if "pid" in p]
            run = ", ".join(f"{p['name']}({p['pid']})" for p in procs if p.get("state") == "RUNNING")
            out.append({"msg": i, "t": round(t - t0, 3), "kind": "running",
                        "label": f"running: {len(procs)} processes" + (f"; on CPUs: {run}" if run else "")})
        elif k == "crash" and m.get("crash"):
            out.append({"msg": i, "t": round(t - t0, 3), "kind": "crash",
                        "label": (m["crash"] or {}).get("title", "crash")})
        elif k == "user-fault":
            f = m.get("fault") or {}
            out.append({"msg": i, "t": round(t - t0, 3), "kind": "fault",
                        "label": f"user fault: pid {f.get('pid')} {f.get('name', '')}"})
    return out


class ReplaySession(Queries):
    recorder = None

    def __init__(self, path: str):
        self.rec = Recording(path)
        meta = self.rec.meta
        cls = PROFILES.get(meta.get("profile"))
        if cls is None:
            raise RecordingError(f"unknown profile {meta.get('profile')!r} in the recording")
        self.tmp = tempfile.mkdtemp(prefix="kscope-replay-")
        name = re.sub(r"[^\w.-]", "_", os.path.basename(str(meta.get("src_name") or ""))).strip(".") or "src"
        tree = os.path.join(self.tmp, name)
        os.makedirs(tree)
        self.rec.extract_tree(tree)
        self.profile = cls(tree)
        self.profile.ncpus_hint = meta.get("ncpus_hint")
        if os.path.exists(self.profile.kernel_elf):
            try:
                self.profile.load_symbols()
            except (ValueError, IndexError, OSError, struct.error):
                pass  # symbols only make the views nicer
        self.layout = Layout(self.rec.layout) if self.rec.layout else None
        self.lens = None
        if meta.get("lens"):
            d = {k: v for k, v in meta["lens"].items() if k in lensmod.Lens.__dataclass_fields__}
            self.lens = lensmod.Lens(**d)
            self.profile.extra_hints = [(h["match"], h["text"]) for h in self.lens.hints]
        self.moments = _moments(self.rec.messages)
        self.broadcast: Callable[[dict], Awaitable[None]] = self._noop
        self.cursor = -1
        self.view: dict = {}
        self.capture_index: int | None = None
        self._seek(len(self.moments) - 1)

    async def _noop(self, msg: dict) -> None:
        pass

    # ------------------------------------------------------------ the cursor
    @property
    def state(self) -> str:
        return self.view.get("state", "idle")

    @property
    def last_stop(self) -> dict | None:
        return self.view.get("stop")

    def _seek(self, i: int) -> None:
        i = max(0, min(i, len(self.moments) - 1))
        self.cursor = i
        mo = self.moments[i]
        self.view = _fold(self.rec.messages, mo["msg"])
        ci = None
        for k, c in enumerate(self.rec.captures):
            if c["msg"] <= mo["msg"]:
                ci = k
        self.capture_index = ci
        if ci is not None and self.layout:
            self.profile.attach(SnapMem(self.rec, ci), self.layout)
            img = self.rec.disk_image(ci)
            if img:
                with open(self.profile.fs_image, "wb") as f:
                    f.write(img)
        else:
            self.profile.mem = None

    def memory_status(self) -> dict:
        ci = self.capture_index
        if ci is None:
            return {"available": False, "text": "no memory saved yet at this point (memory is saved at every stop)"}
        cap = self.rec.captures[ci]
        mo = self.moments[self.cursor]
        # fresh if nothing ran between the capture and this moment
        fresh = not any(m["kind"] == "running" and cap["msg"] < m["msg"] <= mo["msg"] for m in self.moments)
        return {"available": True, "fresh": fresh, "t": cap["t"],
                "text": "memory as saved at this stop" if fresh else
                f"memory as saved at the last stop (t={cap['t']:.1f}s); the kernel has run since"}

    async def seek(self, i: int) -> dict:
        self._seek(int(i))
        await self.broadcast(self.hello())
        return {"cursor": self.cursor}

    async def run_control(self, action: str, thread: int | None = None) -> None:
        cur = self.cursor
        if action == "continue":
            nxt = next((k for k in range(cur + 1, len(self.moments)) if self.moments[k]["kind"] != "running"), None)
        elif action in ("step", "next", "finish", "stepi", "nexti", "forward"):
            nxt = cur + 1
        elif action == "back":
            nxt = cur - 1
        elif action == "back_stop":
            nxt = next((k for k in range(cur - 1, -1, -1) if self.moments[k]["kind"] != "running"), 0)
        elif action == "pause":
            return
        elif action == "to_user":
            raise ValueError(NOT_LIVE.format("step into"))
        else:
            raise ValueError(f"unknown action {action}")
        if nxt is not None and 0 <= nxt < len(self.moments):
            await self.seek(nxt)

    # ------------------------------------------------------------ what the server calls
    def hello(self) -> dict:
        v = self.view
        lens = v.get("lens") or {}
        p = self.profile
        return {
            "type": "hello",
            "profile": {"name": p.name, "title": p.title, "src": self.rec.meta.get("src_name"),
                        "states": p.state_names() if self.layout else [],
                        "pt_levels": p.fmt.levels, "pt_format": p.fmt.name,
                        "pt_shifts": p.fmt.shifts, "va_bits": p.fmt.va_bits},
            "lens": lens.get("lens"), "available": [lens["lens"]["id"]] if lens.get("lens") else [],
            "notes": lens.get("notes") or [],
            "features": lensmod.FEATURES,
            "state": v["state"], "detail": v.get("detail", ""),
            "files": p.source_files(),
            "file_groups": p.source_groups(),
            "console": v["console"], "stop": v["stop"], "snapshot": v["snapshot"],
            "crash": v["crash"], "user_faults": v["user_faults"], "recording": None,
            "events": v["events"][-5000:], "breakpoints": v["breakpoints"], "trace": v["trace"],
            "trace_available": [], "syscall_names": p.syscall_names,
            "replay": {"file": os.path.basename(self.rec.path), "meta": self.rec.meta,
                       "moments": self.moments, "cursor": self.cursor, "memory": self.memory_status()},
        }

    def _need_mem(self) -> None:
        if self.profile.mem is None:
            raise ValueError("no memory was saved before this point of the recording; "
                             "move to a stop")

    def pagetable(self, pid, cr3=None):
        self._need_mem()
        return super().pagetable(pid, cr3)

    def translate(self, pid, va, cr3=None):
        self._need_mem()
        return super().translate(pid, va, cr3)

    def physmap(self):
        self._need_mem()
        return super().physmap()

    def fs_memory(self):
        self._need_mem()
        return super().fs_memory()

    def user_stack(self, pid):
        self._need_mem()
        return super().user_stack(pid)

    async def evaluate(self, expr, thread, frame):
        raise ValueError(NOT_LIVE.format("evaluate expressions in"))

    async def break_insert(self, location):
        raise ValueError(NOT_LIVE.format("set breakpoints in"))

    async def break_delete(self, number):
        raise ValueError(NOT_LIVE.format("change breakpoints in"))

    async def set_trace(self, group, on):
        raise ValueError(NOT_LIVE.format("trace"))

    async def set_lens(self, name):
        raise ValueError("the lens of a recording is the one it was recorded with")

    async def console_input(self, data):
        pass

    async def run_to_user(self, thread, pid=None):
        raise ValueError(NOT_LIVE.format("step into"))

    async def restart(self, stop_at=None):
        await self.seek(0)

    async def poweroff(self):
        raise ValueError(NOT_LIVE.format("power off"))

    async def refresh(self):
        await self.broadcast(self.hello())

    async def record(self, on: bool):
        raise ValueError("this is already a recording")

    async def start(self) -> None:
        pass

    async def shutdown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)
