"""Minimal asynchronous GDB/MI client (no third-party dependencies).

gdb is started with ``-i=mi3``. Commands are sent with a numeric token and the
matching ``^done``/``^error`` result record resolves the awaiting future.
Asynchronous records (``*stopped``, ``*running``, ``=...``) and stream output
are delivered to callbacks.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any, Callable


class MIError(Exception):
    pass


# ---------------------------------------------------------------- parser

_C_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "e": "\x1b", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


def _parse_cstring(s: str, i: int) -> tuple[str, int]:
    assert s[i] == '"'
    i += 1
    out = []
    raw = bytearray()
    while i < len(s):
        c = s[i]
        if c == '"':
            break
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n in "01234567":
                m = re.match(r"[0-7]{1,3}", s[i + 1:])
                raw.append(int(m.group(0), 8) & 0xFF)
                i += 1 + len(m.group(0))
                continue
            if raw:
                out.append(raw.decode("utf-8", "replace"))
                raw = bytearray()
            out.append(_C_ESCAPES.get(n, n))
            i += 2
            continue
        if raw:
            out.append(raw.decode("utf-8", "replace"))
            raw = bytearray()
        out.append(c)
        i += 1
    if raw:
        out.append(raw.decode("utf-8", "replace"))
    return "".join(out), i + 1


def _parse_value(s: str, i: int) -> tuple[Any, int]:
    c = s[i]
    if c == '"':
        return _parse_cstring(s, i)
    if c == "{":
        return _parse_results(s, i + 1, "}")
    if c == "[":
        i += 1
        items: list = []
        if s[i] == "]":
            return items, i + 1
        # list of values or list of results
        is_results = re.match(r"[A-Za-z_][\w-]*=", s[i:]) is not None
        while True:
            if is_results:
                key_m = re.match(r"([A-Za-z_][\w-]*)=", s[i:])
                i += key_m.end()
                v, i = _parse_value(s, i)
                items.append({key_m.group(1): v})
            else:
                v, i = _parse_value(s, i)
                items.append(v)
            if s[i] == ",":
                i += 1
                continue
            if s[i] == "]":
                return items, i + 1
            raise MIError(f"bad MI list at {i}: {s[i:i+20]!r}")
    raise MIError(f"bad MI value at {i}: {s[i:i+20]!r}")


def _parse_results(s: str, i: int, end: str | None) -> tuple[dict, int]:
    out: dict = {}
    while i < len(s):
        if end and s[i] == end:
            return out, i + 1
        m = re.match(r"([A-Za-z_][\w-]*)=", s[i:])
        if not m:
            raise MIError(f"bad MI result at {i}: {s[i:i+20]!r}")
        i += m.end()
        v, i = _parse_value(s, i)
        k = m.group(1)
        if k in out:  # repeated keys (e.g. frame lists in some outputs)
            if not isinstance(out[k], list) or not out.get(f"__multi_{k}"):
                out[k] = [out[k]]
                out[f"__multi_{k}"] = True
            out[k].append(v)
        else:
            out[k] = v
        if i < len(s) and s[i] == ",":
            i += 1
    return out, i


def parse_line(line: str) -> dict | None:
    """Parse one MI output line into a record dict."""
    if not line or line.startswith("(gdb)"):
        return None
    m = re.match(r"(\d*)([\^*+=~@&])", line)
    if not m:
        return {"type": "raw", "payload": line}
    token = int(m.group(1)) if m.group(1) else None
    kind = m.group(2)
    rest = line[m.end():]
    if kind in "~@&":
        text, _ = _parse_cstring(rest, 0) if rest.startswith('"') else (rest, 0)
        return {"type": {"~": "console", "@": "target", "&": "log"}[kind], "payload": text}
    cm = re.match(r"([\w-]+)", rest)
    cls = cm.group(1) if cm else ""
    rest = rest[len(cls):]
    results = {}
    if rest.startswith(","):
        try:
            results, _ = _parse_results(rest, 1, None)
        except MIError:
            results = {"__unparsed": rest[1:]}
    rtype = {"^": "result", "*": "exec", "+": "status", "=": "notify"}[kind]
    return {"type": rtype, "token": token, "class": cls, "results": results}


# ---------------------------------------------------------------- client

class GdbMI:
    def __init__(self, argv: list[str], cwd: str | None = None, env: dict | None = None,
                 preexec_fn=None):
        self.preexec_fn = preexec_fn
        self.argv = argv
        self.cwd = cwd
        self.env = env
        self.proc: asyncio.subprocess.Process | None = None
        self._token = 0
        self._pending: dict[int, tuple[asyncio.Future, list[str]]] = {}
        self._reader_task: asyncio.Task | None = None
        self._lock = asyncio.Lock()
        self.on_exec: Callable[[str, dict], None] | None = None  # (class, results)
        self.on_notify: Callable[[str, dict], None] | None = None
        self.on_stream: Callable[[str, str], None] | None = None  # (kind, text)
        self.on_exit: Callable[[], None] | None = None

    async def start(self) -> None:
        self.proc = await asyncio.create_subprocess_exec(
            *self.argv,
            cwd=self.cwd,
            env=self.env,
            preexec_fn=self.preexec_fn,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            limit=64 * 1024 * 1024,
        )
        self._reader_task = asyncio.create_task(self._reader())

    async def _reader(self) -> None:
        assert self.proc and self.proc.stdout
        while True:
            raw = await self.proc.stdout.readline()
            if not raw:
                break
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            try:
                rec = parse_line(line)
            except Exception:  # never let a parse error kill the reader
                rec = {"type": "raw", "payload": line}
            if rec is None:
                continue
            t = rec["type"]
            if t == "result":
                tok = rec["token"]
                if tok in self._pending:
                    fut, _stream = self._pending.pop(tok)
                    rec["stream"] = "".join(_stream)
                    if not fut.done():
                        fut.set_result(rec)
            elif t in ("console", "log", "target"):
                # attribute console output to the most recent pending command
                if self._pending and t == "console":
                    tok = max(self._pending)
                    self._pending[tok][1].append(rec["payload"])
                if self.on_stream:
                    self.on_stream(t, rec["payload"])
            elif t == "exec":
                if self.on_exec:
                    self.on_exec(rec["class"], rec["results"])
            elif t == "notify":
                if self.on_notify:
                    self.on_notify(rec["class"], rec["results"])
            elif t == "raw":
                if self.on_stream:
                    self.on_stream("raw", rec["payload"] + "\n")
        for fut, _ in self._pending.values():
            if not fut.done():
                fut.set_exception(MIError("gdb exited"))
        self._pending.clear()
        if self.on_exit:
            self.on_exit()

    async def cmd(self, command: str, timeout: float | None = 30.0) -> dict:
        """Send an MI command; return the result record. Raises MIError on ^error."""
        if not self.proc or self.proc.returncode is not None:
            raise MIError("gdb is not running")
        if "\n" in command or "\r" in command:
            # one MI command per line: a newline would smuggle in a second command
            raise MIError("command may not contain line breaks")
        self._token += 1
        tok = self._token
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[tok] = (fut, [])
        self.proc.stdin.write(f"{tok}{command}\n".encode())
        await self.proc.stdin.drain()
        rec = await asyncio.wait_for(fut, timeout) if timeout else await fut
        if rec["class"] == "error":
            raise MIError(rec["results"].get("msg", "error"))
        return rec

    async def console(self, command: str, timeout: float | None = 30.0) -> str:
        """Run a CLI command through MI and return its console output."""
        esc = command.replace("\\", "\\\\").replace('"', '\\"')
        rec = await self.cmd(f'-interpreter-exec console "{esc}"', timeout)
        return rec.get("stream", "")

    async def close(self) -> None:
        if self.proc and self.proc.returncode is None:
            try:
                self.proc.stdin.write(b"-gdb-exit\n")
                await self.proc.stdin.drain()
                await asyncio.wait_for(self.proc.wait(), 2)
            except Exception:
                self.proc.kill()
