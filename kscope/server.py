"""HTTP + WebSocket server: serves the web UI and bridges it to a Session."""

from __future__ import annotations

import asyncio
import json
import os
import traceback

from aiohttp import WSMsgType, web

from .session import Session

WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
_JS_SAFE = (1 << 53) - 1


def _js(o):
    """Make data JSON-safe for JavaScript: 64-bit integers become hex strings."""
    if isinstance(o, bool) or o is None:
        return o
    if isinstance(o, int):
        if -_JS_SAFE <= o <= _JS_SAFE:
            return o
        return hex(o & 0xFFFFFFFFFFFFFFFF) if o > 0 else "-" + hex(-o)
    if isinstance(o, dict):
        return {str(k): _js(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_js(v) for v in o]
    return o


def dumps(o) -> str:
    return json.dumps(_js(o), default=str)


class Server:
    def __init__(self, session: Session):
        self.session = session
        self.clients: set[web.WebSocketResponse] = set()
        session.broadcast = self.broadcast

    async def broadcast(self, msg: dict) -> None:
        if not self.clients:
            return
        data = dumps(msg)
        dead = []
        for ws in list(self.clients):
            try:
                await ws.send_str(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)

    async def ws_handler(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse(heartbeat=20, max_msg_size=64 * 1024 * 1024)
        await ws.prepare(request)
        self.clients.add(ws)
        await ws.send_str(dumps(self.session.hello()))
        try:
            async for msg in ws:
                if msg.type != WSMsgType.TEXT:
                    continue
                try:
                    req = json.loads(msg.data)
                except ValueError:
                    continue
                asyncio.create_task(self._handle(ws, req))
        finally:
            self.clients.discard(ws)
        return ws

    async def _handle(self, ws: web.WebSocketResponse, req: dict) -> None:
        rid = req.get("id")
        s = self.session
        cmd = req.get("cmd")
        a = req.get("args") or {}
        try:
            if cmd == "run":
                await s.run_control(a["action"], a.get("thread"))
                result = None
            elif cmd == "console":
                await s.console_input(a["data"])
                result = None
            elif cmd == "source":
                result = s.source(a["file"])
            elif cmd == "break":
                result = await s.break_insert(a["location"])
            elif cmd == "unbreak":
                await s.break_delete(int(a["number"]))
                result = None
            elif cmd == "trace":
                result = await s.set_trace(a["group"], bool(a["on"]))
            elif cmd == "pagetable":
                result = await asyncio.to_thread(s.pagetable, a.get("pid"), a.get("cr3"))
            elif cmd == "translate":
                va = a["va"]
                va = int(va, 0) if isinstance(va, str) else int(va)
                result = await asyncio.to_thread(s.translate, a.get("pid"), va, a.get("cr3"))
            elif cmd == "physmap":
                result = await asyncio.to_thread(s.profile.physmap)
            elif cmd == "eval":
                result = await s.evaluate(a["expr"], a.get("thread"), a.get("frame"))
            elif cmd == "restart":
                asyncio.create_task(s.restart())
                result = None
            elif cmd == "snapshot":
                await s._push_snapshot(force=True)
                result = None
            else:
                raise ValueError(f"unknown command {cmd!r}")
            reply = {"type": "reply", "id": rid, "ok": True, "result": result}
        except Exception as e:  # report every failure to the UI
            reply = {"type": "reply", "id": rid, "ok": False, "error": f"{type(e).__name__}: {e}"}
            if os.environ.get("KSCOPE_DEBUG"):
                traceback.print_exc()
        try:
            await ws.send_str(dumps(reply))
        except Exception:
            pass

    def app(self) -> web.Application:
        app = web.Application()
        app.router.add_get("/ws", self.ws_handler)

        async def index(_req):
            return web.FileResponse(os.path.join(WEB, "index.html"),
                                    headers={"Cache-Control": "no-cache"})

        app.router.add_get("/", index)
        app.router.add_static("/static/", WEB, show_index=False)
        return app
