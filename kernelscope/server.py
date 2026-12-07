"""HTTP + WebSocket server: serves the web UI and bridges it to a Session."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import re
import secrets
import traceback
from urllib.parse import urlsplit

from aiohttp import WSMsgType, web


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


UNAUTHORIZED = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>kscope</title></head>
<body style="font: 15px system-ui, sans-serif; max-width: 40em; margin: 4em auto; line-height: 1.5">
<h2>kscope: access token required</h2>
<p>Open the full link that <code>kscope</code> printed in its terminal. It ends in
<code>?token=&hellip;</code>.</p>
<p>The token protects you: the kscope page can control a debugger, so anyone who could
open it could run commands as you.</p></body></html>"""


class Server:
    def __init__(self, session, token: str | None = None, port: int = 8461):
        self.session = session
        self.clients: set[web.WebSocketResponse] = set()
        self.token = token or secrets.token_urlsafe(24)
        self.port = port
        session.broadcast = self.broadcast

    # ------------------------------------------------------------ auth
    @property
    def cookie_name(self) -> str:
        # cookies are per host, not per port: keep instances on one machine apart
        return f"kscope_token_{self.port}"

    def _token_ok(self, value: str | None) -> bool:
        return bool(value) and hmac.compare_digest(value, self.token)

    def _authorized(self, request: web.Request) -> bool:
        return self._token_ok(request.cookies.get(self.cookie_name)) or \
            self._token_ok(request.query.get("token"))

    @staticmethod
    def _same_origin(request: web.Request) -> bool:
        """Reject WebSockets opened by other web sites (cross-site WebSocket hijacking)."""
        origin = request.headers.get("Origin")
        if origin is None:
            return True  # not a browser
        return urlsplit(origin).netloc == request.host

    @web.middleware
    async def _auth_mw(self, request: web.Request, handler):
        if not self._authorized(request):
            if request.path == "/ws":
                raise web.HTTPForbidden(text="kscope: missing or wrong token")
            return web.Response(status=401, text=UNAUTHORIZED, content_type="text/html")
        resp = await handler(request)
        if self._token_ok(request.query.get("token")) and request.path == "/":
            # remember the token in a cookie, then drop it from the address bar
            resp = web.Response(status=302, headers={"Location": "/"})
            resp.set_cookie(self.cookie_name, self.token, httponly=True, samesite="Strict",
                            max_age=30 * 24 * 3600)
        return resp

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
        if not self._same_origin(request):
            raise web.HTTPForbidden(text="kscope: cross-origin WebSocket refused")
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
            elif cmd == "to_user":
                result = await s.run_to_user(a.get("thread"), int(a["pid"]) if a.get("pid") is not None else None)
            elif cmd == "userstack":
                result = await asyncio.to_thread(s.user_stack, int(a["pid"]))
            elif cmd == "record":
                result = await s.record(bool(a["on"]))
            elif cmd == "seek":
                result = await s.seek(int(a["index"]))
            elif cmd == "console":
                await s.console_input(a["data"])
                result = None
            elif cmd == "source":
                result = s.source(a["file"])
            elif cmd == "definition":
                result = await asyncio.to_thread(s.definition, str(a["name"]))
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
                result = await asyncio.to_thread(s.physmap)
            elif cmd == "fs_disk":
                result = await asyncio.to_thread(s.fs_disk)
            elif cmd == "fs_inode":
                result = await asyncio.to_thread(s.fs_inode, int(a["inum"]))
            elif cmd == "fs_memory":
                result = await asyncio.to_thread(s.fs_memory)
            elif cmd == "lens":
                result = await s.set_lens(a.get("id") or None)
            elif cmd == "eval":
                result = await s.evaluate(a["expr"], a.get("thread"), a.get("frame"))
            elif cmd == "restart":
                stop_at = a.get("stop_at") or None
                if stop_at and stop_at not in [b["id"] for b in s.profile.boot_stops()]:
                    raise ValueError(f"unknown boot stop {stop_at!r}")
                asyncio.create_task(s.restart(stop_at))
                result = None
            elif cmd == "poweroff":
                await s.poweroff()
                result = None
            elif cmd == "snapshot":
                await s.refresh()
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
        app = web.Application(middlewares=[self._auth_mw])
        app.router.add_get("/ws", self.ws_handler)

        async def index(_req):
            return web.FileResponse(os.path.join(WEB, "index.html"),
                                    headers={"Cache-Control": "no-cache"})

        async def recording(req):
            name = req.match_info["name"]
            d = getattr(self.session, "recordings_dir", None)
            if not d or not re.fullmatch(r"[\w.-]+\.kscope", name):
                raise web.HTTPNotFound()
            path = os.path.join(d, name)
            if not os.path.isfile(path):
                raise web.HTTPNotFound()
            return web.FileResponse(path, headers={"Content-Disposition": f'attachment; filename="{name}"'})

        app.router.add_get("/", index)
        app.router.add_get("/recordings/{name}", recording)
        app.router.add_static("/static/", WEB, show_index=False)
        return app
