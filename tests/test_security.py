"""Access-control tests for the web server (no QEMU needed)."""

import os
import unittest

from aiohttp.test_utils import AioHTTPTestCase

from kernelscope.mi import GdbMI, MIError
from kernelscope.server import Server


class FakeSession:
    broadcast = None
    state = "idle"

    def hello(self):
        return {"type": "hello"}


class AuthTest(AioHTTPTestCase):
    async def get_application(self):
        self.srv = Server(FakeSession(), token="s3cret", port=8461)
        return self.srv.app()

    async def test_requires_token(self):
        for path in ("/", "/static/app.js", "/?token=wrong"):
            r = await self.client.get(path)
            self.assertEqual(r.status, 401, path)

    async def test_token_sets_cookie_and_redirects(self):
        r = await self.client.get("/?token=s3cret", allow_redirects=False)
        self.assertEqual(r.status, 302)
        self.assertEqual(r.headers["Location"], "/")
        cookie = r.cookies["kscope_token_8461"]
        self.assertEqual(cookie.value, "s3cret")
        self.assertEqual(cookie["samesite"], "Strict")
        self.assertTrue(cookie["httponly"])
        r = await self.client.get("/", cookies={"kscope_token_8461": "s3cret"})
        self.assertEqual(r.status, 200)

    async def test_websocket_rules(self):
        with self.assertRaises(Exception):
            await self.client.ws_connect("/ws")  # no token
        with self.assertRaises(Exception):
            await self.client.ws_connect("/ws?token=s3cret", headers={"Origin": "http://evil.example"})
        ws = await self.client.ws_connect("/ws?token=s3cret")
        msg = await ws.receive_json()
        self.assertEqual(msg["type"], "hello")
        await ws.close()


class MIInjectionTest(unittest.IsolatedAsyncioTestCase):
    async def test_newlines_rejected(self):
        g = GdbMI(["true"])

        class P:  # pretend gdb is running
            returncode = None
        g.proc = P()
        with self.assertRaises(MIError):
            await g.cmd('-data-evaluate-expression 1\n-interpreter-exec console "shell id"')


if __name__ == "__main__":
    unittest.main()


class RecordingFileTest(unittest.TestCase):
    """A recording comes from someone else: it must not write outside its temp dir."""

    def test_paths_in_a_recording_stay_inside(self):
        import json
        import tempfile
        import zipfile

        from kernelscope.replay import ReplaySession
        d = tempfile.mkdtemp()
        path = os.path.join(d, "evil.kscope")
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("meta.json", json.dumps({"format": "kscope-recording", "version": 1,
                                                "profile": "xv6-x86_64", "src_name": "../../escaped",
                                                "ram_size": 4096}))
            z.writestr("messages.jsonl", json.dumps([0, {"type": "hello", "state": "running"}]) + "\n")
            z.writestr("captures.json", "[]")
            z.writestr("tree/../../outside.txt", "x")
            z.writestr("tree//abs.txt", "x")
            z.writestr("tree/kernel", "not an elf")
        rs = ReplaySession(path)
        try:
            self.assertTrue(rs.profile.src.startswith(rs.tmp + os.sep), rs.profile.src)
            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(rs.tmp), "outside.txt")))
            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(rs.tmp), "escaped")))
        finally:
            import asyncio
            asyncio.run(rs.shutdown())
