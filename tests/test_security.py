"""Access-control tests for the web server (no QEMU needed)."""

import unittest

from aiohttp.test_utils import AioHTTPTestCase

from kscope.mi import GdbMI, MIError
from kscope.server import Server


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
