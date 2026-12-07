"""End-to-end tests: boot a real xv6 under kscope and inspect it.

They run only when the tools are installed and these variables point at kernel trees:

    KSCOPE_XV6=~/xv6-public          (xv6 for x86-64)
    KSCOPE_XV6_RISCV=~/xv6-riscv     (MIT xv6-riscv)

    python -m unittest tests.test_xv6_boot
"""

import asyncio
import json
import os
import shutil
import tempfile
import unittest

from kscope.profiles import detect_profile
from kscope.session import Session


async def _until(cond, timeout=40):
    for _ in range(int(timeout * 10)):
        if cond():
            return True
        await asyncio.sleep(0.1)
    return False


class _Boot:
    src = None
    qemu = None
    gdb = None

    def test_boot_inspect(self):
        asyncio.run(self._run())

    async def _run(self):
        prof = detect_profile(self.src)
        self.assertIsNotNone(prof, f"{self.src} is not a supported kernel tree")
        s = Session(prof(self.src), build=True)

        async def bc(m):
            pass
        s.broadcast = bc
        lens_dir = tempfile.mkdtemp()
        try:
            await s.start()
            self.assertTrue(await _until(lambda: s.console_tail.rstrip().endswith("$")), s.console_tail[-800:])

            # live snapshot while running
            await s._push_snapshot(force=True)
            procs = {p["name"]: p for p in s.last_snapshot["procs"]}
            self.assertEqual(procs["init"]["state"], "SLEEPING")
            self.assertEqual(procs["sh"]["parent"], procs["init"]["pid"])
            self.assertGreater(s.last_snapshot["mem"]["free_pages"], 1000)

            # tracing records named syscalls with return values
            await s.set_trace("syscalls", True)
            await s.console_input("echo hi\n")
            self.assertTrue(await _until(lambda: any(e.get("sys") == "write" for e in s.events)))
            self.assertTrue(any(e["kind"] == "sysret" for e in s.events))

            # pausing works even while trace points fire
            await s.run_control("pause")
            self.assertTrue(await _until(lambda: s.state == "stopped" and s.last_stop is not None, 15))
            t = s.last_stop["threads"][0]
            self.assertTrue(t["regs"])
            self.assertIsNotNone(t["pt_root"])
            await s.set_trace("syscalls", False)

            # per-process expressions work on both architectures
            expr = "proc[1].name" if "riscv" in prof.name else "ptable.proc[1].name"
            self.assertIn('"sh"', await s.evaluate(expr, None, None))

            # page tables and physical frames
            walk = s.translate(procs["sh"]["pid"], 0x1000)
            self.assertTrue(walk["ok"], walk)
            self.assertTrue(walk["perms"]["user"])
            pm = s.physmap()
            self.assertGreater(pm["counts"]["user"], 0)
            self.assertGreater(pm["counts"]["page table"], 0)

            # file system: disk and caches
            d = s.fs_disk()
            self.assertEqual(d["problems"], [])
            names = [c["name"] for c in d["tree"]["children"]]
            self.assertIn("README", names)
            big = max(d["inodes"], key=lambda i: i["size"])
            det = s.fs_inode(big["inum"])
            self.assertIn("indirect", det["blocks"])
            m = s.fs_memory()
            self.assertTrue(any(b["valid"] for b in m["bcache"]))
            self.assertTrue(m["files"])

            # a lens: hides the page-table tree and adds a watch
            path = os.path.join(lens_dir, "hw.json")
            with open(path, "w") as f:
                json.dump({"title": "test lens", "disable": ["pagetable.tree"], "watch": ["ticks"]}, f)
            info = await s.set_lens(path)
            self.assertEqual(info["lens"]["title"], "test lens")
            with self.assertRaises(ValueError):
                s.pagetable(procs["sh"]["pid"])
            await s.set_lens(None)
            self.assertIn("entries", s.pagetable(procs["sh"]["pid"]))

            # record from here on
            rec_path = os.path.join(lens_dir, "t.kscope")
            await s.record(True, rec_path)
            await s._capture_done()

            # the user stack of sh, read through its page table
            sh = procs["sh"]["pid"]
            us = s.user_stack(sh)
            self.assertNotIn("error", us)
            self.assertTrue(us["elf"], "sh's symbols should be found")
            self.assertNotEqual(us["pc_sym"], hex(us["pc"]), "resume point should have a symbol")
            self.assertTrue(any(w["tags"] for w in us["words"]))

            # run until sh is back in user mode (it is blocked reading the console)
            await s.run_to_user(None, sh)
            await asyncio.sleep(0.5)
            await s.console_input("\n")
            self.assertTrue(await _until(lambda: s.state == "stopped"
                                         and s.last_stop["reason"] == "entered-user-mode", 20),
                            (s.state, s.last_stop and s.last_stop["reason"]))
            me = next(t for t in s.last_stop["threads"] if t["id"] == s.last_stop["thread"])
            self.assertTrue(me["user"])
            self.assertTrue(s.last_stop["frame"].get("func"), "user symbols should be loaded")
            self.assertEqual(s.user_stack(sh)["ctx_source"].split(":")[1].strip(), "stopped in user mode")

            # stop recording and replay it
            info = await s.record(False)
            self.assertGreaterEqual(info["stops"], 2)
            from kscope.replay import ReplaySession
            rs = ReplaySession(rec_path)
            try:
                stops = [i for i, m in enumerate(rs.moments) if m["kind"] == "stop"]
                self.assertGreaterEqual(len(stops), 2)
                await rs.seek(stops[0])
                self.assertTrue(rs.memory_status()["fresh"])
                self.assertGreater(rs.physmap()["counts"]["user"], 0)
                self.assertNotIn("error", rs.user_stack(sh))
                self.assertEqual(rs.fs_disk()["problems"], [])
                with self.assertRaises(ValueError):
                    await rs.evaluate("ticks", None, None)
            finally:
                await rs.shutdown()
        finally:
            shutil.rmtree(lens_dir, ignore_errors=True)
            await s.shutdown()


X86 = os.environ.get("KSCOPE_XV6")
RV = os.environ.get("KSCOPE_XV6_RISCV")


@unittest.skipUnless(X86 and shutil.which("qemu-system-x86_64") and shutil.which("gdb"),
                     "set KSCOPE_XV6 and install qemu-system-x86_64 + gdb")
class Xv6X86BootTest(_Boot, unittest.TestCase):
    src = X86


@unittest.skipUnless(RV and shutil.which("qemu-system-riscv64") and shutil.which("gdb-multiarch"),
                     "set KSCOPE_XV6_RISCV and install qemu-system-riscv64 + gdb-multiarch")
class Xv6RiscvBootTest(_Boot, unittest.TestCase):
    src = RV


if __name__ == "__main__":
    unittest.main()
