"""End-to-end test: boot a real xv6 under kscope and inspect it.

Runs only when QEMU and gdb are installed and KSCOPE_XV6 points at an
xv6 (x86-64) source tree:

    KSCOPE_XV6=~/xv6-public python -m unittest tests.test_xv6_boot
"""

import asyncio
import os
import shutil
import unittest

from kscope.profiles import detect_profile
from kscope.session import Session

XV6 = os.environ.get("KSCOPE_XV6")


@unittest.skipUnless(XV6 and shutil.which("qemu-system-x86_64") and shutil.which("gdb"),
                     "set KSCOPE_XV6 and install qemu + gdb to run")
class Xv6BootTest(unittest.TestCase):
    def test_boot_inspect_trace(self):
        asyncio.run(self._run())

    async def _run(self):
        msgs = []

        async def bc(m):
            msgs.append(m)

        async def until(cond, timeout=30):
            for _ in range(int(timeout * 10)):
                if cond():
                    return True
                await asyncio.sleep(0.1)
            return False

        prof = detect_profile(XV6)
        self.assertIsNotNone(prof, "not an xv6 x86-64 tree")
        s = Session(prof(XV6), build=True)
        s.broadcast = bc
        try:
            await s.start()
            self.assertTrue(await until(lambda: s.console_tail.rstrip().endswith("$")), s.console_tail[-500:])

            # live snapshot while running: init and sh exist and are sleeping
            await s._push_snapshot(force=True)
            procs = {p["name"]: p for p in s.last_snapshot["procs"]}
            self.assertEqual(procs["init"]["state"], "SLEEPING")
            self.assertEqual(procs["sh"]["parent"], procs["init"]["pid"])

            # tracing records syscalls with names and return values
            await s.set_trace("syscalls", True)
            await s.console_input("echo hi\n")
            self.assertTrue(await until(lambda: any(e.get("sys") == "write" for e in s.events)))
            self.assertTrue(any(e["kind"] == "sysret" for e in s.events))
            await s.set_trace("syscalls", False)

            # breakpoint + stop details
            await s.break_insert("sys_getpid")
            await s.break_delete(next(iter(s.breakpoints)))
            await s.run_control("pause")
            self.assertTrue(await until(lambda: s.state == "stopped"))
            self.assertTrue(await until(lambda: s.last_stop is not None))
            self.assertTrue(all("rip" in t["regs"] for t in s.last_stop["threads"]))

            # page tables and the physical map
            walk = s.translate(procs["sh"]["pid"], 0x1000)
            self.assertTrue(walk["ok"])
            pm = s.profile.physmap()
            self.assertGreater(pm["counts"]["user"], 0)
            self.assertGreater(pm["counts"]["page table"], 0)
        finally:
            await s.shutdown()


if __name__ == "__main__":
    unittest.main()
