"""Fast unit tests (no QEMU needed): python -m unittest discover tests"""

import os
import struct
import tempfile
import unittest

from kernelscope.memview import BadAddress, Layout, Obj, PhysMem
from kernelscope.mi import parse_line
from kernelscope.profiles.xv6_x86_64 import Xv6X86_64, decode_pf_err, flag_str
from kernelscope.server import _js


class MIParserTest(unittest.TestCase):
    def test_stopped_record(self):
        rec = parse_line('*stopped,reason="breakpoint-hit",disp="keep",bkptno="2",frame={addr="0xffff80000010955d",'
                         'func="sys_fork",args=[],file="sysproc.c",line="12"},thread-id="1",stopped-threads="all"')
        self.assertEqual(rec["type"], "exec")
        self.assertEqual(rec["class"], "stopped")
        self.assertEqual(rec["results"]["frame"]["func"], "sys_fork")
        self.assertEqual(rec["results"]["frame"]["args"], [])

    def test_result_with_token_and_list_of_tuples(self):
        rec = parse_line('12^done,stack=[frame={level="0",func="panic"},frame={level="1",func="trap"}]')
        self.assertEqual(rec["token"], 12)
        self.assertEqual([f["frame"]["func"] for f in rec["results"]["stack"]], ["panic", "trap"])

    def test_console_stream_escapes(self):
        rec = parse_line(r'~"line \"one\"\n\ttab \303\251"')
        self.assertEqual(rec["type"], "console")
        self.assertEqual(rec["payload"], 'line "one"\n\ttab é')

    def test_error(self):
        rec = parse_line('3^error,msg="No symbol \\"foo\\" in current context."')
        self.assertEqual(rec["class"], "error")
        self.assertIn('"foo"', rec["results"]["msg"])


class FakeRAM:
    """A sparse guest RAM image written to a temp file."""

    def __init__(self, size=1 << 24):
        self.f = tempfile.NamedTemporaryFile(delete=False)
        self.f.truncate(size)
        self.size = size

    def put64(self, pa, v):
        self.f.seek(pa)
        self.f.write(struct.pack("<Q", v))
        self.f.flush()

    def close(self):
        self.f.close()
        os.unlink(self.f.name)


class PageTableTest(unittest.TestCase):
    def setUp(self):
        self.ram = FakeRAM()
        # PML4 @0x10000 -> PDPT @0x11000 -> PD @0x12000 -> PT @0x13000 -> page @0x20000
        r = self.ram
        r.put64(0x10000 + 0 * 8, 0x11000 | 0x7)     # P W U
        r.put64(0x11000 + 0 * 8, 0x12000 | 0x7)
        r.put64(0x12000 + 0 * 8, 0x13000 | 0x7)
        r.put64(0x13000 + 1 * 8, 0x20000 | 0x5)     # va 0x1000: P U, read-only
        r.put64(0x13000 + 2 * 8, 0x21000 | 0x7)     # va 0x2000: P W U
        r.put64(0x12000 + 1 * 8, 0x400000 | 0x83)   # va 0x200000: 2 MB page, kernel-only
        self.mem = PhysMem(r.f.name, r.size)
        self.prof = Xv6X86_64("/nonexistent")
        self.prof.mem = self.mem
        self.prof.layout = Layout({})

    def tearDown(self):
        self.mem.close()
        self.ram.close()

    def test_translate_4k(self):
        w = self.prof.translate(0x10000, 0x1234)
        self.assertTrue(w["ok"])
        self.assertEqual(w["pa"], 0x20234)
        self.assertFalse(w["perms"]["write"])
        self.assertTrue(w["perms"]["user"])
        self.assertEqual([s["level"] for s in w["steps"]], ["PML4", "PDPT", "PD", "PT"])

    def test_translate_not_present(self):
        w = self.prof.translate(0x10000, 0x3000)
        self.assertFalse(w["ok"])
        self.assertIn("PT[3] is not present", w["fault"])

    def test_translate_huge(self):
        w = self.prof.translate(0x10000, 0x212345)
        self.assertTrue(w["ok"])
        self.assertEqual(w["page_size"], 2 << 20)
        self.assertEqual(w["pa"], 0x400000 + 0x12345)
        self.assertFalse(w["perms"]["user"])

    def test_walk_tree(self):
        t = self.prof.walk(0x10000)
        self.assertEqual(t["leaves"], 3)
        pt = t["entries"][0]["children"][0]["children"][0]["children"]
        self.assertEqual([(e["i"], e["va"]) for e in pt], [(1, 0x1000), (2, 0x2000)])

    def test_bad_root_is_reported_not_raised(self):
        w = self.prof.translate(1 << 40, 0x1000)
        self.assertFalse(w["ok"])

    def test_flags_and_pf_decoding(self):
        self.assertEqual(flag_str(0x7 | (1 << 63)), "P W U NX")
        d = decode_pf_err(7)
        self.assertTrue(d["present"] and d["write"] and d["user"])
        self.assertIn("protection violation", d["text"])


class TypedMemoryTest(unittest.TestCase):
    def test_struct_decoding(self):
        ram = FakeRAM(1 << 16)
        base = 0x1000
        ram.put64(base, 42)                       # pid (int) at 0, padded
        ram.f.seek(base + 8)
        ram.f.write(b"init\0")
        ram.f.flush()
        layout = Layout({"types": {"struct proc": {"size": 24, "fields": [
            {"name": "pid", "offset": 0, "type": {"k": "int", "size": 4, "signed": True}},
            {"name": "name", "offset": 8, "type": {"k": "array", "len": 16, "size": 16, "elem": {"k": "char", "size": 1}}},
        ]}}})
        mem = PhysMem(ram.f.name, ram.size)
        p = Obj(mem, layout, {"k": "struct", "name": "struct proc"}, base, lambda va: va)
        self.assertEqual(p["pid"].int(), 42)
        self.assertEqual(p["name"].str(), "init")
        with self.assertRaises(BadAddress):
            Obj(mem, layout, {"k": "int", "size": 8}, 1 << 20, lambda va: va).int()
        mem.close()
        ram.close()


class JsonTest(unittest.TestCase):
    def test_big_ints_become_hex(self):
        out = _js({"a": 0xffff800000117440, "b": 5, "c": [1 << 60], "d": True})
        self.assertEqual(out, {"a": "0xffff800000117440", "b": 5, "c": ["0x1000000000000000"], "d": True})



class Sv39Test(unittest.TestCase):
    """RISC-V Sv39 walks on RAM that starts at 0x80000000, like QEMU virt."""

    def setUp(self):
        from kernelscope.profiles import pagetables as pt
        self.pt = pt
        self.ram = FakeRAM(1 << 22)
        base = 0x80000000
        pte = lambda pa, flags: ((pa >> 12) << 10) | flags
        V, R, W, X, U = 1, 2, 4, 8, 16
        off = lambda pa: pa - base
        self.ram.put64(off(0x80010000) + 0 * 8, pte(0x80011000, V))            # L2[0] -> L1
        self.ram.put64(off(0x80011000) + 0 * 8, pte(0x80012000, V))            # L1[0] -> L0
        self.ram.put64(off(0x80012000) + 1 * 8, pte(0x80020000, V | R | X | U))  # va 0x1000: r-x user
        self.ram.put64(off(0x80011000) + 1 * 8, pte(0x80200000, V | R | W))    # va 0x200000: 2 MB megapage
        self.mem = PhysMem(self.ram.f.name, self.ram.size, base=base)

    def tearDown(self):
        self.mem.close()
        self.ram.close()

    def test_leaf_and_perms(self):
        w = self.pt.translate(self.pt.Sv39(), self.mem, 0x80010000, 0x1abc)
        self.assertTrue(w["ok"])
        self.assertEqual(w["pa"], 0x80020abc)
        self.assertEqual(w["perms"]["text"], "r-x, user-accessible")
        self.assertEqual([s["level"] for s in w["steps"]], ["L2", "L1", "L0"])

    def test_megapage(self):
        w = self.pt.translate(self.pt.Sv39(), self.mem, 0x80010000, 0x212345)
        self.assertTrue(w["ok"])
        self.assertEqual(w["page_size"], 2 << 20)
        self.assertEqual(w["pa"], 0x80212345)

    def test_not_valid(self):
        w = self.pt.translate(self.pt.Sv39(), self.mem, 0x80010000, 0x2000)
        self.assertFalse(w["ok"])
        self.assertIn("L0[2] is not present (V=0)", w["fault"])

    def test_ram_base_bounds(self):
        with self.assertRaises(BadAddress):
            self.mem.u64(0x1000)  # below RAM


class DefinesTest(unittest.TestCase):
    def test_expressions(self):
        from kernelscope.profiles.xv6_common import parse_defines
        with tempfile.NamedTemporaryFile("w", suffix=".h", delete=False) as f:
            f.write("#define KERNBASE 0x80000000L\n#define PHYSTOP (KERNBASE + 128*1024*1024)\n"
                    "#define BSIZE 1024  // block size\n#define NINDIRECT (BSIZE / sizeof(uint))\n"
                    "#define PX(level, va) ((va) >> 12)\n")
        try:
            d = parse_defines([f.name])
        finally:
            os.unlink(f.name)
        self.assertEqual(d["KERNBASE"], 0x80000000)
        self.assertEqual(d["PHYSTOP"], 0x88000000)
        self.assertEqual(d["BSIZE"], 1024)
        self.assertNotIn("NINDIRECT", d)  # sizeof() is not evaluated
        self.assertNotIn("PX", d)


class LensTest(unittest.TestCase):
    def _write(self, text, suffix=".json"):
        f = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False)
        f.write(text)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_valid_json(self):
        from kernelscope.lens import load_lens
        p = self._write('{"title": "HW3", "tabs": ["overview", "physmem"], "disable": ["pagetable.tree"],'
                        ' "trace": ["traps"], "hints": [{"match": "^remap$", "text": "update the PTE"}]}')
        lens = load_lens(p)
        self.assertEqual(lens.title, "HW3")
        self.assertTrue(lens.disabled("pagetable.tree"))

    def test_rejects_mistakes(self):
        from kernelscope.lens import LensError, load_lens
        for bad in ('{"tabz": []}', '{"disable": ["everything"]}', '{"tabs": ["nope"]}',
                    '{"trace": ["ftrace"]}', '{"hints": [{"match": "("}]}', '{"watch": ["$_shell(\\"id\\")"]}'):
            with self.assertRaises(LensError, msg=bad):
                load_lens(self._write(bad))

    def test_bundled_examples_load(self):
        import glob
        from kernelscope.lens import load_lens
        try:
            import tomllib  # noqa: F401
        except ImportError:
            self.skipTest("TOML needs Python 3.11+")
        paths = glob.glob(os.path.join(os.path.dirname(__file__), "..", "examples", "lenses", "*", "*.toml"))
        self.assertGreater(len(paths), 5)
        for p in paths:
            load_lens(p)


class UserStackTest(unittest.TestCase):
    """A fake x86-64 process: text at va 0x1000, a writable stack page at va 0x2000."""

    TF_FIELDS = ["rax", "rbx", "rcx", "rdx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
                 "r14", "r15", "trapno", "err", "rip", "cs", "rflags", "rsp", "ss"]

    def setUp(self):
        from kernelscope.profiles.userstack import build_view
        self.build_view = build_view
        r = self.ram = FakeRAM()
        r.put64(0x10000, 0x11000 | 0x7)
        r.put64(0x11000, 0x12000 | 0x7)
        r.put64(0x12000, 0x13000 | 0x7)
        r.put64(0x13000 + 1 * 8, 0x20000 | 0x5)     # text, read-only
        r.put64(0x13000 + 2 * 8, 0x21000 | 0x7)     # stack, writable
        # text: a call at 0x1010 (e8 rel32), so 0x1015 is a return address
        r.f.seek(0x20010); r.f.write(bytes([0xE8, 0, 0, 0, 0])); r.f.flush()
        self.mem = PhysMem(r.f.name, r.size)
        self.prof = Xv6X86_64("/nonexistent")
        self.prof.mem = self.mem
        self.prof.layout = Layout({})
        self.layout = {"size": 8 * len(self.TF_FIELDS),
                       "fields": [{"name": n, "offset": 8 * i} for i, n in enumerate(self.TF_FIELDS)]}

    def tearDown(self):
        self.mem.close()
        self.ram.close()

    def stack(self, va, v):
        self.ram.put64(0x21000 + (va - 0x2000), v)

    def test_saved_trapframe_return_address_and_pointers(self):
        sp = 0x2e00
        self.stack(sp, 0x2f80)                       # return into the stack (trampoline)
        tf = dict.fromkeys(self.TF_FIELDS, 0)
        tf.update(rip=0x1008, rsp=0x2f00, rflags=0x202, rbp=0x2fd0)
        for i, n in enumerate(self.TF_FIELDS):
            self.stack(sp + 8 + 8 * i, tf[n])
        self.stack(0x2f00, 0x1015)                   # a return address
        self.stack(0x2f08, 0x2f40)                   # a pointer into the stack
        self.stack(sp - 16, 0x1015)                  # stale data below sp
        ctx = {"pc": 0x1000, "sp": sp, "fp": 0, "sz": 0x3000}
        v = self.build_view(self.prof, 5, "prog", 0x10000, ctx, "test", self.layout, None)
        self.assertNotIn("error", v)
        self.assertEqual((v["lo"], v["hi"]), (sp - 12 * 8, 0x3000))
        self.assertEqual(len(v["regions"]), 1)
        r = v["regions"][0]
        self.assertEqual((r["start"], r["pc"], r["sp"]), (sp + 8, 0x1008, 0x2f00))
        by = {w["addr"]: w for w in v["words"]}
        self.assertEqual(by[sp + 8 + 8 * self.TF_FIELDS.index("rip")]["field"], "rip")
        self.assertIn("ret", by[0x2f00]["tags"])
        self.assertIn("stack", by[0x2f08]["tags"])
        self.assertTrue(by[sp - 16]["free"])

    def test_unmapped_stack_is_reported(self):
        v = self.build_view(self.prof, 5, "prog", 0x10000, {"pc": 0x1000, "sp": 0x5000, "sz": 0x6000},
                            "test", self.layout, None)
        self.assertIn("not in a mapped user page", v["error"])

    def test_resume_point_on_the_syscall_path(self):
        pc, notes = self.prof.resume_info({"cs": 0, "rip": 0x1000, "rcx": 0x2000})
        self.assertEqual(pc, 0x2000)                 # sysretq jumps to rcx
        self.assertTrue(any("differ" in n for n in notes))
        pc, _ = self.prof.resume_info({"cs": 0x2B, "rip": 0x1000, "rcx": 0x2000})
        self.assertEqual(pc, 0x1000)                 # iretq uses rip


class RecordingTest(unittest.TestCase):
    """Record two stops from a fake session, then read them back."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        for name, text in (("memlayout.h", "#define KERNBASE 0xFFFF800000000000\n"), ("main.c", "int main;\n"),
                           ("syscall.h", "#define SYS_fork 1\n")):
            with open(os.path.join(self.dir, name), "w") as f:
                f.write(text)
        with open(os.path.join(self.dir, "kernel"), "wb") as f:
            f.write(b"not an elf")
        with open(os.path.join(self.dir, "fs.img"), "wb") as f:
            f.write(bytes(512 * 4))
        self.ram = FakeRAM(1 << 20)
        self.mem = PhysMem(self.ram.f.name, self.ram.size)

    def tearDown(self):
        import shutil
        self.mem.close()
        self.ram.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_round_trip(self):
        from kernelscope.recorder import Recorder, Recording, SnapMem
        from kernelscope.replay import ReplaySession

        prof = Xv6X86_64(self.dir)
        mem, layout = self.mem, Layout({"types": {}, "symbols": {}})

        class FakeSession:
            profile, lens, last_snapshot = prof, None, None
        sess = FakeSession()
        sess.mem, sess.layout = mem, layout
        sess.hello = lambda: {"type": "hello", "state": "running", "console": "boot\n"}

        self.ram.put64(0x3000, 0x1122334455667788)
        self.ram.put64(0x3100, 7)                   # makes page 3 an ordinary page
        self.ram.f.seek(0x5000); self.ram.f.write(b"\x01" * 4096); self.ram.f.flush()
        self.ram.put64(0x5000, 0xFFFF800000006000)  # an xv6 free page: pointer + junk
        path = os.path.join(self.dir, "t.kscope")
        rec = Recorder(path, sess)
        rec.on_msg({"type": "console", "data": "$ "})
        rec.on_msg({"type": "state", "state": "stopped"})
        rec.on_msg({"type": "stopped", "stop": {"reason": "breakpoint-hit", "thread": 1, "frame": {"func": "f"}}})
        rec.capture(sess, rec.nmsgs - 1)
        self.ram.put64(0x3000, 42)
        with open(prof.fs_image, "r+b") as f:
            f.seek(512); f.write(b"disk!")
        rec.on_msg({"type": "state", "state": "running"})
        rec.on_msg({"type": "state", "state": "stopped"})
        rec.on_msg({"type": "stopped", "stop": {"reason": "end-stepping-range", "thread": 1, "frame": {"func": "g"}}})
        rec.capture(sess, rec.nmsgs - 1)
        info = rec.close()
        self.assertEqual(info["stops"], 2)

        r = Recording(path)
        a, b = SnapMem(r, 0), SnapMem(r, 1)
        self.assertEqual(a.u64(0x3000), 0x1122334455667788)
        self.assertEqual(b.u64(0x3000), 42)
        self.assertEqual(a.read(0x5000, 16), struct.pack("<Q", 0xFFFF800000006000) + b"\x01" * 8)
        self.assertEqual(a.u64(0x9000), 0)
        self.assertEqual(r.disk_image(0)[512:517], bytes(5))
        self.assertEqual(r.disk_image(1)[512:517], b"disk!")
        # the free page is stored as a key, not as a 4 KiB blob
        self.assertEqual(sum(1 for n in r.zf.namelist() if n.startswith("pages/")), 2)

        rs = ReplaySession(path)
        try:
            self.assertEqual([m["kind"] for m in rs.moments], ["start", "stop", "stop"])
            h = rs.hello()
            self.assertEqual(h["stop"]["frame"]["func"], "g")
            self.assertEqual(h["console"], "boot\n$ ")
            asyncio_run = __import__("asyncio").run
            asyncio_run(rs.seek(1))
            self.assertEqual(rs.hello()["stop"]["frame"]["func"], "f")
            self.assertEqual(rs.profile.mem.u64(0x3000), 0x1122334455667788)
            self.assertTrue(rs.memory_status()["fresh"])
            with self.assertRaises(ValueError):
                asyncio_run(rs.evaluate("1", None, None))
            self.assertIn("main.c", rs.profile.source_files())
        finally:
            asyncio_run(rs.shutdown())


class BootHelpersTest(unittest.TestCase):
    def test_x86_call_len(self):
        from kernelscope.profiles.boot import x86_call_len
        self.assertEqual(x86_call_len(bytes.fromhex("e8 10 00"), 16), 3)              # call rel16
        self.assertEqual(x86_call_len(bytes.fromhex("66 e8 10 00 00 00"), 16), 6)     # call rel32 in real mode
        self.assertEqual(x86_call_len(bytes.fromhex("e8 10 00 00 00"), 32), 5)
        self.assertEqual(x86_call_len(bytes.fromhex("ff d0"), 32), 2)                 # call *%eax
        self.assertEqual(x86_call_len(bytes.fromhex("ff 55 08"), 32), 3)              # call *8(%ebp)
        self.assertEqual(x86_call_len(bytes.fromhex("ff 14 24"), 32), 3)              # call *(%esp)
        self.assertEqual(x86_call_len(bytes.fromhex("ff 15 00 10 00 00"), 32), 6)     # call *0x1000
        self.assertEqual(x86_call_len(bytes.fromhex("41 ff d3"), 64), 3)              # call *%r11
        self.assertIsNone(x86_call_len(bytes.fromhex("eb fe"), 32))                   # jmp .
        self.assertIsNone(x86_call_len(bytes.fromhex("ff e0"), 32))                   # jmp *%eax
        self.assertIsNone(x86_call_len(b"", 32))

    def test_line_map(self):
        from kernelscope.profiles.boot import LineMap
        m = LineMap()
        m.add("bootasm.S", [(0x7c00, 13), (0x7c01, 16), (0x7c03, 17)])
        m.add("entry.S", [(0xffff800000100020, 47), (0xffff800000100022, 48), (0xffff8000001000cc, 124)],
              delta=-0xffff800000000000, only=(0xffff800000100000, 0xffff8000001000cc))
        self.assertEqual(m.line_at(0x7c02), ("bootasm.S", 16))
        self.assertEqual(m.line_at(0x100021), ("entry.S", 47))
        self.assertIsNone(m.line_at(0x1000cc))       # outside "only": that code runs high
        self.assertIsNone(m.line_at(0x7bff))
        self.assertIsNone(m.line_at(0x7c03 + 200))   # too far past the last row
        self.assertEqual(m.address_of("entry.S", 48), 0x100022)
        self.assertIsNone(m.address_of("entry.S", 124))

    def test_x86_modes_and_stages(self):
        p = Xv6X86_64.__new__(Xv6X86_64)
        p.kernbase, p.syms = 0xFFFF800000000000, None
        real = {"rip": "0x7c05", "cs": "0x0", "cr0": "0x10", "cr4": "0x0", "efer": "0x0"}
        self.assertEqual(p.cpu_mode(real)["name"], "Real mode")
        self.assertEqual(p.boot_stage(real, [])["current"], "real")
        self.assertTrue(p.boot_mode(real))
        self.assertEqual(p.boot_pc({"rip": "0xfff0", "cs": "0xf000", "cr0": "0x10"}), 0xffff0)
        self.assertEqual(p.boot_stage({"rip": "0xfff0", "cs": "0xf000", "cr0": "0x10"}, [])["current"], "bios")
        prot = {"rip": "0x7d21", "cs": "0x8", "cr0": "0x11", "efer": "0x0"}
        self.assertEqual(p.cpu_mode(prot)["name"], "Protected mode")
        self.assertEqual(p.boot_stage(prot, ["bootmain"])["current"], "prot")
        self.assertEqual(p.boot_bits(prot), 32)
        entry = {"rip": "0x100030", "cs": "0x8", "cr0": "0x11", "efer": "0x0"}
        self.assertEqual(p.boot_stage(entry, [])["current"], "entry")
        long_ = {"rip": "0xffff8000001055be", "cs": "0x8", "cr0": "0x80010011", "efer": "0x500"}
        self.assertFalse(p.boot_mode(long_))
        self.assertEqual(p.cpu_mode(long_)["name"], "Long mode")
        self.assertEqual(p.boot_stage(long_, ["main"])["current"], "kernel")
        self.assertIsNone(p.boot_stage(long_, ["scheduler", "mpmain", "main"]))
        self.assertIsNone(p.pt_root_from_regs({"cr0": "0x11", "cr3": "0x0"}))   # paging off
        user = {"rip": "0x1000", "cs": "0x23", "cr0": "0x80010011", "efer": "0x500"}
        self.assertFalse(p.boot_mode(user))
        self.assertIsNone(p.boot_stage(user, []))


class SourceIndexTest(unittest.TestCase):
    def test_definitions(self):
        from kernelscope.srcindex import SourceIndex
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "proc.h"), "w") as f:
                f.write("enum procstate { UNUSED, RUNNABLE, RUNNING };\n"
                        "struct proc {\n  int pid;\n};\nstruct cpu;\n#define NPROC 64\n"
                        "typedef unsigned int uint;\nint fork(void);\n")
            with open(os.path.join(d, "proc.c"), "w") as f:
                f.write("struct {\n  int x;\n} ptable;\nstatic struct proc *initproc;\n\n"
                        "int\nfork(void)\n{\n  if (x)\n    return 0;\n}\n")
            with open(os.path.join(d, "entry.S"), "w") as f:
                f.write("# comment\n.globl start\nstart:\n  call main\n")
            idx = SourceIndex(d)
            files = ["proc.h", "proc.c", "entry.S"]
            find = lambda n: [(h["file"], h["line"], h["kind"]) for h in idx.find(n, files)]
            self.assertEqual(find("fork"), [("proc.c", 7, "function")])  # not the prototype
            self.assertEqual(find("proc"), [("proc.h", 2, "struct")])    # not "struct cpu;"
            self.assertEqual(find("ptable"), [("proc.c", 3, "variable")])
            self.assertEqual(find("initproc"), [("proc.c", 4, "variable")])
            self.assertEqual(find("RUNNABLE"), [("proc.h", 1, "enumerator")])
            self.assertEqual(find("NPROC"), [("proc.h", 6, "macro")])
            self.assertEqual(find("uint"), [("proc.h", 7, "typedef")])
            self.assertEqual(find("start"), [("entry.S", 3, "label")])
            self.assertEqual(find("if"), [])
            self.assertEqual(find("../etc"), [])
        finally:
            import shutil
            shutil.rmtree(d)


class PendingBreakpointTest(unittest.TestCase):
    def test_breakpoints_wait_for_boot(self):
        import asyncio
        from kernelscope.session import Session
        d = tempfile.mkdtemp()
        try:
            for n in ("proc.h", "swtch.S", "memlayout.h"):
                open(os.path.join(d, n), "w").close()
            with open(os.path.join(d, "Makefile"), "w") as f:
                f.write("CFLAGS = -m64\nULIB = ulib.o usys.o\nUPROGS=\\\n\t_cat\\\n\t_sh\\\n\n")
            for n in ("main.c", "proc.c", "cat.c", "sh.c", "ulib.c", "user.h", "bootasm.S", "defs.h"):
                open(os.path.join(d, n), "w").close()
            prof = Xv6X86_64(d)
            groups = {g["title"]: g["files"] for g in prof.source_groups()}
            self.assertEqual(groups["Boot"], ["bootasm.S", "main.c"])
            self.assertEqual(groups["User programs"], ["cat.c", "sh.c"])
            self.assertEqual(sorted(groups["User library"]), ["ulib.c", "user.h"])
            self.assertEqual(groups["Kernel"], ["proc.c", "swtch.S"])
            self.assertEqual(groups["Kernel headers"], ["defs.h", "memlayout.h", "proc.h"])
            s = Session(prof, build=False)
            sent = []

            async def bc(m):
                sent.append(m)
            s.broadcast = bc

            async def go():
                bp = await s.break_insert("main.c:21")
                self.assertTrue(bp["pending"])
                self.assertEqual((bp["file"], bp["line"]), ("main.c", 21))
                bp2 = await s.break_insert("fork")
                await s.break_delete(bp2["number"])
                self.assertEqual([b["location"] for b in s.breakpoints.values()], ["main.c:21"])
                s._pend_all()  # as on a reboot: still there, still pending
                self.assertEqual([b["location"] for b in s.breakpoints.values()], ["main.c:21"])
                with self.assertRaises(ValueError):
                    await s.restart("nowhere")
                await s.shutdown()
            asyncio.run(go())
            self.assertEqual(sent[-1]["type"], "breakpoints")
        finally:
            import shutil
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
