"""Fast unit tests (no QEMU needed): python -m unittest discover tests"""

import os
import struct
import tempfile
import unittest

from kscope.memview import BadAddress, Layout, Obj, PhysMem
from kscope.mi import parse_line
from kscope.profiles.xv6_x86_64 import Xv6X86_64, decode_pf_err, flag_str
from kscope.server import _js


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


if __name__ == "__main__":
    unittest.main()
