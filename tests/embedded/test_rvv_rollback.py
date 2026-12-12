"""Host-only regression tests for Tailgate's C906 assembly translation pipeline."""

import runpy
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOWER = ROOT / "cmake/LowerVsetivli.cmake"
ROLLBACK = ROOT / "third_party/rvv-rollback/rvv-rollback.py"
POST = ROOT / "cmake/rvv-rollback-postprocess.py"
translate = runpy.run_path(str(ROLLBACK))["replace_instruction"]
postprocess = runpy.run_path(str(POST))["postprocess"]


def convert(source):
    args = Namespace(base_isa_version=1.0, verbose=0)
    return "".join(translate(line, i, args) for i, line in enumerate(source.splitlines(True), 1))


class RollbackTests(unittest.TestCase):
    def test_extensions_preserve_vl_mask_and_shape(self):
        for op, add in (("vsext", "vwadd"), ("vzext", "vwaddu")):
            for mask in ("", ", v0.t"):
                with self.subTest(op=op, mask=mask):
                    output = convert("vsetvli a0,zero,e32,m2,ta,ma\n"
                                     f"\t{op}.vf2 v30,v26{mask}\n")
                    self.assertIn("csrr t0, vl\n", output)
                    self.assertIn("vsetvli x0, t0, e16, m1\n", output)
                    self.assertIn(f"{add}.vx v30, v26, x0{mask}\n", output)
                    self.assertIn("vsetvli x0, t0, e32, m2\n", output)
                    self.assertEqual(output.count("addi sp, sp,"), 2)

    def test_extension_to_m1_does_not_write_a_second_register(self):
        for op, load in (("vsext", "vlh"), ("vzext", "vlhu")):
            output = convert(f"vsetvli a3,zero,e32,m1,ta,ma\n{op}.vf2 v31,v26,v0.t\n")
            self.assertIn("vsetvli x0, t0, e16, m1\n\tvsh.v v26, (sp)", output)
            self.assertIn(f"vsetvli x0, t0, e32, m1\n\t{load}.v v31, (sp), v0.t", output)
            self.assertNotIn("vwadd", output)
            self.assertIn("sd zero, 0(sp)", output)

    def test_whole_group_load_store_move(self):
        for count in (1, 2, 4, 8):
            operations = [(f"vl{count}re{width}.v", f"vl{suffix}.v", "0(a2)")
                          for width, suffix in ((8, "b"), (16, "h"), (32, "w"), (64, "e"))]
            operations += [(f"vl{count}r.v", "vlb.v", "(s0)"),
                           (f"vs{count}r.v", "vsb.v", "(a1)"),
                           (f"vmv{count}r.v", "vmv.v.v", "v8")]
            for op, expected, operand in operations:
                with self.subTest(op=op):
                    output = convert(f"\t{op} v16,{operand} # spill\n")
                    self.assertEqual(output.count(f"{expected} v16, {operand}\n"), 1)
                    self.assertIn(f", m{count}\n", output)
                    self.assertIn("vsetvl x0, t0, t1\n", output)
                    self.assertTrue(output.lstrip().startswith("addi sp, sp, -16\n"))
                    self.assertTrue(output.rstrip().endswith("addi sp, sp, 16 # spill"))

    def test_spill_base_survives_csr_save(self):
        for base, forbidden in (("t0", "t0"), ("x5", "t0"), ("t1", "t1"), ("x6", "t1")):
            output = convert(f"vl1re32.v v1,0({base})")
            self.assertNotIn(f"csrr {forbidden},", output)
            self.assertIn(f"vlw.v v1, 0({base})", output)
        for base in ("x2", "sp"):
            output = convert(f"vs2r.v v4,({base})")
            self.assertIn("addi sp, sp, -32", output)
            self.assertIn("sd t2, 16(sp)", output)
            self.assertIn("addi t2, sp, 32", output)
            self.assertIn("vsb.v v4, (t2)", output)
            self.assertIn("ld t2, 16(sp)", output)
            self.assertTrue(output.endswith("addi sp, sp, 32\n"))

    def test_only_instructions_change(self):
        origin = ('# vl1re32.v v1,0(a0)\n.Lvle64.v:\n\t.ascii "vsext.vf2,ta,ma"\n'
                  'call my_vle32.v\nadd a0,a1,a2 # vmv1r.v v1,v2\n')
        self.assertEqual(convert(origin), origin)
        self.assertEqual(convert("1: vle64.v v2,(a0) # vse64.v\n"),
                         "1: \tvle.v v2,(a0) # vse64.v\n")
        self.assertEqual(convert("vse64.v v2,(a1)\n").strip(), "vse.v v2,(a1)")
        self.assertEqual(convert("csrr a1,vlenb\n").strip(), "li a1, 16")
        self.assertEqual(convert("csrr a1,vl\n"), "csrr a1,vl\n")
        self.assertIn('"rv64i2p1_m2p0_v0p7"', convert(
            '.attribute arch,"rv64i2p1_m2p0_v1p0_zicsr2p0_zve64x1p0_zvl128b1p0"\n'))

    def test_unsafe_forms_fail_closed(self):
        for source in ("vsext.vf2 v30,v26", "vsetvli a1,a2,e16,mf2,ta,ma", "vsetvl a1,a2,a3",
                       "vsetvli zero,a0,e32,m1,tu,mu", "vsetivli zero,1,e32,m1,ta,ma",
                       "vl1re32 v1,0(a0)", "vs2r.v v1,(a2)",
                       "vl1re64.v v1,16(a0)", "vl1re32.v v1,(a0),v0.t", "vl3re32.v v0,(s1)",
                       "vmv1r.v v1,", "vmv8r.v v0,v9", "vluxei16.v v3,(a0),v4",
                       "vluxseg1e8.v v3,(a0),v4", "vmystery.v v1,v2", "addi a1,a1,1; vl1r.v v1,(a0)",
                       "vsetvli a0,zero,e32,m2,ta,ma\nvsext.vf2 v30,v30",
                       "vsetvli a0,zero,e32,m2,ta,ma\nvsext.vf2 v30,v26,v3.t",
                       "vsetvli a0,zero,e32,m2,ta,ma\nvzext.vf4 v30,v26",
                       "vsetvli a0,zero,e32,m2,ta,ma\nvle16.v v0,(a1)",
                       "vsetvli a0,zero,e32,m2,ta,ma\n.Ljoin:\nvsext.vf2 v30,v26"):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "line [1-3]"):
                convert(source)

    def test_vsetvli_keep_vl_and_full_vl_are_distinct(self):
        self.assertIn("csrr t0, vl", convert("vsetvli zero,zero,e16,m1,ta,ma"))
        self.assertEqual(convert("vsetvli zero,x0,e16,m1").strip(), "vsetvli zero, x0, e16, m1")

    def test_postprocessor_never_changes_native_spills(self):
        for line in ("sd t0, 0(sp)\n", "sd t1, 8(sp)\n", "ld t1,8(sp)\n", "# test,ta,ma\n",
                     '.ascii "text, ta, ma"\n', "add t1,t2,t3 # comment,ma\n"):
            self.assertEqual(postprocess(line, 1), line)
        self.assertEqual(postprocess("vsetvli t1,zero,e32,m1,ta,ma # comment\n", 3),
                         "vsetvli t1,zero,e32,m1 # comment\n")
        with self.assertRaisesRegex(ValueError, "unsafe legacy"):
            postprocess("# Replacing Line: 3 - vl1re32.v v1,0(a0)\n", 3)


class PipelineTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.source, self.lowered, self.rolled, self.final = [root / f"{i}.s" for i in range(4)]

    def lower(self, source, check=True):
        self.source.write_text(source, encoding="utf-8")
        return subprocess.run(["cmake", f"-DRVV_INPUT={self.source}", f"-DRVV_OUTPUT={self.lowered}",
                               "-P", str(LOWER)], capture_output=True, text=True, check=check)

    def test_kernels_end_to_end(self):
        self.lower('''# vsetivli zero,1,e32,m1 is only a comment
vsetivli zero, 4, e32, m1, ta, ma
vsetivli t0,4,e32,m1,ta,ma # keep rd
vsetivli a5,4,e32,m1
vid.v v1
vadd.vx v2,v1,t2
vsse32.v v2,(a0),a1
vmv1r.v v3,v4
vle32.v v4,0(a0)
vwmulu.vv v6,v4,v5
vwmaccu.vv v6,v4,v5
vnsrl.wi v3,v6,26
vwaddu.wv v6,v6,v3
1: vsetivli zero,8,e16,m1,ta,ma
vle16.v v1,0(a5)
vmulh.vx v2,v1,a3
vsra.vi v2,v2,10
vse16.v v2,0(a5)
vsetivli a0,2,e64,m1,ta,ma
vle64.v v1,(a3)
vse64.v v1,(a4)''')
        subprocess.run([sys.executable, str(ROLLBACK), str(self.lowered), "-o", str(self.rolled)], check=True)
        subprocess.run([sys.executable, str(POST), str(self.rolled), str(self.final)], check=True)
        output = self.final.read_text(encoding="utf-8")
        for expected in ("# vsetivli zero,1,e32,m1 is only a comment", "vsetvli t0, x0, e32, m1 # keep rd",
                         "vssw.v v2,(a0),a1", "vmv.v.v v3, v4", "vlw.v v4,0(a0)",
                         "vnsrl.vi v3,v6,26", "1: \tvsetvli zero, x0, e16, m1", "vlh.v v1,0(a5)",
                         "vsh.v v2,0(a5)", "vle.v v1,(a3)", "vse.v v1,(a4)"):
            self.assertIn(expected, output)
        self.assertEqual(output.count("addi sp, sp,"), 2)

    def test_unsupported_immediate_is_not_truncated(self):
        for args in ("4,e32,m10", "4,e32,m1,ta,ma,bogus", "8,e32,m1", "8,e16,m1,tu,xx"):
            result = self.lower(f"vsetivli a0,{args}", check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unsupported vsetivli", result.stderr)

    def test_invalid_input_returns_error_before_writing(self):
        self.source.write_text("addi a0,a0,16\nvmv3r.v v1,v2\n", encoding="utf-8")
        result = subprocess.run([sys.executable, str(ROLLBACK), str(self.source), "-o", str(self.rolled)],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("line 2: vmv3r.v", result.stderr)
        self.assertFalse(self.rolled.exists())


if __name__ == "__main__":
    unittest.main()
