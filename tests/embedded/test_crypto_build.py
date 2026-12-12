"""Host-only CMake routing and generated C ABI checks; no cross toolchain required."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run(*args):
    return subprocess.check_output(args, text=True)


class KernelBuild(unittest.TestCase):
    def configure(self, cpu, mode="off", *options):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        build = Path(temp.name)
        run("cmake", "-S", HERE / "build-probe", "-B", build, "-G", "Ninja",
            f"-DSODIUM_SOURCE={SODIUM}", f"-DCPU={cpu}", f"-DTAILGATE_RVV_VERSION={mode}", *options)
        commands = run("ninja", "-C", build, "-t", "commands", "sodium")
        if "kem_mlkem768_ref_patched.c" in commands:
            run("cmake", "--build", build, "--target", "dispatch_probe")
            run(build / "dispatch_probe")
        return commands

    def test_release(self):
        for width in (32, 64):
            with self.subTest(width=width):
                commands = self.configure(f"riscv{width}", "release")
                self.assertNotIn("rvv-rollback", commands)
                self.assertIn("kem_mlkem768_ref_patched.c", commands)
                for kernel in ("Chacha20Rvv", "Poly1305Rvv", "MlKemNttRvv"):
                    self.assertRegex(commands, rf"-march=rv{width}gcv .*{kernel}\.cpp")
                self.assertNotRegex(commands, r"-march=rv\d+gcv .*RvvSupport\.cpp")

    def test_draft_without_fence_workaround(self):
        commands = self.configure("riscv64", "draft")
        self.assertIn("kem_mlkem768_ref_patched.c", commands)
        for step in ("rvv-rollback.py", "rvv-rollback-postprocess.py", "-march=rv64gcv0p7"):
            self.assertEqual(commands.count(step), 3, step)

    def test_scalar_and_mips(self):
        scalar = self.configure("riscv64")
        self.assertNotIn("MlKemNttRvv", scalar)
        self.assertNotIn("kem_mlkem768_ref_patched.c", scalar)
        big = self.configure("mips", "off", "-DENDIAN=BIG_ENDIAN")
        self.assertNotIn("Keccak1600Mips32r2", big)
        self.assertNotIn("tailgate_keccak1600_mips", big)
        little = self.configure("mipsel", "off", "-DENDIAN=LITTLE_ENDIAN")
        self.assertIn("Keccak1600Mips32r2.S", little)
        self.assertNotIn("kem_mlkem768_ref_patched.c", little)
        self.assertIn("kem_mlkem768_ref.c", little)
        self.assertIn("kem_mlkem768_ref.c", big)

    def test_reject_changed_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp) / "marker.cmake"
            for count in (0, 2):
                marker = "static void\npoly_ntt(poly *r)\n{\n}\n" * count
                probe.write_text(f'include("{HERE.parents[1]}/cmake/Sodium.cmake")\n'
                                 f'set(mlkem_text "{marker}")\n_tailgate_hook_ntt(poly_ntt test)\n')
                result = subprocess.run(["cmake", "-P", probe], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Expected exactly one poly_ntt", result.stderr)


if __name__ == "__main__":
    SODIUM = Path(sys.argv.pop(1)).resolve()
    unittest.main()
