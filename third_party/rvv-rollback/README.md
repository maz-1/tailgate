# rvv-rollback (vendored)

Derived from <https://github.com/RISCVtestbed/rvv-rollback>, commit `95d0084`, version 0.1.3,
MIT licensed (see `LICENSE`). This is a **Tailgate-specific** translator for compiler-generated
RV64 assembly on the C906 (RVV 0.7.1, VLEN=128), not a general RVV emulator. No assembler or
cross compiler is needed to run the Python 3.8+ text regression tests:

```sh
python3 tests/embedded/test_rvv_rollback.py
```

`cmake/RvvRollback.cmake` runs three stages:

1. `cmake/LowerVsetivli.cmake` converts only full-length immediate settings (4/e32/m1,
   8/e16/m1, 2/e64/m1, 4/e64/m2). The resulting policy-free `vsetvli rd,x0,...` requests
   VLMAX in the draft. RVV 1.0 `vsetvli zero,zero,...,ta,ma` instead retains the old VL.
2. `rvv-rollback.py` matches complete instruction names and comma-delimited operands.
   It maps unit-stride and strided memory opcodes (including `vle64.v`/`vse64.v` to
   `vle.v`/`vse.v`), and expands whole-register loads, stores and moves using a private
   aligned stack frame. The current VL and vtype, live scalar registers and original spill
   addresses are preserved. `vlenb` is 16 on this target, not a function of VL.
   `vsext.vf2` and `vzext.vf2` require a local vector configuration: the widening add runs
   at half SEW and LMUL, or for m1 a narrow spill and extending load avoid clobbering vd+1.
3. `cmake/rvv-rollback-postprocess.py` strips residual policies on `vsetvli` for external
   overrides. It never treats unmarked compiler spills as scratch saves. Unsafe legacy
   `# Replacing Line:` expansions fail rather than overwriting the caller's frame.

Only the integer vector subset needed by the kernels is supported. Unknown vector opcodes,
explicit fractional LMUL, indexed/segmented memory, vf4/vf8 extensions, dynamic `vsetvl` and
unsupported immediate configurations cause an error. The input must be compiler-generated,
one instruction per line, with ordinary memory EEW matching SEW. Local shape checks are not
whole-program control-flow analysis. Validate changes to compiler or kernels on the target;
text tests do not verify machine code or CPU behavior.

`-DTAILGATE_RVV_ROLLBACK_SCRIPT=<path>` selects a different translator, which must provide
its own safe spill handling. Review these changes when rebasing onto a newer upstream version.
