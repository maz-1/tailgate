# rvv-rollback (vendored)

Upstream: <https://github.com/RISCVtestbed/rvv-rollback>, commit `95d0084`, version 0.1.3,
MIT licensed (see `LICENSE`).

Translates RVV 1.0 assembly to RVV 0.7.1, which is what the T-Head C906 in the Sipeed NanoKVM
implements. `cmake/RvvRollback.cmake` runs it between the RVV 1.0 emission step and the
`rvv-rollback-postprocess.py` step.

The copy here carries three fixes needed by the ML-KEM NTT kernel (the ChaCha20 and Poly1305
kernels do not hit them):

1. `replace_instruction` splits instructions on `[, \t]+` and then indexes `instruction[3]`.
   Three-field instructions such as `vsext.vf2 v30,v26` raise `IndexError`; the split result is
   now padded to four fields.
2. The `vsext`/`vzext` rewrites emitted `vwadd.vx, vd, vs2, x0` with the comma in the wrong
   place and the `x0` operand dropped, which the 0.7.1 assembler rejects.
3. `vm` was only assigned inside the masked branch, so unmasked forms raised
   `UnboundLocalError`; it is now initialised before the dispatch.

Keep this file in sync with upstream when bumping the version. Override the path with
`-DTAILGATE_RVV_ROLLBACK_SCRIPT=<path>` to use a different checkout.
