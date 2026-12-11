# Lowers `vsetivli rd, <AVL>, <sew>, <lmul>[, ta, ma]` to `vsetvli rd, x0, <sew>, <lmul>` before
# rvv-rollback runs.
#
# rvv-rollback expands vsetivli into a sequence that parks t0/t1 at 0(sp) and 8(sp); inside a leaf
# function with its own frame that clobbers the caller spills. With rs1=x0 the 0.7.1 assembler
# encodes AVL=VLMAX, so the rewrite is correct and free only when the immediate AVL is exactly the
# VLMAX of that shape on a VLEN=128 machine: 4 lanes for e32/m1 (ChaCha20, Poly1305) and 8 lanes
# for e16/m1 (ML-KEM NTT). rd is kept because the compiler uses the returned vl. Any other shape
# stops the build instead of silently producing a different vector length.

if(NOT DEFINED RVV_INPUT OR NOT DEFINED RVV_OUTPUT)
    message(FATAL_ERROR "LowerVsetivli.cmake needs -DRVV_INPUT=<file> -DRVV_OUTPUT=<file>")
endif()

file(READ "${RVV_INPUT}" rvv_content)

macro(lower_shape avl sew lmul)
    string(REGEX REPLACE
           "([ \t]*)vsetivli[ \t]+([A-Za-z0-9]+),[ \t]*${avl}[ \t]*,[ \t]*${sew}[ \t]*,[ \t]*${lmul}[A-Za-z0-9, \t]*"
           "\\1vsetvli \\2,x0,${sew},${lmul}"
           rvv_content "${rvv_content}")
endmacro()

lower_shape(4 e32 m1)
lower_shape(8 e16 m1)

if(rvv_content MATCHES "vsetivli")
    message(FATAL_ERROR
        "LowerVsetivli.cmake: unsupported vsetivli shape in ${RVV_INPUT}; only 4/e32/m1 and 8/e16/m1 are handled")
endif()

file(WRITE "${RVV_OUTPUT}" "${rvv_content}")
