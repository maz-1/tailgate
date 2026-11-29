# Lowers `vsetivli rd, 4, e32, m1[, ta, ma]` to `vsetvli rd, x0, e32, m1` before rvv-rollback runs.
#
# rvv-rollback expands vsetivli into a sequence that parks t0/t1 at 0(sp) and 8(sp); inside a leaf
# function with its own frame that clobbers the caller's spills. With rs1=x0 the 0.7.1 assembler
# encodes AVL=VLMAX, which is exactly the four 32-bit lanes of a VLEN=128 machine, so the rewrite is
# both correct and free. Only the shape the ChaCha20 kernel uses is accepted: anything else stops
# the build instead of silently producing different vector lengths.

if(NOT DEFINED RVV_INPUT OR NOT DEFINED RVV_OUTPUT)
    message(FATAL_ERROR "LowerVsetivli.cmake needs -DRVV_INPUT=<file> -DRVV_OUTPUT=<file>")
endif()

file(READ "${RVV_INPUT}" rvv_content)
string(REGEX REPLACE
       "([ \t]*)vsetivli[ \t]+([A-Za-z0-9]+),[ \t]*4[ \t]*,[ \t]*e32[ \t]*,[ \t]*m1[A-Za-z0-9, \t]*"
       "\\1vsetvli \\2,x0,e32,m1"
       rvv_content "${rvv_content}")

if(rvv_content MATCHES "vsetivli")
    message(FATAL_ERROR
        "LowerVsetivli.cmake: unsupported vsetivli shape in ${RVV_INPUT}; only 'vsetivli rd, 4, e32, m1' is handled")
endif()

file(WRITE "${RVV_OUTPUT}" "${rvv_content}")
