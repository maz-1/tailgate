# On the C906 (VLEN=128), 0.7.1 vsetvli with rs1=x0 requests VLMAX. Drop
# policies only for proven full-length shapes. Preserve rd, labels and comments;
# never truncate unknown operands or accidentally rewrite quoted assembly text.
if(NOT DEFINED RVV_INPUT OR NOT DEFINED RVV_OUTPUT)
    message(FATAL_ERROR "LowerVsetivli.cmake needs -DRVV_INPUT=<file> -DRVV_OUTPUT=<file>")
endif()

file(READ "${RVV_INPUT}" rvv_content)
# Anchor both ends of each statement. Two passes handle adjacent matches that
# share a newline. Padding also covers a final line without a newline.
set(rvv_content "\n${rvv_content}\n")
set(prefix "\n([ \t]*([A-Za-z0-9_.$]+:[ \t]*)?)vsetivli[ \t]+([A-Za-z0-9]+),[ \t]*")
set(suffix "([ \t]*,[ \t]*t[au][ \t]*,[ \t]*m[au])?([ \t]*(#[^\n]*)?)\n")
macro(lower_shape avl sew lmul)
    foreach(pass RANGE 1 2)
        string(REGEX REPLACE
            "${prefix}${avl}[ \t]*,[ \t]*${sew}[ \t]*,[ \t]*${lmul}${suffix}"
            "\n\\1vsetvli \\3,x0,${sew},${lmul}\\5\n"
            rvv_content "${rvv_content}")
    endforeach()
endmacro()

lower_shape(4 e32 m1)
lower_shape(8 e16 m1)
lower_shape(2 e64 m1)
lower_shape(4 e64 m2)

if(rvv_content MATCHES "\n[ \t]*([A-Za-z0-9_.$]+:[ \t]*)?vsetivli([ \t]|\n)")
    message(FATAL_ERROR
        "LowerVsetivli.cmake: unsupported vsetivli shape or operands in ${RVV_INPUT}; expected VLMAX at VLEN=128")
endif()
string(LENGTH "${rvv_content}" padded_length)
math(EXPR original_length "${padded_length} - 2")
string(SUBSTRING "${rvv_content}" 1 ${original_length} rvv_content)
file(WRITE "${RVV_OUTPUT}" "${rvv_content}")
