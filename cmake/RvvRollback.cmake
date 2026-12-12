# Builds RVV 1.0 sources for RVV 0.7.1 hardware (T-Head C906) by translating the generated
# assembly with https://github.com/RISCVtestbed/rvv-rollback.
#
# The pipeline needs Python 3.8+ and two external RISC-V tools:
#   TAILGATE_RVV_ROLLBACK_EMIT_CXX  a C++ compiler that can emit RVV 1.0 assembly
#                                   (any GCC >= 13 or clang >= 14 with `-march=rv64gcv`)
#   TAILGATE_RVV_ROLLBACK_SCRIPT    path to rvv-rollback.py; defaults to the vendored copy in
#                                   third_party/rvv-rollback (see its README for the local fixes)
#   TAILGATE_RVV_ROLLBACK_AS        an assembler that still accepts `-march=rv64gcv0p7`
#                                   (T-Head Xuantie GCC 10.2 or the rvv-0.7.1 binutils branch)
#
# Everything is emitted per translation unit, so only the kernels that actually benefit are built
# this way; the rest of the binary keeps using the toolchain from the CMake toolchain file.

set(TAILGATE_RVV_ROLLBACK_ARCH "rv64gcv0p7" CACHE STRING
    "Assembler -march value for the RVV 0.7.1 draft")
set(TAILGATE_RVV_ROLLBACK_EMIT_CXX "" CACHE FILEPATH
    "Compiler used to emit RVV 1.0 assembly for the rvv-rollback pipeline")
set(TAILGATE_RVV_ROLLBACK_SCRIPT
    "${CMAKE_CURRENT_LIST_DIR}/../third_party/rvv-rollback/rvv-rollback.py"
    CACHE FILEPATH "Path to rvv-rollback.py")
set(TAILGATE_RVV_ROLLBACK_AS "" CACHE FILEPATH
    "Assembler that accepts -march=${TAILGATE_RVV_ROLLBACK_ARCH}")

# tailgate_require_rvv_rollback()
# Fails configuration with an actionable message when the pipeline is enabled but incomplete.
function(tailgate_require_rvv_rollback)
    if(NOT TAILGATE_RVV_ROLLBACK_SCRIPT OR NOT EXISTS "${TAILGATE_RVV_ROLLBACK_SCRIPT}")
        message(FATAL_ERROR
            "TAILGATE_RVV_VERSION=draft needs -DTAILGATE_RVV_ROLLBACK_SCRIPT=<path to rvv-rollback.py>")
    endif()
    if(NOT TAILGATE_RVV_ROLLBACK_AS OR NOT EXISTS "${TAILGATE_RVV_ROLLBACK_AS}")
        message(FATAL_ERROR
            "TAILGATE_RVV_VERSION=draft needs -DTAILGATE_RVV_ROLLBACK_AS=<assembler with rv64gcv0p7 support>")
    endif()
    if(NOT TAILGATE_RVV_ROLLBACK_EMIT_CXX)
        message(FATAL_ERROR
            "TAILGATE_RVV_VERSION=draft needs -DTAILGATE_RVV_ROLLBACK_EMIT_CXX=<compiler emitting RVV 1.0>")
    endif()
endfunction()

# tailgate_add_rvv_rollback_object(<out_var> <source.cpp> [extra compile options...])
# Produces an object file built through emit -> rollback -> assemble and returns its path.
function(tailgate_add_rvv_rollback_object out_var source)
    tailgate_require_rvv_rollback()
    # Resolve the host interpreter in the scope that emits the commands. Otherwise CMake can
    # silently drop both Python steps when the unrelated fence.tso workaround is disabled.
    find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
    get_filename_component(stem "${source}" NAME_WE)
    set(work "${CMAKE_CURRENT_BINARY_DIR}/rvv-rollback/${stem}")
    set(emitted "${work}.rvv1.s")
    set(lowered "${work}.lowered.s")
    set(rolled "${work}.rvv0p7.s")
    set(postprocessed "${work}.final.s")
    set(object "${work}.o")

    add_custom_command(
        OUTPUT "${object}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_CURRENT_BINARY_DIR}/rvv-rollback"
        COMMAND "${TAILGATE_RVV_ROLLBACK_EMIT_CXX}"
                -march=rv64gcv -O3 -std=gnu++20 -fno-exceptions -fno-rtti
                ${ARGN}
                -I "${PROJECT_SOURCE_DIR}/include"
                -MMD -MF "${work}.d" -MT "${object}"
                -S -o "${emitted}" "${source}"
        DEPFILE "${work}.d"
        # A constant AVL equal to VLMAX is expressible in 0.7.1 as vsetvli with rs1=x0.
        # Reject unsupported immediate shapes before the translator runs.
        COMMAND "${CMAKE_COMMAND}" -DRVV_INPUT=${emitted} -DRVV_OUTPUT=${lowered}
                -P "${PROJECT_SOURCE_DIR}/cmake/LowerVsetivli.cmake"
        COMMAND "${Python3_EXECUTABLE}" "${TAILGATE_RVV_ROLLBACK_SCRIPT}"
                "${lowered}" -o "${rolled}"
        COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/cmake/rvv-rollback-postprocess.py"
                "${rolled}" "${postprocessed}"
        COMMAND "${TAILGATE_RVV_ROLLBACK_AS}" "-march=${TAILGATE_RVV_ROLLBACK_ARCH}"
                -o "${object}" "${postprocessed}"
        DEPENDS "${source}"
                "${PROJECT_SOURCE_DIR}/cmake/LowerVsetivli.cmake"
                "${PROJECT_SOURCE_DIR}/cmake/rvv-rollback-postprocess.py"
                "${TAILGATE_RVV_ROLLBACK_SCRIPT}"
        COMMENT "Building ${stem} through rvv-rollback (RVV 1.0 -> 0.7.1)"
        VERBATIM)

    set_source_files_properties("${object}" PROPERTIES GENERATED TRUE EXTERNAL_OBJECT TRUE)
    set(${out_var} "${object}" PARENT_SCOPE)
endfunction()
