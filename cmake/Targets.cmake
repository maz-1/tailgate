# 32-bit targets without 64-bit lock-free atomics (notably mipsel) need libatomic for the
# std::atomic<std::uint64_t> users in the data plane. It must be the last library on the link
# line, so append it to the driver's standard libraries instead of per-target link libraries.
if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    string(APPEND CMAKE_CXX_STANDARD_LIBRARIES " -latomic")
    string(APPEND CMAKE_C_STANDARD_LIBRARIES " -latomic")
endif()

# OpenWrt's static libstdc++.a references _Unwind_Resume from libgcc_eh, but its GCC driver does not
# add that library for -static links. Appending it to the standard libraries keeps it behind
# libstdc++ on the link line, which static archives require.
if(TAILGATE_STATIC_LINKING AND CMAKE_SYSTEM_PROCESSOR MATCHES "^mips" AND
   CMAKE_CXX_COMPILER_ID MATCHES "GNU")
    string(APPEND CMAKE_CXX_STANDARD_LIBRARIES " -lgcc_eh")
endif()

function(_tailgate_target_add_warning_flags target)
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
endfunction()

function(_tailgate_target_add_size_flags target)
    if(TAILGATE_OPTIMIZE_SIZE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(${target} PRIVATE -Os -ffunction-sections -fdata-sections)
    endif()
endfunction()

function(_tailgate_configure_target target)
    target_include_directories(${target} PUBLIC ${PROJECT_SOURCE_DIR}/include)
    _tailgate_target_add_warning_flags(${target})
    _tailgate_target_add_size_flags(${target})
    tailgate_target_add_sanitizers(${target})
endfunction()

function(tailgate_add_library target type)
    add_library(${target} ${type} ${ARGN})
    _tailgate_configure_target(${target})
endfunction()

function(tailgate_add_third_party_library target type)
    add_library(${target} ${type} ${ARGN})
    target_include_directories(${target} PUBLIC ${PROJECT_SOURCE_DIR}/include)
    _tailgate_target_add_size_flags(${target})
    tailgate_target_add_sanitizers(${target})
endfunction()

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^riscv64")
    option(TAILGATE_RISCV_NO_FENCE_TSO
           "Rewrite RISC-V fence.tso to fence rw,rw for pre-TSO cores such as T-Head C906"
           OFF)
else()
    set(TAILGATE_RISCV_NO_FENCE_TSO OFF)
endif()

if(TAILGATE_RISCV_NO_FENCE_TSO)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    if(NOT CMAKE_OBJDUMP)
        find_program(TAILGATE_RISCV_OBJDUMP
                     NAMES "${TAILGATE_CROSS_COMPILER_PREFIX}objdump" riscv64-linux-objdump objdump
                     REQUIRED)
    else()
        set(TAILGATE_RISCV_OBJDUMP "${CMAKE_OBJDUMP}")
    endif()
endif()

function(tailgate_add_executable target)
    add_executable(${target} ${ARGN})
    set_target_properties(${target} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR})
    _tailgate_configure_target(${target})
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        if(TAILGATE_OPTIMIZE_SIZE)
            target_link_options(${target} PRIVATE -Wl,--gc-sections)
        endif()
        if(TAILGATE_STATIC_LINKING AND NOT TAILGATE_SANITIZER_PREVENT_STATIC_LINKING)
            target_link_options(${target} PRIVATE -static)
        endif()
    endif()
    if(TAILGATE_RISCV_NO_FENCE_TSO)
        add_custom_command(
            TARGET ${target}
            POST_BUILD
            COMMAND
                ${Python3_EXECUTABLE}
                ${PROJECT_SOURCE_DIR}/scripts/patch-riscv-fence-tso.py
                --objdump ${TAILGATE_RISCV_OBJDUMP}
                $<TARGET_FILE:${target}>
            COMMENT "Rewriting fence.tso to fence rw,rw in ${target} for pre-TSO RISC-V cores")
    endif()
endfunction()

if(TAILGATE_OPTIMIZE_SIZE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    string(APPEND TAILGATE_THIRD_PARTY_COMPILE_FLAGS " -Os -ffunction-sections -fdata-sections")
endif()
