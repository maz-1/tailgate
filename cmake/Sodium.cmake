# libsodium 1.0.22 ships autotools and Zig projects, but no CMake project.
# Follow its build.zig source selection (all C sources under src/libsodium), using the
# portable C implementations, not target-specific assembly. This stays inside the same
# cross-toolchain as Tailgate and does not require running target binaries at configure time.
function(tailgate_add_sodium source_dir)
    set(src "${source_dir}/src/libsodium")
    if(NOT EXISTS "${src}/include/sodium/crypto_kem_mlkem768.h")
        message(FATAL_ERROR "Tailgate needs libsodium 1.0.22 with the raw ML-KEM-768 API; check the CPM Sodium source override")
    endif()
    file(GLOB_RECURSE sources "${src}/*.c")  # immutable, hash-pinned release tree

    # poly_ntt is static inside the ML-KEM reference translation unit, so it cannot be redirected
    # with a compile definition the way the Keccak dispatch can. Build a patched copy of that one
    # file instead: the replacement call is inserted ahead of the original loop, which stays as
    # dead code so the edit is a single textual marker.
    set(tailgate_mlkem_ntt_call "")
    if(TAILGATE_MIPS32R2 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^mips")
        set(tailgate_mlkem_ntt_call "tailgate_mlkem_ntt")
        list(APPEND sources "${PROJECT_SOURCE_DIR}/src/core/crypto/impl/MlKemNttMips32r2.S")
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^riscv" AND NOT TAILGATE_RVV_VERSION STREQUAL "off")
        set(tailgate_mlkem_ntt_call "TailgateMlKemNttRvv")
        tailgate_add_rvv_rollback_object(
            TAILGATE_MLKEM_NTT_RVV_OBJECT
            "${PROJECT_SOURCE_DIR}/src/core/crypto/impl/MlKemNttRvv.cpp")
        list(APPEND sources "${TAILGATE_MLKEM_NTT_RVV_OBJECT}")
    endif()

    if(tailgate_mlkem_ntt_call)
        set(mlkem_ref "${src}/crypto_kem/mlkem768/ref/kem_mlkem768_ref.c")
        list(REMOVE_ITEM sources "${mlkem_ref}")
        file(READ "${mlkem_ref}" mlkem_text)
        string(REPLACE
            "    k = 1;\n    for (len = 128; len >= 2; len >>= 1) {"
            "    ${tailgate_mlkem_ntt_call}(r->coeffs);\n    return;\n    k = 1;\n    for (len = 128; len >= 2; len >>= 1) {"
            mlkem_text "${mlkem_text}")
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "^riscv" AND NOT TAILGATE_RVV_VERSION STREQUAL "off")
            string(REPLACE
                "    k = 127;\n    for (len = 2; len <= 128; len <<= 1) {"
                "    TailgateMlKemInvNttRvv(r->coeffs);\n    return;\n    k = 127;\n    for (len = 2; len <= 128; len <<= 1) {"
                mlkem_text "${mlkem_text}")
        endif()
        set(mlkem_patched "${CMAKE_CURRENT_BINARY_DIR}/kem_mlkem768_ref_patched.c")
        file(WRITE "${mlkem_patched}" "${mlkem_text}")
        set_source_files_properties(
            "${mlkem_patched}" PROPERTIES INCLUDE_DIRECTORIES
                                         "${src}/crypto_kem/mlkem768/ref")
        list(APPEND sources "${mlkem_patched}")
    endif()

    tailgate_add_third_party_library(sodium STATIC ${sources})

    # The release's prebuilt version header is platform-independent (upstream Zig uses it
    # too). Keep it next to export.h without writing into a shared dependency cache.
    set(generated "${CMAKE_CURRENT_BINARY_DIR}/generated/libsodium/include")
    configure_file("${source_dir}/builds/msvc/version.h" "${generated}/sodium/version.h" COPYONLY)
    configure_file("${src}/include/sodium/export.h" "${generated}/sodium/export.h" COPYONLY)
    target_include_directories(sodium SYSTEM PUBLIC "${generated}" "${src}/include"
                                      PRIVATE "${generated}/sodium" "${src}/include/sodium")
    target_compile_definitions(sodium PUBLIC SODIUM_STATIC PRIVATE CONFIGURED=1)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU" AND NOT MSVC)
        target_compile_options(sodium PRIVATE -fno-strict-aliasing -fwrapv)
    endif()
    if(UNIX)
        find_package(Threads REQUIRED)
        if(CMAKE_USE_PTHREADS_INIT)
            target_compile_definitions(sodium PRIVATE HAVE_PTHREAD=1)
            target_link_libraries(sodium PRIVATE Threads::Threads)
        endif()
    endif()
    if(WIN32)
        target_link_libraries(sodium PRIVATE advapi32)
    endif()

    # libsodium expands all 24 Keccak-f1600 rounds through macros, which is ~56 KiB of code on
    # mipsel. That overflows the 32 KiB L1 instruction cache of the MT7621 (1004Kc) and makes one
    # permutation cost ~2.3 k cycles per round instead of ~600. The generated assembly keeps the
    # round body small enough to stay resident; it replaces only the permutation entry points, so
    # SHA3/SHAKE and ML-KEM-768 all pick it up.
    if(TAILGATE_MIPS32R2 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^mips")
        target_sources(
            sodium PRIVATE
            "${PROJECT_SOURCE_DIR}/src/core/crypto/impl/Keccak1600Mips32r2.S")
        set_source_files_properties(
            "${src}/crypto_core/keccak1600/keccak1600.c"
            PROPERTIES
                COMPILE_DEFINITIONS
                "_sodium_keccak1600_ref_permute_24=tailgate_keccak1600_mips_permute_24;_sodium_keccak1600_ref_permute_12=tailgate_keccak1600_mips_permute_12"
        )

        # Curve25519 was measured too: an fe25519_mul built on mult/madd chains needs a load per
        # product (only ~10 of the 19 g/19g operands fit in registers), which cancels the gain.
        # GCC's ~415 cycles per multiplication already sit at the same limit, so ref10 stays.
    endif()
endfunction()

# enable_language() is only allowed at file scope, so it cannot live inside the function above.
if(TAILGATE_MIPS32R2 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^mips")
    enable_language(ASM)
endif()
