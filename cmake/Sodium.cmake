# libsodium 1.0.22 ships autotools and Zig projects, but no CMake project. Start with the
# portable C sources from build.zig and select only the explicitly enabled kernels below.

# These functions are static in the pinned C source. Refuse drift rather than silently
# building an unaccelerated or partially patched KEM after a source override or upgrade.
function(_tailgate_hook_ntt function_name kernel)
    set(marker "static void\n${function_name}(poly *r)\n{")
    string(FIND "${mlkem_text}" "${marker}" first)
    string(FIND "${mlkem_text}" "${marker}" last REVERSE)
    if(first EQUAL -1 OR NOT first EQUAL last)
        message(FATAL_ERROR "Expected exactly one ${function_name} definition in ${mlkem_ref}")
    endif()
    string(REPLACE "${marker}"
        "${marker}\n    if (TailgateRvvAvailable()) {\n        ${kernel}(r->coeffs);\n        return;\n    }\n"
        patched "${mlkem_text}")
    set(mlkem_text "${patched}" PARENT_SCOPE)
endfunction()

function(tailgate_add_sodium source_dir)
    set(src "${source_dir}/src/libsodium")
    if(NOT EXISTS "${src}/include/sodium/crypto_kem_mlkem768.h")
        message(FATAL_ERROR "Tailgate needs libsodium 1.0.22 with the raw ML-KEM-768 API; check the CPM Sodium source override")
    endif()
    file(GLOB_RECURSE sources "${src}/*.c")  # immutable, hash-pinned release tree
    set(impl "${PROJECT_SOURCE_DIR}/src/core/crypto/impl")

    if(TAILGATE_RVV_ENABLED)
        set(mlkem_ref "${src}/crypto_kem/mlkem768/ref/kem_mlkem768_ref.c")
        list(REMOVE_ITEM sources "${mlkem_ref}")
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${mlkem_ref}")
        file(READ "${mlkem_ref}" mlkem_text)
        # Never enter a vector TU before the baseline probe has validated ISA and VLEN.
        # If it declines, fall through to the original C implementation in both directions.
        _tailgate_hook_ntt(poly_ntt TailgateMlKemNttRvv)
        _tailgate_hook_ntt(poly_invntt TailgateMlKemInvNttRvv)
        set(mlkem_patched "${CMAKE_CURRENT_BINARY_DIR}/kem_mlkem768_ref_patched.c")
        file(CONFIGURE OUTPUT "${mlkem_patched}" CONTENT "#include \"MlKemNttRvv.h\"\n@mlkem_text@" @ONLY)
        set_source_files_properties("${mlkem_patched}" PROPERTIES INCLUDE_DIRECTORIES
                                    "${src}/crypto_kem/mlkem768/ref;${impl}")
        list(APPEND sources "${mlkem_patched}")
    endif()

    tailgate_add_third_party_library(sodium STATIC ${sources})
    if(TAILGATE_RVV_ENABLED)
        target_link_libraries(sodium PRIVATE tailgate_rvv)
    endif()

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

    # The compact Keccak round loop fits the MT7621 instruction cache. Its native loads
    # and stores assume little-endian lanes; big-endian MIPS keeps the portable code.
    if(TAILGATE_MIPSEL_KERNELS)
        target_sources(sodium PRIVATE "${impl}/Keccak1600Mips32r2.S")
        set_source_files_properties(
            "${src}/crypto_core/keccak1600/keccak1600.c"
            PROPERTIES
                COMPILE_DEFINITIONS
                "_sodium_keccak1600_ref_permute_24=tailgate_keccak1600_mips_permute_24;_sodium_keccak1600_ref_permute_12=tailgate_keccak1600_mips_permute_12"
        )
    endif()
endfunction()

# Trust the target compiler's byte order rather than the spelling of the toolchain triple.
set(TAILGATE_MIPSEL_KERNELS OFF)
if(TAILGATE_MIPS32R2 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^mips" AND
   CMAKE_C_BYTE_ORDER STREQUAL "LITTLE_ENDIAN" AND CMAKE_SIZEOF_VOID_P EQUAL 4)
    set(TAILGATE_MIPSEL_KERNELS ON)
    enable_language(ASM)
endif()
