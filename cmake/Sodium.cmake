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
endfunction()
