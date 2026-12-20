# SPDX-License-Identifier: MIT
# Cross-compilation toolchain for the private wasm64/Linux backend build.
# Use only the Linux64-ABI dynamic SDK selected by the build script. The page
# count is an explicit CMake cache value and is checked against this SDK's
# executable linker response file.
if (NOT DEFINED WASM64_MAX_MEMORY_PAGES OR
    NOT WASM64_MAX_MEMORY_PAGES MATCHES "^[1-9][0-9]*$")
  message(FATAL_ERROR
    "Set WASM64_MAX_MEMORY_PAGES to the selected Linux64-ABI SDK's positive 64-KiB page limit")
endif()

if (NOT DEFINED WASM64_SDK_ROOT OR WASM64_SDK_ROOT STREQUAL "")
  if (DEFINED ENV{WASM64_SDK_ROOT} AND NOT "$ENV{WASM64_SDK_ROOT}" STREQUAL "")
    set(WASM64_SDK_ROOT "$ENV{WASM64_SDK_ROOT}" CACHE PATH
      "Root of the Linux64-ABI sdk-dynamic-loader-wasm64" FORCE)
  else()
    message(FATAL_ERROR
      "Set WASM64_SDK_ROOT to the selected Linux64-ABI dynamic SDK output "
      "(-DWASM64_SDK_ROOT=/nix/store/... or WASM64_SDK_ROOT in the environment)")
  endif()
endif()
if (NOT IS_DIRECTORY "${WASM64_SDK_ROOT}")
  message(FATAL_ERROR "WASM64_SDK_ROOT is not a directory: ${WASM64_SDK_ROOT}")
endif()
get_filename_component(WASM64_SDK_ROOT "${WASM64_SDK_ROOT}" REALPATH)

set(_wasm64_sdk_bin "${WASM64_SDK_ROOT}/bin")
set(_wasm64_materials "${WASM64_SDK_ROOT}/share/linux-wasm-dynamic-sdk/build-materials")
set(_wasm64_compiler_bin "${_wasm64_materials}/compiler/bin")
set(_wasm64_sysroot "${_wasm64_materials}/startup-sysroot")
set(_wasm64_c_config "${_wasm64_materials}/recipes/compiler.cfg")
set(_wasm64_cxx_config "${_wasm64_materials}/recipes/compiler-cxx.cfg")
set(_wasm64_link_response "${_wasm64_sysroot}/lib/wasm-linux-executable.rsp")

foreach(_tool IN ITEMS
    "${_wasm64_sdk_bin}/wasm-linux-dlopen-cc"
    "${_wasm64_sdk_bin}/wasm-linux-dlopen-c++"
    "${_wasm64_compiler_bin}/llvm-ar"
    "${_wasm64_compiler_bin}/llvm-ranlib"
    "${_wasm64_compiler_bin}/llvm-nm"
    "${_wasm64_compiler_bin}/wasm-ld")
  if (NOT EXISTS "${_tool}" OR IS_DIRECTORY "${_tool}")
    message(FATAL_ERROR "Required wasm64 SDK tool is missing: ${_tool}")
  endif()
endforeach()
foreach(_required IN ITEMS
    "${_wasm64_sysroot}"
    "${_wasm64_c_config}"
    "${_wasm64_cxx_config}"
    "${_wasm64_link_response}")
  if (NOT EXISTS "${_required}")
    message(FATAL_ERROR "Required Linux64-ABI SDK material is missing: ${_required}")
  endif()
endforeach()
if (NOT IS_DIRECTORY "${_wasm64_sysroot}")
  message(FATAL_ERROR "SDK startup sysroot is not a directory: ${_wasm64_sysroot}")
endif()

foreach(_config IN ITEMS "${_wasm64_c_config}" "${_wasm64_cxx_config}")
  file(READ "${_config}" _config_contents)
  string(FIND "${_config_contents}" "--target=wasm64-unknown-linux-musl" _has_target)
  string(FIND "${_config_contents}" "-mabi=linux64" _has_linux64_abi)
  if (_has_target EQUAL -1 OR _has_linux64_abi EQUAL -1)
    message(FATAL_ERROR "SDK compiler configuration is not a Linux64-ABI wasm64 profile: ${_config}")
  endif()
endforeach()

file(STRINGS "${_wasm64_link_response}" _wasm64_response_lines)
set(_wasm64_memory_args "")
foreach(_wasm64_line IN LISTS _wasm64_response_lines)
  string(STRIP "${_wasm64_line}" _wasm64_line)
  string(LENGTH "${_wasm64_line}" _wasm64_line_length)
  if (_wasm64_line_length GREATER 0)
    string(SUBSTRING "${_wasm64_line}" 0 1 _wasm64_first_char)
    set(_wasm64_token "${_wasm64_line}")
    if (_wasm64_first_char STREQUAL "'" OR _wasm64_first_char STREQUAL "\"")
      math(EXPR _wasm64_last_index "${_wasm64_line_length} - 1")
      string(SUBSTRING "${_wasm64_line}" ${_wasm64_last_index} 1 _wasm64_last_char)
      if (NOT _wasm64_last_char STREQUAL _wasm64_first_char)
        string(SUBSTRING "${_wasm64_line}" 1 -1 _wasm64_unquoted_prefix)
        if (_wasm64_unquoted_prefix MATCHES "^--max-memory($|=)")
          message(FATAL_ERROR "Malformed quoting on SDK --max-memory token: ${_wasm64_line}")
        endif()
        continue()
      endif()
      math(EXPR _wasm64_token_length "${_wasm64_line_length} - 2")
      string(SUBSTRING "${_wasm64_line}" 1 ${_wasm64_token_length} _wasm64_token)
    endif()

    if (_wasm64_token MATCHES "^--max-memory($|=)")
      if (NOT _wasm64_token MATCHES "^--max-memory=[1-9][0-9]*$")
        message(FATAL_ERROR "Invalid SDK --max-memory token: ${_wasm64_line}")
      endif()
      string(REGEX REPLACE "^--max-memory=" "" _wasm64_value "${_wasm64_token}")
      list(APPEND _wasm64_memory_args "${_wasm64_value}")
    endif()
  endif()
endforeach()
list(LENGTH _wasm64_memory_args _wasm64_memory_arg_count)
if (NOT _wasm64_memory_arg_count EQUAL 1)
  message(FATAL_ERROR "SDK executable linker response must contain exactly one valid --max-memory token")
endif()
list(GET _wasm64_memory_args 0 _wasm64_memory_bytes)
math(EXPR _wasm64_sdk_pages "${_wasm64_memory_bytes} / 65536")
math(EXPR _wasm64_requested_bytes "${WASM64_MAX_MEMORY_PAGES} * 65536")
if (NOT "${_wasm64_sdk_pages}" STREQUAL "${WASM64_MAX_MEMORY_PAGES}" OR
    NOT "${_wasm64_requested_bytes}" STREQUAL "${_wasm64_memory_bytes}")
  message(FATAL_ERROR
    "WASM64_MAX_MEMORY_PAGES=${WASM64_MAX_MEMORY_PAGES} does not match SDK maximum memory ${_wasm64_memory_bytes} bytes")
endif()

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR wasm64)
set(CMAKE_CROSSCOMPILING TRUE)
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

# Use SDK musl for host library allocations. The native jemalloc interposer
# probes procfs and can request PROT_NONE reservations on a proc-free root.
set(ENABLE_JEMALLOC_GLIBC_ALLOC OFF CACHE BOOL "Enable jemalloc glibc allocator")
# Disable rpmalloc on wasm64: its hardcoded SPAN_SIZE=256 MiB calls mmap(512 MiB)
# twice at startup (1 GiB real SharedArrayBuffer commit in linux-wasm). With
# WASM64_SOFTWARE_MAPPINGS=1 guest 32-bit addresses are software-isolated.
set(ENABLE_FEX_ALLOCATOR OFF CACHE BOOL "Enable allocator for FEX")

foreach(_fex_try_compile_variable IN ITEMS WASM64_SDK_ROOT WASM64_MAX_MEMORY_PAGES)
  list(FIND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES "${_fex_try_compile_variable}" _fex_try_compile_index)
  if (_fex_try_compile_index EQUAL -1)
    list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES "${_fex_try_compile_variable}")
  endif()
endforeach()

set(TARGET_TRIPLE wasm64-unknown-linux-musl)
set(CMAKE_C_COMPILER "${_wasm64_sdk_bin}/wasm-linux-dlopen-cc")
set(CMAKE_CXX_COMPILER "${_wasm64_sdk_bin}/wasm-linux-dlopen-c++")
set(CMAKE_ASM_COMPILER "${_wasm64_sdk_bin}/wasm-linux-dlopen-cc")
set(CMAKE_AR "${_wasm64_compiler_bin}/llvm-ar")
set(CMAKE_C_COMPILER_AR "${_wasm64_compiler_bin}/llvm-ar")
set(CMAKE_CXX_COMPILER_AR "${_wasm64_compiler_bin}/llvm-ar")
set(CMAKE_RANLIB "${_wasm64_compiler_bin}/llvm-ranlib")
set(CMAKE_C_COMPILER_RANLIB "${_wasm64_compiler_bin}/llvm-ranlib")
set(CMAKE_CXX_COMPILER_RANLIB "${_wasm64_compiler_bin}/llvm-ranlib")
set(CMAKE_NM "${_wasm64_compiler_bin}/llvm-nm")
set(CMAKE_LINKER "${_wasm64_compiler_bin}/wasm-ld")
set(CMAKE_C_COMPILER_TARGET ${TARGET_TRIPLE})
set(CMAKE_CXX_COMPILER_TARGET ${TARGET_TRIPLE})
set(CMAKE_SYSROOT "${_wasm64_sysroot}")
set(CMAKE_FIND_ROOT_PATH "${_wasm64_sysroot}")

# Generated blocks use reference types for the shared function table and tail
# calls for block-to-block dispatch. The wasm64 target triple selects i64
# pointers and memory64; no ARM or x86 compatibility flags are used.
set(CMAKE_C_FLAGS_INIT "-mreference-types -mtail-call")
set(CMAKE_CXX_FLAGS_INIT "-mreference-types -mtail-call")
set(CMAKE_ASM_FLAGS_INIT "-mreference-types -mtail-call")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-fuse-ld=lld")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-fuse-ld=lld")
set(CMAKE_MODULE_LINKER_FLAGS_INIT "-fuse-ld=lld")

# Wasm modules do not use ELF RPATH entries. Keep the project's configured
# install RPATH but pass it at link time so Ninja doesn't try to install or
# rewrite the linked wasm outputs after building them.
set(CMAKE_BUILD_WITH_INSTALL_RPATH TRUE)

# The selected SDK compiler has no clang-scan-deps binary. This profile does
# not use C++ modules, so retain normal header dependency tracking without a
# module scanner.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
set(CMAKE_FIND_USE_PACKAGE_REGISTRY FALSE)
set(CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY FALSE)
