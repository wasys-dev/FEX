cmake_minimum_required(VERSION 3.14)
project(host-thunks)
include(${FEX_PROJECT_SOURCE_DIR}/Data/CMake/version_to_variables.cmake)

set(CMAKE_CXX_STANDARD 20)
option(ENABLE_CLANG_THUNKS "Enable building thunks with clang" FALSE)

find_package(PkgConfig REQUIRED)

# Helper to add include directories from pkg-config, falling back to global defaults if not available.
# /usr/include is dropped to avoid mixing foreign-architecture standard library headers.
function(target_include_directories_from_pkgconfig target pkg)
  pkg_check_modules(PKG QUIET ${pkg})
  if (PKG_FOUND)
    list(REMOVE_ITEM PKG_INCLUDE_DIRS /usr/include)
    target_include_directories(${target} INTERFACE ${PKG_INCLUDE_DIRS})
  elseif (ARGN)
    target_include_directories(${target} INTERFACE ${ARGN})
  endif()
endfunction()

# Extra flags for thunkgen's libclang invocation.
# On non-standard layouts (e.g. NixOS), libclang can't discover system C/C++
# include directories automatically. Set THUNKGEN_EXTRA_FLAGS in the environment
# to provide them (e.g. "-idirafter;/path/to/glibc/include").
separate_arguments(THUNKGEN_SYSTEM_INCLUDES UNIX_COMMAND "$ENV{THUNKGEN_EXTRA_FLAGS}")

set(FEX_HOST_THUNK_LIBRARIES "" CACHE STRING
  "Host thunk components to configure (empty selects every enabled component)")
set(_FEX_HOST_THUNK_COMPONENTS
  libasound
  libdrm
  libfex_thunk_test
  libvulkan
  libwayland-client
  libEGL
  libGL
  libcuda)
if (NOT "${FEX_HOST_THUNK_LIBRARIES}" STREQUAL "")
  string(JOIN ", " _FEX_HOST_THUNK_COMPONENTS_TEXT ${_FEX_HOST_THUNK_COMPONENTS})
  foreach(_component IN LISTS FEX_HOST_THUNK_LIBRARIES)
    list(FIND _FEX_HOST_THUNK_COMPONENTS "${_component}" _component_index)
    if (_component_index EQUAL -1)
      message(FATAL_ERROR
        "Unknown FEX_HOST_THUNK_LIBRARIES component '${_component}'. "
        "Available components: ${_FEX_HOST_THUNK_COMPONENTS_TEXT}")
    endif()
  endforeach()
endif()

function(fex_host_thunk_component_enabled OUTPUT COMPONENT)
  if ("${FEX_HOST_THUNK_LIBRARIES}" STREQUAL "")
    set(_enabled TRUE)
  else()
    list(FIND FEX_HOST_THUNK_LIBRARIES "${COMPONENT}" _component_index)
    if (_component_index EQUAL -1)
      set(_enabled FALSE)
    else()
      set(_enabled TRUE)
    endif()
  endif()
  set(${OUTPUT} ${_enabled} PARENT_SCOPE)
endfunction()

fex_host_thunk_component_enabled(_FEX_BUILD_LIBASOUND libasound)
fex_host_thunk_component_enabled(_FEX_BUILD_LIBDRM libdrm)
fex_host_thunk_component_enabled(_FEX_BUILD_LIBFEX_THUNK_TEST libfex_thunk_test)
fex_host_thunk_component_enabled(_FEX_BUILD_LIBVULKAN libvulkan)
fex_host_thunk_component_enabled(_FEX_BUILD_LIBWAYLAND_CLIENT libwayland-client)
fex_host_thunk_component_enabled(_FEX_BUILD_LIBEGL libEGL)
fex_host_thunk_component_enabled(_FEX_BUILD_LIBGL libGL)
fex_host_thunk_component_enabled(_FEX_BUILD_LIBCUDA libcuda)

if (NOT "${FEX_HOST_THUNK_LIBRARIES}" STREQUAL ""
    AND _FEX_BUILD_LIBFEX_THUNK_TEST AND NOT BUILD_FEX_LINUX_TESTS)
  message(FATAL_ERROR
    "FEX_HOST_THUNK_LIBRARIES selects libfex_thunk_test, but BUILD_FEX_LINUX_TESTS is OFF")
endif()

set(THUNKGEN_COMMAND "$<TARGET_FILE:thunkgen>")
set(THUNKGEN_DEPENDENCY thunkgen)
set(THUNKGEN_HOST_ARGS_OPTION)
set(THUNKGEN_HOST_ARGS_DEPENDENCY)
set(THUNKGEN_PROFILE_OPTION)
if (ARCHITECTURE_wasm64)
  # Global API thunks in this profile use a versioned packet for explicitly
  # annotated errno propagation. Native thunk generation keeps the legacy ABI.
  set(THUNKGEN_PROFILE_OPTION --wasm-errno-abi-v1)
  if (NOT CMAKE_SYSROOT OR NOT IS_DIRECTORY "${CMAKE_SYSROOT}")
    message(FATAL_ERROR "wasm64 host thunk parsing requires a valid CMAKE_SYSROOT from the target SDK toolchain")
  endif()

  if (NOT WASM64_SDK_ROOT OR NOT IS_DIRECTORY "${WASM64_SDK_ROOT}")
    message(FATAL_ERROR "wasm64 host thunk parsing requires WASM64_SDK_ROOT from the target SDK toolchain")
  endif()

  set(WASM64_HOST_THUNK_PROVIDER "" CACHE FILEPATH
    "Optional full wasm provider module for host thunk imports (empty uses the FEX target built in this tree)")
  set(WASM64_HOST_THUNK_DATA_IMPORTS "" CACHE STRING
    "Semicolon-separated provider global exports authorized as Wasm host-thunk data imports")
  if (NOT "${WASM64_HOST_THUNK_PROVIDER}" STREQUAL "")
    if (NOT EXISTS "${WASM64_HOST_THUNK_PROVIDER}" OR IS_DIRECTORY "${WASM64_HOST_THUNK_PROVIDER}")
      message(FATAL_ERROR "WASM64_HOST_THUNK_PROVIDER must name an existing full wasm runtime module")
    endif()
    set(_wasm64_provider_input "${WASM64_HOST_THUNK_PROVIDER}")
    set(_wasm64_provider_dependency "${WASM64_HOST_THUNK_PROVIDER}")
  else()
    if (NOT TARGET FEX)
      message(FATAL_ERROR "The default Wasm host thunk provider requires the FEX target to be defined first")
    endif()
    set(_wasm64_provider_input "$<TARGET_FILE:FEX>")
    set(_wasm64_provider_dependency FEX)
  endif()

  if ("${WASM64_IMPORT_STUB_TOOL}" STREQUAL "")
    set(WASM64_IMPORT_STUB_TOOL "${WASM64_SDK_ROOT}/bin/wasm-linux-write-import-stub" CACHE FILEPATH
      "Path to the wasm-linux-write-import-stub-compatible SDK tool" FORCE)
  else()
    set(WASM64_IMPORT_STUB_TOOL "${WASM64_IMPORT_STUB_TOOL}" CACHE FILEPATH
      "Path to the wasm-linux-write-import-stub-compatible SDK tool")
  endif()
  set(_wasm64_import_stub_tool "${WASM64_IMPORT_STUB_TOOL}")
  if (NOT EXISTS "${_wasm64_import_stub_tool}" OR IS_DIRECTORY "${_wasm64_import_stub_tool}")
    message(FATAL_ERROR
      "WASM64_IMPORT_STUB_TOOL does not name an existing tool file: ${_wasm64_import_stub_tool}")
  endif()
  find_package(Python3 REQUIRED COMPONENTS Interpreter)

  if (COMMAND wasm64_configure_host_thunk_provider)
    wasm64_configure_host_thunk_provider(
      "${_wasm64_provider_input}"
      "${_wasm64_provider_dependency}"
      "${_wasm64_import_stub_tool}"
      "${WASM64_HOST_THUNK_DATA_IMPORTS}"
      _wasm64_provider_stub
      _wasm64_provider_allow_file
      _wasm64_provider_target)
  else()
    set(WASM64_THUNK_PROVIDER_SCRIPT "" CACHE FILEPATH
      "Optional provider stub generator script for standalone wasm64 host thunk builds")
    if (NOT WASM64_THUNK_PROVIDER_SCRIPT OR NOT EXISTS "${WASM64_THUNK_PROVIDER_SCRIPT}")
      message(FATAL_ERROR
        "Wasm host thunk provider imports require either wasm64_configure_host_thunk_provider() "
        "or WASM64_THUNK_PROVIDER_SCRIPT")
    endif()

    set(_wasm64_provider_material_dir "${CMAKE_CURRENT_BINARY_DIR}/wasm-runtime-provider")
    set(_wasm64_provider_stub "${_wasm64_provider_material_dir}/runtime-provider.stub")
    set(_wasm64_provider_allow_file "${_wasm64_provider_material_dir}/runtime-provider-data-imports.allow")
    set(_wasm64_provider_prepare_args
      --import-stub-tool "${_wasm64_import_stub_tool}"
      --provider "${_wasm64_provider_input}"
      --stub-output "${_wasm64_provider_stub}"
      --allow-output "${_wasm64_provider_allow_file}")
    foreach(_symbol IN LISTS WASM64_HOST_THUNK_DATA_IMPORTS)
      list(APPEND _wasm64_provider_prepare_args --data-import "${_symbol}")
    endforeach()

    # With no override, build imports from the exact FEX executable linked into
    # host thunks. The target dependency schedules provider parsing after FEX is
    # linked; FEX itself does not depend on HostLibs, so this adds no cycle.
    add_custom_command(
      OUTPUT "${_wasm64_provider_stub}" "${_wasm64_provider_allow_file}"
      COMMAND "${Python3_EXECUTABLE}" "${WASM64_THUNK_PROVIDER_SCRIPT}"
        ${_wasm64_provider_prepare_args}
      DEPENDS
        ${_wasm64_provider_dependency}
        "${WASM64_THUNK_PROVIDER_SCRIPT}"
        "${_wasm64_import_stub_tool}"
      VERBATIM)
    add_custom_target(wasm64_host_thunk_provider DEPENDS
      "${_wasm64_provider_stub}" "${_wasm64_provider_allow_file}")
    set(_wasm64_provider_target wasm64_host_thunk_provider)
  endif()

  set(_wasm64_materials "${WASM64_SDK_ROOT}/share/linux-wasm-dynamic-sdk/build-materials")
  set(_wasm64_libcxx_include "${_wasm64_materials}/compiler/include/c++/v1")
  set(_wasm64_target_libcxx_include "${_wasm64_materials}/compiler/include/wasm64-unknown-linux-musl/c++/v1")
  set(_wasm64_sysroot_include "${CMAKE_SYSROOT}/include")
  foreach(_include_dir IN ITEMS
      "${_wasm64_libcxx_include}"
      "${_wasm64_target_libcxx_include}"
      "${_wasm64_sysroot_include}")
    if (NOT IS_DIRECTORY "${_include_dir}")
      message(FATAL_ERROR "Required wasm64 host thunk header directory is missing: ${_include_dir}")
    endif()
  endforeach()

  set(FEX_THUNKGEN_HOST_FLAGS "" CACHE STRING
    "Additional libclang flags for parsing wasm64 host thunk interfaces (CMake semicolon list)")

  # libclang does not use the wasm64 Linux SDK's driver config. Detect the
  # profile selected by this target's real compiler configuration, then pass
  # the equivalent cc1 ABI and SDK header-profile settings only to host parse.
  # This is compile-only and deliberately uses the target compiler, sysroot,
  # and current CMake flags; it does not infer the ABI from the SDK path.
  include(CheckCXXSourceCompiles)
  include(CMakePushCheckState)
  set(_wasm64_linux64_probe_source [=[
#include <stddef.h>
#include <stdint.h>
#ifndef __wasm_linux64__
#error "the selected target compiler profile is not wasm Linux64"
#endif
static_assert(sizeof(long) == 8, "Linux64 long must be 64 bits");
static_assert(sizeof(void *) == 8, "wasm64 pointers must be 64 bits");
static_assert(alignof(void *) == 8, "wasm64 pointer alignment must be 8");
static_assert(__is_same(uint64_t, unsigned long), "SDK uint64_t must use unsigned long");
static_assert(sizeof(int64_t) == 8, "int64_t must be 64 bits");
static_assert(alignof(int64_t) == 8, "int64_t alignment must be 8");
static_assert(sizeof(long double) == 16, "long double size must be 16");
static_assert(alignof(long double) == 16, "long double alignment must be 16");
int main() { return 0; }
]=])
  # check_cxx_source_compiles caches its result. Re-run so a reused build tree
  # follows its current toolchain and flags instead of a previous profile.
  unset(WASM64_TARGET_HAS_LINUX64_PROFILE CACHE)
  cmake_push_check_state(RESET)
  set(CMAKE_REQUIRED_QUIET TRUE)
  check_cxx_source_compiles(
    "${_wasm64_linux64_probe_source}"
    WASM64_TARGET_HAS_LINUX64_PROFILE)
  cmake_pop_check_state()

  # Reject explicit host-parser ABI/profile requests that disagree with the
  # compiler probe. Other flags remain untouched, and guest parsing is not
  # affected by this host-only profile selection.
  set(_fex_thunkgen_requested_abi "")
  set(_fex_thunkgen_requested_linux64_macro FALSE)
  set(_fex_thunkgen_undefines_linux64_macro FALSE)
  list(LENGTH FEX_THUNKGEN_HOST_FLAGS _fex_host_flags_count)
  if (_fex_host_flags_count GREATER 0)
    math(EXPR _fex_host_flags_last "${_fex_host_flags_count} - 1")
    foreach(_fex_host_flag_index RANGE 0 ${_fex_host_flags_last})
      list(GET FEX_THUNKGEN_HOST_FLAGS ${_fex_host_flag_index} _fex_host_flag)
      set(_fex_flag_abi "")
      if (_fex_host_flag MATCHES "^-mabi=(.+)$")
        set(_fex_flag_abi "${CMAKE_MATCH_1}")
      elseif (_fex_host_flag MATCHES "^--target-abi=(.+)$")
        set(_fex_flag_abi "${CMAKE_MATCH_1}")
      elseif (_fex_host_flag MATCHES "^-target-abi=(.+)$")
        set(_fex_flag_abi "${CMAKE_MATCH_1}")
      elseif (_fex_host_flag STREQUAL "-mabi" OR
              _fex_host_flag STREQUAL "--target-abi")
        math(EXPR _fex_host_flag_value_index "${_fex_host_flag_index} + 1")
        if (_fex_host_flag_value_index GREATER _fex_host_flags_last)
          message(FATAL_ERROR "FEX_THUNKGEN_HOST_FLAGS has ${_fex_host_flag} without an ABI value")
        endif()
        list(GET FEX_THUNKGEN_HOST_FLAGS ${_fex_host_flag_value_index} _fex_flag_abi)
      elseif (_fex_host_flag STREQUAL "-target-abi")
        math(EXPR _fex_host_flag_previous_index "${_fex_host_flag_index} - 1")
        math(EXPR _fex_host_flag_value_index "${_fex_host_flag_index} + 1")
        if (_fex_host_flag_previous_index GREATER_EQUAL 0)
          list(GET FEX_THUNKGEN_HOST_FLAGS ${_fex_host_flag_previous_index} _fex_host_flag_previous)
        else()
          set(_fex_host_flag_previous "")
        endif()
        if (_fex_host_flag_previous STREQUAL "-Xclang")
          math(EXPR _fex_host_flag_value_index "${_fex_host_flag_index} + 2")
          math(EXPR _fex_host_flag_marker_index "${_fex_host_flag_index} + 1")
          if (_fex_host_flag_value_index GREATER _fex_host_flags_last)
            message(FATAL_ERROR "FEX_THUNKGEN_HOST_FLAGS has an incomplete cc1 -target-abi sequence")
          endif()
          list(GET FEX_THUNKGEN_HOST_FLAGS ${_fex_host_flag_marker_index} _fex_host_flag_marker)
          if (NOT _fex_host_flag_marker STREQUAL "-Xclang")
            message(FATAL_ERROR "FEX_THUNKGEN_HOST_FLAGS has a malformed cc1 -target-abi sequence")
          endif()
        elseif (_fex_host_flag_value_index GREATER _fex_host_flags_last)
          message(FATAL_ERROR "FEX_THUNKGEN_HOST_FLAGS has ${_fex_host_flag} without an ABI value")
        endif()
        list(GET FEX_THUNKGEN_HOST_FLAGS ${_fex_host_flag_value_index} _fex_flag_abi)
      elseif (_fex_host_flag STREQUAL "-D__wasm_linux64__" OR
              _fex_host_flag MATCHES "^-D__wasm_linux64__=")
        set(_fex_thunkgen_requested_linux64_macro TRUE)
      elseif (_fex_host_flag STREQUAL "-U__wasm_linux64__")
        set(_fex_thunkgen_undefines_linux64_macro TRUE)
      endif()

      if (NOT "${_fex_flag_abi}" STREQUAL "")
        if (NOT "${_fex_thunkgen_requested_abi}" STREQUAL "" AND
            NOT "${_fex_thunkgen_requested_abi}" STREQUAL "${_fex_flag_abi}")
          message(FATAL_ERROR
            "FEX_THUNKGEN_HOST_FLAGS requests conflicting target ABIs: "
            "${_fex_thunkgen_requested_abi} and ${_fex_flag_abi}")
        endif()
        set(_fex_thunkgen_requested_abi "${_fex_flag_abi}")
      endif()
    endforeach()
  endif()

  if (WASM64_TARGET_HAS_LINUX64_PROFILE)
    set(_fex_thunkgen_profile_conflict FALSE)
    if (NOT "${_fex_thunkgen_requested_abi}" STREQUAL "" AND
        NOT "${_fex_thunkgen_requested_abi}" STREQUAL "linux64")
      set(_fex_thunkgen_profile_conflict TRUE)
    endif()
    if (_fex_thunkgen_undefines_linux64_macro)
      set(_fex_thunkgen_profile_conflict TRUE)
    endif()
    if (_fex_thunkgen_profile_conflict)
      message(FATAL_ERROR
        "FEX_THUNKGEN_HOST_FLAGS conflicts with the compiler's verified wasm Linux64 profile")
    endif()
    set(_wasm64_host_profile_args
      "-Xclang" "-target-abi" "-Xclang" "linux64"
      "-D__wasm_linux64__=1")
    message(STATUS "Verified wasm64 Linux64 host parser profile from the configured target compiler")
  else()
    if ("${_fex_thunkgen_requested_abi}" STREQUAL "linux64" OR
        _fex_thunkgen_requested_linux64_macro)
      message(FATAL_ERROR
        "FEX_THUNKGEN_HOST_FLAGS requests wasm Linux64, but the configured target compiler did not pass the Linux64 ABI probe")
    endif()
    set(_wasm64_host_profile_args)
    message(STATUS "Configured wasm64 target did not pass the Linux64 host parser profile probe; preserving existing parser ABI flags")
  endif()

  set(THUNKGEN_HOST_ARGS_FILE "${CMAKE_CURRENT_BINARY_DIR}/thunkgen-wasm-host-clang-args.txt")
  set(THUNKGEN_HOST_CLANG_ARGS ${FEX_THUNKGEN_HOST_FLAGS})
  list(APPEND THUNKGEN_HOST_CLANG_ARGS ${_wasm64_host_profile_args})
  list(APPEND THUNKGEN_HOST_CLANG_ARGS
    "--target=wasm64-unknown-linux-musl"
    "--sysroot=${CMAKE_SYSROOT}"
    "-nostdinc++"
    "-isystem"
    "${_wasm64_target_libcxx_include}"
    "-isystem"
    "${_wasm64_libcxx_include}"
    "-isystem"
    "${_wasm64_sysroot_include}")
  list(JOIN THUNKGEN_HOST_CLANG_ARGS "\n" THUNKGEN_HOST_CLANG_ARGS_CONTENT)
  file(GENERATE OUTPUT "${THUNKGEN_HOST_ARGS_FILE}" CONTENT "${THUNKGEN_HOST_CLANG_ARGS_CONTENT}\n")

  # These flags are read only by thunkgen's host parse. Its guest-layout pass
  # keeps the existing x86 target and X86_DEV_ROOTFS behavior.
  set(THUNKGEN_HOST_ARGS_OPTION "--host-clang-args-file=${THUNKGEN_HOST_ARGS_FILE}")
  set(THUNKGEN_HOST_ARGS_DEPENDENCY "${THUNKGEN_HOST_ARGS_FILE}")
endif()

if (ENABLE_CLANG_THUNKS)
  set(LD_OVERRIDE "-fuse-ld=lld")
  add_link_options(${LD_OVERRIDE})
endif()

# CMake 3.27 added DEPENDS_EXPLICIT_ONLY. Keep compatibility with the
# project's older minimum while avoiding unrelated target dependencies on
# generated thunk sources with Ninja when the keyword is available.
if (CMAKE_VERSION VERSION_GREATER_EQUAL "3.27")
  set(THUNKGEN_CUSTOM_COMMAND_DEPENDS_EXPLICIT_ONLY DEPENDS_EXPLICIT_ONLY)
else()
  set(THUNKGEN_CUSTOM_COMMAND_DEPENDS_EXPLICIT_ONLY "")
endif()

# Syntax: generate(libxyz libxyz-interface.cpp)
# This defines two targets and a custom command:
# - custom command: Main build step that runs the thunk generator on the given interface definition
# - libxyz-interface: Target for IDE integration (making sure libxyz-interface.cpp shows up as a source file in the project tree)
# - libxyz-deps: Interface target to read include directories from which are passed to libclang when parsing the interface definition
function(generate NAME SOURCE_FILE GUEST_BITNESS)
  # Interface target for the user to add include directories
  add_library(${NAME}-${GUEST_BITNESS}-deps INTERFACE)
  target_include_directories(${NAME}-${GUEST_BITNESS}-deps INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/../include")
  if (GUEST_BITNESS EQUAL 32)
    target_compile_definitions(${NAME}-${GUEST_BITNESS}-deps INTERFACE IS_32BIT_THUNK)
  endif()
  # Shorthand for the include directories added after calling this function.
  # This is not evaluated directly, hence directories added after return are still picked up
  set(prop "$<TARGET_PROPERTY:${NAME}-${GUEST_BITNESS}-deps,INTERFACE_INCLUDE_DIRECTORIES>")
  set(compile_prop "$<TARGET_PROPERTY:${NAME}-${GUEST_BITNESS}-deps,INTERFACE_COMPILE_DEFINITIONS>")
  if (CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64")
    list(APPEND compile_prop ARCHITECTURE_x86_64=1)
  elseif (CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64")
    list(APPEND compile_prop ARCHITECTURE_arm64=1)
  elseif (ARCHITECTURE_wasm64)
    list(APPEND compile_prop ARCHITECTURE_wasm64=1)
  endif()

  # Target for IDE integration
  add_library(${NAME}-${GUEST_BITNESS}-interface EXCLUDE_FROM_ALL ${SOURCE_FILE})
  target_link_libraries(${NAME}-${GUEST_BITNESS}-interface PRIVATE ${NAME}-${GUEST_BITNESS}-deps)

  # Run thunk generator for each of the given output files
  set(OUTFOLDER "${CMAKE_CURRENT_BINARY_DIR}/gen_${GUEST_BITNESS}")
  set(OUTFILE "${OUTFOLDER}/thunkgen_host_${NAME}.inl")

  file(MAKE_DIRECTORY "${OUTFOLDER}")

  set(BITNESS_FLAGS "")
  if (GUEST_BITNESS EQUAL 32)
    set(BITNESS_FLAGS "-for-32bit-guest")
  endif()

  add_custom_command(
    OUTPUT "${OUTFILE}"
    DEPENDS "${SOURCE_FILE}"
    DEPENDS ${THUNKGEN_DEPENDENCY} ${THUNKGEN_HOST_ARGS_DEPENDENCY}
    COMMAND "${THUNKGEN_COMMAND}" "${SOURCE_FILE}" "${NAME}" "-host" "${OUTFILE}" "${X86_DEV_ROOTFS}"
      ${BITNESS_FLAGS} ${THUNKGEN_PROFILE_OPTION} ${THUNKGEN_HOST_ARGS_OPTION} -- -std=c++20
      ${THUNKGEN_SYSTEM_INCLUDES}
      # Expand compile definitions to space-separated list of -D parameters
      "$<$<BOOL:${compile_prop}>:;-D$<JOIN:${compile_prop},;-D>>"
      # Expand include directories to space-separated list of -isystem parameters
      "$<$<BOOL:${prop}>:;-isystem$<JOIN:${prop},;-isystem>>"
    ${THUNKGEN_CUSTOM_COMMAND_DEPENDS_EXPLICIT_ONLY}
    VERBATIM
    COMMAND_EXPAND_LISTS)

  add_custom_target(${NAME}-${GUEST_BITNESS}-generate DEPENDS "${OUTFILE}")

  list(APPEND OUTPUTS "${OUTFILE}")
  set(GEN_${NAME} ${OUTPUTS} PARENT_SCOPE)
endfunction()

function(add_host_lib NAME GUEST_BITNESS)
  set(SOURCE_FILE ../lib${NAME}/lib${NAME}_Host.cpp)
  get_filename_component(SOURCE_FILE_ABS "${SOURCE_FILE}" ABSOLUTE)
  if (NOT EXISTS "${SOURCE_FILE_ABS}")
    set(SOURCE_FILE ../lib${NAME}/Host.cpp)
    get_filename_component(SOURCE_FILE_ABS "${SOURCE_FILE}" ABSOLUTE)
    if (NOT EXISTS "${SOURCE_FILE_ABS}")
      message (FATAL_ERROR "Thunk source file for Host lib ${NAME} doesn't exist!")
    endif()
  endif()

  add_library(${NAME}-host-${GUEST_BITNESS} SHARED ${SOURCE_FILE} ${GEN_lib${NAME}})
  set_target_properties(${NAME}-host-${GUEST_BITNESS} PROPERTIES OUTPUT_NAME "${NAME}-host")
  set_target_properties(${NAME}-host-${GUEST_BITNESS} PROPERTIES LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/HostLibs_${GUEST_BITNESS}")
  target_include_directories(${NAME}-host-${GUEST_BITNESS} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/gen_${GUEST_BITNESS}/")
  target_link_libraries(${NAME}-host-${GUEST_BITNESS} PRIVATE dl)
  if (ARCHITECTURE_wasm64)
    # Wasm host-thunk wrappers use FEXCore's public compiler annotations. Add the
    # public header roots without linking the FEXCore implementation into every host thunk.
    target_include_directories(${NAME}-host-${GUEST_BITNESS} PRIVATE
      "${FEX_PROJECT_SOURCE_DIR}/FEXCore/include"
      "${CMAKE_BINARY_DIR}/include")
  endif()
  target_link_libraries(${NAME}-host-${GUEST_BITNESS} PRIVATE lib${NAME}-${GUEST_BITNESS}-deps)
  target_link_libraries(${NAME}-host-${GUEST_BITNESS} PRIVATE FEX)
  ## Make signed overflow well defined 2's complement overflow
  target_compile_options(${NAME}-host-${GUEST_BITNESS} PRIVATE -fwrapv)

  if (ARCHITECTURE_wasm64 AND NAME STREQUAL "drm" AND GUEST_BITNESS EQUAL 64)
    # This wrapper throws Wasm64CallbackPacketFault when copying successful
    # hash results back to guest memory. Enable the Wasm EH ABI for this thunk.
    target_compile_options(${NAME}-host-${GUEST_BITNESS} PRIVATE -fwasm-exceptions)
    target_link_options(${NAME}-host-${GUEST_BITNESS} PRIVATE
      "-Wl,--mllvm=-wasm-enable-eh"
      "-Wl,--mllvm=-exception-model=wasm")
  endif()

  if (NOT ENABLE_ASAN)
    # Generated files forward-declare functions that need to be implemented
    # manually, so reject unresolved symbols at link time. The wasm-ld shipped
    # with the Linux64-ABI SDK uses --unresolved-symbols=report-all for this.
    # NOTE: ASan is not compatible with strict unresolved checks; see
    # https://github.com/google/sanitizers/issues/380.
    if (ARCHITECTURE_wasm64)
      target_link_options(${NAME}-host-${GUEST_BITNESS} PRIVATE "LINKER:--unresolved-symbols=report-all")
    else()
      target_link_options(${NAME}-host-${GUEST_BITNESS} PRIVATE "LINKER:--no-undefined")
    endif()
  endif()

  if (ARCHITECTURE_wasm64)
    add_dependencies(${NAME}-host-${GUEST_BITNESS} ${_wasm64_provider_target})
    target_link_options(${NAME}-host-${GUEST_BITNESS} PRIVATE "${_wasm64_provider_stub}")
    set_property(TARGET ${NAME}-host-${GUEST_BITNESS} APPEND PROPERTY
      LINK_DEPENDS "${_wasm64_provider_stub}")
    if (NOT "${WASM64_HOST_THUNK_DATA_IMPORTS}" STREQUAL "")
      target_link_options(${NAME}-host-${GUEST_BITNESS} PRIVATE
        "LINKER:--allow-undefined-file=${_wasm64_provider_allow_file}")
      set_property(TARGET ${NAME}-host-${GUEST_BITNESS} APPEND PROPERTY
        LINK_DEPENDS "${_wasm64_provider_allow_file}")
    endif()
  endif()

  if (${GUEST_BITNESS} EQUAL 32)
    install(TARGETS ${NAME}-host-${GUEST_BITNESS} COMPONENT Runtime DESTINATION ${HOSTLIBS_DATA_DIRECTORY}/HostThunks_32/)
  else()
    install(TARGETS ${NAME}-host-${GUEST_BITNESS} COMPONENT Runtime DESTINATION ${HOSTLIBS_DATA_DIRECTORY}/HostThunks/)
  endif()
endfunction()

set(BITNESS_LIST "64")
foreach(GUEST_BITNESS IN LISTS BITNESS_LIST)
  #add_host_lib(fex_malloc_symbols ${GUEST_BITNESS})

  #generate(libfex_malloc)
  #add_host_lib(fex_malloc ${GUEST_BITNESS})

  if (_FEX_BUILD_LIBASOUND)
    generate(libasound ${CMAKE_CURRENT_SOURCE_DIR}/../libasound/libasound_interface.cpp ${GUEST_BITNESS})
    target_include_directories_from_pkgconfig(libasound-${GUEST_BITNESS}-deps alsa)
    add_host_lib(asound ${GUEST_BITNESS})
  endif()

  # disabled for now, headers are platform specific
  # find_package(SDL2 REQUIRED)
  # generate(libSDL2)
  # add_host_lib(SDL2 ${GUEST_BITNESS})
  # target_include_directories(SDL2-host PRIVATE ${SDL2_INCLUDE_DIRS})

  if (_FEX_BUILD_LIBDRM)
    generate(libdrm ${CMAKE_CURRENT_SOURCE_DIR}/../libdrm/libdrm_interface.cpp ${GUEST_BITNESS})
    target_include_directories_from_pkgconfig(libdrm-${GUEST_BITNESS}-deps libdrm /usr/include/drm /usr/include/libdrm)
    add_host_lib(drm ${GUEST_BITNESS})
  endif()
endforeach()

set(BITNESS_LIST "32;64")
foreach(GUEST_BITNESS IN LISTS BITNESS_LIST)
  if (BUILD_FEX_LINUX_TESTS AND _FEX_BUILD_LIBFEX_THUNK_TEST)
    generate(libfex_thunk_test ${CMAKE_CURRENT_SOURCE_DIR}/../libfex_thunk_test/libfex_thunk_test_interface.cpp ${GUEST_BITNESS})
    add_host_lib(fex_thunk_test ${GUEST_BITNESS})
  endif()

  if (_FEX_BUILD_LIBVULKAN)
    generate(libvulkan ${CMAKE_CURRENT_SOURCE_DIR}/../libvulkan/libvulkan_interface.cpp ${GUEST_BITNESS})
    target_include_directories(libvulkan-${GUEST_BITNESS}-deps INTERFACE ${FEX_PROJECT_SOURCE_DIR}/External/Vulkan-Headers/include/)
    target_include_directories_from_pkgconfig(libvulkan-${GUEST_BITNESS}-deps "xcb;x11;xrandr;xrender")
    add_host_lib(vulkan ${GUEST_BITNESS})
  endif()

  if (_FEX_BUILD_LIBWAYLAND_CLIENT)
    generate(libwayland-client ${CMAKE_CURRENT_SOURCE_DIR}/../libwayland-client/libwayland-client_interface.cpp ${GUEST_BITNESS})
    add_host_lib(wayland-client ${GUEST_BITNESS})
    target_include_directories_from_pkgconfig(libwayland-client-${GUEST_BITNESS}-deps wayland-client /usr/include/wayland)
  endif()

  if (_FEX_BUILD_LIBEGL)
    generate(libEGL ${CMAKE_CURRENT_SOURCE_DIR}/../libEGL/libEGL_interface.cpp ${GUEST_BITNESS})
    target_include_directories_from_pkgconfig(libEGL-${GUEST_BITNESS}-deps egl)
    add_host_lib(EGL ${GUEST_BITNESS})
  endif()

  if (_FEX_BUILD_LIBGL)
    generate(libGL ${CMAKE_CURRENT_SOURCE_DIR}/../libGL/libGL_interface.cpp ${GUEST_BITNESS})
    target_include_directories_from_pkgconfig(libGL-${GUEST_BITNESS}-deps gl)
    target_include_directories_from_pkgconfig(libGL-${GUEST_BITNESS}-deps "xcb;x11;xrandr;xrender")
    add_host_lib(GL ${GUEST_BITNESS})

    find_package(OpenGL REQUIRED)
    target_link_libraries(GL-host-${GUEST_BITNESS} PRIVATE OpenGL::GL)
  endif()

  if (_FEX_BUILD_LIBCUDA)
    generate(libcuda ${CMAKE_CURRENT_SOURCE_DIR}/../libcuda/libcuda_interface.cpp ${GUEST_BITNESS})
    add_host_lib(cuda ${GUEST_BITNESS})
  endif()
endforeach()

if (BUILD_FEX_LINUX_TESTS)
  add_library(fex_thunk_test SHARED ../libfex_thunk_test/lib.cpp)
  install(TARGETS fex_thunk_test LIBRARY DESTINATION lib COMPONENT TestLibraries)
endif()
