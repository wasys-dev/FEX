if (ARCHITECTURE_wasm64)
  set(FEX_HOST_THUNKGEN "" CACHE STRING "Absolute path to a native host thunkgen executable")
  if (NOT FEX_HOST_THUNKGEN)
    message(FATAL_ERROR "wasm64 thunk generation requires -DFEX_HOST_THUNKGEN=/absolute/path/to/native/thunkgen")
  endif()
  if (NOT IS_ABSOLUTE "${FEX_HOST_THUNKGEN}" OR NOT EXISTS "${FEX_HOST_THUNKGEN}"
      OR IS_DIRECTORY "${FEX_HOST_THUNKGEN}")
    message(FATAL_ERROR
      "FEX_HOST_THUNKGEN must name an existing absolute executable file: '${FEX_HOST_THUNKGEN}'")
  endif()
  execute_process(
    COMMAND "${FEX_HOST_THUNKGEN}"
    RESULT_VARIABLE FEX_HOST_THUNKGEN_RUN_RESULT
    OUTPUT_QUIET
    ERROR_QUIET
    TIMEOUT 10)
  if (NOT "${FEX_HOST_THUNKGEN_RUN_RESULT}" MATCHES "^-?[0-9]+$")
    message(FATAL_ERROR
      "FEX_HOST_THUNKGEN is not executable: '${FEX_HOST_THUNKGEN}' (${FEX_HOST_THUNKGEN_RUN_RESULT})")
  endif()

  # thunkgen is a build-host utility; a wasm64 cross build must never compile
  # or attempt to execute a target-architecture generator.
  add_executable(thunkgen IMPORTED GLOBAL)
  set_target_properties(thunkgen PROPERTIES IMPORTED_LOCATION "${FEX_HOST_THUNKGEN}")
else()
  find_package(Clang REQUIRED CONFIG)
  find_package(LLVM REQUIRED CONFIG)
  find_package(OpenSSL REQUIRED COMPONENTS Crypto)

  # Query clang's global resource directory for system include directories
  if (NOT CLANG_RESOURCE_DIR)
    find_program(CLANG_EXEC_PATH clang REQUIRED)

    execute_process(COMMAND ${CLANG_EXEC_PATH} -print-resource-dir
      OUTPUT_VARIABLE CLANG_RESOURCE_DIR
      OUTPUT_STRIP_TRAILING_WHITESPACE)
  endif()

  add_library(thunkgenlib STATIC analysis.cpp data_layout.cpp gen.cpp)
  target_include_directories(thunkgenlib INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})
  target_include_directories(thunkgenlib SYSTEM PUBLIC ${CLANG_INCLUDE_DIRS} ${LLVM_INCLUDE_DIRS})
  target_link_libraries(thunkgenlib PUBLIC clang-cpp)
  if (TARGET LLVM)
    target_link_libraries(thunkgenlib PUBLIC LLVM)
  endif()
  target_link_libraries(thunkgenlib PRIVATE OpenSSL::Crypto)
  target_link_libraries(thunkgenlib PRIVATE fmt::fmt)
  target_compile_definitions(thunkgenlib INTERFACE -DCLANG_RESOURCE_DIR="${CLANG_RESOURCE_DIR}")

  # Clang's libtooling won't compile with libstdc++'s debug mode
  target_compile_options(thunkgenlib PUBLIC "-U_GLIBCXX_DEBUG")

  add_executable(thunkgen main.cpp)
  target_link_libraries(thunkgen PRIVATE thunkgenlib)

  # LLVM/Clang distributions may be built without RTTI. Keep the generator's
  # C++ ABI settings compatible with those libraries; the generator itself
  # does not rely on dynamic_cast or typeid.
  if (NOT LLVM_ENABLE_RTTI AND NOT MSVC)
    target_compile_options(thunkgenlib PRIVATE -fno-rtti)
    target_compile_options(thunkgen PRIVATE -fno-rtti)
  endif()
endif()
