set(FEX_WASM_JIT_PROBE_SOURCE_DIR "${CMAKE_SOURCE_DIR}/../fex-wasm-jit" CACHE PATH
  "Private Wasm JIT prototype source directory for the IR probe")
if (NOT EXISTS "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/CodeEmitter/include/CodeEmitter/Wasm/Emitter.h")
  message(FATAL_ERROR "WasmIRProbe requires the private fex-wasm-jit emitter source")
endif()
if (NOT TARGET FEXWasmIRCompiler)
  # A native probe build needs only the prototype's source interfaces. Do not
  # enable its host app, tests, or compatibility FEXCore headers.
  set(FEX_WASM_STANDALONE OFF)
  set(BUILD_TESTS OFF)
  set(FEX_WASM_FEXCORE_INCLUDE_DIRS
    "${CMAKE_SOURCE_DIR}/FEXCore/Source"
    "${CMAKE_SOURCE_DIR}/FEXCore/include"
    "${CMAKE_BINARY_DIR}/include")
  add_subdirectory("${FEX_WASM_JIT_PROBE_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/fex-wasm-jit-probe" EXCLUDE_FROM_ALL)
endif()
if (NOT TARGET FEXWasmIRCompiler)
  message(FATAL_ERROR "The private Wasm prototype did not define FEXWasmIRCompiler")
endif()

add_executable(WasmIRProbe main.cpp)
target_sources(WasmIRProbe PRIVATE
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/Source/Interface/HLE/CPUFeatures.cpp"
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/Source/Interface/HLE/ProcessorInfo.cpp"
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/Source/Interface/HLE/Random.cpp"
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/Source/Interface/HLE/SoftFloat.cpp"
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/Source/Interface/HLE/SoftFloatUnary.cpp"
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/Source/Interface/HLE/SoftFloatInteger.cpp")
target_sources(WasmIRProbe PRIVATE
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/Source/Interface/HLE/SSEFloat32.cpp"
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/Source/Interface/HLE/SSEFloat64.cpp")
target_sources(WasmIRProbe PRIVATE
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/Source/Interface/HLE/SSEFMA.cpp"
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/Source/Interface/HLE/SSEHalf.cpp")

target_include_directories(WasmIRProbe BEFORE PRIVATE
  "${CMAKE_SOURCE_DIR}/Source"
  "${CMAKE_SOURCE_DIR}/Source/Tools/CommonTools"
  "${CMAKE_SOURCE_DIR}/FEXCore/Source"
  "${CMAKE_SOURCE_DIR}/FEXCore/include"
  "${CMAKE_BINARY_DIR}/include"
  "${CMAKE_SOURCE_DIR}/CodeEmitter"
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/Source"
  "${FEX_WASM_JIT_PROBE_SOURCE_DIR}/CodeEmitter/include")

# Share FEXCore's assertion configuration: PassManager's layout depends on it.
# The Wasm lowering's Require guards remain active in release builds.
target_compile_definitions(WasmIRProbe PRIVATE ARCHITECTURE_x86_64=1 JIT_ARM64)

target_link_libraries(WasmIRProbe PRIVATE
  FEXWasmIRCompiler
  FEXCore
  FEXCore_Base
  Common
  JemallocDummy
  CodeEmitter
  ${PTHREAD_LIB})

