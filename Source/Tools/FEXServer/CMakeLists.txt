add_executable(FEXServer
  Main.cpp
  ArgumentLoader.cpp
  Logger.cpp
  PipeScanner.cpp
  ProcessPipe.cpp
  SquashFS.cpp)

target_include_directories(FEXServer PRIVATE ${CMAKE_BINARY_DIR}/generated)

target_link_libraries(FEXServer PRIVATE FEXCore Common CommonTools JemallocDummy Threads::Threads)

LinkerGC(FEXServer)

if (ARCHITECTURE_wasm64 AND DEFINED FEX_SERVER_OUTPUT_NAME AND NOT "${FEX_SERVER_OUTPUT_NAME}" STREQUAL "")
  set_target_properties(FEXServer PROPERTIES OUTPUT_NAME "${FEX_SERVER_OUTPUT_NAME}")
endif()

install(TARGETS FEXServer RUNTIME
  DESTINATION bin
  COMPONENT Runtime)
