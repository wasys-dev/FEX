// SPDX-License-Identifier: MIT
#include <FEXCore/Utils/CompilerDefs.h>

namespace FEXCore::Assert {
// This function can not be inlined
[[noreturn]]
#ifdef ARCHITECTURE_wasm64
__attribute__((noinline)) void ForcedAssert() {
  __builtin_trap();
}
#else
__attribute__((noinline, naked)) void ForcedAssert() {
#ifdef ARCHITECTURE_x86_64
  asm volatile("ud2");
#else
  asm volatile("hlt #1");
#endif
}
#endif
} // namespace FEXCore::Assert
