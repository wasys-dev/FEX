// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/X86/Frontend.h"
#include "Interface/Core/Frontend.h"
#include "Interface/Core/OpcodeDispatcher.h"

namespace FEXCore::Frontend::X86 {

bool IsNativeX86FrontendLinked() noexcept {
  return true;
}

} // namespace FEXCore::Frontend::X86
