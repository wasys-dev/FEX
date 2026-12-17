// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>

namespace FEXCore {

enum class GuestArch : uint8_t {
  Unknown = 0,
  X86_64 = 1,
  X86_32 = 2,
  Arm64 = 3,
  Arm32 = 4,
  RiscV64 = 5,
  RiscV32 = 6,
};

} // namespace FEXCore
