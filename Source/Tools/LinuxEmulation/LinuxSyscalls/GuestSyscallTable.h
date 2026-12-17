// SPDX-License-Identifier: MIT
#pragma once

#include "LinuxSyscalls/aarch64/Syscalls.h"
#include "LinuxSyscalls/arm32/Syscalls.h"
#include "LinuxSyscalls/riscv32/Syscalls.h"
#include "LinuxSyscalls/riscv64/Syscalls.h"

#include <FEXCore/Core/GuestArch.h>

#include <cstdint>

namespace FEX::HLE {

inline constexpr const char* LookupGuestSyscallName(FEXCore::GuestArch Arch, uint64_t Nr) noexcept {
  switch (Arch) {
  case FEXCore::GuestArch::Arm64:
    return aarch64::LookupSyscallName(Nr);
  case FEXCore::GuestArch::Arm32:
    return arm32::LookupSyscallName(Nr);
  case FEXCore::GuestArch::RiscV64:
    return riscv64::LookupSyscallName(Nr);
  case FEXCore::GuestArch::RiscV32:
    return riscv32::LookupSyscallName(Nr);
  default:
    return nullptr;
  }
}

} // namespace FEX::HLE
