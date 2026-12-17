// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Core/GuestArch.h>

namespace FEXCore::Frontend::X86 {

// Thin adapter bridge representing the X86/X86_64 ISA family under Frontends/.
// Upstream x86/x86_64 decoding remains untouched in Interface/Core/Frontend.{h,cpp},
// Interface/Core/OpcodeDispatcher.{h,cpp}, and Interface/Core/X86Tables/ for
// conflict-free upstream merges.
inline constexpr bool IsX86GuestArch(FEXCore::GuestArch Arch) noexcept {
  return Arch == FEXCore::GuestArch::X86_64 || Arch == FEXCore::GuestArch::X86_32;
}

inline constexpr bool UsesNativeX86Pipeline(FEXCore::GuestArch Arch) noexcept {
  return IsX86GuestArch(Arch);
}

bool IsNativeX86FrontendLinked() noexcept;

} // namespace FEXCore::Frontend::X86
