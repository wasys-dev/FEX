// SPDX-License-Identifier: MIT
#pragma once

#include "Interface/Core/Frontends/X86/Frontend.h"

#include <FEXCore/Core/GuestArch.h>

#include <cstddef>
#include <cstdint>

namespace FEXCore::IR {
class IREmitter;
}

namespace FEXCore::Frontend {

inline constexpr bool GuestArchUsesNativeX86Frontend(FEXCore::GuestArch Arch) noexcept {
  return X86::UsesNativeX86Pipeline(Arch);
}

struct SpeculativeCalleeHook {
  uint64_t (*ReadGuestGPR)(void* UserData, uint32_t Reg) = nullptr;
  bool (*ReadGuestCode)(void* UserData, uint64_t Addr, uint8_t* Dst, size_t Len) = nullptr;
  void (*RecordCodePage)(void* UserData, uint64_t PageAddr) = nullptr;
  void* UserData = nullptr;
};

using Arm64SpeculativeCalleeHook = SpeculativeCalleeHook;
using RiscVSpeculativeCalleeHook = SpeculativeCalleeHook;

bool EmitArm64RegionToIR(FEXCore::IR::IREmitter& Emitter,
                           const uint8_t* Code,
                           size_t CodeSize,
                           uint64_t BasePC,
                           uint64_t EntryPC,
                           uint32_t MaxInstructions,
                           uint32_t& OutDecodedInsns,
                           const Arm64SpeculativeCalleeHook* SpecHook = nullptr);

bool EmitArm32RegionToIR(FEXCore::IR::IREmitter& Emitter,
                         const uint8_t* Code,
                         size_t CodeSize,
                         uint64_t BasePC,
                         uint64_t EntryPC,
                         uint32_t MaxInstructions,
                         bool IsThumb,
                         uint32_t& OutDecodedInsns);

bool EmitRiscVRegionToIR(FEXCore::IR::IREmitter& Emitter,
                         const uint8_t* Code,
                         size_t CodeSize,
                         uint64_t BasePC,
                         uint64_t EntryPC,
                         uint32_t MaxInstructions,
                         bool Is64Bit,
                         uint32_t& OutDecodedInsns,
                         const RiscVSpeculativeCalleeHook* SpecHook = nullptr);

bool DecodeGuestRegion(FEXCore::GuestArch Arch,
                       FEXCore::IR::IREmitter& Emitter,
                       const uint8_t* Code,
                       size_t CodeSize,
                       uint64_t BasePC,
                       uint64_t EntryPC,
                       uint32_t MaxInstructions,
                       bool IsThumb,
                       uint32_t& OutDecodedInsns,
                       const Arm64SpeculativeCalleeHook* SpecHook = nullptr);

} // namespace FEXCore::Frontend
