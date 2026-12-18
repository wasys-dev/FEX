// SPDX-License-Identifier: MIT
#include "GuestFrontend.h"

namespace FEXCore::Frontend {

bool DecodeGuestRegion(FEXCore::GuestArch Arch,
                       FEXCore::IR::IREmitter& Emitter,
                       const uint8_t* Code,
                       size_t CodeSize,
                       uint64_t BasePC,
                       uint64_t EntryPC,
                       uint32_t MaxInstructions,
                       bool IsThumb,
                       uint32_t& OutDecodedInsns,
                       const Arm64SpeculativeCalleeHook* SpecHook) {
  switch (Arch) {
  case FEXCore::GuestArch::Arm64:
    return EmitArm64RegionToIR(Emitter, Code, CodeSize, BasePC, EntryPC, MaxInstructions, OutDecodedInsns, SpecHook);
  case FEXCore::GuestArch::Arm32:
    return EmitArm32RegionToIR(Emitter, Code, CodeSize, BasePC, EntryPC, MaxInstructions, IsThumb, OutDecodedInsns);
  case FEXCore::GuestArch::RiscV64:
    return EmitRiscVRegionToIR(Emitter, Code, CodeSize, BasePC, EntryPC, MaxInstructions, true, OutDecodedInsns, SpecHook);
  case FEXCore::GuestArch::RiscV32:
    return EmitRiscVRegionToIR(Emitter, Code, CodeSize, BasePC, EntryPC, MaxInstructions, false, OutDecodedInsns, SpecHook);
  default:
    return false;
  }
}

} // namespace FEXCore::Frontend
