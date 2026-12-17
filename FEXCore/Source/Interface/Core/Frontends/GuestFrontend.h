// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Core/GuestArch.h>

#include <cstddef>
#include <cstdint>

namespace FEXCore::IR {
class IREmitter;
}

namespace FEXCore::Frontend {

bool EmitAArch64RegionToIR(FEXCore::IR::IREmitter& Emitter,
                           const uint8_t* Code,
                           size_t CodeSize,
                           uint64_t BasePC,
                           uint64_t EntryPC,
                           uint32_t MaxInstructions,
                           uint32_t& OutDecodedInsns);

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
                         uint32_t& OutDecodedInsns);

bool DecodeGuestRegion(FEXCore::GuestArch Arch,
                       FEXCore::IR::IREmitter& Emitter,
                       const uint8_t* Code,
                       size_t CodeSize,
                       uint64_t BasePC,
                       uint64_t EntryPC,
                       uint32_t MaxInstructions,
                       bool IsThumb,
                       uint32_t& OutDecodedInsns);

} // namespace FEXCore::Frontend
