// SPDX-License-Identifier: MIT
#pragma once

#include "Interface/Core/Frontends/GuestFrontend.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace FEXCore::Frontend::RiscV {

std::vector<uint64_t> DiscoverRVBlocks(const uint8_t* Code,
                                       size_t CodeSize,
                                       uint64_t BasePC,
                                       uint64_t EntryPC,
                                       uint32_t MaxInstructions,
                                       bool Is64Bit = true,
                                       const FEXCore::Frontend::RiscVSpeculativeCalleeHook* SpecHook = nullptr);

} // namespace FEXCore::Frontend::RiscV
