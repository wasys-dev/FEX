// SPDX-License-Identifier: MIT
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace FEXCore::Frontend {
struct Arm64SpeculativeCalleeHook;
} // namespace FEXCore::Frontend

namespace FEXCore::Frontend::Arm64 {

bool CanInlineDirectLeafBL(const FEXCore::Frontend::Arm64SpeculativeCalleeHook* SpecHook,
                           uint64_t EntryPC,
                           uint64_t Target);

std::vector<uint64_t> DiscoverA64Blocks(const uint8_t* Code,
                                        size_t CodeSize,
                                        uint64_t BasePC,
                                        uint64_t EntryPC,
                                        uint32_t MaxInstructions,
                                        const FEXCore::Frontend::Arm64SpeculativeCalleeHook* SpecHook = nullptr);

} // namespace FEXCore::Frontend::Arm64
