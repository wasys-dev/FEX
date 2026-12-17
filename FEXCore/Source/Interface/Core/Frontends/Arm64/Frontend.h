// SPDX-License-Identifier: MIT
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace FEXCore::Frontend::Arm64 {

std::vector<uint64_t> DiscoverA64Blocks(const uint8_t* Code,
                                        size_t CodeSize,
                                        uint64_t BasePC,
                                        uint64_t EntryPC,
                                        uint32_t MaxInstructions);

} // namespace FEXCore::Frontend::Arm64
