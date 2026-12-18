// SPDX-License-Identifier: MIT
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace FEXCore::Frontend::RiscV {

std::vector<uint64_t> DiscoverRVBlocks(const uint8_t* Code,
                                       size_t CodeSize,
                                       uint64_t BasePC,
                                       uint64_t EntryPC,
                                       uint32_t MaxInstructions,
                                       bool Is64Bit = true);

} // namespace FEXCore::Frontend::RiscV
