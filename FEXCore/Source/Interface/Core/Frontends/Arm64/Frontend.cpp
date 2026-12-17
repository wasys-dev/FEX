// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/Arm64/Frontend.h"
#include "Interface/Core/Frontends/Arm64/Decoder.h"

#include <algorithm>
#include <queue>
#include <set>

namespace FEXCore::Frontend::Arm64 {

std::vector<uint64_t> DiscoverA64Blocks(const uint8_t* Code,
                                        size_t CodeSize,
                                        uint64_t BasePC,
                                        uint64_t EntryPC,
                                        uint32_t MaxInstructions) {
  std::set<uint64_t> BlockStarts;
  std::queue<uint64_t> Work;
  const uint64_t MinDiscoveryPC = EntryPC >= 512ULL ? (EntryPC - 512ULL) : 0ULL;
  const uint64_t MaxDiscoveryPC = EntryPC + 8192ULL;
  auto AddStart = [&](uint64_t PC) {
    if (PC >= MinDiscoveryPC && PC <= MaxDiscoveryPC && PC >= BasePC && PC + 4 <= BasePC + CodeSize && (PC & 3u) == 0) {
      if (BlockStarts.insert(PC).second) {
        Work.push(PC);
      }
    }
  };
  AddStart(EntryPC);

  uint32_t Budget = MaxInstructions;
  const size_t MaxBlocks = (MaxInstructions >= 512) ? 128 : 64;
  while (!Work.empty() && BlockStarts.size() < MaxBlocks && Budget > 0) {
    uint64_t PC = Work.front();
    Work.pop();
    while (Budget > 0) {
      bool Ok = false;
      uint32_t Insn = ReadU32(Code, CodeSize, BasePC, PC, Ok);
      if (!Ok) break;
      --Budget;
      DecodedTerm Term = ClassifyA64Insn(Insn, PC);
      if (Term.IsTerm) {
        if ((Insn & 0xFC000000u) == 0x94000000u) { // BL
          if (Term.TargetPC == EntryPC) {
            AddStart(PC + 4);
          }
        } else {
          if (Term.HasTarget) AddStart(Term.TargetPC);
          if (Term.HasFallthrough) AddStart(PC + 4);
        }
        break;
      }
      PC += 4;
      if (BlockStarts.count(PC)) break;
    }
  }

  if (BlockStarts.empty()) return {};

  std::vector<uint64_t> SortedStarts(BlockStarts.begin(), BlockStarts.end());
  auto EntryIt = std::find(SortedStarts.begin(), SortedStarts.end(), EntryPC);
  if (EntryIt != SortedStarts.end() && EntryIt != SortedStarts.begin()) {
    std::iter_swap(SortedStarts.begin(), EntryIt);
  }
  return SortedStarts;
}

} // namespace FEXCore::Frontend::Arm64
