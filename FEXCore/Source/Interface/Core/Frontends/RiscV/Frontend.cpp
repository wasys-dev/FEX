// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/RiscV/Frontend.h"
#include "Interface/Core/Frontends/RiscV/Decoder.h"

#include <algorithm>
#include <queue>
#include <set>

namespace FEXCore::Frontend::RiscV {

std::vector<uint64_t> DiscoverRVBlocks(const uint8_t* Code,
                                       size_t CodeSize,
                                       uint64_t BasePC,
                                       uint64_t EntryPC,
                                       uint32_t MaxInstructions) {
  std::set<uint64_t> BlockStarts;
  std::queue<uint64_t> Work;
  auto AddStart = [&](uint64_t PC) {
    if (PC >= EntryPC && PC <= EntryPC + 8192ULL && PC >= BasePC && PC + 2 <= BasePC + CodeSize) {
      if (BlockStarts.insert(PC).second) Work.push(PC);
    }
  };
  AddStart(EntryPC);

  uint32_t Budget = MaxInstructions;
  while (!Work.empty() && BlockStarts.size() < 64 && Budget > 0) {
    uint64_t PC = Work.front();
    Work.pop();
    while (Budget > 0) {
      RVTerm Term = ClassifyRV(Code, CodeSize, BasePC, PC);
      --Budget;
      if (Term.IsTerm) {
        if (Term.IsCall) {
          if (Term.TargetPC == EntryPC) {
            AddStart(PC + Term.Len);
          }
        } else {
          if (Term.HasTarget) AddStart(Term.TargetPC);
          if (Term.HasFallthrough) AddStart(PC + Term.Len);
        }
        break;
      }
      PC += Term.Len;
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

} // namespace FEXCore::Frontend::RiscV
