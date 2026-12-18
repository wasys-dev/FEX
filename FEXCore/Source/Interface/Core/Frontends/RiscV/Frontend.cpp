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
                                       uint32_t MaxInstructions,
                                       bool Is64Bit) {
  std::set<uint64_t> BlockStarts;
  std::queue<uint64_t> Work;
  const uint64_t MinDiscoveryPC = EntryPC >= 512ULL ? (EntryPC - 512ULL) : 0ULL;
  const uint64_t MaxDiscoveryPC = EntryPC + 8192ULL;
  auto AddStart = [&](uint64_t PC) {
    if (PC >= MinDiscoveryPC && PC <= MaxDiscoveryPC && PC >= BasePC && PC + 2 <= BasePC + CodeSize) {
      if (BlockStarts.insert(PC).second) Work.push(PC);
    }
  };
  AddStart(EntryPC);

  uint32_t Budget = MaxInstructions;
  const size_t MaxBlocks = (MaxInstructions >= 512) ? 128 : 64;
  while (!Work.empty() && BlockStarts.size() < MaxBlocks && Budget > 0) {
    uint64_t PC = Work.front();
    Work.pop();
    while (Budget > 0) {
      RVTerm Term = ClassifyRV(Code, CodeSize, BasePC, PC, Is64Bit);
      --Budget;
      if (Term.IsTerm) {
        if (Term.IsCall) {
          if (Term.TargetPC == EntryPC) {
            AddStart(PC + Term.Len);
          } else if (Term.TargetPC >= BasePC && Term.TargetPC + 2 <= BasePC + CodeSize) {
            // Check if target is a short straight-line leaf ending in ret (c.jr ra / jalr x0,0(ra))
            uint64_t ScanPC = Term.TargetPC;
            bool InlineableLeaf = false;
            for (uint32_t Step = 0; Step < 24; ++Step) {
              RVTerm LeafT = ClassifyRV(Code, CodeSize, BasePC, ScanPC, Is64Bit);
              if (LeafT.IsTerm) {
                bool Ok = false;
                if (LeafT.Len == 2) {
                  uint16_t H = ReadU16(Code, CodeSize, BasePC, ScanPC, Ok);
                  InlineableLeaf = Ok && (H == 0x8082u); // c.jr ra
                } else {
                  uint32_t W = ReadU32(Code, CodeSize, BasePC, ScanPC, Ok);
                  InlineableLeaf = Ok && (W == 0x00008067u); // ret (jalr x0, 0(ra))
                }
                break;
              }
              ScanPC += LeafT.Len;
            }
            if (InlineableLeaf) {
              AddStart(Term.TargetPC);
              AddStart(PC + Term.Len);
            }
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
