// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/Arm64/Frontend.h"
#include "Interface/Core/Frontends/Arm64/Decoder.h"
#include "Interface/Core/Frontends/GuestFrontend.h"

#include <algorithm>
#include <optional>
#include <queue>
#include <set>

namespace FEXCore::Frontend::Arm64 {

namespace {
bool MayClobberX30(uint32_t LeafInsn) {
  if ((LeafInsn & 31u) == 30u) {
    return true;
  }
  return ((LeafInsn >> 27) & 7u) == 5u && ((LeafInsn >> 22) & 1u) == 1u && ((LeafInsn >> 10) & 31u) == 30u;
}
} // namespace

bool CanInlineDirectLeafBL(const FEXCore::Frontend::Arm64SpeculativeCalleeHook* SpecHook,
                           uint64_t EntryPC,
                           uint64_t Target) {
  if (!SpecHook || !SpecHook->ReadGuestCode || Target == EntryPC || (Target & 3ULL) != 0) {
    return false;
  }
  const int64_t Diff = static_cast<int64_t>(Target - EntryPC);
  if (Diff < -(1LL << 30) || Diff > (1LL << 30)) {
    return false;
  }
  bool HasInsn = false;
  std::optional<uint32_t> SvcIdx;
  for (uint32_t I = 0; I < 16; ++I) {
    uint32_t LeafInsn = 0;
    const uint64_t CurPC = Target + static_cast<uint64_t>(I) * 4ULL;
    if (!SpecHook->ReadGuestCode(SpecHook->UserData, CurPC, reinterpret_cast<uint8_t*>(&LeafInsn), sizeof(LeafInsn))) {
      return false;
    }
    if (LeafInsn == 0xD65F03C0u) { // RET x30
      return HasInsn || SvcIdx.has_value();
    }
    if (SvcIdx.has_value()) {
      return false;
    }
    if ((LeafInsn & 0xFFE0001Fu) == 0xD4000001u) { // SVC #imm
      SvcIdx = I;
      continue;
    }
    if (ClassifyA64Insn(LeafInsn, CurPC).IsTerm || MayClobberX30(LeafInsn)) {
      return false;
    }
    HasInsn = true;
  }
  return false;
}

bool CanInlinePureLeafBLR(const FEXCore::Frontend::Arm64SpeculativeCalleeHook* SpecHook,
                          uint64_t EntryPC,
                          uint64_t Target) {
  if (!SpecHook || !SpecHook->ReadGuestCode || Target == 0 || Target == EntryPC || (Target & 3ULL) != 0) {
    return false;
  }
  const int64_t Diff = static_cast<int64_t>(Target - EntryPC);
  if (Diff < -(1LL << 30) || Diff > (1LL << 30)) {
    return false;
  }
  bool HasInsn = false;
  for (uint32_t I = 0; I < 16; ++I) {
    uint32_t LeafInsn = 0;
    const uint64_t CurPC = Target + static_cast<uint64_t>(I) * 4ULL;
    if (!SpecHook->ReadGuestCode(SpecHook->UserData, CurPC, reinterpret_cast<uint8_t*>(&LeafInsn), sizeof(LeafInsn))) {
      return false;
    }
    if (LeafInsn == 0xD65F03C0u) { // RET x30
      return HasInsn;
    }
    if (ClassifyA64Insn(LeafInsn, CurPC).IsTerm || MayClobberX30(LeafInsn)) {
      return false;
    }
    HasInsn = true;
  }
  return false;
}

std::vector<uint64_t> DiscoverA64Blocks(const uint8_t* Code,
                                        size_t CodeSize,
                                        uint64_t BasePC,
                                        uint64_t EntryPC,
                                        uint32_t MaxInstructions,
                                        const FEXCore::Frontend::Arm64SpeculativeCalleeHook* SpecHook) {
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
  uint32_t InlineLeafCount = 0;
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
          } else if (InlineLeafCount < 4 && CanInlineDirectLeafBL(SpecHook, EntryPC, Term.TargetPC)) {
            ++InlineLeafCount;
            AddStart(PC + 4);
          }
        } else if ((Insn & 0xFFFFFC1Fu) == 0xD63F0000u) { // BLR
          const uint32_t Rn = (Insn >> 5) & 31u;
          if (SpecHook && SpecHook->ReadGuestGPR && SpecHook->ReadGuestCode && Rn < 30 && InlineLeafCount < 4) {
            const uint64_t SpecTarget = SpecHook->ReadGuestGPR(SpecHook->UserData, Rn);
            if (CanInlinePureLeafBLR(SpecHook, EntryPC, SpecTarget)) {
              ++InlineLeafCount;
              AddStart(PC + 4);
            }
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

  std::vector<uint64_t> SortedStarts;
  SortedStarts.reserve(BlockStarts.size());
  auto SplitIt = BlockStarts.lower_bound(EntryPC);
  SortedStarts.insert(SortedStarts.end(), SplitIt, BlockStarts.end());
  SortedStarts.insert(SortedStarts.end(), BlockStarts.begin(), SplitIt);
  return SortedStarts;
}

} // namespace FEXCore::Frontend::Arm64
