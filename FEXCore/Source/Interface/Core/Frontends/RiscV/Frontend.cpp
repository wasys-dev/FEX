// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/RiscV/Frontend.h"
#include "Interface/Core/Frontends/RiscV/Decoder.h"

#include <algorithm>
#include <queue>
#include <set>

namespace FEXCore::Frontend::RiscV {

namespace {
bool RVInsnMayClobberRA(uint32_t Insn, bool IsCompressed) {
  if (IsCompressed) {
    const uint16_t Low = static_cast<uint16_t>(Insn);
    const uint32_t Q = Low & 3u;
    const uint32_t Funct3 = (Low >> 13) & 7u;
    if (Q == 1u && (Funct3 == 0u || Funct3 == 1u || Funct3 == 2u || Funct3 == 3u)) {
      return ((Low >> 7) & 0x1Fu) == 1u;
    }
    if (Q == 2u && (Funct3 == 0u || Funct3 == 2u || Funct3 == 3u || Funct3 == 4u)) {
      return ((Low >> 7) & 0x1Fu) == 1u;
    }
    return false;
  }
  const uint32_t Opcode = Insn & 0x7Fu;
  if (Opcode == 0x23u || Opcode == 0x27u || Opcode == 0x63u || Opcode == 0x0Fu) {
    return false;
  }
  return ((Insn >> 7) & 0x1Fu) == 1u;
}

bool IsPureLeafRVTarget(const FEXCore::Frontend::RiscVSpeculativeCalleeHook* SpecHook,
                        uint64_t TargetPC,
                        bool Is64Bit) {
  if (!SpecHook || !SpecHook->ReadGuestCode || TargetPC == 0 || (TargetPC & 1ULL) != 0) {
    return false;
  }
  uint64_t ScanPC = TargetPC;
  bool HasBody = false;
  for (uint32_t Step = 0; Step < 16; ++Step) {
    uint8_t Buf[4] {};
    if (!SpecHook->ReadGuestCode(SpecHook->UserData, ScanPC, Buf, 2)) {
      return false;
    }
    uint16_t Low = static_cast<uint16_t>(Buf[0]) | (static_cast<uint16_t>(Buf[1]) << 8);
    if ((Low & 3u) != 3u) {
      const RVTerm T = ClassifyRV(Buf, 2, ScanPC, ScanPC, Is64Bit);
      if (T.IsTerm) {
        return HasBody && Low == 0x8082u; // c.jr ra
      }
      if (RVInsnMayClobberRA(Low, true)) {
        return false;
      }
      HasBody = true;
      ScanPC += 2;
    } else {
      if (!SpecHook->ReadGuestCode(SpecHook->UserData, ScanPC, Buf, 4)) {
        return false;
      }
      const RVTerm T = ClassifyRV(Buf, 4, ScanPC, ScanPC, Is64Bit);
      uint32_t W = static_cast<uint32_t>(Buf[0]) | (static_cast<uint32_t>(Buf[1]) << 8) |
                   (static_cast<uint32_t>(Buf[2]) << 16) | (static_cast<uint32_t>(Buf[3]) << 24);
      if (T.IsTerm) {
        return HasBody && W == 0x00008067u; // ret (jalr x0, 0(ra))
      }
      if (RVInsnMayClobberRA(W, false)) {
        return false;
      }
      HasBody = true;
      ScanPC += 4;
    }
  }
  return false;
}
} // namespace

std::vector<uint64_t> DiscoverRVBlocks(const uint8_t* Code,
                                       size_t CodeSize,
                                       uint64_t BasePC,
                                       uint64_t EntryPC,
                                       uint32_t MaxInstructions,
                                       bool Is64Bit,
                                       const FEXCore::Frontend::RiscVSpeculativeCalleeHook* SpecHook) {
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
              AddStart(PC + Term.Len);
            }
          }
        } else {
          if (Term.HasTarget) AddStart(Term.TargetPC);
          if (Term.HasFallthrough) AddStart(PC + Term.Len);
          if (!Term.HasTarget && !Term.HasFallthrough && SpecHook && SpecHook->ReadGuestGPR && SpecHook->ReadGuestCode) {
            uint32_t SpecReg = 0;
            bool IsIndirectCall = false;
            bool Ok = false;
            if (Term.Len == 2) {
              uint16_t Low = ReadU16(Code, CodeSize, BasePC, PC, Ok);
              const uint32_t Rd = (Low >> 7) & 0x1Fu;
              if (Ok && (Low & 3u) == 2u && ((Low >> 13) & 7u) == 4u &&
                  ((Low >> 2) & 0x1Fu) == 0u && ((Low >> 12) & 1u) == 1u && Rd > 1u) {
                SpecReg = Rd;
                IsIndirectCall = true;
              }
            } else {
              uint32_t W = ReadU32(Code, CodeSize, BasePC, PC, Ok);
              const uint32_t Rd = (W >> 7) & 0x1Fu;
              const uint32_t Rs1 = (W >> 15) & 0x1Fu;
              if (Ok && (W & 0x7Fu) == 0x67u && Rd == 1u && Rs1 > 1u && (W >> 20) == 0u) {
                SpecReg = Rs1;
                IsIndirectCall = true;
              }
            }
            if (IsIndirectCall) {
              const uint64_t SpecTarget = SpecHook->ReadGuestGPR(SpecHook->UserData, SpecReg);
              if (SpecTarget != EntryPC && IsPureLeafRVTarget(SpecHook, SpecTarget, Is64Bit)) {
                AddStart(PC + Term.Len);
              }
            }
          }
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
