// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/Arm64/Decoder.h"

namespace FEXCore::Frontend::Arm64 {

using FEXCore::IR::CondClass;

uint64_t DecodeBitMasks(uint32_t N, uint32_t Imms, uint32_t Immr, uint32_t RegSize) {
  uint32_t Len = 0;
  const uint32_t Combined = (N << 6) | (~Imms & 0x3Fu);
  for (int B = 6; B >= 1; --B) {
    if ((Combined >> B) & 1u) {
      Len = static_cast<uint32_t>(B);
      break;
    }
  }
  if (Len == 0) return 0;
  const uint32_t ESize = 1u << Len;
  const uint32_t Levels = ESize - 1u;
  const uint32_t S = Imms & Levels;
  const uint32_t R = Immr & Levels;
  uint64_t WMask = (S + 1u == 64u) ? ~0ULL : ((1ULL << (S + 1u)) - 1ULL);
  if (R != 0) {
    const uint64_t MaskE = (ESize == 64u) ? ~0ULL : ((1ULL << ESize) - 1ULL);
    WMask = ((WMask >> R) | (WMask << (ESize - R))) & MaskE;
  }
  uint64_t Result = 0;
  for (uint32_t Pos = 0; Pos < RegSize; Pos += ESize) {
    Result |= (WMask << Pos);
  }
  if (RegSize == 32u) Result &= 0xFFFFFFFFULL;
  return Result;
}

CondClass MapA64Cond(uint32_t Cond) {
  switch (Cond & 0xFu) {
  case 0x0: return CondClass::EQ;
  case 0x1: return CondClass::NEQ;
  case 0x2: return CondClass::UGE; // CS/HS
  case 0x3: return CondClass::ULT; // CC/LO
  case 0x4: return CondClass::MI;
  case 0x5: return CondClass::PL;
  case 0x6: return CondClass::VS;
  case 0x7: return CondClass::VC;
  case 0x8: return CondClass::UGT; // HI
  case 0x9: return CondClass::ULE; // LS
  case 0xA: return CondClass::SGE;
  case 0xB: return CondClass::SLT;
  case 0xC: return CondClass::SGT;
  case 0xD: return CondClass::SLE;
  case 0xE: return CondClass::AL;
  default:  return CondClass::AL;
  }
}

DecodedTerm ClassifyA64Insn(uint32_t Insn, uint64_t PC) {
  DecodedTerm T {};
  const uint32_t Op0 = (Insn >> 25) & 0xFu;
  if ((Op0 & 0xEu) == 0xAu) { // Branches
    if ((Insn & 0xFC000000u) == 0x14000000u) { // B
      T.IsTerm = true;
      T.HasTarget = true;
      T.TargetPC = PC + static_cast<uint64_t>(SignExtend(Insn & 0x03FFFFFFu, 26) * 4);
      return T;
    }
    if ((Insn & 0xFC000000u) == 0x94000000u) { // BL
      T.IsTerm = true;
      T.HasTarget = true;
      T.TargetPC = PC + static_cast<uint64_t>(SignExtend(Insn & 0x03FFFFFFu, 26) * 4);
      return T;
    }
    if ((Insn & 0xFF000010u) == 0x54000000u) { // B.cond
      T.IsTerm = true;
      T.HasTarget = true;
      T.HasFallthrough = true;
      T.TargetPC = PC + static_cast<uint64_t>(SignExtend((Insn >> 5) & 0x7FFFFu, 19) * 4);
      return T;
    }
    if ((Insn & 0x7E000000u) == 0x34000000u) { // CBZ/CBNZ
      T.IsTerm = true;
      T.HasTarget = true;
      T.HasFallthrough = true;
      T.TargetPC = PC + static_cast<uint64_t>(SignExtend((Insn >> 5) & 0x7FFFFu, 19) * 4);
      return T;
    }
    if ((Insn & 0x7E000000u) == 0x36000000u) { // TBZ/TBNZ
      T.IsTerm = true;
      T.HasTarget = true;
      T.HasFallthrough = true;
      T.TargetPC = PC + static_cast<uint64_t>(SignExtend((Insn >> 5) & 0x3FFFu, 14) * 4);
      return T;
    }
    if ((Insn & 0xFFFFFC1Fu) == 0xD65F0000u || // RET
        (Insn & 0xFFFFFC1Fu) == 0xD61F0000u || // BR
        (Insn & 0xFFFFFC1Fu) == 0xD63F0000u) { // BLR
      T.IsTerm = true;
      return T;
    }
    if ((Insn & 0xFFE0001Fu) == 0xD4000001u) { // SVC
      T.IsTerm = true;
      T.HasFallthrough = true;
      return T;
    }
  }
  return T;
}


} // namespace FEXCore::Frontend::Arm64
