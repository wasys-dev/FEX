// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/Arm32/Decoder.h"

namespace FEXCore::Frontend::Arm32 {

using FEXCore::IR::CondClass;

CondClass MapArmCond(uint32_t Cond) {
  switch (Cond & 0xFu) {
  case 0x0: return CondClass::EQ;
  case 0x1: return CondClass::NEQ;
  case 0x2: return CondClass::UGE;
  case 0x3: return CondClass::ULT;
  case 0x4: return CondClass::MI;
  case 0x5: return CondClass::PL;
  case 0x6: return CondClass::VS;
  case 0x7: return CondClass::VC;
  case 0x8: return CondClass::UGT;
  case 0x9: return CondClass::ULE;
  case 0xA: return CondClass::SGE;
  case 0xB: return CondClass::SLT;
  case 0xC: return CondClass::SGT;
  case 0xD: return CondClass::SLE;
  default:  return CondClass::AL;
  }
}

ArmTerm ClassifyArm32(const uint8_t* Code, size_t CodeSize, uint64_t BasePC, uint64_t PC, bool IsThumb) {
  ArmTerm T {};
  bool Ok = false;
  if (!IsThumb) {
    T.Len = 4;
    uint32_t Insn = ReadU32(Code, CodeSize, BasePC, PC, Ok);
    if (!Ok) { T.IsTerm = true; return T; }
    uint32_t Cond = (Insn >> 28) & 0xFu;
    if ((Insn & 0x0F000000u) == 0x0F000000u) { T.IsTerm = true; return T; } // SVC
    if ((Insn & 0x0FFFFFF0u) == 0x012FFF10u || (Insn & 0x0FFFFFF0u) == 0x012FFF30u) { // BX/BLX
      T.IsTerm = true;
      return T;
    }
    if ((Insn & 0x0E000000u) == 0x0A000000u) { // B / BL
      int32_t Off = SignExtend32(Insn & 0x00FFFFFFu, 24) << 2;
      T.IsTerm = true;
      T.HasTarget = true;
      T.HasFallthrough = (Cond != 0xEu);
      T.IsCall = (Insn & 0x01000000u) != 0u;
      T.TargetPC = static_cast<uint64_t>(static_cast<uint32_t>(PC + 8 + Off));
      return T;
    }
    // POP {..., pc}
    if ((Insn & 0x0E508000u) == 0x08108000u) { T.IsTerm = true; return T; }
    return T;
  }

  // Thumb
  uint16_t Hw1 = ReadU16(Code, CodeSize, BasePC, PC, Ok);
  if (!Ok) { T.IsTerm = true; return T; }
  bool Is32 = ((Hw1 >> 11) >= 0x1Du);
  T.Len = Is32 ? 4u : 2u;
  if (!Is32) {
    if ((Hw1 & 0xFF00u) == 0xDF00u) { T.IsTerm = true; return T; } // SVC
    if ((Hw1 & 0xF500u) == 0xB100u) { // CBZ/CBNZ
      uint32_t Imm = (((Hw1 >> 9) & 1u) << 6) | (((Hw1 >> 3) & 0x1Fu) << 1);
      T.IsTerm = true; T.HasTarget = true; T.HasFallthrough = true;
      T.TargetPC = PC + 4 + Imm;
      return T;
    }
    if ((Hw1 & 0xF000u) == 0xD000u && ((Hw1 >> 8) & 0xFu) < 0xEu) { // T16 B.cond
      int32_t Off = SignExtend32(Hw1 & 0xFFu, 8) << 1;
      T.IsTerm = true; T.HasTarget = true; T.HasFallthrough = true;
      T.TargetPC = static_cast<uint64_t>(static_cast<uint32_t>(PC + 4 + Off));
      return T;
    }
    if ((Hw1 & 0xF800u) == 0xE000u) { // T16 B
      int32_t Off = SignExtend32(Hw1 & 0x7FFu, 11) << 1;
      T.IsTerm = true; T.HasTarget = true;
      T.TargetPC = static_cast<uint64_t>(static_cast<uint32_t>(PC + 4 + Off));
      return T;
    }
    if ((Hw1 & 0xFF00u) == 0x4700u || (Hw1 & 0xFF00u) == 0xBD00u) { // BX / BLX / POP {pc}
      T.IsTerm = true;
      return T;
    }
    return T;
  }

  uint16_t Hw2 = ReadU16(Code, CodeSize, BasePC, PC + 2, Ok);
  if (!Ok) { T.IsTerm = true; return T; }
  if ((Hw1 & 0xF800u) == 0xF000u && (Hw2 & 0x8000u) == 0x8000u) {
    uint32_t S = (Hw1 >> 10) & 1u;
    if ((Hw2 & 0xD000u) == 0x9000u) { // T32 B.W
      uint32_t J1 = (Hw2 >> 13) & 1u, J2 = (Hw2 >> 11) & 1u;
      uint32_t I1 = ~(J1 ^ S) & 1u, I2 = ~(J2 ^ S) & 1u;
      int32_t Off = SignExtend32((S << 24) | (I1 << 23) | (I2 << 22) | ((Hw1 & 0x3FFu) << 12) | ((Hw2 & 0x7FFu) << 1), 25);
      T.IsTerm = true; T.HasTarget = true;
      T.TargetPC = static_cast<uint64_t>(static_cast<uint32_t>(PC + 4 + Off));
      return T;
    }
    if ((Hw2 & 0xD000u) == 0x8000u && ((Hw1 >> 6) & 0xFu) < 0xEu) { // T32 B.cond.W
      uint32_t J1 = (Hw2 >> 13) & 1u, J2 = (Hw2 >> 11) & 1u;
      int32_t Off = SignExtend32((S << 20) | (J2 << 19) | (J1 << 18) | ((Hw1 & 0x3Fu) << 12) | ((Hw2 & 0x7FFu) << 1), 21);
      T.IsTerm = true; T.HasTarget = true; T.HasFallthrough = true;
      T.TargetPC = static_cast<uint64_t>(static_cast<uint32_t>(PC + 4 + Off));
      return T;
    }
    if ((Hw2 & 0xD000u) == 0xD000u) { // T32 BL
      uint32_t J1 = (Hw2 >> 13) & 1u, J2 = (Hw2 >> 11) & 1u;
      uint32_t I1 = ~(J1 ^ S) & 1u, I2 = ~(J2 ^ S) & 1u;
      int32_t Off = SignExtend32((S << 24) | (I1 << 23) | (I2 << 22) | ((Hw1 & 0x3FFu) << 12) | ((Hw2 & 0x7FFu) << 1), 25);
      T.IsTerm = true; T.HasTarget = true; T.IsCall = true;
      T.TargetPC = static_cast<uint64_t>(static_cast<uint32_t>(PC + 4 + Off));
      return T;
    }
  }
  return T;
}


} // namespace FEXCore::Frontend::Arm32
