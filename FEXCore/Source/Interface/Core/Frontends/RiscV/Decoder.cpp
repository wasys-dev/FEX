// SPDX-License-Identifier: MIT
#include "Interface/Core/Frontends/RiscV/Decoder.h"

namespace FEXCore::Frontend::RiscV {

RVTerm ClassifyRV(const uint8_t* Code, size_t CodeSize, uint64_t BasePC, uint64_t PC, bool Is64Bit) {
  RVTerm T {};
  bool Ok = false;
  uint16_t Low = ReadU16(Code, CodeSize, BasePC, PC, Ok);
  if (!Ok) { T.IsTerm = true; return T; }

  if ((Low & 3u) != 3u) { // 16-bit RVC
    T.Len = 2;
    uint32_t Q = Low & 3u;
    uint32_t Funct3 = (Low >> 13) & 7u;
    if (Q == 1u && (Funct3 == 5u || (Funct3 == 1u && !Is64Bit))) { // C.J / C.JAL (RV32 only)
      uint32_t Imm =
          (((Low >> 12) & 1u) << 11) | (((Low >> 11) & 1u) << 4) | (((Low >> 9) & 3u) << 8) |
          (((Low >> 8) & 1u) << 10) | (((Low >> 7) & 1u) << 6) | (((Low >> 6) & 1u) << 7) |
          (((Low >> 3) & 7u) << 1) | (((Low >> 2) & 1u) << 5);
      T.IsTerm = true; T.HasTarget = true; T.IsCall = (Funct3 == 1u);
      T.TargetPC = PC + static_cast<uint64_t>(SignExtend(Imm, 12));
      return T;
    }
    if (Q == 1u && (Funct3 == 6u || Funct3 == 7u)) { // C.BEQZ / C.BNEZ
      uint32_t Imm =
          (((Low >> 12) & 1u) << 8) | (((Low >> 10) & 3u) << 3) | (((Low >> 5) & 3u) << 6) |
          (((Low >> 3) & 3u) << 1) | (((Low >> 2) & 1u) << 5);
      T.IsTerm = true; T.HasTarget = true; T.HasFallthrough = true;
      T.TargetPC = PC + static_cast<uint64_t>(SignExtend(Imm, 9));
      return T;
    }
    if (Q == 2u && Funct3 == 4u && ((Low >> 2) & 0x1Fu) == 0u) { // C.JR / C.JALR / C.EBREAK
      T.IsTerm = true;
      return T;
    }
    return T;
  }

  T.Len = 4;
  uint32_t Insn = ReadU32(Code, CodeSize, BasePC, PC, Ok);
  if (!Ok) { T.IsTerm = true; return T; }
  uint32_t Opcode = Insn & 0x7Fu;
  if (Opcode == 0x6Fu) { // JAL
    uint32_t Imm = (((Insn >> 31) & 1u) << 20) | (((Insn >> 12) & 0xFFu) << 12) |
                   (((Insn >> 20) & 1u) << 11) | (((Insn >> 21) & 0x3FFu) << 1);
    uint32_t Rd = (Insn >> 7) & 0x1Fu;
    T.IsTerm = true; T.HasTarget = true; T.IsCall = (Rd != 0u);
    T.TargetPC = PC + static_cast<uint64_t>(SignExtend(Imm, 21));
    return T;
  }
  if (Opcode == 0x67u || Opcode == 0x73u) { // JALR / ECALL
    T.IsTerm = true;
    return T;
  }
  if (Opcode == 0x63u) { // BRANCH
    uint32_t Imm = (((Insn >> 31) & 1u) << 12) | (((Insn >> 7) & 1u) << 11) |
                   (((Insn >> 25) & 0x3Fu) << 5) | (((Insn >> 8) & 0xFu) << 1);
    T.IsTerm = true; T.HasTarget = true; T.HasFallthrough = true;
    T.TargetPC = PC + static_cast<uint64_t>(SignExtend(Imm, 13));
    return T;
  }
  return T;
}


} // namespace FEXCore::Frontend::RiscV
