// SPDX-License-Identifier: MIT
#pragma once

#include "Interface/IR/IREmitter.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace FEXCore::Frontend::Arm32 {

inline uint16_t ReadU16(const uint8_t* Code, size_t CodeSize, uint64_t BasePC, uint64_t PC, bool& Ok) {
  if (PC < BasePC || PC + 2 > BasePC + CodeSize) {
    Ok = false;
    return 0;
  }
  uint16_t Val = 0;
  std::memcpy(&Val, Code + (PC - BasePC), 2);
  Ok = true;
  return Val;
}

inline uint32_t ReadU32(const uint8_t* Code, size_t CodeSize, uint64_t BasePC, uint64_t PC, bool& Ok) {
  if (PC < BasePC || PC + 4 > BasePC + CodeSize) {
    Ok = false;
    return 0;
  }
  uint32_t Val = 0;
  std::memcpy(&Val, Code + (PC - BasePC), 4);
  Ok = true;
  return Val;
}

inline int32_t SignExtend32(uint32_t Val, unsigned Bits) {
  const unsigned Shift = 32u - Bits;
  return static_cast<int32_t>(Val << Shift) >> Shift;
}

inline uint32_t Ror32(uint32_t V, uint32_t R) {
  R &= 31u;
  return R == 0 ? V : ((V >> R) | (V << (32u - R)));
}

inline uint32_t ThumbExpandImm(uint32_t Imm12) {
  if ((Imm12 >> 10) == 0u) {
    uint32_t Op = (Imm12 >> 8) & 3u;
    uint32_t Byte = Imm12 & 0xFFu;
    switch (Op) {
    case 0: return Byte;
    case 1: return (Byte << 16) | Byte;
    case 2: return (Byte << 24) | (Byte << 8);
    case 3: return (Byte << 24) | (Byte << 16) | (Byte << 8) | Byte;
    }
  }
  uint32_t Unrot = 0x80u | (Imm12 & 0x7Fu);
  return Ror32(Unrot, (Imm12 >> 7) & 0x1Fu);
}

struct ArmTerm {
  uint32_t Len {4};
  bool IsTerm {false};
  bool HasTarget {false};
  bool HasFallthrough {false};
  bool IsCall {false};
  uint64_t TargetPC {0};
};

FEXCore::IR::CondClass MapArmCond(uint32_t Cond);
ArmTerm ClassifyArm32(const uint8_t* Code, size_t CodeSize, uint64_t BasePC, uint64_t PC, bool IsThumb);

} // namespace FEXCore::Frontend::Arm32
