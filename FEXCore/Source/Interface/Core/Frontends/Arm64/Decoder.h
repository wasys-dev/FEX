// SPDX-License-Identifier: MIT
#pragma once

#include "Interface/IR/IREmitter.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace FEXCore::Frontend::Arm64 {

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

inline int64_t SignExtend(uint64_t Val, unsigned Bits) {
  const unsigned Shift = 64u - Bits;
  return static_cast<int64_t>(Val << Shift) >> Shift;
}

struct DecodedTerm {
  bool IsTerm {false};
  bool HasTarget {false};
  bool HasFallthrough {false};
  uint64_t TargetPC {0};
};

uint64_t DecodeBitMasks(uint32_t N, uint32_t Imms, uint32_t Immr, uint32_t RegSize);
FEXCore::IR::CondClass MapA64Cond(uint32_t Cond);
DecodedTerm ClassifyA64Insn(uint32_t Insn, uint64_t PC);

} // namespace FEXCore::Frontend::Arm64
