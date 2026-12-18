// SPDX-License-Identifier: MIT
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace FEXCore::Frontend::RiscV {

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

inline int64_t SignExtend(uint64_t Val, unsigned Bits) {
  const unsigned Shift = 64u - Bits;
  return static_cast<int64_t>(Val << Shift) >> Shift;
}

struct RVTerm {
  uint32_t Len {4};
  bool IsTerm {false};
  bool HasTarget {false};
  bool HasFallthrough {false};
  bool IsCall {false};
  uint64_t TargetPC {0};
};

RVTerm ClassifyRV(const uint8_t* Code, size_t CodeSize, uint64_t BasePC, uint64_t PC, bool Is64Bit = true);

} // namespace FEXCore::Frontend::RiscV
