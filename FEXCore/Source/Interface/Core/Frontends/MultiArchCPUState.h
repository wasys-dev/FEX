// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Core/CoreState.h>

#include <cstddef>
#include <cstdint>

namespace FEXCore::Frontend {

// Canonical offsets for non-x86 guest frontends into FEXCore::Core::CPUState.
// Architectural x86 fields remain untouched; extended registers and aux state
// live in CPUState::MultiArch.
struct CPUStateOffsets {
  static constexpr uint32_t GPR0 = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, gregs[0]));
  static constexpr uint32_t GPRHighBase = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, MultiArch.ExtGPR[0]));
  static constexpr uint32_t Vec0 = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, xmm.sse.data[0]));
  static constexpr uint32_t VecHighBase = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, MultiArch.ExtVec[0][0]));
  static constexpr uint32_t RIP = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, rip));
  static constexpr uint32_t NZCV = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, flags[FEXCore::X86State::RFLAG_NZCV_LOC]));

  static constexpr uint32_t TPIDR = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, MultiArch.TPIDR));
  static constexpr uint32_t FPCR = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, MultiArch.FPCR));
  static constexpr uint32_t FPSR = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, MultiArch.FPSR));
  static constexpr uint32_t SyscallNr = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, MultiArch.SyscallNr));
  static constexpr uint32_t SyscallArgsBase = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, MultiArch.SyscallArgs[0]));
  static constexpr uint32_t SyscallArg4 = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, MultiArch.SyscallArgs[4]));
  static constexpr uint32_t SyscallArg5 = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, MultiArch.SyscallArgs[5]));
  static constexpr uint32_t SyscallRet = static_cast<uint32_t>(offsetof(FEXCore::Core::CPUState, MultiArch.SyscallRet));

  static constexpr uint32_t GPROffset(uint32_t Reg) noexcept {
    return Reg < 16 ? (GPR0 + Reg * 8u) : (GPRHighBase + (Reg - 16u) * 8u);
  }
  static constexpr uint32_t VecOffset(uint32_t Reg) noexcept {
    return Reg < 16 ? (Vec0 + Reg * 16u) : (VecHighBase + (Reg - 16u) * 16u);
  }
  static constexpr uint32_t SyscallArgOffset(uint32_t Idx) noexcept {
    return SyscallArgsBase + Idx * 8u;
  }
};

static_assert(sizeof(FEXCore::Core::CPUState::MultiArch.ExtGPR) == 16 * 8);
static_assert(sizeof(FEXCore::Core::CPUState::MultiArch.ExtVec) == 16 * 16);
static_assert(CPUStateOffsets::GPRHighBase + 16 * 8 <= sizeof(FEXCore::Core::CPUState));
static_assert(CPUStateOffsets::VecHighBase + 16 * 16 <= sizeof(FEXCore::Core::CPUState));

} // namespace FEXCore::Frontend
