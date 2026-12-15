// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/fextl/memory.h>

#include <cstddef>
#include <cstdint>

namespace FEXCore::Context {
class ContextImpl;
}

namespace FEXCore::Core {
struct InternalThreadState;
}

namespace FEXCore::CPU {
class CodeManager;
class CPUBackend;

[[nodiscard]] fextl::unique_ptr<CPUBackend> CreateWasm64JITCore(FEXCore::Context::ContextImpl* Context,
                                                                FEXCore::Core::InternalThreadState* Thread,
                                                                CodeManager& CodeManager);

bool Wasm64ReadGuestInstructionBytes(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestAddress, void* HostDestination,
                                      size_t Length, uint64_t* FaultAddress) noexcept;

bool Wasm64ReadGuestReadOnlyData(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestAddress, void* HostDestination,
                                  size_t Length) noexcept;

bool Wasm64TranslateGuestReadOnlyPage(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestPage,
                                       uint64_t* HostPageOut) noexcept;

#ifndef WASM64_X87_STATUS_H_INCLUDED
#define WASM64_X87_STATUS_H_INCLUDED

// The other x87 status fields already have shared FEX save/restore paths.
inline constexpr unsigned WasmX87AdditionalStatusFlags[] {
  X86State::X87FLAG_DE_LOC, X86State::X87FLAG_ZE_LOC, X86State::X87FLAG_OE_LOC,
  X86State::X87FLAG_UE_LOC, X86State::X87FLAG_PE_LOC, X86State::X87FLAG_SF_LOC,
  X86State::X87FLAG_ES_LOC, X86State::X87FLAG_B_LOC,
};

inline uint16_t SaveWasmX87AdditionalStatus(const uint8_t* Flags) noexcept {
  unsigned Status = 0;
  for (unsigned Flag : WasmX87AdditionalStatusFlags) {
    Status |= (Flags[Flag] & 1u) << (Flag - X86State::X87FLAG_BASE);
  }
  return static_cast<uint16_t>(Status);
}

inline void RestoreWasmX87AdditionalStatus(uint8_t* Flags, uint16_t Status) noexcept {
  for (unsigned Flag : WasmX87AdditionalStatusFlags) {
    Flags[Flag] = (Status >> (Flag - X86State::X87FLAG_BASE)) & 1u;
  }
}

#endif // WASM64_X87_STATUS_H_INCLUDED
} // namespace FEXCore::CPU
