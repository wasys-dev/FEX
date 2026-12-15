// SPDX-License-Identifier: MIT
#pragma once
#ifndef WAFEX_LINUX_HOOKS_H_INCLUDED
#define WAFEX_LINUX_HOOKS_H_INCLUDED

#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Utils/CompilerDefs.h>
#include <FEXCore/Utils/LogManager.h>

#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <mutex>
#include <span>
#include <sys/syscall.h>
#include <unistd.h>

namespace FEXCore::Context {
class Context;
}

namespace FEXCore::Core {
struct InternalThreadState;
struct CpuStateFrame;
} // namespace FEXCore::Core

namespace FEX::HLE {
class SyscallHandler;
struct ThreadStateObject;
} // namespace FEX::HLE

extern "C" FEX_DEFAULT_VISIBILITY [[nodiscard]] int FEXWasmCopyFromUser(void* Dest, const void* Src, std::size_t Size);
extern "C" FEX_DEFAULT_VISIBILITY [[nodiscard]] int FEXWasmCopyToUser(void* Dest, const void* Src, std::size_t Size);

extern "C" FEX_DEFAULT_VISIBILITY void* FEXWasmStackPivotAndCall(void* Arg, void* (*Func)(void*), std::uint64_t StackTop);
extern "C" [[noreturn]] FEX_DEFAULT_VISIBILITY void FEXWasmPublishStackAndExit(bool* Ready, int SyscallNr, int Status);

namespace FEXCore::CPU {

[[nodiscard]] int ValidateSeccompBPF(std::span<const sock_filter> Filter);
[[nodiscard]] std::uint32_t ExecuteSeccompBPF(std::span<const sock_filter> Filter, const seccomp_data& Data);

#ifndef WAFEX_GUEST_VDSO_STRUCT_INCLUDED
#define WAFEX_GUEST_VDSO_STRUCT_INCLUDED

struct FEXWasmGuestVDSOSymbols {
  std::uint64_t Sigreturn {};
  std::uint64_t RTSigreturn {};
  std::uint64_t CallbackReturn {};
};

#endif // WAFEX_GUEST_VDSO_STRUCT_INCLUDED

FEX_DEFAULT_VISIBILITY bool FEXWasmParseGuestVDSOSymbols(std::span<const std::byte> Image, bool Is64Bit, std::uint64_t GuestBase,
                                                         std::uint64_t GuestMappingSize, FEXWasmGuestVDSOSymbols& Out) noexcept;
FEX_DEFAULT_VISIBILITY bool FEXWasmInitializeGuestBytes(FEXCore::Core::CpuStateFrame* Frame, std::uint64_t GuestAddress, const void* Source,
                                                        std::size_t Length) noexcept;

#ifndef WAFEX_GUEST_EXECUTION_SCOPE_CLASS_INCLUDED
#define WAFEX_GUEST_EXECUTION_SCOPE_CLASS_INCLUDED

class FEX_DEFAULT_VISIBILITY WasmGuestExecutionScope final {
public:
  explicit WasmGuestExecutionScope(FEXCore::Core::CpuStateFrame* Frame) noexcept;
  ~WasmGuestExecutionScope() noexcept;

  WasmGuestExecutionScope(const WasmGuestExecutionScope&) = delete;
  WasmGuestExecutionScope& operator=(const WasmGuestExecutionScope&) = delete;

private:
  FEXCore::Core::CpuStateFrame* PreviousFrame;
};

#endif // WAFEX_GUEST_EXECUTION_SCOPE_CLASS_INCLUDED

FEX_DEFAULT_VISIBILITY FEXCore::Core::CpuStateFrame* GetCurrentWasmGuestFrame() noexcept;

FEX_DEFAULT_VISIBILITY void FEXWasmNotifyTrackActiveThread() noexcept;
FEX_DEFAULT_VISIBILITY void FEXWasmNotifyUntrackActiveThread() noexcept;
FEX_DEFAULT_VISIBILITY void FEXWasmNotifyBumpTailCacheEpoch() noexcept;

#ifndef WAFEX_X87_STATUS_H_INCLUDED
#define WAFEX_X87_STATUS_H_INCLUDED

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

#endif // WAFEX_X87_STATUS_H_INCLUDED

} // namespace FEXCore::CPU

namespace FEX::HLE {

std::uint64_t WasmInitializeGuestProtection(FEXCore::Context::Context* Context, SyscallHandler* Handler,
                                           FEXCore::Core::InternalThreadState* Thread, std::uint64_t Address,
                                           std::uint64_t Length, int Protection);

void FEXWasmInitializeThreadSegments(FEXCore::Core::CpuStateFrame* Frame, ThreadStateObject* Thread, bool HasInheritedThread, bool Is64BitMode);

#ifndef WAFEX_SIGNAL_ACTION_LOCK_CLASS_INCLUDED
#define WAFEX_SIGNAL_ACTION_LOCK_CLASS_INCLUDED

class WasmSignalActionLock final {
  class HostMask final {
  public:
    HostMask() {
      const uint64_t All = ~uint64_t {0};
      const long Result = ::syscall(static_cast<long>(SYS_rt_sigprocmask), static_cast<long>(SIG_BLOCK),
                                    static_cast<long>(reinterpret_cast<uintptr_t>(&All)),
                                    static_cast<long>(reinterpret_cast<uintptr_t>(&Previous)), 8L, 0L, 0L);
      if (Result == -1) {
        ERROR_AND_DIE_FMT("Failed to block Wasm signals before action lock: errno={}", errno);
      }
    }
    ~HostMask() {
      const long Result = ::syscall(static_cast<long>(SYS_rt_sigprocmask), static_cast<long>(SIG_SETMASK),
                                    static_cast<long>(reinterpret_cast<uintptr_t>(&Previous)), 0L, 8L, 0L, 0L);
      if (Result == -1) {
        ERROR_AND_DIE_FMT("Failed to restore Wasm signals after action lock: errno={}", errno);
      }
    }

    HostMask(const HostMask&) = delete;
    HostMask& operator=(const HostMask&) = delete;

  private:
    uint64_t Previous {};
  };

public:
  explicit WasmSignalActionLock(std::mutex& Mutex)
    : Mask {}
    , Lock {Mutex} {}

  WasmSignalActionLock(const WasmSignalActionLock&) = delete;
  WasmSignalActionLock& operator=(const WasmSignalActionLock&) = delete;

private:
  HostMask Mask;
  std::lock_guard<std::mutex> Lock;
};

#endif // WAFEX_SIGNAL_ACTION_LOCK_CLASS_INCLUDED

#ifndef WAFEX_SIGNAL_FRAME32_STRUCT_INCLUDED
#define WAFEX_SIGNAL_FRAME32_STRUCT_INCLUDED

inline constexpr std::size_t WasmSignalFrame32ScratchSize = 4096;

struct WasmSignalFrame32Layout {
  uint64_t GuestStackLowerBound;
  uint64_t OriginalGuestSP;
  uint64_t FrameStart;
  uint64_t FrameEnd;
  uint64_t FPStateLocation;
  uint64_t HostStackLocation;
};

#endif // WAFEX_SIGNAL_FRAME32_STRUCT_INCLUDED

#ifndef WAFEX_SIGNAL_FRAME64_STRUCT_INCLUDED
#define WAFEX_SIGNAL_FRAME64_STRUCT_INCLUDED

struct WasmSignalFrame64Layout {
  uint64_t GuestStackLowerBound;
  uint64_t OriginalGuestSP;
  uint64_t FrameStart;
  uint64_t FrameEnd;
  uint64_t RestorerLocation;
  uint64_t RestorerValue;
  uint64_t UContextLocation;
  uint64_t SigInfoLocation;
  uint64_t FPStateLocation;
  uint64_t HostStackLocation;
};

#endif // WAFEX_SIGNAL_FRAME64_STRUCT_INCLUDED

} // namespace FEX::HLE

extern "C" FEX_DEFAULT_VISIBILITY int
FEXWasmCommitSignalFrame32(FEXCore::Core::CpuStateFrame* Frame, const FEX::HLE::WasmSignalFrame32Layout* Layout, const void* SignalFrame,
                           std::size_t SignalFrameSize, const void* FPState, std::size_t FPStateSize) noexcept;

extern "C" FEX_DEFAULT_VISIBILITY int FEXWasmCommitSignalFrame64(
  FEXCore::Core::CpuStateFrame* Frame, const FEX::HLE::WasmSignalFrame64Layout* Layout, const void* UContext, std::size_t UContextSize,
  const void* SigInfo, std::size_t SigInfoSize, const void* FPState, std::size_t FPStateSize) noexcept;

#endif // WAFEX_LINUX_HOOKS_H_INCLUDED
