// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|syscalls-x86-64
$end_info$
*/

#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/Types.h"
#include "LinuxSyscalls/x64/Syscalls.h"

#if defined(ARCHITECTURE_wasm64)
#include "FEXWasm/GuestExecutionScope.h"
#include "FEXWasm/GuestPath.h"
#include "FEXWasm/GuestTime.h"
#include "FEXWasm/UserMemory.h"

#include <limits.h>
#endif

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/timex.h>
#include <unistd.h>
#include <utime.h>

#if defined(ARCHITECTURE_wasm64)
static_assert(sizeof(struct utimbuf) == 16 && offsetof(struct utimbuf, actime) == 0 && offsetof(struct utimbuf, modtime) == 8 &&
                sizeof(((struct utimbuf*)nullptr)->actime) == 8 && sizeof(((struct utimbuf*)nullptr)->modtime) == 8,
              "x86-64 utimbuf must contain two 64-bit time_t fields");
#endif

namespace FEX::HLE::x64 {
void RegisterTime(FEX::HLE::SyscallHandler* Handler) {
  REGISTER_SYSCALL_IMPL_X64(gettimeofday, [](FEXCore::Core::CpuStateFrame* Frame, timeval* tv, struct timezone* tz) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmGuestGettimeofday(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(tv)),
                                    static_cast<uint64_t>(reinterpret_cast<uintptr_t>(tz)));
#else
    FaultSafeUserMemAccess::VerifyIsWritableOrNull(tv, sizeof(*tv));
    FaultSafeUserMemAccess::VerifyIsWritableOrNull(tz, sizeof(*tz));

    // Passed through glibc to ensure vdso is used if possible.
    uint64_t Result = ::gettimeofday(tv, tz);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL_X64(time, [](FEXCore::Core::CpuStateFrame* Frame, time_t* tloc) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmGuestTime(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(tloc)));
#else
    FaultSafeUserMemAccess::VerifyIsWritableOrNull(tloc, sizeof(time_t));
    uint64_t Result = ::time(tloc);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL_X64(utime, [](FEXCore::Core::CpuStateFrame* Frame, const char* filename, const struct utimbuf* times) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    FEXCore::CPU::WasmGuestExecutionScope GuestScope {Frame};
    char HostPath[PATH_MAX];
    const int PathError =
      FEX::HLE::FEXWasmCopyGuestPath(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(filename)), HostPath, sizeof(HostPath));
    if (PathError != 0) {
      return static_cast<uint64_t>(-PathError);
    }

    struct utimbuf HostTimes {};
    const struct utimbuf* HostTimesPointer = nullptr;
    if (times != nullptr) {
      const int CopyError = FEXWasmCopyFromUser(&HostTimes, reinterpret_cast<const void*>(reinterpret_cast<uintptr_t>(times)), sizeof(HostTimes));
      if (CopyError != 0) {
        return static_cast<uint64_t>(-CopyError);
      }
      HostTimesPointer = &HostTimes;
    }

    uint64_t Result = ::utime(HostPath, HostTimesPointer);
    SYSCALL_ERRNO();
#else
    FaultSafeUserMemAccess::VerifyIsStringReadable(filename);
    FaultSafeUserMemAccess::VerifyIsReadableOrNull(times, sizeof(utimbuf));
    uint64_t Result = ::utime(filename, times);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL_X64(utimes, [](FEXCore::Core::CpuStateFrame* Frame, const char* filename, const struct timeval times[2]) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    FEXCore::CPU::WasmGuestExecutionScope GuestScope {Frame};
    char HostPath[PATH_MAX];
    const int PathError =
      FEX::HLE::FEXWasmCopyGuestPath(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(filename)), HostPath, sizeof(HostPath));
    if (PathError != 0) {
      return static_cast<uint64_t>(-PathError);
    }

    struct timeval HostTimes[2] {};
    const struct timeval* HostTimesPointer = nullptr;
    if (times != nullptr) {
      const int CopyError = FEXWasmCopyFromUser(HostTimes, reinterpret_cast<const void*>(reinterpret_cast<uintptr_t>(times)), sizeof(HostTimes));
      if (CopyError != 0) {
        return static_cast<uint64_t>(-CopyError);
      }
      HostTimesPointer = HostTimes;
    }

    uint64_t Result = ::utimes(HostPath, HostTimesPointer);
    SYSCALL_ERRNO();
#else
    FaultSafeUserMemAccess::VerifyIsStringReadable(filename);
    FaultSafeUserMemAccess::VerifyIsReadableOrNull(times, sizeof(timeval) * 2);
    uint64_t Result = ::utimes(filename, times);
    SYSCALL_ERRNO();
#endif
  });
}
} // namespace FEX::HLE::x64
