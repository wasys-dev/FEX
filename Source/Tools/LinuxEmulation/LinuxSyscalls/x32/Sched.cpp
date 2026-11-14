// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|syscalls-x86-32
$end_info$
*/

#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/x64/Syscalls.h"
#include "LinuxSyscalls/x32/Syscalls.h"
#include "LinuxSyscalls/x32/Types.h"

#include <stdint.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>

#if ARCHITECTURE_wasm64
#include "FEXWasm/GuestScheduler.h"
#endif

namespace FEXCore::Core {
struct CpuStateFrame;
}

namespace FEX::HLE::x32 {
void RegisterSched(FEX::HLE::SyscallHandler* Handler) {
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X32(sched_rr_get_interval, [](FEXCore::Core::CpuStateFrame* Frame, pid_t pid, struct timespec32* tp) -> uint64_t {
    return FEXWasmGuestSchedRRGetInterval32(Frame, pid, reinterpret_cast<std::uintptr_t>(tp));
  });
#else
  REGISTER_SYSCALL_IMPL_X32(sched_rr_get_interval, [](FEXCore::Core::CpuStateFrame* Frame, pid_t pid, struct timespec32* tp) -> uint64_t {
    struct timespec tp64 {};
    uint64_t Result = ::sched_rr_get_interval(pid, tp ? &tp64 : nullptr);
    if (tp) {
      FaultSafeUserMemAccess::VerifyIsWritable(tp, sizeof(*tp));
      *tp = tp64;
    }
    SYSCALL_ERRNO();
  });
#endif
}
} // namespace FEX::HLE::x32
