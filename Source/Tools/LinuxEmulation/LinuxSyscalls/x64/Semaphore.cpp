// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|syscalls-x86-64
$end_info$
*/

#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/x64/Syscalls.h"
#include "LinuxSyscalls/x64/Types.h"

#include <FEXHeaderUtils/Syscalls.h>

#if defined(ARCHITECTURE_wasm64)
#include "FEXWasm/GuestSemaphoreControl.h"

#include <bit>
#include <type_traits>
#endif

#include <linux/sem.h>
#include <stddef.h>
#include <stdint.h>

namespace FEXCore::Core {
struct CpuStateFrame;
}

ARG_TO_STR(FEX::HLE::x64::semun, "%lx")

namespace FEX::HLE::x64 {
void RegisterSemaphore(FEX::HLE::SyscallHandler* Handler) {
  REGISTER_SYSCALL_IMPL_X64(semctl, [](FEXCore::Core::CpuStateFrame* Frame, int semid, int semnum, int cmd, FEX::HLE::x64::semun semun) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    static_assert(std::is_trivially_copyable_v<FEX::HLE::x64::semun>);
    static_assert(sizeof(FEX::HLE::x64::semun) == sizeof(uint64_t));
    static_assert(std::endian::native == std::endian::little);
    const uint64_t RawArgument = std::bit_cast<uint64_t>(semun);
    return FEXWasmGuestSemctl64(Frame, semid, semnum, cmd, RawArgument);
#else
    uint64_t Result {};
    const auto PointerToSyscallWord = [](const void* Pointer) -> long {
      return static_cast<long>(reinterpret_cast<uintptr_t>(Pointer));
    };

    switch (cmd) {
    case IPC_SET: {
      struct semid64_ds buf {};
      FaultSafeUserMemAccess::VerifyIsReadable(semun.buf, sizeof(*semun.buf));
      buf = *semun.buf;
      Result = ::syscall(SYSCALL_DEF(semctl), semid, semnum, cmd, PointerToSyscallWord(&buf));
      if (Result != -1) {
        FaultSafeUserMemAccess::VerifyIsWritable(semun.buf, sizeof(*semun.buf));
        *semun.buf = buf;
      }
      break;
    }
    case SEM_STAT:
    case SEM_STAT_ANY:
    case IPC_STAT: {
      struct semid64_ds buf {};
      Result = ::syscall(SYSCALL_DEF(semctl), semid, semnum, cmd, PointerToSyscallWord(&buf));
      if (Result != -1) {
        FaultSafeUserMemAccess::VerifyIsWritable(semun.buf, sizeof(*semun.buf));
        *semun.buf = buf;
      }
      break;
    }
    case SEM_INFO:
    case IPC_INFO: {
      struct fex_seminfo si {};
      Result = ::syscall(SYSCALL_DEF(semctl), semid, semnum, cmd, PointerToSyscallWord(&si));
      if (Result != -1) {
        FaultSafeUserMemAccess::VerifyIsWritable(semun.__buf, sizeof(si));
        memcpy(semun.__buf, &si, sizeof(si));
      }
      break;
    }
    case GETALL:
    case SETALL: {
      // ptr is just a int32_t* in this case
      Result = ::syscall(SYSCALL_DEF(semctl), semid, semnum, cmd, PointerToSyscallWord(semun.array));
      break;
    }
    case SETVAL: {
      // ptr is just a int32_t in this case
      Result = ::syscall(SYSCALL_DEF(semctl), semid, semnum, cmd, static_cast<long>(semun.val));
      break;
    }
    case IPC_RMID:
    case GETPID:
    case GETNCNT:
    case GETZCNT:
    // These commands do not consume semun. Passing zero avoids reading the
    // union's inactive member or any uninitialized bytes from the guest.
    case GETVAL: Result = ::syscall(SYSCALL_DEF(semctl), semid, semnum, cmd, 0L); break;
    default: LOGMAN_MSG_A_FMT("Unhandled semctl cmd: {}", cmd); return -EINVAL;
    }
    SYSCALL_ERRNO();
#endif
  });
}
} // namespace FEX::HLE::x64
