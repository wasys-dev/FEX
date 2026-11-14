// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|syscalls-x86-64
$end_info$
*/

#include "LinuxSyscalls/SignalDelegator.h"
#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/Syscalls/Thread.h"

#if defined(ARCHITECTURE_wasm64)
#include "FEXWasm/GuestExecutionScope.h"
#include "FEXWasm/GuestSignalWait.h"
#include "FEXWasm/UserMemory.h"
#endif

#include "LinuxSyscalls/x64/Syscalls.h"

#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Core/SignalDelegator.h>

#include <cstddef>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace FEX::HLE::x64 {
void RegisterSignals(FEX::HLE::SyscallHandler* Handler) {
  REGISTER_SYSCALL_IMPL_X64(
    rt_sigaction, [](FEXCore::Core::CpuStateFrame* Frame, int signum, const GuestSigAction* act, GuestSigAction* oldact, size_t sigsetsize) -> uint64_t {
      if (sigsetsize != 8) {
        return -EINVAL;
      }
#if defined(ARCHITECTURE_wasm64)
      static_assert(sizeof(GuestSigAction) == 32, "x86-64 guest sigaction ABI must be 32 bytes");
      static_assert(offsetof(GuestSigAction, sigaction_handler) == 0);
      static_assert(offsetof(GuestSigAction, sa_flags) == 8);
      static_assert(offsetof(GuestSigAction, restorer) == 16);
      static_assert(offsetof(GuestSigAction, sa_mask) == 24);
      if (Frame == nullptr) {
        return -EFAULT;
      }
      FEXCore::CPU::WasmGuestExecutionScope GuestScope {Frame};

      GuestSigAction GuestAction {};
      if (act != nullptr && FEXWasmCopyFromUser(&GuestAction, act, sizeof(GuestAction)) != 0) {
        return -EFAULT;
      }
      if (act != nullptr) {
        constexpr uint64_t UnblockableSignals = (1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1));
        GuestAction.sa_mask.Val &= ~UnblockableSignals;
      }

      GuestSigAction OldAction {};
      const uint64_t Result = FEX::HLE::_SyscallHandler->GetSignalDelegator()->RegisterGuestSignalHandler(
        signum, act == nullptr ? nullptr : &GuestAction, oldact == nullptr ? nullptr : &OldAction);
      if (Result != 0) {
        return Result;
      }
      if (oldact != nullptr && FEXWasmCopyToUser(oldact, &OldAction, sizeof(OldAction)) != 0) {
        // The action has already been installed, matching rt_sigaction's
        // copyout ordering; a fault copying oldact does not roll it back.
        return -EFAULT;
      }
      return 0;
#else
      FaultSafeUserMemAccess::VerifyIsReadableOrNull(act, sizeof(GuestSigAction));
      FaultSafeUserMemAccess::VerifyIsWritableOrNull(oldact, sizeof(GuestSigAction));

      return FEX::HLE::_SyscallHandler->GetSignalDelegator()->RegisterGuestSignalHandler(signum, act, oldact);
#endif
    });

#if defined(ARCHITECTURE_wasm64)
  REGISTER_SYSCALL_IMPL_X64(rt_sigtimedwait, FEXWasmGuestSigTimedWait64);
#else
  REGISTER_SYSCALL_IMPL_X64(
    rt_sigtimedwait,
    [](FEXCore::Core::CpuStateFrame* Frame, uint64_t* set, siginfo_t* info, const struct timespec* timeout, size_t sigsetsize) -> uint64_t {
      FaultSafeUserMemAccess::VerifyIsReadable(set, sigsetsize);
      FaultSafeUserMemAccess::VerifyIsWritableOrNull(info, sizeof(siginfo_t));
      FaultSafeUserMemAccess::VerifyIsReadableOrNull(timeout, sizeof(timespec));
      return FEX::HLE::_SyscallHandler->GetSignalDelegator()->GuestSigTimedWait(set, info, timeout, sigsetsize);
    });
#endif
}
} // namespace FEX::HLE::x64
