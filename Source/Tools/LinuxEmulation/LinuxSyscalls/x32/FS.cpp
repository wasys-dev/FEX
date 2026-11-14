// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|syscalls-x86-32
$end_info$
*/

#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/x32/Syscalls.h"
#include "LinuxSyscalls/SignalDelegator.h"
#if ARCHITECTURE_wasm64
#include "FEXWasm/GuestFileMutation.h"
#include "FEXWasm/GuestLegacyMount.h"
#include <bit>
#endif

#include <stddef.h>
#include <stdint.h>
#include <sys/mount.h>
#include <unistd.h>

namespace FEX::HLE::x32 {
void RegisterFS(FEX::HLE::SyscallHandler* Handler) {
  REGISTER_SYSCALL_IMPL_X32(umount, [](FEXCore::Core::CpuStateFrame* Frame, const char* target) -> uint64_t {
#if ARCHITECTURE_wasm64
    return FEX::HLE::FEXWasmUmount2(Frame, &FEX::HLE::_SyscallHandler->FM, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)), 0);
#else
    uint64_t Result = ::umount(target);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL_X32(
    truncate64, [](FEXCore::Core::CpuStateFrame* Frame, const char* path, uint32_t offset_low, uint32_t offset_high) -> uint64_t {
#if ARCHITECTURE_wasm64
      const uint64_t OffsetBits = (uint64_t(offset_high) << 32) | offset_low;
      return FEX::HLE::FEXWasmTruncate(Frame, static_cast<uint32_t>(reinterpret_cast<uintptr_t>(path)), std::bit_cast<int64_t>(OffsetBits));
#else
      uint64_t Offset = (uint64_t(offset_high) << 32) | offset_low;
      uint64_t Result = ::truncate(path, Offset);
      SYSCALL_ERRNO();
#endif
    });

  REGISTER_SYSCALL_IMPL_X32(ftruncate64, [](FEXCore::Core::CpuStateFrame* Frame, int fd, uint32_t offset_low, uint32_t offset_high) -> uint64_t {
#if ARCHITECTURE_wasm64
    const uint64_t OffsetBits = (uint64_t(offset_high) << 32) | offset_low;
    return FEX::HLE::FEXWasmFtruncate(Frame, FEX::HLE::_SyscallHandler, fd, std::bit_cast<int64_t>(OffsetBits));
#else
    uint64_t Offset = (uint64_t(offset_high) << 32) | offset_low;
    uint64_t Result = ::ftruncate(fd, Offset);
    SYSCALL_ERRNO();
#endif
  });

#if defined(ARCHITECTURE_wasm64)
  // The legacy i386 sigprocmask syscall (126) carries two 32-bit sigset_t
  // pointers and has no sigsetsize argument. Keep those guest-width accesses
  // explicit; the common signal core snapshots and copies exactly 4 bytes.
  REGISTER_SYSCALL_IMPL_X32(sigprocmask, [](FEXCore::Core::CpuStateFrame* Frame, int how, const uint32_t* set, uint32_t* oldset) -> uint64_t {
    return FEX::HLE::_SyscallHandler->GetSignalDelegator()->GuestSigProcMask(
      FEX::HLE::ThreadManager::GetStateObjectFromCPUState(Frame), how, reinterpret_cast<const uint64_t*>(set),
      reinterpret_cast<uint64_t*>(oldset), FEX::HLE::SignalDelegator::SignalSetStorage::Guest32);
  });
#else
  REGISTER_SYSCALL_IMPL_X32(
    sigprocmask, [](FEXCore::Core::CpuStateFrame* Frame, int how, const uint64_t* set, uint64_t* oldset, size_t sigsetsize) -> uint64_t {
      return FEX::HLE::_SyscallHandler->GetSignalDelegator()->GuestSigProcMask(FEX::HLE::ThreadManager::GetStateObjectFromCPUState(Frame),
                                                                               how, set, oldset);
    });
#endif
}
} // namespace FEX::HLE::x32
