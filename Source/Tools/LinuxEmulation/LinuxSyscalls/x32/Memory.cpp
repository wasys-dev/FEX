// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|syscalls-x86-32
$end_info$
*/

#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/x32/Syscalls.h"
#include "LinuxSyscalls/x64/Syscalls.h"
#if ARCHITECTURE_wasm64
#include "FEXWasm/GuestLegacyMmap.h"
#include <bit>
#endif
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/Utils/MathUtils.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <system_error>
#include <filesystem>

namespace FEX::HLE::x32 {

void RegisterMemory(FEX::HLE::SyscallHandler* Handler) {
  struct old_mmap_struct {
    uint32_t addr;
    uint32_t len;
    uint32_t prot;
    uint32_t flags;
    uint32_t fd;
    uint32_t offset;
  };
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X32(mmap, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t GuestArguments) -> uint64_t {
    FEXWasmLegacyMmapArguments Arguments {};
    const int CaptureResult = FEXWasmReadLegacyMmapArguments(Frame, GuestArguments, &Arguments);
    if (CaptureResult != 0) {
      return static_cast<uint64_t>(static_cast<int64_t>(CaptureResult));
    }

    return reinterpret_cast<uint64_t>(FEX::HLE::_SyscallHandler->GuestMmap(
      false, Frame->Thread, reinterpret_cast<void*>(static_cast<uintptr_t>(Arguments.Address)), Arguments.Length,
      std::bit_cast<int32_t>(Arguments.Protection), std::bit_cast<int32_t>(Arguments.Flags), std::bit_cast<int32_t>(Arguments.FD),
      static_cast<uint64_t>(Arguments.Offset)));
  });
#else
  REGISTER_SYSCALL_IMPL_X32(mmap, [](FEXCore::Core::CpuStateFrame* Frame, const old_mmap_struct* arg) -> uint64_t {
    return reinterpret_cast<uint64_t>(FEX::HLE::_SyscallHandler->GuestMmap(false, Frame->Thread, reinterpret_cast<void*>(arg->addr),
                                                                           arg->len, arg->prot, arg->flags, arg->fd, arg->offset));
  });
#endif

  REGISTER_SYSCALL_IMPL_X32(
    mmap2, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t addr, uint32_t length, int prot, int flags, int fd, uint32_t pgoffset) -> uint64_t {
      return reinterpret_cast<uint64_t>(FEX::HLE::_SyscallHandler->GuestMmap(false, Frame->Thread, reinterpret_cast<void*>(addr), length,
                                                                             prot, flags, fd, (uint64_t)pgoffset * 0x1000));
    });

  REGISTER_SYSCALL_IMPL_X32(munmap, [](FEXCore::Core::CpuStateFrame* Frame, void* addr, size_t length) -> uint64_t {
    return FEX::HLE::_SyscallHandler->GuestMunmap(Frame->Thread, addr, length);
  });

  REGISTER_SYSCALL_IMPL_X32(mprotect, [](FEXCore::Core::CpuStateFrame* Frame, void* addr, uint32_t len, int prot) -> uint64_t {
    return FEX::HLE::_SyscallHandler->GuestMprotect(Frame->Thread, addr, len, prot);
  });

  REGISTER_SYSCALL_IMPL_X32(
    mremap, [](FEXCore::Core::CpuStateFrame* Frame, void* old_address, size_t old_size, size_t new_size, int flags, void* new_address) -> uint64_t {
      return FEX::HLE::_SyscallHandler->GuestMremap(false, Frame->Thread, old_address, old_size, new_size, flags, new_address);
    });

  REGISTER_SYSCALL_IMPL_X32(mlockall, [](FEXCore::Core::CpuStateFrame* Frame, int flags) -> uint64_t {
    constexpr uintptr_t Address = 0x1'0000;
    constexpr uint64_t Length = 0x1'0000'0000ULL - 0x1'0000;
    uint64_t Result;
#if ARCHITECTURE_wasm64
    Result = static_cast<uint64_t>(::syscall(
      static_cast<long>(SYSCALL_DEF(mlock2)), static_cast<long>(Address),
      static_cast<long>(Length), static_cast<long>(flags), 0L, 0L, 0L));
#else
    Result = ::syscall(SYSCALL_DEF(mlock2), reinterpret_cast<void*>(Address), Length, flags);
#endif
    SYSCALL_ERRNO();
  });

  REGISTER_SYSCALL_IMPL_X32(munlockall, [](FEXCore::Core::CpuStateFrame* Frame) -> uint64_t {
    constexpr uintptr_t Address = 0x1'0000;
    constexpr uint64_t Length = 0x1'0000'0000ULL - 0x1'0000;
    uint64_t Result;
#if ARCHITECTURE_wasm64
    Result = static_cast<uint64_t>(::syscall(
      static_cast<long>(SYSCALL_DEF(munlock)), static_cast<long>(Address),
      static_cast<long>(Length), 0L, 0L, 0L, 0L));
#else
    Result = ::munlock(reinterpret_cast<void*>(Address), Length);
#endif
    SYSCALL_ERRNO();
  });

  REGISTER_SYSCALL_IMPL_X32(shmat, [](FEXCore::Core::CpuStateFrame* Frame, int shmid, const void* shmaddr, int shmflg) -> uint64_t {
    return FEX::HLE::_SyscallHandler->GuestShmat(false, Frame->Thread, shmid, shmaddr, shmflg);
  });

  REGISTER_SYSCALL_IMPL_X32(shmdt, [](FEXCore::Core::CpuStateFrame* Frame, const void* shmaddr) -> uint64_t {
    return FEX::HLE::_SyscallHandler->GuestShmdt(false, Frame->Thread, shmaddr);
  });
}

} // namespace FEX::HLE::x32
