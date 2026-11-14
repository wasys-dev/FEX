// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|syscalls-shared
$end_info$
*/

#include "LinuxSyscalls/Syscalls.h"
#if defined(ARCHITECTURE_wasm64) && FEX_WASM_SOFTWARE_MAPPINGS
#include "FEXWasm/GuestAdvice.h"
#endif
#include "LinuxSyscalls/x64/Syscalls.h"
#include "LinuxSyscalls/x32/Syscalls.h"

#include <FEXCore/Debug/InternalThreadState.h>

#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace FEX::HLE {
void RegisterMemory(FEX::HLE::SyscallHandler* Handler) {
  REGISTER_SYSCALL_IMPL(brk, [](FEXCore::Core::CpuStateFrame* Frame, void* addr) -> uint64_t {
    uint64_t Result = FEX::HLE::_SyscallHandler->HandleBRK(Frame, addr);
    SYSCALL_ERRNO();
  });

  REGISTER_SYSCALL_IMPL(madvise, [](FEXCore::Core::CpuStateFrame* Frame, void* addr, size_t length, int32_t advice) -> uint64_t {
#if defined(ARCHITECTURE_wasm64) && FEX_WASM_SOFTWARE_MAPPINGS
    return FEX::HLE::WasmAdviseGuestMemory(Frame->Thread->CTX, _SyscallHandler, Frame->Thread,
                                         reinterpret_cast<uint64_t>(addr), length, advice);
#endif
    uint64_t Result = ::madvise(addr, length, advice);

    if (Result != -1) {
      FEX::HLE::_SyscallHandler->TrackMadvise(Frame->Thread, (uintptr_t)addr, length, advice);
    }
    SYSCALL_ERRNO();
  });
}
} // namespace FEX::HLE
