// SPDX-License-Identifier: MIT
#pragma once
#ifndef WASM64_INTERPRETER_HOOKS_H_INCLUDED
#define WASM64_INTERPRETER_HOOKS_H_INCLUDED

#include <cstddef>
#include <cstdint>
#include <elf.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace FEXCore::Context {
class Context;
}

namespace FEXCore::Core {
struct InternalThreadState;
struct CpuStateFrame;
} // namespace FEXCore::Core

namespace FEX::HLE {
class SyscallMmapInterface;
class SyscallHandler;
struct ThreadStateObject;

#ifndef WASM64_ELF_IMAGE_STRUCT_INCLUDED
#define WASM64_ELF_IMAGE_STRUCT_INCLUDED

struct WasmELFImage {
  uintptr_t LoadBias {};
  uintptr_t AllocationBase {};
  size_t AllocationSize {};
  uintptr_t BrkBase {};
};

#endif // WASM64_ELF_IMAGE_STRUCT_INCLUDED

#ifndef WASM64_GUEST_STACK_STRUCTS_INCLUDED
#define WASM64_GUEST_STACK_STRUCTS_INCLUDED

struct WasmGuestStack {
  uintptr_t Base {};
  size_t Size {};
};

struct WasmGuestAuxiliaryEntry {
  std::uint64_t Type;
  std::uint64_t Value;
};

struct WasmGuestInitialStackState {
  std::uint64_t StackPointer;
  std::uint64_t AuxvAddress;
  std::uint64_t AuxvSize;
};

#endif // WASM64_GUEST_STACK_STRUCTS_INCLUDED

#ifndef WASM64_GUEST_IN_PROCESS_EXEC_STRUCT_INCLUDED
#define WASM64_GUEST_IN_PROCESS_EXEC_STRUCT_INCLUDED

struct WasmInProcessExecRequest {
  int ExecFD {-1};
  std::string_view ProcessPath;
  std::string_view GuestName;
  char* const* Argv {nullptr};
  char* const* Envp {nullptr};
  bool TargetIs64Bit {true};
};

using WasmInProcessExecHandlerFn =
  std::optional<std::uint64_t> (*)(FEXCore::Core::CpuStateFrame* Frame, const WasmInProcessExecRequest& Request);

#endif // WASM64_GUEST_IN_PROCESS_EXEC_STRUCT_INCLUDED

[[nodiscard]] bool IsWasmGuestExecFilenameEnvironment(std::string_view Entry) noexcept;
void SetWasmGuestProcExePath(std::string_view Path) noexcept;
[[nodiscard]] int ConsumeWasmGuestExecFilename(char* const* Envp, bool IsFDLaunch, std::string& Result, bool& Present,
                                               int FEXFD = -1, int AuxExecFD = -1) noexcept;

void SetWasmInProcessExecHandler(WasmInProcessExecHandlerFn Handler) noexcept;
void CloseWasmCloexecGuestFDs(std::span<const int> ProtectedFDs) noexcept;
void ResetWasmGuestStateForExec(SyscallHandler* Handler, ThreadStateObject* ThreadObject,
                                FEXCore::Core::CpuStateFrame* Frame) noexcept;

[[nodiscard]] std::optional<WasmELFImage> LoadWasmDynamicELFImage(int FD, std::span<const Elf64_Phdr> Headers, size_t BrkReserve,
                                                                  SyscallMmapInterface* Handler, FEXCore::Core::InternalThreadState* Thread,
                                                                  uint64_t GuestAddressLimit = 0);

[[nodiscard]] std::optional<WasmGuestStack>
AllocateWasmGuestStack(FEXCore::Core::InternalThreadState* Thread, SyscallMmapInterface* Handler, size_t Size, bool Executable);

[[nodiscard]] int BuildWasmGuestInitialStack(
  FEXCore::Core::CpuStateFrame* Frame, std::uint64_t GuestStackBase, std::uint64_t GuestStackSize, bool GuestIs64Bit,
  std::span<const std::string_view> Arguments, std::span<const std::string_view> Environment, std::string_view ExecuteFilename,
  std::span<const WasmGuestAuxiliaryEntry> AuxiliaryEntries, std::string_view PlatformName, WasmGuestInitialStackState& Result) noexcept;

[[nodiscard]] int InitializeWasmGuestVSyscall(FEXCore::Core::CpuStateFrame* Frame, SyscallHandler* Handler,
                                              FEXCore::Core::InternalThreadState* Thread, std::uint64_t GuestAddress) noexcept;

[[nodiscard]] std::optional<uintptr_t>
InstallWasmFixedELFImage(FEXCore::Context::Context* Context, SyscallHandler* Handler, FEXCore::Core::InternalThreadState* Thread, int FD,
                         std::span<const Elf64_Phdr> Headers, size_t BrkReserve, std::uint64_t LoadBias = 0, bool RejectOverlap = false);

int EnableWasmGuestMappings(FEXCore::Context::Context* Context, SyscallHandler* Handler, FEXCore::Core::InternalThreadState* Thread);

} // namespace FEX::HLE

#endif // WASM64_INTERPRETER_HOOKS_H_INCLUDED
