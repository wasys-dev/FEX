// SPDX-License-Identifier: MIT
#pragma once
#ifndef FEX_WASM64_LINUX_HOOKS_MINIMAL_H_INCLUDED
#define FEX_WASM64_LINUX_HOOKS_MINIMAL_H_INCLUDED

#include <FEXCore/Utils/CompilerDefs.h>

#include <cstddef>

extern "C" FEX_DEFAULT_VISIBILITY [[nodiscard]] int FEXWasmCopyFromUser(void* Dest, const void* Src, std::size_t Size);
extern "C" FEX_DEFAULT_VISIBILITY [[nodiscard]] int FEXWasmCopyToUser(void* Dest, const void* Src, std::size_t Size);

namespace FEXCore::CPU {
FEX_DEFAULT_VISIBILITY void FEXWasmNotifyTrackActiveThread() noexcept;
FEX_DEFAULT_VISIBILITY void FEXWasmNotifyUntrackActiveThread() noexcept;
FEX_DEFAULT_VISIBILITY void FEXWasmNotifyBumpTailCacheEpoch() noexcept;
} // namespace FEXCore::CPU

#endif // FEX_WASM64_LINUX_HOOKS_MINIMAL_H_INCLUDED
