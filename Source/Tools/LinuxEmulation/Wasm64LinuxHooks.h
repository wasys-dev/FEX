// SPDX-License-Identifier: MIT
#pragma once
#ifndef WASM64_LINUX_HOOKS_MINIMAL_H_INCLUDED
#define WASM64_LINUX_HOOKS_MINIMAL_H_INCLUDED

#include <FEXCore/Utils/CompilerDefs.h>

#include <cstddef>

extern "C" FEX_DEFAULT_VISIBILITY [[nodiscard]] int Wasm64CopyFromUser(void* Dest, const void* Src, std::size_t Size);
extern "C" FEX_DEFAULT_VISIBILITY [[nodiscard]] int Wasm64CopyToUser(void* Dest, const void* Src, std::size_t Size);

namespace FEXCore::CPU {
FEX_DEFAULT_VISIBILITY void Wasm64NotifyTrackActiveThread() noexcept;
FEX_DEFAULT_VISIBILITY void Wasm64NotifyUntrackActiveThread() noexcept;
FEX_DEFAULT_VISIBILITY void Wasm64NotifyBumpTailCacheEpoch() noexcept;
} // namespace FEXCore::CPU

#endif // WASM64_LINUX_HOOKS_MINIMAL_H_INCLUDED
