// SPDX-License-Identifier: MIT
/*
$info$
tags: backend|wasm64
desc: Opaque compiled-code handle shared by real and prototype CPU backends.
$end_info$
*/

#pragma once
#ifndef WASM64_CODE_HANDLE_H_INCLUDED
#define WASM64_CODE_HANDLE_H_INCLUDED

#include <cstdint>

namespace FEXCore::CPU {

/**
 * @brief Opaque handle to compiled code.
 *
 * A handle is never a table slot or host pointer. Today it is an opaque
 * monotonically assigned ID; its representation is private to its manager.
 */
class CodeHandle {
public:
  constexpr CodeHandle() = default;
  static constexpr CodeHandle FromId(uint64_t Id) { return CodeHandle{Id}; }
  [[nodiscard]]
  constexpr uint64_t Id() const {
    return Id_;
  }
  [[nodiscard]]
  constexpr bool Valid() const {
    return Id_ != Invalid;
  }

private:
  explicit constexpr CodeHandle(uint64_t Id) : Id_{Id} {}
  static constexpr uint64_t Invalid = ~0ull;
  uint64_t Id_ = Invalid;
};

} // namespace FEXCore::CPU

#endif // WASM64_CODE_HANDLE_H_INCLUDED
