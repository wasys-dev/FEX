// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|common
desc: Type-safe Wasm syscall handler adapter
$end_info$
*/

#pragma once

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <type_traits>
#include <utility>

namespace FEXCore::Core {
struct CpuStateFrame;
}

namespace FEX::HLE::SyscallAdapter {
using RawArguments = std::array<std::uint64_t, 6>;
using WasmSyscallCallback = std::function<std::uint64_t(FEXCore::Core::CpuStateFrame*, const RawArguments&)>;

template<typename T>
using RemoveCV = std::remove_cv_t<std::remove_reference_t<T>>;

template<bool Is64BitGuest, typename T>
RemoveCV<T> DecodeArgument(std::uint64_t Raw) {
  using Arg = RemoveCV<T>;
  static_assert(!std::is_reference_v<T>, "Syscall handler arguments must be passed by value");
  if constexpr (!Is64BitGuest) {
    Raw &= 0xFFFF'FFFFULL;
  }

  if constexpr (std::is_pointer_v<Arg>) {
    return reinterpret_cast<Arg>(static_cast<std::uintptr_t>(Raw));
  } else if constexpr (std::is_enum_v<Arg>) {
    using Underlying = std::underlying_type_t<Arg>;
    return static_cast<Arg>(DecodeArgument<Is64BitGuest, Underlying>(Raw));
  } else if constexpr (std::is_integral_v<Arg>) {
    if constexpr (std::is_same_v<Arg, bool>) {
      return Raw != 0;
    } else if constexpr (std::is_signed_v<Arg>) {
      using Unsigned = std::make_unsigned_t<Arg>;
      return std::bit_cast<Arg>(static_cast<Unsigned>(Raw));
    } else {
      return static_cast<Arg>(Raw);
    }
  } else if constexpr (std::is_trivially_copyable_v<Arg> && sizeof(Arg) <= sizeof(uint64_t)) {
    // Rebuild small ABI values from their Wasm little-endian argument bit pattern
    // without requiring a default constructor.
    std::array<std::byte, sizeof(Arg)> Bytes {};
    for (size_t Byte = 0; Byte < sizeof(Arg); ++Byte) {
      Bytes[Byte] = static_cast<std::byte>((Raw >> (Byte * 8)) & 0xFF);
    }
    return std::bit_cast<Arg>(Bytes);
  } else {
    static_assert(std::is_trivially_copyable_v<Arg> && sizeof(Arg) <= sizeof(uint64_t),
                  "Unsupported Wasm syscall handler argument type");
  }
}

template<typename T>
std::uint64_t EncodeReturn(T Value) {
  using Result = RemoveCV<T>;
  if constexpr (std::is_pointer_v<Result>) {
    return static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(Value));
  } else if constexpr (std::is_enum_v<Result>) {
    return static_cast<std::uint64_t>(static_cast<std::underlying_type_t<Result>>(Value));
  } else if constexpr (std::is_integral_v<Result>) {
    return static_cast<uint64_t>(Value);
  } else {
    static_assert(std::is_pointer_v<Result> || std::is_enum_v<Result> || std::is_integral_v<Result>,
                  "Unsupported Wasm syscall handler return type");
  }
}

template<bool Is64BitGuest, typename R, typename... Args, std::size_t... Index>
std::uint64_t Invoke(R (*Handler)(FEXCore::Core::CpuStateFrame*, Args...), FEXCore::Core::CpuStateFrame* Frame,
                     const RawArguments& Raw, std::index_sequence<Index...>) {
  static_assert(sizeof...(Args) <= RawArguments{}.size(), "Syscall handlers support at most six arguments");
  static_assert(!std::is_void_v<R>, "Syscall handlers must return an integer or pointer value");
  return EncodeReturn(Handler(Frame, DecodeArgument<Is64BitGuest, Args>(Raw[Index])...));
}

template<bool Is64BitGuest, typename R, typename... Args>
WasmSyscallCallback MakeCallback(R (*Handler)(FEXCore::Core::CpuStateFrame*, Args...)) {
  return [Handler](FEXCore::Core::CpuStateFrame* Frame, const RawArguments& Raw) {
    return Invoke<Is64BitGuest>(Handler, Frame, Raw, std::index_sequence_for<Args...> {});
  };
}
} // namespace FEX::HLE::SyscallAdapter
