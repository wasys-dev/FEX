// SPDX-License-Identifier: MIT
#pragma once

#if __has_include(<FEXCore/Utils/CompilerDefs.h>)
#include <FEXCore/Utils/CompilerDefs.h>
#endif

#ifndef FEX_DEFAULT_VISIBILITY
#define FEX_DEFAULT_VISIBILITY __attribute__((visibility("default")))
#endif

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <type_traits>

#ifndef WASM64_THUNK_CORE_ABI_DECLARED
#define WASM64_THUNK_CORE_ABI_DECLARED

extern "C" FEX_DEFAULT_VISIBILITY [[nodiscard]] bool Wasm64ReadThunkArguments(void* Local, uint64_t GuestAddress, std::size_t Size) noexcept;

extern "C" FEX_DEFAULT_VISIBILITY [[nodiscard]] bool Wasm64WriteThunkResult(uint64_t GuestAddress, const void* Local,
                                                                            std::size_t Size) noexcept;

extern "C" FEX_DEFAULT_VISIBILITY [[nodiscard]] bool
Wasm64ValidateThunkResultRange(uint64_t GuestBase, std::size_t ResultOffset, std::size_t Size, uint64_t* ResultAddress) noexcept;

#endif // WASM64_THUNK_CORE_ABI_DECLARED

#ifndef WASM64_CALLBACK_ABI_DEFINED
#define WASM64_CALLBACK_ABI_DEFINED

namespace FEXCore::CPU {
enum class CallbackValueType : uint8_t {
  Void = 0,
  I32 = 0x7f,
  I64 = 0x7e,
  F32 = 0x7d,
  F64 = 0x7c,
};

struct CallbackSignature {
  std::span<const CallbackValueType> Parameters;
  CallbackValueType Result;
  uintptr_t Packer;
};

struct CallbackInstanceInfo {
  const CallbackSignature* Signature;
  void (*CallCallback)(uintptr_t GuestUnpacker, uintptr_t GuestTarget, void* Arguments);
  uintptr_t GuestUnpacker;
  uintptr_t GuestTarget;
};
} // namespace FEXCore::CPU

#endif // WASM64_CALLBACK_ABI_DEFINED

#ifndef WASM64_CALLBACK_PACKET_ABI_DECLARED
#define WASM64_CALLBACK_PACKET_ABI_DECLARED

struct FEX_DEFAULT_VISIBILITY Wasm64CallbackPacketFault final {};

extern "C" FEX_DEFAULT_VISIBILITY [[nodiscard]] bool Wasm64InvokeGuestCallbackPacket(const FEXCore::CPU::CallbackInstanceInfo* GuestCall,
                                                                                     void* HostPacket, std::size_t Size,
                                                                                     std::size_t Alignment);

extern "C" FEX_DEFAULT_VISIBILITY [[nodiscard]] bool Wasm64InvokeGuestCallbackPacket64(uint64_t Unpacker, uint64_t Target, void* HostPacket,
                                                                                       std::size_t Size, std::size_t Alignment);

#endif // WASM64_CALLBACK_PACKET_ABI_DECLARED

#ifndef WASM64_CALLBACK_PACKER_DEFINED
#define WASM64_CALLBACK_PACKER_DEFINED

namespace FEXCore::CPU {
namespace CallbackPackerDetail {
  template<typename>
  inline constexpr bool UnsupportedCallbackType = false;

  template<typename T>
  consteval CallbackValueType ValueType() {
    using Value = std::remove_cv_t<T>;

    if constexpr (std::is_void_v<Value>) {
      return CallbackValueType::Void;
    } else if constexpr (std::is_pointer_v<Value>) {
      static_assert(sizeof(Value) == sizeof(uint64_t), "Wasm callback pointers use the memory64 i64 ABI");
      return CallbackValueType::I64;
    } else if constexpr (std::is_enum_v<Value>) {
      return ValueType<std::underlying_type_t<Value>>();
    } else if constexpr (std::is_integral_v<Value>) {
      if constexpr (sizeof(Value) <= sizeof(uint32_t)) {
        return CallbackValueType::I32;
      } else if constexpr (sizeof(Value) == sizeof(uint64_t)) {
        return CallbackValueType::I64;
      } else {
        static_assert(UnsupportedCallbackType<Value>, "Wasm callback integers must be at most 64 bits");
      }
    } else if constexpr (std::is_same_v<Value, float>) {
      return CallbackValueType::F32;
    } else if constexpr (std::is_same_v<Value, double>) {
      return CallbackValueType::F64;
    } else {
      static_assert(UnsupportedCallbackType<Value>,
                    "Wasm callback arguments and results must be void, <=64-bit "
                    "scalar integers/enums, pointers, float, or double");
    }
  }

  template<typename Signature>
  struct SignatureBuilder {
    template<auto Packer>
    static const CallbackSignature* Get() {
      static_assert(UnsupportedCallbackType<Signature>, "Wasm callbacks must use a fixed-arity function signature");
      return nullptr;
    }
  };

  template<typename Result, typename... Args>
  struct SignatureBuilder<Result(Args...)> {
    template<auto Packer>
    static const CallbackSignature* Get() {
      using ExpectedPacker = Result (*)(CallbackInstanceInfo*, Args...);
      static_assert(std::is_convertible_v<decltype(Packer), ExpectedPacker>,
                    "Wasm callback packers must take CallbackInstanceInfo* "
                    "followed by the callback arguments");

      static constexpr std::array<CallbackValueType, sizeof...(Args)> Parameters {ValueType<Args>()...};
      static const CallbackSignature Signature {
        std::span<const CallbackValueType> {Parameters},
        ValueType<Result>(),
        reinterpret_cast<uintptr_t>(Packer),
      };
      return &Signature;
    }
  };
} // namespace CallbackPackerDetail

template<typename Signature, auto Packer>
const CallbackSignature* GetWasmCallbackSignature() {
  static_assert(sizeof(uintptr_t) == sizeof(uint64_t), "Wasm callback table slots require the memory64 ABI");
  return CallbackPackerDetail::SignatureBuilder<Signature>::template Get<Packer>();
}
} // namespace FEXCore::CPU

#endif // WASM64_CALLBACK_PACKER_DEFINED
