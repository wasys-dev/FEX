/*
$info$
tags: thunklibs|drm
$end_info$
*/

#include <stdio.h>

#include <cerrno>
#include <cstdint>

#include <xf86drm.h>

#include "common/Host.h"
#if defined(__wasm64__)
#include <FEXWasm/ThunkArguments.h>
#endif
#include <dlfcn.h>
#include <malloc.h>

#include "thunkgen_host_libdrm.inl"

#if defined(__wasm64__) && !defined(IS_32BIT_THUNK)
static int fexfn_impl_libdrm_drmHashLookup(void* Hash, unsigned long Key, void** GuestValue) {
  static_assert(sizeof(void*) == sizeof(std::uint64_t));

  // drmHashLookup writes the opaque payload to a host-local slot. Guest
  // pointer bits are copied back only after the lookup succeeds; GuestValue
  // itself is a guest virtual address and must never be dereferenced here.
  void* Value {};
  const int Result = fexldr_ptr_libdrm_drmHashLookup(Hash, Key, &Value);
  const int HostErrno = errno;
  if (Result == 0) {
    const std::uint64_t GuestAddress = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(GuestValue));
    std::uint64_t ValidatedAddress {};
    if (!FEXWasmValidateThunkResultRange(GuestAddress, 0, sizeof(Value), &ValidatedAddress) ||
        !FEXWasmWriteThunkResult(ValidatedAddress, &Value, sizeof(Value))) {
      errno = HostErrno;
      throw FEXWasmCallbackPacketFault {};
    }
  }

  errno = HostErrno;
  return Result;
}

using fexfn_libdrm_hash_iteration_fn = int (*)(void*, unsigned long*, void**);

static int fexfn_libdrm_hash_iteration(fexfn_libdrm_hash_iteration_fn Function, void* Hash,
                                      unsigned long* GuestKey, void** GuestValue) {
  static_assert(sizeof(void*) == sizeof(std::uint64_t));
  static_assert(sizeof(unsigned long) == sizeof(std::uint64_t));

  // The libdrm iterator mutates its cursor before returning each item. Keep
  // those effects even when copying an output faults, and write key before
  // value just as the host API does.
  unsigned long Key {};
  void* Value {};
  const int Result = Function(Hash, &Key, &Value);
  const int HostErrno = errno;
  if (Result > 0) {
    const std::uint64_t GuestKeyAddress = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(GuestKey));
    std::uint64_t ValidatedKeyAddress {};
    if (!FEXWasmValidateThunkResultRange(GuestKeyAddress, 0, sizeof(Key), &ValidatedKeyAddress) ||
        !FEXWasmWriteThunkResult(ValidatedKeyAddress, &Key, sizeof(Key))) {
      errno = HostErrno;
      throw FEXWasmCallbackPacketFault {};
    }

    const std::uint64_t GuestValueAddress = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(GuestValue));
    std::uint64_t ValidatedValueAddress {};
    if (!FEXWasmValidateThunkResultRange(GuestValueAddress, 0, sizeof(Value), &ValidatedValueAddress) ||
        !FEXWasmWriteThunkResult(ValidatedValueAddress, &Value, sizeof(Value))) {
      errno = HostErrno;
      throw FEXWasmCallbackPacketFault {};
    }
  }

  errno = HostErrno;
  return Result;
}

static int fexfn_impl_libdrm_drmHashFirst(void* Hash, unsigned long* GuestKey, void** GuestValue) {
  return fexfn_libdrm_hash_iteration(fexldr_ptr_libdrm_drmHashFirst, Hash, GuestKey, GuestValue);
}

static int fexfn_impl_libdrm_drmHashNext(void* Hash, unsigned long* GuestKey, void** GuestValue) {
  return fexfn_libdrm_hash_iteration(fexldr_ptr_libdrm_drmHashNext, Hash, GuestKey, GuestValue);
}
#endif

static size_t fexfn_impl_libdrm_FEX_usable_size(void* a_0) {
  return malloc_usable_size(a_0);
}

static void fexfn_impl_libdrm_FEX_free_on_host(void* a_0) {
  free(a_0);
}

EXPORTS(libdrm)
