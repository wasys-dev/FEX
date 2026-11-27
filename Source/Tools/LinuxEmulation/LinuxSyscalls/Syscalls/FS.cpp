// SPDX-License-Identifier: MIT
/*
$info$
tags: LinuxSyscalls|syscalls-shared
$end_info$
*/

#include "LinuxSyscalls/Syscalls.h"
#include "LinuxSyscalls/x64/Syscalls.h"
#include "LinuxSyscalls/x32/Syscalls.h"

#if defined(ARCHITECTURE_wasm64)
#include "FEXWasm/GuestPath.h"
#include "FEXWasm/GuestReadlink.h"
#include "FEXWasm/GuestPathOps.h"
#include "FEXWasm/GuestXAttr.h"
#include "FEXWasm/GuestXAttrWrite.h"
#include "FEXWasm/GuestNodeCreation.h"
#include "FEXWasm/GuestXattrAt.h"
#include <cstdint>
#include <limits.h>
#endif

#include <stddef.h>
#include <stdint.h>
#include <sys/mount.h>
#include <sys/swap.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/xattr.h>

namespace FEX::HLE {
void RegisterFS(FEX::HLE::SyscallHandler* Handler) {
  REGISTER_SYSCALL_IMPL(rename, [](FEXCore::Core::CpuStateFrame* Frame, const char* oldpath, const char* newpath) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmRenamePath(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(oldpath)),
                             static_cast<uint64_t>(reinterpret_cast<uintptr_t>(newpath)));
#else
    uint64_t Result = ::rename(oldpath, newpath);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(mkdir, [](FEXCore::Core::CpuStateFrame* Frame, const char* pathname, mode_t mode) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmMkdirPath(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pathname)), mode);
#else
    uint64_t Result = ::mkdir(pathname, mode);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(rmdir, [](FEXCore::Core::CpuStateFrame* Frame, const char* pathname) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmRmdirPath(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pathname)));
#else
    uint64_t Result = ::rmdir(pathname);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(link, [](FEXCore::Core::CpuStateFrame* Frame, const char* oldpath, const char* newpath) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmLinkPath(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(oldpath)),
                           static_cast<uint64_t>(reinterpret_cast<uintptr_t>(newpath)));
#else
    uint64_t Result = ::link(oldpath, newpath);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(unlink, [](FEXCore::Core::CpuStateFrame* Frame, const char* pathname) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmUnlinkPath(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pathname)));
#else
    uint64_t Result = ::unlink(pathname);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(symlink, [](FEXCore::Core::CpuStateFrame* Frame, const char* target, const char* linkpath) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmSymlinkPath(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target)),
                              static_cast<uint64_t>(reinterpret_cast<uintptr_t>(linkpath)));
#else
    uint64_t Result = ::symlink(target, linkpath);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(readlink, [](FEXCore::Core::CpuStateFrame* Frame, const char* pathname, char* buf, size_t bufsiz) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmReadlink(Frame, &FEX::HLE::_SyscallHandler->FM, AT_FDCWD,
                           static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pathname)),
                           static_cast<uint64_t>(reinterpret_cast<uintptr_t>(buf)), static_cast<uint32_t>(bufsiz), false);
#else
    uint64_t Result = FEX::HLE::_SyscallHandler->FM.Readlink(pathname, buf, bufsiz);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(chmod, [](FEXCore::Core::CpuStateFrame* Frame, const char* pathname, mode_t mode) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmChmodPath(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pathname)), mode);
#else
    uint64_t Result = ::chmod(pathname, mode);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(mknod, [](FEXCore::Core::CpuStateFrame* Frame, const char* pathname, mode_t mode, dev_t dev) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    if (FEX::HLE::_SyscallHandler->Is64BitMode()) {
      return FEXWasmGuestMknod64(Frame, reinterpret_cast<uint64_t>(pathname), mode, static_cast<uint32_t>(dev));
    }
#endif
    uint64_t Result = FEX::HLE::_SyscallHandler->FM.Mknod(pathname, mode, dev);
    SYSCALL_ERRNO();
  });

  REGISTER_SYSCALL_IMPL(creat, [](FEXCore::Core::CpuStateFrame* Frame, const char* pathname, mode_t mode) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    char HostPath[PATH_MAX];
    const int PathError = FEXWasmCopyGuestPath(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(pathname)), HostPath, sizeof(HostPath));
    if (PathError != 0) {
      return static_cast<uint64_t>(-PathError);
    }
    pathname = HostPath;
#endif
    uint64_t Result = ::creat(pathname, mode);
    SYSCALL_ERRNO();
  });

  REGISTER_SYSCALL_IMPL(
    setxattr, [](FEXCore::Core::CpuStateFrame* Frame, const char* path, const char* name, const void* value, size_t size, int flags) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
      return FEXWasmSetxattr(Frame, &FEX::HLE::_SyscallHandler->FM,
                             static_cast<uint64_t>(reinterpret_cast<uintptr_t>(path)),
                             static_cast<uint64_t>(reinterpret_cast<uintptr_t>(name)),
                             static_cast<uint64_t>(reinterpret_cast<uintptr_t>(value)), static_cast<uint64_t>(size), flags);
#else
      uint64_t Result = FEX::HLE::_SyscallHandler->FM.Setxattr(path, name, value, size, flags);
      SYSCALL_ERRNO();
#endif
    });

  REGISTER_SYSCALL_IMPL(
    lsetxattr, [](FEXCore::Core::CpuStateFrame* Frame, const char* path, const char* name, const void* value, size_t size, int flags) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
      return FEXWasmLSetxattr(Frame, &FEX::HLE::_SyscallHandler->FM,
                              static_cast<uint64_t>(reinterpret_cast<uintptr_t>(path)),
                              static_cast<uint64_t>(reinterpret_cast<uintptr_t>(name)),
                              static_cast<uint64_t>(reinterpret_cast<uintptr_t>(value)), static_cast<uint64_t>(size), flags);
#else
      uint64_t Result = FEX::HLE::_SyscallHandler->FM.LSetxattr(path, name, value, size, flags);
      SYSCALL_ERRNO();
#endif
    });

  REGISTER_SYSCALL_IMPL(getxattr, [](FEXCore::Core::CpuStateFrame* Frame, const char* path, const char* name, void* value, size_t size) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmGetxattr(Frame, &FEX::HLE::_SyscallHandler->FM, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(path)),
                           static_cast<uint64_t>(reinterpret_cast<uintptr_t>(name)),
                           static_cast<uint64_t>(reinterpret_cast<uintptr_t>(value)), static_cast<uint64_t>(size));
#else
    uint64_t Result = FEX::HLE::_SyscallHandler->FM.Getxattr(path, name, value, size);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(lgetxattr, [](FEXCore::Core::CpuStateFrame* Frame, const char* path, const char* name, void* value, size_t size) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmLGetxattr(Frame, &FEX::HLE::_SyscallHandler->FM, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(path)),
                            static_cast<uint64_t>(reinterpret_cast<uintptr_t>(name)),
                            static_cast<uint64_t>(reinterpret_cast<uintptr_t>(value)), static_cast<uint64_t>(size));
#else
    uint64_t Result = FEX::HLE::_SyscallHandler->FM.LGetxattr(path, name, value, size);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(listxattr, [](FEXCore::Core::CpuStateFrame* Frame, const char* path, char* list, size_t size) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmListxattr(Frame, &FEX::HLE::_SyscallHandler->FM, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(path)),
                            static_cast<uint64_t>(reinterpret_cast<uintptr_t>(list)), static_cast<uint64_t>(size));
#else
    uint64_t Result = FEX::HLE::_SyscallHandler->FM.Listxattr(path, list, size);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(llistxattr, [](FEXCore::Core::CpuStateFrame* Frame, const char* path, char* list, size_t size) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmLListxattr(Frame, &FEX::HLE::_SyscallHandler->FM, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(path)),
                             static_cast<uint64_t>(reinterpret_cast<uintptr_t>(list)), static_cast<uint64_t>(size));
#else
    uint64_t Result = FEX::HLE::_SyscallHandler->FM.LListxattr(path, list, size);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(removexattr, [](FEXCore::Core::CpuStateFrame* Frame, const char* path, const char* name) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmRemovexattr(Frame, &FEX::HLE::_SyscallHandler->FM, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(path)),
                              static_cast<uint64_t>(reinterpret_cast<uintptr_t>(name)));
#else
    uint64_t Result = FEX::HLE::_SyscallHandler->FM.Removexattr(path, name);
    SYSCALL_ERRNO();
#endif
  });

  REGISTER_SYSCALL_IMPL(lremovexattr, [](FEXCore::Core::CpuStateFrame* Frame, const char* path, const char* name) -> uint64_t {
#if defined(ARCHITECTURE_wasm64)
    return FEXWasmLRemovexattr(Frame, &FEX::HLE::_SyscallHandler->FM, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(path)),
                               static_cast<uint64_t>(reinterpret_cast<uintptr_t>(name)));
#else
    uint64_t Result = FEX::HLE::_SyscallHandler->FM.LRemovexattr(path, name);
    SYSCALL_ERRNO();
#endif
  });
  if (Handler->IsHostKernelVersionAtLeast(6, 13, 0)) {
    REGISTER_SYSCALL_IMPL(setxattrat,
                          [](FEXCore::Core::CpuStateFrame* Frame, int dfd, const char* pathname, uint32_t at_flags, const char* name,
                             const FileManager::xattr_args* uargs, size_t usize) -> uint64_t {
#if ARCHITECTURE_wasm64
                            return FEXWasmSetxattrAt(Frame, &FEX::HLE::_SyscallHandler->FM, dfd, reinterpret_cast<uintptr_t>(pathname),
                                                    at_flags, reinterpret_cast<uintptr_t>(name), reinterpret_cast<uintptr_t>(uargs), usize);
#else
                            uint64_t Result = FEX::HLE::_SyscallHandler->FM.SetxattrAt(dfd, pathname, at_flags, name, uargs, usize);
                            SYSCALL_ERRNO();
#endif
                          });
    REGISTER_SYSCALL_IMPL(getxattrat,
                          [](FEXCore::Core::CpuStateFrame* Frame, int dfd, const char* pathname, uint32_t at_flags, const char* name,
                             const FileManager::xattr_args* uargs, size_t usize) -> uint64_t {
#if ARCHITECTURE_wasm64
                            return FEXWasmGetxattrAt(Frame, &FEX::HLE::_SyscallHandler->FM, dfd, reinterpret_cast<uintptr_t>(pathname),
                                                    at_flags, reinterpret_cast<uintptr_t>(name), reinterpret_cast<uintptr_t>(uargs), usize);
#else
                            uint64_t Result = FEX::HLE::_SyscallHandler->FM.GetxattrAt(dfd, pathname, at_flags, name, uargs, usize);
                            SYSCALL_ERRNO();
#endif
                          });

    REGISTER_SYSCALL_IMPL(
      listxattrat, [](FEXCore::Core::CpuStateFrame* Frame, int dfd, const char* pathname, uint32_t at_flags, char* list, size_t size) -> uint64_t {
#if ARCHITECTURE_wasm64
        return FEXWasmListxattrAt(Frame, &FEX::HLE::_SyscallHandler->FM, dfd, reinterpret_cast<uintptr_t>(pathname), at_flags,
                                 reinterpret_cast<uintptr_t>(list), size);
#else
        uint64_t Result = FEX::HLE::_SyscallHandler->FM.ListxattrAt(dfd, pathname, at_flags, list, size);
        SYSCALL_ERRNO();
#endif
      });
    REGISTER_SYSCALL_IMPL(
      removexattrat, [](FEXCore::Core::CpuStateFrame* Frame, int dfd, const char* pathname, uint32_t at_flags, const char* name) -> uint64_t {
#if ARCHITECTURE_wasm64
        return FEXWasmRemovexattrAt(Frame, &FEX::HLE::_SyscallHandler->FM, dfd, reinterpret_cast<uintptr_t>(pathname), at_flags,
                                   reinterpret_cast<uintptr_t>(name));
#else
        uint64_t Result = FEX::HLE::_SyscallHandler->FM.RemovexattrAt(dfd, pathname, at_flags, name);
        SYSCALL_ERRNO();
#endif
      });
  } else {
    REGISTER_SYSCALL_IMPL(setxattrat, UnimplementedSyscallSafe);
    REGISTER_SYSCALL_IMPL(getxattrat, UnimplementedSyscallSafe);
    REGISTER_SYSCALL_IMPL(listxattrat, UnimplementedSyscallSafe);
    REGISTER_SYSCALL_IMPL(removexattrat, UnimplementedSyscallSafe);
  }
}
} // namespace FEX::HLE
