// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Utils/LogManager.h>

#include <cstdint>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#ifndef _WIN32
#include <syscall.h>
#else
#include <processthreadsapi.h>
#endif
#include <sys/stat.h>
#include <unistd.h>

namespace FHU::Syscalls {
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#ifndef SEM_STAT_ANY
#define SEM_STAT_ANY 20
#endif

#ifndef SHM_STAT_ANY
#define SHM_STAT_ANY 15
#endif

#ifndef MSG_STAT_ANY
#define MSG_STAT_ANY 13
#endif

#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x00001000
#endif

#if defined(__aarch64__) || defined(_M_ARM64)
#ifndef SYS_statx
#define SYS_statx 291
#endif
#elif defined(__x86_64__) || defined(_M_X64)
#ifndef SYS_statx
#define SYS_statx 332
#endif
#endif

#if defined(ARCHITECTURE_wasm64)
#ifndef SYS_statx
#error "Wasm sys/syscall.h must define SYS_statx"
#elif SYS_statx != 291
#error "Wasm SYS_statx must use the Linux generic syscall number 291"
#endif
#endif

// Common syscall numbers
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

#ifndef _WIN32
inline int32_t getcpu(uint32_t* cpu, uint32_t* node) {
  // Third argument is unused
#if defined(HAS_SYSCALL_GETCPU) && HAS_SYSCALL_GETCPU
  return ::getcpu(cpu, node);
#else
#if defined(ARCHITECTURE_wasm64)
  return ::syscall(static_cast<long>(SYS_getcpu),
                   static_cast<long>(reinterpret_cast<std::intptr_t>(cpu)),
                   static_cast<long>(reinterpret_cast<std::intptr_t>(node)),
                   static_cast<long>(0));
#else
  return ::syscall(SYS_getcpu, cpu, node, nullptr);
#endif
#endif
}

inline int32_t gettid() {
#if defined(HAS_SYSCALL_GETTID) && HAS_SYSCALL_GETTID
  return ::gettid();
#else
#if defined(ARCHITECTURE_wasm64)
  return ::syscall(static_cast<long>(SYS_gettid));
#else
  return ::syscall(SYS_gettid);
#endif
#endif
}

inline int32_t tgkill(pid_t tgid, pid_t tid, int sig) {
#if defined(HAS_SYSCALL_TGKILL) && HAS_SYSCALL_TGKILL
  return ::tgkill(tgid, tid, sig);
#else
#if defined(ARCHITECTURE_wasm64)
  return ::syscall(static_cast<long>(SYS_tgkill), static_cast<long>(tgid),
                   static_cast<long>(tid), static_cast<long>(sig));
#else
  return ::syscall(SYS_tgkill, tgid, tid, sig);
#endif
#endif
}

inline int32_t statx(int dirfd, const char* pathname, int32_t flags, uint32_t mask, void* statxbuf) {
#if defined(HAS_SYSCALL_STATX) && HAS_SYSCALL_STATX
  return ::statx(dirfd, pathname, flags, mask, reinterpret_cast<struct statx* __restrict>(statxbuf));
#else
#if defined(ARCHITECTURE_wasm64)
  return ::syscall(static_cast<long>(SYS_statx), static_cast<long>(dirfd),
                   static_cast<long>(reinterpret_cast<std::intptr_t>(pathname)),
                   static_cast<unsigned long>(static_cast<uint32_t>(flags)),
                   static_cast<unsigned long>(mask),
                   static_cast<long>(reinterpret_cast<std::intptr_t>(statxbuf)));
#else
  return ::syscall(SYS_statx, dirfd, pathname, flags, mask, statxbuf);
#endif
#endif
}

inline int32_t renameat2(int olddirfd, const char* oldpath, int newdirfd, const char* newpath, unsigned int flags) {
#if defined(HAS_SYSCALL_RENAMEAT2) && HAS_SYSCALL_RENAMEAT2
  return ::renameat2(olddirfd, oldpath, newdirfd, newpath, flags);
#else
#if defined(ARCHITECTURE_wasm64)
  return ::syscall(static_cast<long>(SYS_renameat2), static_cast<long>(olddirfd),
                   static_cast<long>(reinterpret_cast<std::intptr_t>(oldpath)),
                   static_cast<long>(newdirfd),
                   static_cast<long>(reinterpret_cast<std::intptr_t>(newpath)),
                   static_cast<unsigned long>(flags));
#else
  return ::syscall(SYS_renameat2, olddirfd, oldpath, newdirfd, newpath, flags);
#endif
#endif
}

inline int32_t pidfd_open(pid_t pid, unsigned int flags) {
#if defined(ARCHITECTURE_wasm64)
  return ::syscall(static_cast<long>(SYS_pidfd_open), static_cast<long>(pid),
                   static_cast<unsigned long>(flags));
#else
  return ::syscall(SYS_pidfd_open, pid, flags);
#endif
}

inline ssize_t getrandom(void* buf, size_t buflen, unsigned int flags) {
#if defined(ARCHITECTURE_wasm64)
  return ::syscall(static_cast<long>(SYS_getrandom),
                   static_cast<long>(reinterpret_cast<std::intptr_t>(buf)),
                   static_cast<unsigned long>(buflen),
                   static_cast<unsigned long>(flags));
#else
  return ::syscall(SYS_getrandom, buf, buflen, flags);
#endif
}
#else

inline int32_t getcpu(uint32_t* cpu, uint32_t* node) {
  if (cpu) {
    *cpu = GetCurrentProcessorNumber();
  }
  if (node) {
    *node = 0;
  }
  return 0;
}

inline int32_t tgkill(pid_t tgid, pid_t tid, int sig) {
  ERROR_AND_DIE_FMT("Unsupported");
  return 0;
}

inline int32_t gettid() {
  return GetCurrentThreadId();
}

#endif

} // namespace FHU::Syscalls
