// SPDX-License-Identifier: MIT
#pragma once

#include "LinuxSyscalls/Guest/Arm64/Syscalls.h"
#include "LinuxSyscalls/Guest/Arm32/Syscalls.h"
#include "LinuxSyscalls/Guest/RiscV32/Syscalls.h"
#include "LinuxSyscalls/Guest/RiscV64/Syscalls.h"

#include <FEXCore/Core/GuestArch.h>

#include <cstdint>

namespace FEX::HLE {

inline constexpr const char* LookupGuestSyscallName(FEXCore::GuestArch Arch, uint64_t Nr) noexcept {
  switch (Arch) {
  case FEXCore::GuestArch::Arm64:
    return Guest::Arm64::LookupSyscallName(Nr);
  case FEXCore::GuestArch::Arm32:
    return Guest::Arm32::LookupSyscallName(Nr);
  case FEXCore::GuestArch::RiscV64:
    return Guest::RiscV64::LookupSyscallName(Nr);
  case FEXCore::GuestArch::RiscV32:
    return Guest::RiscV32::LookupSyscallName(Nr);
  default:
    return nullptr;
  }
}

namespace detail {

inline constexpr bool StrEq(const char* A, const char* B) noexcept {
  if (!A || !B) return false;
  while (*A && *B) {
    if (*A != *B) return false;
    ++A;
    ++B;
  }
  return *A == *B;
}

inline constexpr uint64_t MapSyscallNameToX64(const char* Name) noexcept {
  if (!Name) return UINT64_MAX;
  if (StrEq(Name, "read")) return 0;
  if (StrEq(Name, "write")) return 1;
  if (StrEq(Name, "close")) return 3;
  if (StrEq(Name, "fstat")) return 5;
  if (StrEq(Name, "lseek")) return 8;
  if (StrEq(Name, "mmap")) return 9;
  if (StrEq(Name, "mprotect")) return 10;
  if (StrEq(Name, "munmap")) return 11;
  if (StrEq(Name, "brk")) return 12;
  if (StrEq(Name, "rt_sigaction")) return 13;
  if (StrEq(Name, "rt_sigprocmask")) return 14;
  if (StrEq(Name, "rt_sigreturn")) return 15;
  if (StrEq(Name, "ioctl")) return 16;
  if (StrEq(Name, "pread64")) return 17;
  if (StrEq(Name, "pwrite64")) return 18;
  if (StrEq(Name, "readv")) return 19;
  if (StrEq(Name, "writev")) return 20;
  if (StrEq(Name, "sched_yield")) return 24;
  if (StrEq(Name, "mremap")) return 25;
  if (StrEq(Name, "madvise")) return 28;
  if (StrEq(Name, "dup")) return 32;
  if (StrEq(Name, "nanosleep")) return 35;
  if (StrEq(Name, "getpid")) return 39;
  if (StrEq(Name, "socket")) return 41;
  if (StrEq(Name, "connect")) return 42;
  if (StrEq(Name, "accept")) return 43;
  if (StrEq(Name, "sendto")) return 44;
  if (StrEq(Name, "recvfrom")) return 45;
  if (StrEq(Name, "sendmsg")) return 46;
  if (StrEq(Name, "recvmsg")) return 47;
  if (StrEq(Name, "shutdown")) return 48;
  if (StrEq(Name, "bind")) return 49;
  if (StrEq(Name, "listen")) return 50;
  if (StrEq(Name, "getsockname")) return 51;
  if (StrEq(Name, "getpeername")) return 52;
  if (StrEq(Name, "socketpair")) return 53;
  if (StrEq(Name, "setsockopt")) return 54;
  if (StrEq(Name, "getsockopt")) return 55;
  if (StrEq(Name, "sendfile")) return 40;
  if (StrEq(Name, "clone")) return 56;
  if (StrEq(Name, "execve")) return 59;
  if (StrEq(Name, "exit")) return 60;
  if (StrEq(Name, "wait4")) return 61;
  if (StrEq(Name, "kill")) return 62;
  if (StrEq(Name, "uname")) return 63;
  if (StrEq(Name, "fcntl")) return 72;
  if (StrEq(Name, "fsync")) return 74;
  if (StrEq(Name, "fdatasync")) return 75;
  if (StrEq(Name, "ftruncate")) return 77;
  if (StrEq(Name, "getcwd")) return 79;
  if (StrEq(Name, "chdir")) return 80;
  if (StrEq(Name, "fchdir")) return 81;
  if (StrEq(Name, "fchmod")) return 91;
  if (StrEq(Name, "fchown")) return 93;
  if (StrEq(Name, "umask")) return 95;
  if (StrEq(Name, "gettimeofday")) return 96;
  if (StrEq(Name, "getrlimit")) return 97;
  if (StrEq(Name, "getrusage")) return 98;
  if (StrEq(Name, "sysinfo")) return 99;
  if (StrEq(Name, "times")) return 100;
  if (StrEq(Name, "getuid")) return 102;
  if (StrEq(Name, "getgid")) return 104;
  if (StrEq(Name, "setuid")) return 105;
  if (StrEq(Name, "setgid")) return 106;
  if (StrEq(Name, "geteuid")) return 107;
  if (StrEq(Name, "getegid")) return 108;
  if (StrEq(Name, "setpgid")) return 109;
  if (StrEq(Name, "getppid")) return 110;
  if (StrEq(Name, "setsid")) return 112;
  if (StrEq(Name, "getgroups")) return 115;
  if (StrEq(Name, "setgroups")) return 116;
  if (StrEq(Name, "getpgid")) return 121;
  if (StrEq(Name, "getsid")) return 124;
  if (StrEq(Name, "rt_sigpending")) return 127;
  if (StrEq(Name, "rt_sigsuspend")) return 130;
  if (StrEq(Name, "rt_sigtimedwait")) return 128;
  if (StrEq(Name, "sigaltstack")) return 131;
  if (StrEq(Name, "statfs")) return 137;
  if (StrEq(Name, "fstatfs")) return 138;
  if (StrEq(Name, "sched_getparam")) return 143;
  if (StrEq(Name, "sched_getscheduler")) return 145;
  if (StrEq(Name, "prctl")) return 157;
  if (StrEq(Name, "setrlimit")) return 160;
  if (StrEq(Name, "chroot")) return 161;
  if (StrEq(Name, "sync")) return 162;
  if (StrEq(Name, "mount")) return 165;
  if (StrEq(Name, "umount2")) return 166;
  if (StrEq(Name, "gettid")) return 186;
  if (StrEq(Name, "futex")) return 202;
  if (StrEq(Name, "getdents64")) return 217;
  if (StrEq(Name, "set_tid_address")) return 218;
  if (StrEq(Name, "clock_gettime")) return 228;
  if (StrEq(Name, "clock_getres")) return 229;
  if (StrEq(Name, "clock_nanosleep")) return 230;
  if (StrEq(Name, "epoll_ctl")) return 233;
  if (StrEq(Name, "exit_group")) return 231;
  if (StrEq(Name, "tgkill")) return 234;
  if (StrEq(Name, "openat")) return 257;
  if (StrEq(Name, "mkdirat")) return 258;
  if (StrEq(Name, "fchownat")) return 260;
  if (StrEq(Name, "newfstatat")) return 262;
  if (StrEq(Name, "unlinkat")) return 263;
  if (StrEq(Name, "renameat")) return 264;
  if (StrEq(Name, "linkat")) return 265;
  if (StrEq(Name, "symlinkat")) return 266;
  if (StrEq(Name, "readlinkat")) return 267;
  if (StrEq(Name, "fchmodat")) return 268;
  if (StrEq(Name, "faccessat")) return 269;
  if (StrEq(Name, "pselect6")) return 270;
  if (StrEq(Name, "ppoll")) return 271;
  if (StrEq(Name, "unshare")) return 272;
  if (StrEq(Name, "set_robust_list")) return 273;
  if (StrEq(Name, "splice")) return 275;
  if (StrEq(Name, "utimensat")) return 280;
  if (StrEq(Name, "epoll_pwait")) return 281;
  if (StrEq(Name, "accept4")) return 288;
  if (StrEq(Name, "eventfd2")) return 290;
  if (StrEq(Name, "epoll_create1")) return 291;
  if (StrEq(Name, "dup3")) return 292;
  if (StrEq(Name, "pipe2")) return 293;
  if (StrEq(Name, "prlimit64")) return 302;
  if (StrEq(Name, "renameat2")) return 316;
  if (StrEq(Name, "getrandom")) return 318;
  if (StrEq(Name, "statx")) return 332;
  if (StrEq(Name, "clone3")) return 435;
  if (StrEq(Name, "close_range")) return 436;
  if (StrEq(Name, "openat2")) return 437;
  if (StrEq(Name, "faccessat2")) return 439;
  if (StrEq(Name, "epoll_pwait2")) return 441;
  return UINT64_MAX;
}

inline constexpr uint64_t MapSyscallNameToX32(const char* Name) noexcept {
  if (!Name) return UINT64_MAX;
  if (StrEq(Name, "exit")) return 1;
  if (StrEq(Name, "read")) return 3;
  if (StrEq(Name, "write")) return 4;
  if (StrEq(Name, "close")) return 6;
  if (StrEq(Name, "wait4")) return 114;
  if (StrEq(Name, "chdir")) return 12;
  if (StrEq(Name, "lseek")) return 19;
  if (StrEq(Name, "getpid")) return 20;
  if (StrEq(Name, "getuid")) return 24;
  if (StrEq(Name, "kill")) return 37;
  if (StrEq(Name, "dup")) return 41;
  if (StrEq(Name, "times")) return 43;
  if (StrEq(Name, "brk")) return 45;
  if (StrEq(Name, "getgid")) return 47;
  if (StrEq(Name, "geteuid")) return 49;
  if (StrEq(Name, "getegid")) return 50;
  if (StrEq(Name, "ioctl")) return 54;
  if (StrEq(Name, "fcntl")) return 55;
  if (StrEq(Name, "getppid")) return 64;
  if (StrEq(Name, "getrlimit")) return 76;
  if (StrEq(Name, "getrusage")) return 77;
  if (StrEq(Name, "gettimeofday")) return 78;
  if (StrEq(Name, "munmap")) return 91;
  if (StrEq(Name, "fstat")) return 108;
  if (StrEq(Name, "sysinfo")) return 116;
  if (StrEq(Name, "clone")) return 120;
  if (StrEq(Name, "uname")) return 122;
  if (StrEq(Name, "mprotect")) return 125;
  if (StrEq(Name, "readv")) return 145;
  if (StrEq(Name, "writev")) return 146;
  if (StrEq(Name, "sched_yield")) return 158;
  if (StrEq(Name, "mremap")) return 163;
  if (StrEq(Name, "rt_sigreturn")) return 173;
  if (StrEq(Name, "rt_sigaction")) return 174;
  if (StrEq(Name, "rt_sigprocmask")) return 175;
  if (StrEq(Name, "rt_sigsuspend")) return 179;
  if (StrEq(Name, "pread64")) return 180;
  if (StrEq(Name, "pwrite64")) return 181;
  if (StrEq(Name, "getcwd")) return 183;
  if (StrEq(Name, "mmap") || StrEq(Name, "mmap2")) return 192;
  if (StrEq(Name, "madvise")) return 219;
  if (StrEq(Name, "gettid")) return 224;
  if (StrEq(Name, "futex")) return 240;
  if (StrEq(Name, "exit_group")) return 252;
  if (StrEq(Name, "set_tid_address")) return 258;
  if (StrEq(Name, "clock_gettime")) return 265;
  if (StrEq(Name, "clock_getres")) return 266;
  if (StrEq(Name, "tgkill")) return 270;
  if (StrEq(Name, "openat")) return 295;
  if (StrEq(Name, "mkdirat")) return 296;
  if (StrEq(Name, "fchownat")) return 298;
  if (StrEq(Name, "unlinkat")) return 301;
  if (StrEq(Name, "readlinkat")) return 305;
  if (StrEq(Name, "fchmodat")) return 306;
  if (StrEq(Name, "dup3")) return 330;
  if (StrEq(Name, "prlimit64")) return 340;
  if (StrEq(Name, "execve")) return 11;
  if (StrEq(Name, "getrandom")) return 355;
  if (StrEq(Name, "socket")) return 359;
  if (StrEq(Name, "connect")) return 362;
  if (StrEq(Name, "statx")) return 383;
  return UINT64_MAX;
}

} // namespace detail

inline constexpr uint64_t TranslateGuestSyscallToX64(FEXCore::GuestArch Arch, uint64_t GuestNr) noexcept {
  if (Arch == FEXCore::GuestArch::X86_64) return GuestNr;
  return detail::MapSyscallNameToX64(LookupGuestSyscallName(Arch, GuestNr));
}

inline constexpr uint64_t TranslateGuestSyscallToX32(FEXCore::GuestArch Arch, uint64_t GuestNr) noexcept {
  if (Arch == FEXCore::GuestArch::X86_32) return GuestNr;
  return detail::MapSyscallNameToX32(LookupGuestSyscallName(Arch, GuestNr));
}

} // namespace FEX::HLE
