// SPDX-License-Identifier: MIT
#pragma once

#include "LinuxSyscalls/Guest/RiscV32/SyscallNumbers.h"

namespace FEX::HLE::Guest::RiscV32 {

inline constexpr const char* LookupSyscallName(uint64_t Nr) noexcept {
  switch (Nr) {
  case NR_getcwd: return "getcwd";
  case NR_dup: return "dup";
  case NR_dup3: return "dup3";
  case NR_fcntl64: return "fcntl64";
  case NR_ioctl: return "ioctl";
  case NR_mkdirat: return "mkdirat";
  case NR_unlinkat: return "unlinkat";
  case NR_ftruncate64: return "ftruncate64";
  case NR_faccessat: return "faccessat";
  case NR_chdir: return "chdir";
  case NR_fchdir: return "fchdir";
  case NR_openat: return "openat";
  case NR_close: return "close";
  case NR_pipe2: return "pipe2";
  case NR_getdents64: return "getdents64";
  case NR_llseek: return "llseek";
  case NR_read: return "read";
  case NR_write: return "write";
  case NR_readv: return "readv";
  case NR_writev: return "writev";
  case NR_pread64: return "pread64";
  case NR_pwrite64: return "pwrite64";
  case NR_readlinkat: return "readlinkat";
  case NR_exit: return "exit";
  case NR_exit_group: return "exit_group";
  case NR_set_tid_address: return "set_tid_address";
  case NR_set_robust_list: return "set_robust_list";
  case NR_sched_yield: return "sched_yield";
  case NR_kill: return "kill";
  case NR_tgkill: return "tgkill";
  case NR_rt_sigsuspend: return "rt_sigsuspend";
  case NR_rt_sigaction: return "rt_sigaction";
  case NR_rt_sigprocmask: return "rt_sigprocmask";
  case NR_rt_sigreturn: return "rt_sigreturn";
  case NR_uname: return "uname";
  case NR_getpid: return "getpid";
  case NR_getppid: return "getppid";
  case NR_getuid: return "getuid";
  case NR_geteuid: return "geteuid";
  case NR_getgid: return "getgid";
  case NR_getegid: return "getegid";
  case NR_gettid: return "gettid";
  case NR_sysinfo: return "sysinfo";
  case NR_socket: return "socket";
  case NR_bind: return "bind";
  case NR_listen: return "listen";
  case NR_accept: return "accept";
  case NR_connect: return "connect";
  case NR_sendto: return "sendto";
  case NR_recvfrom: return "recvfrom";
  case NR_brk: return "brk";
  case NR_munmap: return "munmap";
  case NR_mremap: return "mremap";
  case NR_clone: return "clone";
  case NR_execve: return "execve";
  case NR_mmap2: return "mmap2";
  case NR_mprotect: return "mprotect";
  case NR_madvise: return "madvise";
  case NR_riscv_hwprobe: return "riscv_hwprobe";
  case NR_riscv_flush_icache: return "riscv_flush_icache";
  case NR_prlimit64: return "prlimit64";
  case NR_getrandom: return "getrandom";
  case NR_statx: return "statx";
  case NR_clock_gettime64: return "clock_gettime64";
  case NR_clock_getres_time64: return "clock_getres_time64";
  case NR_clock_nanosleep_time64: return "clock_nanosleep_time64";
  case NR_ppoll_time64: return "ppoll_time64";
  case NR_futex_time64: return "futex_time64";
  case NR_wait4: return "wait4";
  default: return nullptr;
  }
}

} // namespace FEX::HLE::Guest::RiscV32
