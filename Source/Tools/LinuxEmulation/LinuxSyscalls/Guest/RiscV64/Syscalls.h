// SPDX-License-Identifier: MIT
#pragma once

#include "LinuxSyscalls/Guest/RiscV64/SyscallNumbers.h"

namespace FEX::HLE::Guest::RiscV64 {

inline constexpr const char* LookupSyscallName(uint64_t Nr) noexcept {
  switch (Nr) {
  case NR_getcwd: return "getcwd";
  case NR_eventfd2: return "eventfd2";
  case NR_epoll_create1: return "epoll_create1";
  case NR_epoll_ctl: return "epoll_ctl";
  case NR_epoll_pwait: return "epoll_pwait";
  case NR_dup: return "dup";
  case NR_dup3: return "dup3";
  case NR_fcntl: return "fcntl";
  case NR_ioctl: return "ioctl";
  case NR_mkdirat: return "mkdirat";
  case NR_unlinkat: return "unlinkat";
  case NR_symlinkat: return "symlinkat";
  case NR_linkat: return "linkat";
  case NR_renameat: return "renameat";
  case NR_umount2: return "umount2";
  case NR_mount: return "mount";
  case NR_statfs: return "statfs";
  case NR_fstatfs: return "fstatfs";
  case NR_ftruncate: return "ftruncate";
  case NR_faccessat: return "faccessat";
  case NR_chdir: return "chdir";
  case NR_fchdir: return "fchdir";
  case NR_chroot: return "chroot";
  case NR_fchmod: return "fchmod";
  case NR_fchmodat: return "fchmodat";
  case NR_fchownat: return "fchownat";
  case NR_fchown: return "fchown";
  case NR_openat: return "openat";
  case NR_close: return "close";
  case NR_pipe2: return "pipe2";
  case NR_getdents64: return "getdents64";
  case NR_lseek: return "lseek";
  case NR_read: return "read";
  case NR_write: return "write";
  case NR_readv: return "readv";
  case NR_writev: return "writev";
  case NR_pread64: return "pread64";
  case NR_pwrite64: return "pwrite64";
  case NR_sendfile: return "sendfile";
  case NR_pselect6: return "pselect6";
  case NR_ppoll: return "ppoll";
  case NR_splice: return "splice";
  case NR_readlinkat: return "readlinkat";
  case NR_newfstatat: return "newfstatat";
  case NR_fstat: return "fstat";
  case NR_sync: return "sync";
  case NR_fsync: return "fsync";
  case NR_fdatasync: return "fdatasync";
  case NR_utimensat: return "utimensat";
  case NR_exit: return "exit";
  case NR_exit_group: return "exit_group";
  case NR_set_tid_address: return "set_tid_address";
  case NR_unshare: return "unshare";
  case NR_futex: return "futex";
  case NR_set_robust_list: return "set_robust_list";
  case NR_nanosleep: return "nanosleep";
  case NR_clock_gettime: return "clock_gettime";
  case NR_clock_getres: return "clock_getres";
  case NR_clock_nanosleep: return "clock_nanosleep";
  case NR_sched_yield: return "sched_yield";
  case NR_kill: return "kill";
  case NR_tgkill: return "tgkill";
  case NR_sigaltstack: return "sigaltstack";
  case NR_rt_sigsuspend: return "rt_sigsuspend";
  case NR_rt_sigaction: return "rt_sigaction";
  case NR_rt_sigprocmask: return "rt_sigprocmask";
  case NR_rt_sigpending: return "rt_sigpending";
  case NR_rt_sigtimedwait: return "rt_sigtimedwait";
  case NR_rt_sigreturn: return "rt_sigreturn";
  case NR_setpgid: return "setpgid";
  case NR_getpgid: return "getpgid";
  case NR_getsid: return "getsid";
  case NR_setsid: return "setsid";
  case NR_uname: return "uname";
  case NR_getrlimit: return "getrlimit";
  case NR_setrlimit: return "setrlimit";
  case NR_getrusage: return "getrusage";
  case NR_umask: return "umask";
  case NR_prctl: return "prctl";
  case NR_gettimeofday: return "gettimeofday";
  case NR_getpid: return "getpid";
  case NR_getppid: return "getppid";
  case NR_getuid: return "getuid";
  case NR_geteuid: return "geteuid";
  case NR_getgid: return "getgid";
  case NR_getegid: return "getegid";
  case NR_gettid: return "gettid";
  case NR_sysinfo: return "sysinfo";
  case NR_socket: return "socket";
  case NR_socketpair: return "socketpair";
  case NR_bind: return "bind";
  case NR_listen: return "listen";
  case NR_accept: return "accept";
  case NR_connect: return "connect";
  case NR_getsockname: return "getsockname";
  case NR_getpeername: return "getpeername";
  case NR_sendto: return "sendto";
  case NR_recvfrom: return "recvfrom";
  case NR_setsockopt: return "setsockopt";
  case NR_getsockopt: return "getsockopt";
  case NR_shutdown: return "shutdown";
  case NR_sendmsg: return "sendmsg";
  case NR_recvmsg: return "recvmsg";
  case NR_brk: return "brk";
  case NR_munmap: return "munmap";
  case NR_mremap: return "mremap";
  case NR_clone: return "clone";
  case NR_execve: return "execve";
  case NR_mmap: return "mmap";
  case NR_mprotect: return "mprotect";
  case NR_madvise: return "madvise";
  case NR_accept4: return "accept4";
  case NR_riscv_hwprobe: return "riscv_hwprobe";
  case NR_riscv_flush_icache: return "riscv_flush_icache";
  case NR_wait4: return "wait4";
  case NR_prlimit64: return "prlimit64";
  case NR_renameat2: return "renameat2";
  case NR_getrandom: return "getrandom";
  case NR_statx: return "statx";
  case NR_clone3: return "clone3";
  case NR_close_range: return "close_range";
  case NR_openat2: return "openat2";
  case NR_faccessat2: return "faccessat2";
  default: return nullptr;
  }
}

} // namespace FEX::HLE::Guest::RiscV64
