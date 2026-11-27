// SPDX-License-Identifier: MIT
/*
$info$
meta: LinuxSyscalls|syscalls-shared ~ Syscall implementations shared between x86 and x86-64
tags: LinuxSyscalls|syscalls-shared
$end_info$
*/

#include "LinuxSyscalls/Syscalls.h"
#if ARCHITECTURE_wasm64
#include "LinuxSyscalls/WasmSyscallNumbers.h"
#include "FEXWasm/GuestAIO.h"
#include "FEXWasm/GuestIO.h"
#include "FEXWasm/GuestIOVector.h"
#include "FEXWasm/GuestNuma.h"
#include "FEXWasm/GuestFileExtents.h"
#include "FEXWasm/GuestResidency.h"
#include "FEXWasm/GuestMappingSync.h"
#include "FEXWasm/GuestFileFlags.h"
#include "FEXWasm/GuestFileClone.h"
#include "FEXWasm/GuestFileTransfer.h"
#include "FEXWasm/GuestVMSplice.h"
#include "FEXWasm/GuestRandom.h"
#include "FEXWasm/GuestSocket.h"
#include "FEXWasm/GuestTime.h"
#include "FEXWasm/GuestClockSetting.h"
#include "FEXWasm/GuestClockAdjustment.h"
#include "FEXWasm/GuestSleep.h"
#include "FEXWasm/GuestStatFS.h"
#include "FEXWasm/GuestFileAllocation.h"
#include "FEXWasm/GuestFileMutation.h"
#include "FEXWasm/GuestLegacyMount.h"
#include "FEXWasm/GuestWorkingDirectory.h"
#include "FEXWasm/GuestIoctl.h"
#include "FEXWasm/GuestLSM.h"
#include "FEXWasm/GuestBlockIoctl.h"
#include "FEXWasm/GuestMessage.h"
#include "FEXWasm/GuestSysVMessage.h"
#include "FEXWasm/GuestSharedMemoryControl.h"
#include "FEXWasm/GuestFutex.h"
#include "FEXWasm/GuestRobustList.h"
#include "FEXWasm/GuestProcessMemory.h"
#include "FEXWasm/GuestProcessAdvice.h"
#include "FEXWasm/GuestMessageControl.h"
#include "FEXWasm/GuestMessageQueue.h"
#include "FEXWasm/GuestMessageQueueNotify.h"
#include "FEXWasm/GuestMessageQueueAttributes.h"
#include "FEXWasm/GuestFilesystemContext.h"
#include "FEXWasm/GuestSchedulerAttributes.h"
#include "FEXWasm/GuestInotify.h"
#include "FEXWasm/GuestFileHandle.h"
#include "FEXWasm/GuestKcmp.h"
#include "FEXWasm/GuestLandlock.h"
#include "FEXWasm/GuestMemoryLock.h"
#include "FEXWasm/GuestMiscSyscalls.h"
#include "FEXWasm/GuestFanotify.h"
#include "FEXWasm/GuestMountQuery.h"
#include "FEXWasm/GuestMountOperations.h"
#include "FEXWasm/GuestKeys.h"
#include "FEXWasm/GuestCacheStat.h"
#include "FEXWasm/GuestPidfdSignal.h"
#include "FEXWasm/GuestWaitID.h"
#include "FEXWasm/GuestNetworkIoctl.h"
#include "FEXWasm/GuestSocketIoctl.h"
#include "FEXWasm/GuestSocketTimestampIoctl.h"
#include "FEXWasm/GuestInterfaceList.h"
#include "FEXWasm/GuestTerminalControl.h"
#include "FEXWasm/GuestSyslog.h"
#include "FEXWasm/GuestMemfd.h"
#include "FEXWasm/GuestNodeCreation.h"
#include "FEXWasm/GuestPathAt.h"
#include "FEXWasm/GuestIntervalTimer.h"
#include "FEXWasm/GuestPosixTimer.h"
#include "FEXWasm/GuestResource.h"
#include "FEXWasm/GuestWait.h"
#include "FEXWasm/GuestSystemInfo.h"
#include "FEXWasm/GuestGroups.h"
#include "FEXWasm/GuestSetgroups.h"
#include "FEXWasm/GuestIdentity.h"
#include "FEXWasm/GuestCapabilities.h"
#include "FEXWasm/GuestPoll.h"
#include "FEXWasm/GuestSemaphore.h"
#include "FEXWasm/GuestPselect.h"
#include "FEXWasm/GuestFileAttributes.h"
#include "FEXWasm/GuestQuota.h"
#include "FEXWasm/GuestCPUQuery.h"
#include "FEXWasm/GuestSignalSend.h"
#include "FEXWasm/GuestUtimens.h"
#include "FEXWasm/GuestScheduler.h"
#include "FEXWasm/GuestAffinity.h"
#include "FEXWasm/GuestSocketOptions.h"
#include "FEXWasm/GuestTimerFD.h"
#include "FEXWasm/GuestXAttr.h"
#include "FEXWasm/GuestXAttrWrite.h"
#endif
#include "LinuxSyscalls/x64/Syscalls.h"
#include "LinuxSyscalls/x32/Syscalls.h"

#include <stdint.h>
#include <sys/epoll.h>
#if ARCHITECTURE_wasm64
#include <cerrno>
#include <sys/ioctl.h>
#include <linux/sockios.h>
#endif

namespace FEX::HLE {
#ifdef ARCHITECTURE_arm64
template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough0(FEXCore::Core::CpuStateFrame* Frame) {
  register uint64_t x0 asm("x0");
  register int x8 asm("x8") = syscall_num;
  __asm volatile(R"(
    svc #0;
  )"
                 : "=r"(x0)
                 : "r"(x8)
                 : "memory");
  return x0;
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough1(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1) {
  register uint64_t x0 asm("x0") = arg1;
  register int x8 asm("x8") = syscall_num;
  __asm volatile(R"(
    svc #0;
  )"
                 : "=r"(x0)
                 : "r"(x8), "r"(x0)
                 : "memory");
  return x0;
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough2(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2) {
  register uint64_t x0 asm("x0") = arg1;
  register uint64_t x1 asm("x1") = arg2;
  register int x8 asm("x8") = syscall_num;
  __asm volatile(R"(
    svc #0;
  )"
                 : "=r"(x0)
                 : "r"(x8), "r"(x0), "r"(x1)
                 : "memory");
  return x0;
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough3(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2, uint64_t arg3) {
  register uint64_t x0 asm("x0") = arg1;
  register uint64_t x1 asm("x1") = arg2;
  register uint64_t x2 asm("x2") = arg3;
  register int x8 asm("x8") = syscall_num;
  __asm volatile(R"(
    svc #0;
  )"
                 : "=r"(x0)
                 : "r"(x8), "r"(x0), "r"(x1), "r"(x2)
                 : "memory");
  return x0;
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough4(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4) {
  register uint64_t x0 asm("x0") = arg1;
  register uint64_t x1 asm("x1") = arg2;
  register uint64_t x2 asm("x2") = arg3;
  register uint64_t x3 asm("x3") = arg4;
  register int x8 asm("x8") = syscall_num;
  __asm volatile(R"(
    svc #0;
  )"
                 : "=r"(x0)
                 : "r"(x8), "r"(x0), "r"(x1), "r"(x2), "r"(x3)
                 : "memory");
  return x0;
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough5(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5) {
  register uint64_t x0 asm("x0") = arg1;
  register uint64_t x1 asm("x1") = arg2;
  register uint64_t x2 asm("x2") = arg3;
  register uint64_t x3 asm("x3") = arg4;
  register uint64_t x4 asm("x4") = arg5;
  register int x8 asm("x8") = syscall_num;
  __asm volatile(R"(
    svc #0;
  )"
                 : "=r"(x0)
                 : "r"(x8), "r"(x0), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                 : "memory");
  return x0;
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough6(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5,
                             uint64_t arg6) {
  register uint64_t x0 asm("x0") = arg1;
  register uint64_t x1 asm("x1") = arg2;
  register uint64_t x2 asm("x2") = arg3;
  register uint64_t x3 asm("x3") = arg4;
  register uint64_t x4 asm("x4") = arg5;
  register uint64_t x5 asm("x5") = arg6;
  register int x8 asm("x8") = syscall_num;
  __asm volatile(R"(
    svc #0;
  )"
                 : "=r"(x0)
                 : "r"(x8), "r"(x0), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                 : "memory");
  return x0;
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough7(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5,
                             uint64_t arg6, uint64_t arg7) {
  register uint64_t x0 asm("x0") = arg1;
  register uint64_t x1 asm("x1") = arg2;
  register uint64_t x2 asm("x2") = arg3;
  register uint64_t x3 asm("x3") = arg4;
  register uint64_t x4 asm("x4") = arg5;
  register uint64_t x5 asm("x5") = arg6;
  register uint64_t x6 asm("x6") = arg7;
  register int x8 asm("x8") = syscall_num;
  __asm volatile(R"(
    svc #0;
  )"
                 : "=r"(x0)
                 : "r"(x8), "r"(x0), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x6)
                 : "memory");
  return x0;
}
#else
template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough0(FEXCore::Core::CpuStateFrame* Frame) {
  uint64_t Result = ::syscall(syscall_num);
  SYSCALL_ERRNO();
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough1(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1) {
  uint64_t Result = ::syscall(syscall_num, arg1);
  SYSCALL_ERRNO();
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough2(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2) {
  uint64_t Result = ::syscall(syscall_num, arg1, arg2);
  SYSCALL_ERRNO();
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough3(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2, uint64_t arg3) {
  uint64_t Result = ::syscall(syscall_num, arg1, arg2, arg3);
  SYSCALL_ERRNO();
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough4(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4) {
  uint64_t Result = ::syscall(syscall_num, arg1, arg2, arg3, arg4);
  SYSCALL_ERRNO();
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough5(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5) {
  uint64_t Result = ::syscall(syscall_num, arg1, arg2, arg3, arg4, arg5);
  SYSCALL_ERRNO();
}

template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough6(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5,
                             uint64_t arg6) {
  uint64_t Result = ::syscall(syscall_num, arg1, arg2, arg3, arg4, arg5, arg6);
  SYSCALL_ERRNO();
}

#if !ARCHITECTURE_wasm64
template<int syscall_num>
requires (syscall_num != -1)
uint64_t SyscallPassthrough7(FEXCore::Core::CpuStateFrame* Frame, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5,
                             uint64_t arg6, uint64_t arg7) {
  uint64_t Result = ::syscall(syscall_num, arg1, arg2, arg3, arg4, arg5, arg6, arg7);
  SYSCALL_ERRNO();
}
#endif
#endif

static void RegisterCommon(FEX::HLE::SyscallHandler* Handler) {
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(read, FEXWasmGuestRead);
  REGISTER_SYSCALL_IMPL(write, FEXWasmGuestWrite);
#else
  REGISTER_SYSCALL_IMPL(read, SyscallPassthrough3<SYSCALL_DEF(read)>);
  REGISTER_SYSCALL_IMPL(write, SyscallPassthrough3<SYSCALL_DEF(write)>);
#endif
  REGISTER_SYSCALL_IMPL(lseek, SyscallPassthrough3<SYSCALL_DEF(lseek)>);
  REGISTER_SYSCALL_IMPL(sched_yield, SyscallPassthrough0<SYSCALL_DEF(sched_yield)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(msync, FEXWasmGuestMsync64);
  REGISTER_SYSCALL_IMPL_X32(msync, [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t Address, std::uint32_t Length,
                                      std::int32_t Flags) -> std::uint64_t {
    return FEXWasmGuestMsync64(Frame, static_cast<std::uint64_t>(Address), static_cast<std::uint64_t>(Length),
                               static_cast<std::uint32_t>(Flags));
  });
#else
  REGISTER_SYSCALL_IMPL(msync, SyscallPassthrough3<SYSCALL_DEF(msync)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(mincore, FEXWasmGuestMincore64);
  REGISTER_SYSCALL_IMPL_X32(mincore, [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t Address, std::uint32_t Length,
                                        std::uint32_t VectorAddress) -> std::uint64_t {
    return FEXWasmGuestMincore64(Frame, static_cast<std::uint64_t>(Address), static_cast<std::uint64_t>(Length),
                                 static_cast<std::uint64_t>(VectorAddress));
  });
#else
  REGISTER_SYSCALL_IMPL(mincore, SyscallPassthrough3<SYSCALL_DEF(mincore)>);
#endif
  REGISTER_SYSCALL_IMPL(shmget, SyscallPassthrough3<SYSCALL_DEF(shmget)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(shmctl, FEXWasmGuestShmctl64);
  REGISTER_SYSCALL_IMPL_X32(shmctl, FEXWasmGuestShmctlDirect32);
#else
  REGISTER_SYSCALL_IMPL(shmctl, SyscallPassthrough3<SYSCALL_DEF(shmctl)>);
#endif
  REGISTER_SYSCALL_IMPL(getpid, SyscallPassthrough0<SYSCALL_DEF(getpid)>);
  REGISTER_SYSCALL_IMPL(socket, SyscallPassthrough3<SYSCALL_DEF(socket)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(connect, FEXWasmGuestConnect);
#else
  REGISTER_SYSCALL_IMPL(connect, SyscallPassthrough3<SYSCALL_DEF(connect)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(sendto, FEXWasmGuestSendTo);
  REGISTER_SYSCALL_IMPL(recvfrom, FEXWasmGuestRecvFrom);
#else
  REGISTER_SYSCALL_IMPL(sendto, SyscallPassthrough6<SYSCALL_DEF(sendto)>);
  REGISTER_SYSCALL_IMPL(recvfrom, SyscallPassthrough6<SYSCALL_DEF(recvfrom)>);
#endif
  REGISTER_SYSCALL_IMPL(shutdown, SyscallPassthrough2<SYSCALL_DEF(shutdown)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(bind, FEXWasmGuestBind);
#else
  REGISTER_SYSCALL_IMPL(bind, SyscallPassthrough3<SYSCALL_DEF(bind)>);
#endif
  REGISTER_SYSCALL_IMPL(listen, SyscallPassthrough2<SYSCALL_DEF(listen)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(getsockname, FEXWasmGuestGetSockName);
  REGISTER_SYSCALL_IMPL(getpeername, FEXWasmGuestGetPeerName);
  REGISTER_SYSCALL_IMPL(socketpair, FEXWasmGuestSocketPair);
#else
  REGISTER_SYSCALL_IMPL(getsockname, SyscallPassthrough3<SYSCALL_DEF(getsockname)>);
  REGISTER_SYSCALL_IMPL(getpeername, SyscallPassthrough3<SYSCALL_DEF(getpeername)>);
  REGISTER_SYSCALL_IMPL(socketpair, SyscallPassthrough4<SYSCALL_DEF(socketpair)>);
#endif
  REGISTER_SYSCALL_IMPL(kill, SyscallPassthrough2<SYSCALL_DEF(kill)>);
  REGISTER_SYSCALL_IMPL(semget, SyscallPassthrough3<SYSCALL_DEF(semget)>);
  REGISTER_SYSCALL_IMPL(msgget, SyscallPassthrough2<SYSCALL_DEF(msgget)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(msgsnd, FEXWasmGuestMsgsnd64);
  REGISTER_SYSCALL_IMPL_X32(msgsnd, FEXWasmGuestMsgsnd32);
  REGISTER_SYSCALL_IMPL_X64(msgrcv, FEXWasmGuestMsgrcv64);
  REGISTER_SYSCALL_IMPL_X32(msgrcv, FEXWasmGuestMsgrcv32);
  REGISTER_SYSCALL_IMPL_X64(msgctl, FEXWasmGuestMsgctl64);
  REGISTER_SYSCALL_IMPL_X32(msgctl, FEXWasmGuestMsgctlDirect32);
#else
  REGISTER_SYSCALL_IMPL(msgsnd, SyscallPassthrough4<SYSCALL_DEF(msgsnd)>);
  REGISTER_SYSCALL_IMPL(msgrcv, SyscallPassthrough5<SYSCALL_DEF(msgrcv)>);
  REGISTER_SYSCALL_IMPL(msgctl, SyscallPassthrough3<SYSCALL_DEF(msgctl)>);
#endif
  REGISTER_SYSCALL_IMPL(flock, SyscallPassthrough2<SYSCALL_DEF(flock)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(fsync, [](FEXCore::Core::CpuStateFrame* Frame, int32_t FD) -> uint64_t {
    return FEXWasmGuestSyncFile(Frame, FD, false);
  });
  REGISTER_SYSCALL_IMPL(fdatasync, [](FEXCore::Core::CpuStateFrame* Frame, int32_t FD) -> uint64_t {
    return FEXWasmGuestSyncFile(Frame, FD, true);
  });
#else
  REGISTER_SYSCALL_IMPL(fsync, SyscallPassthrough1<SYSCALL_DEF(fsync)>);
  REGISTER_SYSCALL_IMPL(fdatasync, SyscallPassthrough1<SYSCALL_DEF(fdatasync)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(truncate, FEX::HLE::FEXWasmTruncate);
#else
  REGISTER_SYSCALL_IMPL(truncate, SyscallPassthrough2<SYSCALL_DEF(truncate)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(getcwd, FEXWasmGuestGetcwd);
  REGISTER_SYSCALL_IMPL(chdir, FEXWasmGuestChdir);
#else
  REGISTER_SYSCALL_IMPL(getcwd, SyscallPassthrough2<SYSCALL_DEF(getcwd)>);
  REGISTER_SYSCALL_IMPL(chdir, SyscallPassthrough1<SYSCALL_DEF(chdir)>);
#endif
  REGISTER_SYSCALL_IMPL(fchdir, SyscallPassthrough1<SYSCALL_DEF(fchdir)>);
  REGISTER_SYSCALL_IMPL(fchmod, SyscallPassthrough2<SYSCALL_DEF(fchmod)>);
  REGISTER_SYSCALL_IMPL(fchown, SyscallPassthrough3<SYSCALL_DEF(fchown)>);
  REGISTER_SYSCALL_IMPL(umask, SyscallPassthrough1<SYSCALL_DEF(umask)>);
  REGISTER_SYSCALL_IMPL(getuid, SyscallPassthrough0<SYSCALL_DEF(getuid)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(syslog, FEXWasmGuestSyslog64);
  REGISTER_SYSCALL_IMPL_X32(syslog, FEXWasmGuestSyslog32);
#else
  REGISTER_SYSCALL_IMPL(syslog, SyscallPassthrough3<SYSCALL_DEF(syslog)>);
#endif
  REGISTER_SYSCALL_IMPL(getgid, SyscallPassthrough0<SYSCALL_DEF(getgid)>);
  REGISTER_SYSCALL_IMPL(setuid, SyscallPassthrough1<SYSCALL_DEF(setuid)>);
  REGISTER_SYSCALL_IMPL(setgid, SyscallPassthrough1<SYSCALL_DEF(setgid)>);
  REGISTER_SYSCALL_IMPL(geteuid, SyscallPassthrough0<SYSCALL_DEF(geteuid)>);
  REGISTER_SYSCALL_IMPL(getegid, SyscallPassthrough0<SYSCALL_DEF(getegid)>);
  REGISTER_SYSCALL_IMPL(setpgid, SyscallPassthrough2<SYSCALL_DEF(setpgid)>);
  REGISTER_SYSCALL_IMPL(getppid, SyscallPassthrough0<SYSCALL_DEF(getppid)>);
  REGISTER_SYSCALL_IMPL(setsid, SyscallPassthrough0<SYSCALL_DEF(setsid)>);
  REGISTER_SYSCALL_IMPL(setreuid, SyscallPassthrough2<SYSCALL_DEF(setreuid)>);
  REGISTER_SYSCALL_IMPL(setregid, SyscallPassthrough2<SYSCALL_DEF(setregid)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(getgroups, FEXWasmGuestGetgroups64);
  REGISTER_SYSCALL_IMPL_X32(getgroups, FEXWasmGuestGetgroups16);
#else
  REGISTER_SYSCALL_IMPL(getgroups, SyscallPassthrough2<SYSCALL_DEF(getgroups)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(setgroups, FEXWasmGuestSetgroups64);
  REGISTER_SYSCALL_IMPL_X32(setgroups, FEXWasmGuestSetgroups16);
#else
  REGISTER_SYSCALL_IMPL(setgroups, SyscallPassthrough2<SYSCALL_DEF(setgroups)>);
#endif
  REGISTER_SYSCALL_IMPL(setresuid, SyscallPassthrough3<SYSCALL_DEF(setresuid)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(getresuid, FEXWasmGuestGetresuid64);
  REGISTER_SYSCALL_IMPL_X32(getresuid, FEXWasmGuestGetresuid16);
#else
  REGISTER_SYSCALL_IMPL(getresuid, SyscallPassthrough3<SYSCALL_DEF(getresuid)>);
#endif
  REGISTER_SYSCALL_IMPL(setresgid, SyscallPassthrough3<SYSCALL_DEF(setresgid)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(getresgid, FEXWasmGuestGetresgid64);
  REGISTER_SYSCALL_IMPL_X32(getresgid, FEXWasmGuestGetresgid16);
#else
  REGISTER_SYSCALL_IMPL(getresgid, SyscallPassthrough3<SYSCALL_DEF(getresgid)>);
#endif
  REGISTER_SYSCALL_IMPL(getpgid, SyscallPassthrough1<SYSCALL_DEF(getpgid)>);
  REGISTER_SYSCALL_IMPL(setfsuid, SyscallPassthrough1<SYSCALL_DEF(setfsuid)>);
  REGISTER_SYSCALL_IMPL(setfsgid, SyscallPassthrough1<SYSCALL_DEF(setfsgid)>);
  REGISTER_SYSCALL_IMPL(getsid, SyscallPassthrough1<SYSCALL_DEF(getsid)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(capget, FEXWasmGuestCapget64);
  REGISTER_SYSCALL_IMPL_X64(capset, FEXWasmGuestCapset64);
  REGISTER_SYSCALL_IMPL_X32(capget, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t GuestHeader, uint32_t GuestData) -> uint64_t {
    return FEXWasmGuestCapget64(Frame, GuestHeader, GuestData);
  });
  REGISTER_SYSCALL_IMPL_X32(capset, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t GuestHeader, uint32_t GuestData) -> uint64_t {
    return FEXWasmGuestCapset64(Frame, GuestHeader, GuestData);
  });
#else
  REGISTER_SYSCALL_IMPL(capget, SyscallPassthrough2<SYSCALL_DEF(capget)>);
  REGISTER_SYSCALL_IMPL(capset, SyscallPassthrough2<SYSCALL_DEF(capset)>);
#endif
  REGISTER_SYSCALL_IMPL(getpriority, SyscallPassthrough2<SYSCALL_DEF(getpriority)>);
  REGISTER_SYSCALL_IMPL(setpriority, SyscallPassthrough3<SYSCALL_DEF(setpriority)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(sched_setparam, FEXWasmGuestSchedSetparam);
  REGISTER_SYSCALL_IMPL(sched_getparam, FEXWasmGuestSchedGetparam);
  REGISTER_SYSCALL_IMPL(sched_setscheduler, FEXWasmGuestSchedSetscheduler);
#else
  REGISTER_SYSCALL_IMPL(sched_setparam, SyscallPassthrough2<SYSCALL_DEF(sched_setparam)>);
  REGISTER_SYSCALL_IMPL(sched_getparam, SyscallPassthrough2<SYSCALL_DEF(sched_getparam)>);
  REGISTER_SYSCALL_IMPL(sched_setscheduler, SyscallPassthrough3<SYSCALL_DEF(sched_setscheduler)>);
#endif
  REGISTER_SYSCALL_IMPL(sched_getscheduler, SyscallPassthrough1<SYSCALL_DEF(sched_getscheduler)>);
  REGISTER_SYSCALL_IMPL(sched_get_priority_max, SyscallPassthrough1<SYSCALL_DEF(sched_get_priority_max)>);
  REGISTER_SYSCALL_IMPL(sched_get_priority_min, SyscallPassthrough1<SYSCALL_DEF(sched_get_priority_min)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(mlock, FEXWasmGuestMlock64);
  REGISTER_SYSCALL_IMPL_X32(mlock, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Addr, uint32_t Len) -> uint64_t {
    return FEXWasmGuestMlock64(Frame, static_cast<uint64_t>(Addr), static_cast<uint64_t>(Len));
  });
  REGISTER_SYSCALL_IMPL_X64(munlock, FEXWasmGuestMunlock64);
  REGISTER_SYSCALL_IMPL_X32(munlock, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Addr, uint32_t Len) -> uint64_t {
    return FEXWasmGuestMunlock64(Frame, static_cast<uint64_t>(Addr), static_cast<uint64_t>(Len));
  });
  REGISTER_SYSCALL_IMPL(sync, SyscallPassthrough0<SYSCALL_DEF(sync)>);
  REGISTER_SYSCALL_IMPL_X64(acct, FEXWasmGuestAcct64);
  REGISTER_SYSCALL_IMPL_X32(acct, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t GuestFilename) -> uint64_t {
    return FEXWasmGuestAcct64(Frame, static_cast<uint64_t>(GuestFilename));
  });
#else
  REGISTER_SYSCALL_IMPL(mlock, SyscallPassthrough2<SYSCALL_DEF(mlock)>);
  REGISTER_SYSCALL_IMPL(munlock, SyscallPassthrough2<SYSCALL_DEF(munlock)>);
  REGISTER_SYSCALL_IMPL(sync, SyscallPassthrough0<SYSCALL_DEF(sync)>);
  REGISTER_SYSCALL_IMPL(acct, SyscallPassthrough1<SYSCALL_DEF(acct)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(chroot, [](FEXCore::Core::CpuStateFrame* Frame, uint64_t Path) -> uint64_t {
    return FEXWasmChroot(Frame, &FEX::HLE::_SyscallHandler->FM, Path);
  });
  REGISTER_SYSCALL_IMPL_X32(chroot, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Path) -> uint64_t {
    return FEXWasmChroot(Frame, &FEX::HLE::_SyscallHandler->FM, static_cast<uint64_t>(Path));
  });
  REGISTER_SYSCALL_IMPL_X64(pivot_root, [](FEXCore::Core::CpuStateFrame* Frame, uint64_t NewRoot, uint64_t PutOld) -> uint64_t {
    return FEXWasmPivotRoot(Frame, &FEX::HLE::_SyscallHandler->FM, NewRoot, PutOld);
  });
  REGISTER_SYSCALL_IMPL_X32(pivot_root, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t NewRoot, uint32_t PutOld) -> uint64_t {
    return FEXWasmPivotRoot(Frame, &FEX::HLE::_SyscallHandler->FM, static_cast<uint64_t>(NewRoot), static_cast<uint64_t>(PutOld));
  });
  REGISTER_SYSCALL_IMPL_X64(mount,
                            [](FEXCore::Core::CpuStateFrame* Frame, const char* Source, const char* Target, const char* Filesystem,
                               unsigned long Flags, const void* Data) -> uint64_t {
                              return FEXWasmMount(Frame, &FEX::HLE::_SyscallHandler->FM,
                                                  static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Source)),
                                                  static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Target)),
                                                  static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Filesystem)),
                                                  static_cast<uint64_t>(Flags), static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Data)));
                            });
  REGISTER_SYSCALL_IMPL_X32(mount,
                            [](FEXCore::Core::CpuStateFrame* Frame, const char* Source, const char* Target, const char* Filesystem,
                               unsigned long Flags, const void* Data) -> uint64_t {
                              return FEXWasmMount(Frame, &FEX::HLE::_SyscallHandler->FM,
                                                  static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Source)),
                                                  static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Target)),
                                                  static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Filesystem)),
                                                  static_cast<uint64_t>(Flags), static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Data)));
                            });
  REGISTER_SYSCALL_IMPL_X64(umount2, [](FEXCore::Core::CpuStateFrame* Frame, const char* Target, int32_t Flags) -> uint64_t {
    return FEXWasmUmount2(Frame, &FEX::HLE::_SyscallHandler->FM, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Target)), Flags);
  });
  REGISTER_SYSCALL_IMPL_X32(umount2, [](FEXCore::Core::CpuStateFrame* Frame, const char* Target, int32_t Flags) -> uint64_t {
    return FEXWasmUmount2(Frame, &FEX::HLE::_SyscallHandler->FM, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Target)), Flags);
  });
#else
  REGISTER_SYSCALL_IMPL(pivot_root, SyscallPassthrough2<SYSCALL_DEF(pivot_root)>);
  REGISTER_SYSCALL_IMPL(chroot, SyscallPassthrough1<SYSCALL_DEF(chroot)>);
  REGISTER_SYSCALL_IMPL(mount, SyscallPassthrough5<SYSCALL_DEF(mount)>);
  REGISTER_SYSCALL_IMPL(umount2, SyscallPassthrough2<SYSCALL_DEF(umount2)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(swapon, FEXWasmGuestSwapon64);
  REGISTER_SYSCALL_IMPL_X32(swapon, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t GuestPath, int32_t SwapFlags) -> uint64_t {
    return FEXWasmGuestSwapon64(Frame, static_cast<uint64_t>(GuestPath), SwapFlags);
  });
  REGISTER_SYSCALL_IMPL_X64(swapoff, FEXWasmGuestSwapoff64);
  REGISTER_SYSCALL_IMPL_X32(swapoff, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t GuestPath) -> uint64_t {
    return FEXWasmGuestSwapoff64(Frame, static_cast<uint64_t>(GuestPath));
  });
#else
  REGISTER_SYSCALL_IMPL(swapon, SyscallPassthrough2<SYSCALL_DEF(swapon)>);
  REGISTER_SYSCALL_IMPL(swapoff, SyscallPassthrough1<SYSCALL_DEF(swapoff)>);
#endif
  REGISTER_SYSCALL_IMPL(gettid, SyscallPassthrough0<SYSCALL_DEF(gettid)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(
    fsetxattr, [](FEXCore::Core::CpuStateFrame* Frame, int FD, const char* Name, const void* Value, size_t Size, int Flags) -> uint64_t {
      return FEX::HLE::FEXWasmFSetxattr(Frame, FD, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Name)),
                                        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Value)), Size, Flags);
    });
  REGISTER_SYSCALL_IMPL(fgetxattr, [](FEXCore::Core::CpuStateFrame* Frame, int FD, const char* Name, void* Value, size_t Size) -> uint64_t {
    return FEX::HLE::FEXWasmFGetxattr(Frame, FD, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Name)),
                                      static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Value)), Size);
  });
  REGISTER_SYSCALL_IMPL(flistxattr, [](FEXCore::Core::CpuStateFrame* Frame, int FD, char* List, size_t Size) -> uint64_t {
    return FEX::HLE::FEXWasmFListxattr(Frame, FD, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(List)), Size);
  });
  REGISTER_SYSCALL_IMPL(fremovexattr, [](FEXCore::Core::CpuStateFrame* Frame, int FD, const char* Name) -> uint64_t {
    return FEX::HLE::FEXWasmFRemovexattr(Frame, FD, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Name)));
  });
#else
  REGISTER_SYSCALL_IMPL(fsetxattr, SyscallPassthrough5<SYSCALL_DEF(fsetxattr)>);
  REGISTER_SYSCALL_IMPL(fgetxattr, SyscallPassthrough4<SYSCALL_DEF(fgetxattr)>);
  REGISTER_SYSCALL_IMPL(flistxattr, SyscallPassthrough3<SYSCALL_DEF(flistxattr)>);
  REGISTER_SYSCALL_IMPL(fremovexattr, SyscallPassthrough2<SYSCALL_DEF(fremovexattr)>);
#endif
  REGISTER_SYSCALL_IMPL(tkill, SyscallPassthrough2<SYSCALL_DEF(tkill)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(sched_setaffinity, FEXWasmGuestSchedSetaffinity);
  REGISTER_SYSCALL_IMPL_X32(sched_setaffinity, FEXWasmGuestSchedSetaffinity32);
  REGISTER_SYSCALL_IMPL_X64(sched_getaffinity, FEXWasmGuestSchedGetaffinity);
  REGISTER_SYSCALL_IMPL_X32(sched_getaffinity, FEXWasmGuestSchedGetaffinity32);
#else
  REGISTER_SYSCALL_IMPL(sched_setaffinity, SyscallPassthrough3<SYSCALL_DEF(sched_setaffinity)>);
  REGISTER_SYSCALL_IMPL(sched_getaffinity, SyscallPassthrough3<SYSCALL_DEF(sched_getaffinity)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(io_setup, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t nr_events, uint64_t ctxp) -> uint64_t {
    return FEXWasmGuestIoSetup(Frame, nr_events, ctxp, false);
  });
  REGISTER_SYSCALL_IMPL_X32(io_setup, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t nr_events, uint32_t ctxp) -> uint64_t {
    return FEXWasmGuestIoSetup(Frame, nr_events, ctxp, true);
  });
  REGISTER_SYSCALL_IMPL_X64(io_destroy, FEXWasmGuestIoDestroy);
  REGISTER_SYSCALL_IMPL_X32(io_destroy, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t ctx) -> uint64_t {
    return FEXWasmGuestIoDestroy(Frame, ctx);
  });
  REGISTER_SYSCALL_IMPL_X64(io_submit, [](FEXCore::Core::CpuStateFrame* Frame, uint64_t ctx, int64_t nr, uint64_t iocbpp) -> uint64_t {
    return FEXWasmGuestIoSubmit(Frame, ctx, nr, iocbpp, false);
  });
  REGISTER_SYSCALL_IMPL_X32(io_submit, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t ctx, int32_t nr, uint32_t iocbpp) -> uint64_t {
    return FEXWasmGuestIoSubmit(Frame, ctx, nr, iocbpp, true);
  });
  REGISTER_SYSCALL_IMPL_X64(io_cancel, FEXWasmGuestIoCancel);
  REGISTER_SYSCALL_IMPL_X32(io_cancel, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t ctx, uint32_t iocb, uint32_t result) -> uint64_t {
    return FEXWasmGuestIoCancel(Frame, ctx, iocb, result);
  });
#else
  REGISTER_SYSCALL_IMPL(io_setup, SyscallPassthrough2<SYSCALL_DEF(io_setup)>);
  REGISTER_SYSCALL_IMPL(io_destroy, SyscallPassthrough1<SYSCALL_DEF(io_destroy)>);
  REGISTER_SYSCALL_IMPL(io_submit, SyscallPassthrough3<SYSCALL_DEF(io_submit)>);
  REGISTER_SYSCALL_IMPL(io_cancel, SyscallPassthrough3<SYSCALL_DEF(io_cancel)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(remap_file_pages, FEXWasmGuestRemapFilePages64);
  REGISTER_SYSCALL_IMPL_X32(remap_file_pages, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Addr, uint32_t Size, int32_t Prot,
                                                 uint32_t Pgoff, uint32_t Flags) -> uint64_t {
    return FEXWasmGuestRemapFilePages64(Frame, static_cast<uint64_t>(Addr), static_cast<uint64_t>(Size), Prot,
                                        static_cast<uint64_t>(Pgoff), Flags);
  });
#else
  REGISTER_SYSCALL_IMPL(remap_file_pages, SyscallPassthrough5<SYSCALL_DEF(remap_file_pages)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(timer_getoverrun, FEXWasmGuestTimerGetoverrun);
  REGISTER_SYSCALL_IMPL(timer_delete, FEXWasmGuestTimerDelete);
#else
  REGISTER_SYSCALL_IMPL(timer_getoverrun, SyscallPassthrough1<SYSCALL_DEF(timer_getoverrun)>);
  REGISTER_SYSCALL_IMPL(timer_delete, SyscallPassthrough1<SYSCALL_DEF(timer_delete)>);
#endif
  REGISTER_SYSCALL_IMPL(tgkill, SyscallPassthrough3<SYSCALL_DEF(tgkill)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(mbind, [](FEXCore::Core::CpuStateFrame* Frame, uint64_t Addr, uint64_t Len, int32_t Mode,
                                      uint64_t Nodemask, uint64_t Maxnode, uint32_t Flags) -> uint64_t {
    return FEXWasmGuestMbind(Frame, Addr, Len, Mode, Nodemask, Maxnode, Flags, false);
  });
  REGISTER_SYSCALL_IMPL_X32(mbind, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Addr, uint32_t Len, int32_t Mode,
                                      uint32_t Nodemask, uint32_t Maxnode, uint32_t Flags) -> uint64_t {
    return FEXWasmGuestMbind(Frame, Addr, Len, Mode, Nodemask, Maxnode, Flags, true);
  });
  REGISTER_SYSCALL_IMPL_X64(set_mempolicy, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Mode, uint64_t Nodemask,
                                              uint64_t Maxnode) -> uint64_t {
    return FEXWasmGuestSetMempolicy(Frame, Mode, Nodemask, Maxnode, false);
  });
  REGISTER_SYSCALL_IMPL_X32(set_mempolicy, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Mode, uint32_t Nodemask,
                                              uint32_t Maxnode) -> uint64_t {
    return FEXWasmGuestSetMempolicy(Frame, Mode, Nodemask, Maxnode, true);
  });
  REGISTER_SYSCALL_IMPL_X64(get_mempolicy, [](FEXCore::Core::CpuStateFrame* Frame, uint64_t ModeOut, uint64_t NodemaskOut,
                                              uint64_t Maxnode, uint64_t Addr, uint64_t Flags) -> uint64_t {
    return FEXWasmGuestGetMempolicy(Frame, ModeOut, NodemaskOut, Maxnode, Addr, Flags, false);
  });
  REGISTER_SYSCALL_IMPL_X32(get_mempolicy, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t ModeOut, uint32_t NodemaskOut,
                                              uint32_t Maxnode, uint32_t Addr, uint32_t Flags) -> uint64_t {
    return FEXWasmGuestGetMempolicy(Frame, ModeOut, NodemaskOut, Maxnode, Addr, Flags, true);
  });
#else
  REGISTER_SYSCALL_IMPL(mbind, SyscallPassthrough6<SYSCALL_DEF(mbind)>);
  REGISTER_SYSCALL_IMPL(set_mempolicy, SyscallPassthrough3<SYSCALL_DEF(set_mempolicy)>);
  REGISTER_SYSCALL_IMPL(get_mempolicy, SyscallPassthrough5<SYSCALL_DEF(get_mempolicy)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(mq_unlink, FEXWasmGuestMqUnlink64);
  REGISTER_SYSCALL_IMPL_X32(mq_unlink, [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t GuestName) -> std::uint64_t {
    return FEXWasmGuestMqUnlink64(Frame, GuestName);
  });
#else
  REGISTER_SYSCALL_IMPL(mq_unlink, SyscallPassthrough1<SYSCALL_DEF(mq_unlink)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(add_key, FEXWasmGuestAddKey64);
  REGISTER_SYSCALL_IMPL_X64(request_key, FEXWasmGuestRequestKey64);
  REGISTER_SYSCALL_IMPL_X64(keyctl, FEXWasmGuestKeyctl64);
  REGISTER_SYSCALL_IMPL_X32(add_key, FEXWasmGuestAddKey32);
  REGISTER_SYSCALL_IMPL_X32(request_key, FEXWasmGuestRequestKey32);
  REGISTER_SYSCALL_IMPL_X32(keyctl, FEXWasmGuestKeyctl32);
#else
  REGISTER_SYSCALL_IMPL(add_key, SyscallPassthrough5<SYSCALL_DEF(add_key)>);
  REGISTER_SYSCALL_IMPL(request_key, SyscallPassthrough4<SYSCALL_DEF(request_key)>);
  REGISTER_SYSCALL_IMPL(keyctl, SyscallPassthrough5<SYSCALL_DEF(keyctl)>);
#endif
  REGISTER_SYSCALL_IMPL(ioprio_set, SyscallPassthrough2<SYSCALL_DEF(ioprio_set)>);
  REGISTER_SYSCALL_IMPL(ioprio_get, SyscallPassthrough3<SYSCALL_DEF(ioprio_get)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(inotify_add_watch, FEXWasmGuestInotifyAddWatch64);
  REGISTER_SYSCALL_IMPL_X32(inotify_add_watch, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t FD,
                                                   std::uint32_t GuestPath, std::uint32_t Mask) -> std::uint64_t {
    return FEXWasmGuestInotifyAddWatch64(Frame, FD, static_cast<std::uint64_t>(GuestPath), Mask);
  });
#else
  REGISTER_SYSCALL_IMPL(inotify_add_watch, SyscallPassthrough3<SYSCALL_DEF(inotify_add_watch)>);
#endif
  REGISTER_SYSCALL_IMPL(inotify_rm_watch, SyscallPassthrough2<SYSCALL_DEF(inotify_rm_watch)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(migrate_pages, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Pid, uint64_t Maxnode,
                                              uint64_t OldNodes, uint64_t NewNodes) -> uint64_t {
    return FEXWasmGuestMigratePages(Frame, Pid, Maxnode, OldNodes, NewNodes, false);
  });
  REGISTER_SYSCALL_IMPL_X32(migrate_pages, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Pid, uint32_t Maxnode,
                                              uint32_t OldNodes, uint32_t NewNodes) -> uint64_t {
    return FEXWasmGuestMigratePages(Frame, Pid, Maxnode, OldNodes, NewNodes, true);
  });
#else
  REGISTER_SYSCALL_IMPL(migrate_pages, SyscallPassthrough4<SYSCALL_DEF(migrate_pages)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(mkdirat, [](FEXCore::Core::CpuStateFrame* Frame, int DirFD, const char* Path, mode_t Mode) -> uint64_t {
    return FEX::HLE::FEXWasmMkdirat(Frame, DirFD, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Path)), Mode);
  });
#else
  REGISTER_SYSCALL_IMPL(mkdirat, SyscallPassthrough3<SYSCALL_DEF(mkdirat)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(mknodat, FEXWasmGuestMknodat64);
  REGISTER_SYSCALL_IMPL_X32(mknodat, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t DirFD,
                                         std::uint32_t GuestPath, std::uint32_t Mode,
                                         std::uint32_t Device) -> std::uint64_t {
    return FEXWasmGuestMknodat64(Frame, DirFD, static_cast<std::uint64_t>(GuestPath), Mode, Device);
  });
#else
  REGISTER_SYSCALL_IMPL(mknodat, SyscallPassthrough4<SYSCALL_DEF(mknodat)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(fchownat, FEXWasmGuestFchownat64);
  REGISTER_SYSCALL_IMPL_X32(fchownat, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t DirFD,
                                          std::uint32_t GuestPath, std::uint32_t Owner,
                                          std::uint32_t Group, std::int32_t Flags) -> std::uint64_t {
    return FEXWasmGuestFchownat64(Frame, DirFD, static_cast<std::uint64_t>(GuestPath), Owner, Group, Flags);
  });
#else
  REGISTER_SYSCALL_IMPL(fchownat, SyscallPassthrough5<SYSCALL_DEF(fchownat)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(unlinkat, [](FEXCore::Core::CpuStateFrame* Frame, int DirFD, const char* Path, int Flags) -> uint64_t {
    return FEX::HLE::FEXWasmUnlinkat(Frame, DirFD, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Path)), Flags);
  });
  REGISTER_SYSCALL_IMPL(
    renameat, [](FEXCore::Core::CpuStateFrame* Frame, int OldDirFD, const char* OldPath, int NewDirFD, const char* NewPath) -> uint64_t {
      return FEX::HLE::FEXWasmRenameat(Frame, OldDirFD, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(OldPath)), NewDirFD,
                                       static_cast<uint64_t>(reinterpret_cast<uintptr_t>(NewPath)));
    });
  REGISTER_SYSCALL_IMPL(
    linkat, [](FEXCore::Core::CpuStateFrame* Frame, int OldDirFD, const char* OldPath, int NewDirFD, const char* NewPath, int Flags) -> uint64_t {
      return FEX::HLE::FEXWasmLinkat(Frame, OldDirFD, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(OldPath)), NewDirFD,
                                     static_cast<uint64_t>(reinterpret_cast<uintptr_t>(NewPath)), Flags);
    });
  REGISTER_SYSCALL_IMPL(symlinkat, [](FEXCore::Core::CpuStateFrame* Frame, const char* Target, int NewDirFD, const char* LinkPath) -> uint64_t {
    return FEX::HLE::FEXWasmSymlinkat(Frame, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(Target)), NewDirFD,
                                      static_cast<uint64_t>(reinterpret_cast<uintptr_t>(LinkPath)));
  });
  REGISTER_SYSCALL_IMPL(renameat2,
                        [](FEXCore::Core::CpuStateFrame* Frame, int OldDirFD, const char* OldPath, int NewDirFD, const char* NewPath,
                           unsigned int Flags) -> uint64_t {
                          return FEX::HLE::FEXWasmRenameat2(Frame, OldDirFD, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(OldPath)),
                                                            NewDirFD, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(NewPath)), Flags);
                        });
#else
  REGISTER_SYSCALL_IMPL(unlinkat, SyscallPassthrough3<SYSCALL_DEF(unlinkat)>);
  REGISTER_SYSCALL_IMPL(renameat, SyscallPassthrough4<SYSCALL_DEF(renameat)>);
  REGISTER_SYSCALL_IMPL(linkat, SyscallPassthrough5<SYSCALL_DEF(linkat)>);
  REGISTER_SYSCALL_IMPL(symlinkat, SyscallPassthrough3<SYSCALL_DEF(symlinkat)>);
  REGISTER_SYSCALL_IMPL(renameat2, SyscallPassthrough5<SYSCALL_DEF(renameat2)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(fchmodat, FEXWasmGuestFchmodat64);
  REGISTER_SYSCALL_IMPL_X32(fchmodat, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t DirFD,
                                          std::uint32_t GuestPath, std::uint32_t Mode) -> std::uint64_t {
    return FEXWasmGuestFchmodat64(Frame, DirFD, static_cast<std::uint64_t>(GuestPath), Mode);
  });
#else
  REGISTER_SYSCALL_IMPL(fchmodat, SyscallPassthrough3<SYSCALL_DEF(fchmodat)>);
#endif
  REGISTER_SYSCALL_IMPL(unshare, SyscallPassthrough1<SYSCALL_DEF(unshare)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(splice, FEXWasmGuestSplice64);
  REGISTER_SYSCALL_IMPL_X32(splice, FEXWasmGuestSplice32);
#else
  REGISTER_SYSCALL_IMPL(splice, SyscallPassthrough6<SYSCALL_DEF(splice)>);
#endif
  REGISTER_SYSCALL_IMPL(tee, SyscallPassthrough4<SYSCALL_DEF(tee)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(move_pages, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Pid, uint64_t Count, uint64_t Pages,
                                           uint64_t Nodes, uint64_t Status, int32_t Flags) -> uint64_t {
    return FEXWasmGuestMovePages(Frame, Pid, Count, Pages, Nodes, Status, Flags, false);
  });
  REGISTER_SYSCALL_IMPL_X32(move_pages, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Pid, uint32_t Count, uint32_t Pages,
                                           uint32_t Nodes, uint32_t Status, int32_t Flags) -> uint64_t {
    return FEXWasmGuestMovePages(Frame, Pid, Count, Pages, Nodes, Status, Flags, true);
  });
#else
  REGISTER_SYSCALL_IMPL(move_pages, SyscallPassthrough6<SYSCALL_DEF(move_pages)>);
#endif
  REGISTER_SYSCALL_IMPL(timerfd_create, SyscallPassthrough2<SYSCALL_DEF(timerfd_create)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(accept4, FEXWasmGuestAccept4);
#else
  REGISTER_SYSCALL_IMPL(accept4, SyscallPassthrough4<SYSCALL_DEF(accept4)>);
#endif
  REGISTER_SYSCALL_IMPL(eventfd2, SyscallPassthrough2<SYSCALL_DEF(eventfd2)>);
  REGISTER_SYSCALL_IMPL(epoll_create1, SyscallPassthrough1<SYSCALL_DEF(epoll_create1)>);
  REGISTER_SYSCALL_IMPL(inotify_init1, SyscallPassthrough1<SYSCALL_DEF(inotify_init1)>);
  REGISTER_SYSCALL_IMPL(fanotify_init, SyscallPassthrough2<SYSCALL_DEF(fanotify_init)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(fanotify_mark, FEXWasmGuestFanotifyMark64);
  REGISTER_SYSCALL_IMPL_X32(
    fanotify_mark, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t FD, std::uint32_t Flags, std::uint32_t MaskLow,
                      std::uint32_t MaskHigh, std::int32_t DirFD, std::uint32_t GuestPath) -> std::uint64_t {
      const std::uint64_t Mask = static_cast<std::uint64_t>(MaskLow) | (static_cast<std::uint64_t>(MaskHigh) << 32);
      return FEXWasmGuestFanotifyMark64(Frame, FD, Flags, Mask, DirFD, GuestPath);
    });
#else
  REGISTER_SYSCALL_IMPL(fanotify_mark, SyscallPassthrough5<SYSCALL_DEF(fanotify_mark)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(
    prlimit_64, [](FEXCore::Core::CpuStateFrame* Frame, uint64_t Pid, uint64_t Resource, uint64_t NewRlimit, uint64_t OldRlimit) -> uint64_t {
      return FEXWasmGuestPrlimit64(Frame, static_cast<int32_t>(Pid), static_cast<uint32_t>(Resource), NewRlimit, OldRlimit);
    });
#else
  REGISTER_SYSCALL_IMPL(prlimit_64, SyscallPassthrough4<SYSCALL_DEF(prlimit_64)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(name_to_handle_at, FEXWasmGuestNameToHandleAt);
  REGISTER_SYSCALL_IMPL_X32(name_to_handle_at, FEXWasmGuestNameToHandleAt32);
  REGISTER_SYSCALL_IMPL_X64(open_by_handle_at, FEXWasmGuestOpenByHandleAt);
  REGISTER_SYSCALL_IMPL_X32(open_by_handle_at, FEXWasmGuestOpenByHandleAt32);
#else
  REGISTER_SYSCALL_IMPL(name_to_handle_at, SyscallPassthrough5<SYSCALL_DEF(name_to_handle_at)>);
  REGISTER_SYSCALL_IMPL(open_by_handle_at, SyscallPassthrough3<SYSCALL_DEF(open_by_handle_at)>);
#endif
  REGISTER_SYSCALL_IMPL(syncfs, SyscallPassthrough1<SYSCALL_DEF(syncfs)>);
  REGISTER_SYSCALL_IMPL(setns, SyscallPassthrough2<SYSCALL_DEF(setns)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(getcpu, FEXWasmGuestGetcpu64);
  REGISTER_SYSCALL_IMPL_X32(getcpu, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t CpuOut, uint32_t NodeOut, uint32_t Cache) -> uint64_t {
    return FEXWasmGuestGetcpu64(Frame, static_cast<uint64_t>(CpuOut), static_cast<uint64_t>(NodeOut), static_cast<uint64_t>(Cache));
  });
#else
  REGISTER_SYSCALL_IMPL(getcpu, SyscallPassthrough3<SYSCALL_DEF(getcpu)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(kcmp, FEXWasmGuestKcmp64);
  REGISTER_SYSCALL_IMPL_X32(kcmp, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Pid1, int32_t Pid2, int32_t Type, uint32_t Idx1,
                                     uint32_t Idx2) -> uint64_t {
    return FEXWasmGuestKcmp64(Frame, Pid1, Pid2, Type, static_cast<uint64_t>(Idx1), static_cast<uint64_t>(Idx2));
  });
#else
  REGISTER_SYSCALL_IMPL(kcmp, SyscallPassthrough5<SYSCALL_DEF(kcmp)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(sched_setattr, FEXWasmGuestSchedSetattr64);
  REGISTER_SYSCALL_IMPL_X32(sched_setattr, [](FEXCore::Core::CpuStateFrame* Frame, int32_t PID, uint32_t Attr, uint32_t Flags) -> uint64_t {
    return FEXWasmGuestSchedSetattr64(Frame, PID, static_cast<uint64_t>(Attr), Flags);
  });
  REGISTER_SYSCALL_IMPL_X64(sched_getattr, FEXWasmGuestSchedGetattr64);
  REGISTER_SYSCALL_IMPL_X32(sched_getattr, [](FEXCore::Core::CpuStateFrame* Frame, int32_t PID, uint32_t Attr, uint32_t Size, uint32_t Flags) -> uint64_t {
    return FEXWasmGuestSchedGetattr64(Frame, PID, static_cast<uint64_t>(Attr), Size, Flags);
  });
#else
  REGISTER_SYSCALL_IMPL(sched_setattr, SyscallPassthrough3<SYSCALL_DEF(sched_setattr)>);
  REGISTER_SYSCALL_IMPL(sched_getattr, SyscallPassthrough4<SYSCALL_DEF(sched_getattr)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(getrandom, FEXWasmGuestGetrandom);
#else
  REGISTER_SYSCALL_IMPL(getrandom, SyscallPassthrough3<SYSCALL_DEF(getrandom)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(memfd_create, FEXWasmGuestMemfdCreate64);
  REGISTER_SYSCALL_IMPL_X32(memfd_create, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Name, uint32_t Flags) -> uint64_t {
    return FEXWasmGuestMemfdCreate64(Frame, static_cast<uint64_t>(Name), Flags);
  });
#else
  REGISTER_SYSCALL_IMPL(memfd_create, SyscallPassthrough2<SYSCALL_DEF(memfd_create)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(membarrier, FEXWasmGuestMembarrier64);
#else
  REGISTER_SYSCALL_IMPL(membarrier, SyscallPassthrough2<SYSCALL_DEF(membarrier)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(mlock2, FEXWasmGuestMlock264);
  REGISTER_SYSCALL_IMPL_X32(mlock2, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Addr, uint32_t Len, uint32_t Flags) -> uint64_t {
    return FEXWasmGuestMlock264(Frame, static_cast<uint64_t>(Addr), static_cast<uint64_t>(Len), Flags);
  });
#else
  REGISTER_SYSCALL_IMPL(mlock2, SyscallPassthrough3<SYSCALL_DEF(mlock2)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(copy_file_range, FEXWasmGuestCopyFileRange64);
  REGISTER_SYSCALL_IMPL_X32(copy_file_range, FEXWasmGuestCopyFileRange32);
#else
  REGISTER_SYSCALL_IMPL(copy_file_range, SyscallPassthrough6<SYSCALL_DEF(copy_file_range)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(pkey_mprotect, FEXWasmGuestPkeyMprotect64);
  REGISTER_SYSCALL_IMPL_X32(pkey_mprotect, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Addr, uint32_t Len, int32_t Prot,
                                              int32_t Pkey) -> uint64_t {
    return FEXWasmGuestPkeyMprotect64(Frame, static_cast<uint64_t>(Addr), static_cast<uint64_t>(Len), Prot, Pkey);
  });
#else
  REGISTER_SYSCALL_IMPL(pkey_mprotect, SyscallPassthrough4<SYSCALL_DEF(pkey_mprotect)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL(pkey_alloc, FEXWasmGuestPkeyAlloc64);
  REGISTER_SYSCALL_IMPL(pkey_free, FEXWasmGuestPkeyFree64);
#else
  REGISTER_SYSCALL_IMPL(pkey_alloc, SyscallPassthrough2<SYSCALL_DEF(pkey_alloc)>);
  REGISTER_SYSCALL_IMPL(pkey_free, SyscallPassthrough1<SYSCALL_DEF(pkey_free)>);
#endif
  // io_uring can't be emulated as it can pass `epoll_event` objects around.
  // These are 12-byte packed structs on x86/x86-64, but on other architectures are 16-byte.
  // This means the `data` member is at offset 4 on x86, but offset 8 on other architectures, corrupting the data.
  // The queue data is entirely user-controlled, so we can't rewrite data in any sane fashion.
  // This is visible with `node.js` as a hang.
  REGISTER_SYSCALL_IMPL(io_uring_setup, UnimplementedSyscallSafe);
  REGISTER_SYSCALL_IMPL(io_uring_enter, UnimplementedSyscallSafe);
  REGISTER_SYSCALL_IMPL(io_uring_register, UnimplementedSyscallSafe);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(open_tree, FEXWasmGuestOpenTree64);
  REGISTER_SYSCALL_IMPL_X32(open_tree, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t DirectoryFD, std::uint32_t Path,
                                          std::uint32_t Flags) -> std::uint64_t {
    return FEXWasmGuestOpenTree64(Frame, DirectoryFD, static_cast<std::uint64_t>(Path), Flags);
  });
#else
  REGISTER_SYSCALL_IMPL(open_tree, SyscallPassthrough3<SYSCALL_DEF(open_tree)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(move_mount, FEXWasmGuestMoveMount64);
  REGISTER_SYSCALL_IMPL_X32(move_mount, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t FromDirectoryFD, std::uint32_t FromPath,
                                           std::int32_t ToDirectoryFD, std::uint32_t ToPath, std::uint32_t Flags) -> std::uint64_t {
    return FEXWasmGuestMoveMount64(Frame, FromDirectoryFD, static_cast<std::uint64_t>(FromPath), ToDirectoryFD,
                                   static_cast<std::uint64_t>(ToPath), Flags);
  });
#else
  REGISTER_SYSCALL_IMPL(move_mount, SyscallPassthrough5<SYSCALL_DEF(move_mount)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(fsopen, FEXWasmGuestFsopen64);
  REGISTER_SYSCALL_IMPL_X32(fsopen, [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t FilesystemName,
                                       std::uint32_t Flags) -> std::uint64_t {
    return FEXWasmGuestFsopen64(Frame, static_cast<std::uint64_t>(FilesystemName), Flags);
  });
#else
  REGISTER_SYSCALL_IMPL(fsopen, SyscallPassthrough3<SYSCALL_DEF(fsopen)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(fsconfig, FEXWasmGuestFsconfig64);
  REGISTER_SYSCALL_IMPL_X32(fsconfig, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t FD, std::uint32_t Command,
                                         std::uint32_t Key, std::uint32_t Value, std::int32_t Auxiliary) -> std::uint64_t {
    return FEXWasmGuestFsconfig64(Frame, FD, Command, static_cast<std::uint64_t>(Key), static_cast<std::uint64_t>(Value), Auxiliary);
  });
#else
  REGISTER_SYSCALL_IMPL(fsconfig, SyscallPassthrough5<SYSCALL_DEF(fsconfig)>);
#endif
  REGISTER_SYSCALL_IMPL(fsmount, SyscallPassthrough3<SYSCALL_DEF(fsmount)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(fspick, FEXWasmGuestFspick64);
  REGISTER_SYSCALL_IMPL_X32(fspick, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t DirectoryFD, std::uint32_t Path,
                                       std::uint32_t Flags) -> std::uint64_t {
    return FEXWasmGuestFspick64(Frame, DirectoryFD, static_cast<std::uint64_t>(Path), Flags);
  });
#else
  REGISTER_SYSCALL_IMPL(fspick, SyscallPassthrough3<SYSCALL_DEF(fspick)>);
#endif
  REGISTER_SYSCALL_IMPL(pidfd_open, SyscallPassthrough2<SYSCALL_DEF(pidfd_open)>);
  REGISTER_SYSCALL_IMPL(pidfd_getfd, SyscallPassthrough3<SYSCALL_DEF(pidfd_getfd)>);
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(mount_setattr, FEXWasmGuestMountSetattr64);
  REGISTER_SYSCALL_IMPL_X32(mount_setattr, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t DirectoryFD, std::uint32_t Path,
                                              std::uint32_t Flags, std::uint32_t Attribute,
                                              std::uint32_t AttributeSize) -> std::uint64_t {
    return FEXWasmGuestMountSetattr64(Frame, DirectoryFD, static_cast<std::uint64_t>(Path), Flags,
                                      static_cast<std::uint64_t>(Attribute), static_cast<std::uint64_t>(AttributeSize));
  });
#else
  REGISTER_SYSCALL_IMPL(mount_setattr, SyscallPassthrough5<SYSCALL_DEF(mount_setattr)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(quotactl_fd, FEXWasmGuestQuotactlFD64);
  REGISTER_SYSCALL_IMPL_X32(
    quotactl_fd, [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t FD, std::uint32_t Command, std::uint32_t ID,
                    std::uint32_t GuestArgument) -> std::uint64_t {
      return FEXWasmGuestQuotactlFD32(Frame, FD, Command, ID, GuestArgument);
    });
#else
  REGISTER_SYSCALL_IMPL(quotactl_fd, SyscallPassthrough4<SYSCALL_DEF(quotactl_fd)>);
#endif
#if ARCHITECTURE_wasm64
  REGISTER_SYSCALL_IMPL_X64(landlock_create_ruleset, FEXWasmGuestLandlockCreateRuleset64);
  REGISTER_SYSCALL_IMPL_X32(landlock_create_ruleset,
                            [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t GuestAttr, std::uint32_t Size,
                               std::uint32_t Flags) -> std::uint64_t {
                              return FEXWasmGuestLandlockCreateRuleset64(Frame, GuestAttr, Size, Flags);
                            });
  REGISTER_SYSCALL_IMPL_X64(landlock_add_rule, FEXWasmGuestLandlockAddRule64);
  REGISTER_SYSCALL_IMPL_X32(landlock_add_rule,
                            [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t RulesetFD, std::uint32_t RuleType,
                               std::uint32_t GuestRuleAttr, std::uint32_t Flags) -> std::uint64_t {
                              return FEXWasmGuestLandlockAddRule64(Frame, RulesetFD, RuleType, GuestRuleAttr, Flags);
                            });
#else
  REGISTER_SYSCALL_IMPL(landlock_create_ruleset, SyscallPassthrough3<SYSCALL_DEF(landlock_create_ruleset)>);
  REGISTER_SYSCALL_IMPL(landlock_add_rule, SyscallPassthrough4<SYSCALL_DEF(landlock_add_rule)>);
#endif
  REGISTER_SYSCALL_IMPL(landlock_restrict_self, SyscallPassthrough2<SYSCALL_DEF(landlock_restrict_self)>);
#if !ARCHITECTURE_wasm64 || defined(__NR_memfd_secret)
  REGISTER_SYSCALL_IMPL(memfd_secret, SyscallPassthrough1<SYSCALL_DEF(memfd_secret)>);
#endif
  REGISTER_SYSCALL_IMPL(process_mrelease, SyscallPassthrough2<SYSCALL_DEF(process_mrelease)>);
  if (Handler->IsHostKernelVersionAtLeast(5, 16, 0)) {
#if defined(ARCHITECTURE_wasm64) && FEX_WASM_SOFTWARE_MAPPINGS
    REGISTER_SYSCALL_IMPL_X64(futex_waitv, FEXWasmGuestFutexWaitv64);
    REGISTER_SYSCALL_IMPL_X32(
      futex_waitv, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t GuestWaiters, uint32_t Count, uint32_t Flags, uint32_t GuestTimeout,
                      int32_t ClockID) -> uint64_t {
        return FEXWasmGuestFutexWaitv64(Frame, static_cast<uint64_t>(GuestWaiters), Count, Flags, static_cast<uint64_t>(GuestTimeout), ClockID);
      });
#else
    REGISTER_SYSCALL_IMPL(futex_waitv, SyscallPassthrough5<SYSCALL_DEF(futex_waitv)>);
#endif
  } else {
    REGISTER_SYSCALL_IMPL(futex_waitv, UnimplementedSyscallSafe);
  }
  if (Handler->IsHostKernelVersionAtLeast(5, 17, 0)) {
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(set_mempolicy_home_node, FEXWasmGuestSetMempolicyHomeNode64);
    REGISTER_SYSCALL_IMPL_X32(set_mempolicy_home_node,
                              [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Start, uint32_t Len, uint32_t HomeNode,
                                 uint32_t Flags) -> uint64_t {
                                return FEXWasmGuestSetMempolicyHomeNode64(Frame, static_cast<uint64_t>(Start), static_cast<uint64_t>(Len),
                                                                         static_cast<uint64_t>(HomeNode), static_cast<uint64_t>(Flags));
                              });
#else
    REGISTER_SYSCALL_IMPL(set_mempolicy_home_node, SyscallPassthrough4<SYSCALL_DEF(set_mempolicy_home_node)>);
#endif
  } else {
    REGISTER_SYSCALL_IMPL(set_mempolicy_home_node, UnimplementedSyscallSafe);
  }

  if (Handler->IsHostKernelVersionAtLeast(6, 8, 0)) {
#if defined(ARCHITECTURE_wasm64) && FEX_WASM_SOFTWARE_MAPPINGS
    REGISTER_SYSCALL_IMPL_X64(futex_wake, FEXWasmGuestFutex2Wake64);
    REGISTER_SYSCALL_IMPL_X64(futex_wait, FEXWasmGuestFutex2Wait64);
    REGISTER_SYSCALL_IMPL_X64(futex_requeue, FEXWasmGuestFutex2Requeue64);
    REGISTER_SYSCALL_IMPL_X32(
      futex_wake, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t GuestAddress, uint32_t Mask, int32_t WakeCount,
                     uint32_t Flags) -> uint64_t {
        return FEXWasmGuestFutex2Wake64(Frame, GuestAddress, Mask, WakeCount, Flags);
      });
    REGISTER_SYSCALL_IMPL_X32(
      futex_wait, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t GuestAddress, uint32_t Value, uint32_t Mask, uint32_t Flags,
                     uint32_t GuestTimeout, int32_t ClockID) -> uint64_t {
        return FEXWasmGuestFutex2Wait64(Frame, GuestAddress, Value, Mask, Flags, GuestTimeout, ClockID);
      });
    REGISTER_SYSCALL_IMPL_X32(
      futex_requeue, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t GuestWaiters, uint32_t Flags, int32_t WakeCount,
                        int32_t RequeueCount) -> uint64_t {
        return FEXWasmGuestFutex2Requeue64(Frame, GuestWaiters, Flags, WakeCount, RequeueCount);
      });
#else
    REGISTER_SYSCALL_IMPL(futex_wake, SyscallPassthrough4<SYSCALL_DEF(futex_wake)>);
    REGISTER_SYSCALL_IMPL(futex_wait, SyscallPassthrough6<SYSCALL_DEF(futex_wait)>);
    REGISTER_SYSCALL_IMPL(futex_requeue, SyscallPassthrough4<SYSCALL_DEF(futex_requeue)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(statmount, FEXWasmGuestStatmount64);
    REGISTER_SYSCALL_IMPL_X32(statmount, [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t Request, std::uint32_t Buffer,
                                             std::uint32_t BufferSize, std::uint32_t Flags) -> std::uint64_t {
      return FEXWasmGuestStatmount64(Frame, Request, Buffer, BufferSize, Flags);
    });
    REGISTER_SYSCALL_IMPL_X64(listmount, FEXWasmGuestListmount64);
    REGISTER_SYSCALL_IMPL_X32(listmount, [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t Request, std::uint32_t MountIDs,
                                            std::uint32_t Count, std::uint32_t Flags) -> std::uint64_t {
      return FEXWasmGuestListmount64(Frame, Request, MountIDs, Count, Flags);
    });
#else
    REGISTER_SYSCALL_IMPL(statmount, SyscallPassthrough4<SYSCALL_DEF(statmount)>);
    REGISTER_SYSCALL_IMPL(listmount, SyscallPassthrough4<SYSCALL_DEF(listmount)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(lsm_get_self_attr, FEXWasmGuestLSMGetSelfAttr64);
    REGISTER_SYSCALL_IMPL_X32(
      lsm_get_self_attr, [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t Attr, std::uint32_t GuestContext,
                            std::uint32_t GuestSize, std::uint32_t Flags) -> std::uint64_t {
        return FEXWasmGuestLSMGetSelfAttr64(Frame, Attr, static_cast<std::uint64_t>(GuestContext),
                                            static_cast<std::uint64_t>(GuestSize), Flags);
      });
    REGISTER_SYSCALL_IMPL_X64(lsm_set_self_attr, FEXWasmGuestLSMSetSelfAttr64);
    REGISTER_SYSCALL_IMPL_X32(
      lsm_set_self_attr, [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t Attr, std::uint32_t GuestContext,
                            std::uint32_t Size, std::uint32_t Flags) -> std::uint64_t {
        return FEXWasmGuestLSMSetSelfAttr64(Frame, Attr, static_cast<std::uint64_t>(GuestContext), Size, Flags);
      });
    REGISTER_SYSCALL_IMPL_X64(lsm_list_modules, FEXWasmGuestLSMListModules64);
    REGISTER_SYSCALL_IMPL_X32(
      lsm_list_modules, [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t GuestIDs, std::uint32_t GuestSize,
                           std::uint32_t Flags) -> std::uint64_t {
        return FEXWasmGuestLSMListModules64(Frame, static_cast<std::uint64_t>(GuestIDs), static_cast<std::uint64_t>(GuestSize), Flags);
      });
#else
    REGISTER_SYSCALL_IMPL(lsm_get_self_attr, SyscallPassthrough4<SYSCALL_DEF(lsm_get_self_attr)>);
    REGISTER_SYSCALL_IMPL(lsm_set_self_attr, SyscallPassthrough4<SYSCALL_DEF(lsm_set_self_attr)>);
    REGISTER_SYSCALL_IMPL(lsm_list_modules, SyscallPassthrough3<SYSCALL_DEF(lsm_list_modules)>);
#endif
  } else {
    REGISTER_SYSCALL_IMPL(futex_wake, UnimplementedSyscallSafe);
    REGISTER_SYSCALL_IMPL(futex_wait, UnimplementedSyscallSafe);
    REGISTER_SYSCALL_IMPL(futex_requeue, UnimplementedSyscallSafe);
    REGISTER_SYSCALL_IMPL(statmount, UnimplementedSyscallSafe);
    REGISTER_SYSCALL_IMPL(listmount, UnimplementedSyscallSafe);
    REGISTER_SYSCALL_IMPL(lsm_get_self_attr, UnimplementedSyscallSafe);
    REGISTER_SYSCALL_IMPL(lsm_set_self_attr, UnimplementedSyscallSafe);
    REGISTER_SYSCALL_IMPL(lsm_list_modules, UnimplementedSyscallSafe);
  }
  if (Handler->IsHostKernelVersionAtLeast(6, 10, 0)) {
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(mseal, FEXWasmGuestMseal64);
    REGISTER_SYSCALL_IMPL_X32(mseal, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Addr, uint32_t Len, uint32_t Flags) -> uint64_t {
      return FEXWasmGuestMseal64(Frame, static_cast<uint64_t>(Addr), static_cast<uint64_t>(Len), static_cast<uint64_t>(Flags));
    });
#else
    REGISTER_SYSCALL_IMPL(mseal, SyscallPassthrough3<SYSCALL_DEF(mseal)>);
#endif
  } else {
    REGISTER_SYSCALL_IMPL(mseal, UnimplementedSyscallSafe);
  }
}

namespace x64 {
  void RegisterPassthrough(FEX::HLE::SyscallHandler* Handler) {
    RegisterCommon(Handler);
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(ftruncate, [](FEXCore::Core::CpuStateFrame* Frame, int32_t FD, int64_t Length) -> uint64_t {
      return FEX::HLE::FEXWasmFtruncate(Frame, FEX::HLE::_SyscallHandler, FD, Length);
    });
#else
    REGISTER_SYSCALL_IMPL_X64(ftruncate, SyscallPassthrough2<SYSCALL_DEF(ftruncate)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(ioctl, [](FEXCore::Core::CpuStateFrame* Frame, int32_t FD, uint32_t Command, uint64_t GuestArgument) -> uint64_t {
      switch (Command) {
      case 0x8906:     // x86-64 SIOCGSTAMP_OLD.
      case 0x8907:     // x86-64 SIOCGSTAMPNS_OLD.
      case 0x80108906: // x86-64 SIOCGSTAMP_NEW.
      case 0x80108907: // x86-64 SIOCGSTAMPNS_NEW.
        return FEXWasmGuestSocketTimestampIoctl64(Frame, FD, Command, GuestArgument);
      case 0x1: // FIBMAP.
      case 0x2: // FIGETBSZ.
        return FEXWasmGuestFileBlockInfo64(Frame, static_cast<uint32_t>(FD), Command, GuestArgument);
      case SIOCOUTQ:
      case SIOCATMARK:
      case SIOCOUTQNSD:
      case 0x8901: // FIOSETOWN
      case 0x8902: // SIOCSPGRP
      case 0x8903: // FIOGETOWN
      case 0x8904: // SIOCGPGRP
        return FEXWasmGuestSocketIoctl64(Frame, FD, Command, GuestArgument);
      case FIONREAD:
      case FIONBIO:
      case FIOASYNC:
      case FIOQSIZE:
      case 0x5760: // IOC_WATCH_QUEUE_SET_SIZE.
      case 0x5761: // IOC_WATCH_QUEUE_SET_FILTER.
      case 0xc0046686: // FS_IOC_MEASURE_VERITY.
      case 0x8008b705: // NS_GET_MNTNS_ID.
      case TIOCGWINSZ:
      case TIOCSWINSZ:
      case FIOCLEX:
      case FIONCLEX: return FEXWasmGuestIoctl(Frame, FD, Command, GuestArgument);
      case TCGETS:
      case TCSETS:
      case TCSETSW:
      case 0x5405: // TCGETA
      case 0x5406: // TCSETA
      case 0x5407: // TCSETAW
      case 0x5408: // TCSETAF
      case TCSETSF: return FEXWasmGuestIoctl(Frame, FD, Command, GuestArgument);
      // x86-64 Linux termios2 and PTY request numbers. GuestIoctl validates
      // each encoding against the corresponding Linux UAPI value.
      case 0x802C542A: // TCGETS2
      case 0x402C542B: // TCSETS2
      case 0x402C542C: // TCSETSW2
      case 0x402C542D: // TCSETSF2
      case 0x80045430: // TIOCGPTN
      case 0x40045431: // TIOCSPTLCK
      case 0x80045439: // TIOCGPTLCK
      case 0x00005441: // TIOCGPTPEER (scalar open flags)
        return FEXWasmGuestIoctl(Frame, FD, Command, GuestArgument);
      // x86-64 Linux block ioctl request numbers, kept numeric here to avoid
      // pulling linux/fs.h into this shared syscall-registration unit.
      case 0x80081272: // BLKGETSIZE64
      case 0x80081270: // BLKBSZGET
      case 0x1260:     // BLKGETSIZE
      case 0x1263:     // BLKRAGET
      case 0x1265:     // BLKFRAGET
      case 0x1268:     // BLKSSZGET
      case 0x127B:     // BLKPBSZGET
      case 0x1278:     // BLKIOMIN
      case 0x1279:     // BLKIOOPT
      case 0x127A:     // BLKALIGNOFF
      case 0x125E:     // BLKROGET
      case 0x125D:     // BLKROSET
      case 0x1277:     // BLKDISCARD
      case 0x127C:     // BLKDISCARDZEROES
      case 0x127E:     // BLKROTATIONAL
      case 0x127F:     // BLKZEROOUT
      case 0x80081280: // BLKGETDISKSEQ
      case 0x4C00:     // LOOP_SET_FD
      case 0x4C01:     // LOOP_CLR_FD
      case 0x4C04:     // LOOP_SET_STATUS64
      case 0x4C05:     // LOOP_GET_STATUS64
      case 0x4C06:     // LOOP_CHANGE_FD
      case 0x4C07:     // LOOP_SET_CAPACITY
      case 0x4C08:     // LOOP_SET_DIRECT_IO
      case 0x4C09:     // LOOP_SET_BLOCK_SIZE
      case 0x4C0A:     // LOOP_CONFIGURE
      case 0x4C80:     // LOOP_CTL_ADD
      case 0x4C81:     // LOOP_CTL_REMOVE
      case 0x4C82:     // LOOP_CTL_GET_FREE
        return FEXWasmGuestBlockIoctl(Frame, FD, Command, GuestArgument);
      case TIOCGPGRP:
      case TIOCSPGRP:
      case TIOCGSID:
      case TIOCGETD:
      case TIOCSETD:
      case TIOCSCTTY:
      case TIOCNOTTY:
      case TIOCEXCL:
      case TIOCNXCL:
      case TIOCPKT:
      case 0x5409:     // TCSBRK
      case 0x540A:     // TCXONC
      case 0x540B:     // TCFLSH
      case 0x5425:     // TCSBRKP
      case 0x80045438: // TIOCGPKT
      case 0x80045432: // TIOCGDEV
      case 0x5419:     // TIOCGSOFTCAR
      case 0x541A:     // TIOCSSOFTCAR
      case TIOCGEXCL: return FEXWasmGuestTerminalControl64(Frame, FD, Command, GuestArgument);
      case 0xC020660B: // x86-64 UAPI FS_IOC_FIEMAP; GuestFileExtents checks this encoding against linux/fs.h.
        return FEXWasmGuestFiemap64(Frame, static_cast<uint32_t>(FD), Command, GuestArgument);
      case 0x80086601: // FS_IOC_GETFLAGS; kernel payload is u32.
      case 0x40086602: // FS_IOC_SETFLAGS.
      case 0x80087601: // FS_IOC_GETVERSION.
      case 0x40087602: // FS_IOC_SETVERSION.
        return FEXWasmGuestFileFlags64(Frame, static_cast<uint32_t>(FD), Command, GuestArgument);
      case 0x801C581F: // FS_IOC_FSGETXATTR.
      case 0x401C5820: // FS_IOC_FSSETXATTR.
        return FEXWasmGuestFileFlags64(Frame, static_cast<uint32_t>(FD), Command, GuestArgument);
      case 0x81009431: // x86-64 FS_IOC_GETFSLABEL.
      case 0x41009432: // x86-64 FS_IOC_SETFSLABEL.
        return FEXWasmGuestFileFlags64(Frame, static_cast<uint32_t>(FD), Command, GuestArgument);
      case 0x400454CAU: // TUNSETIFF
      case 0x400454CBU: // TUNSETPERSIST
      case 0x400454CCU: // TUNSETOWNER
      case 0x400454CEU: // TUNSETGROUP
      case 0x800454D2U: // TUNGETIFF
      case 0x800454CFU: // TUNGETFEATURES
      case 0x800454D3U: // TUNGETSNDBUF
      case 0x400454D4U: // TUNSETSNDBUF
      case 0x800454D7U: // TUNGETVNETHDRSZ
      case 0x400454D8U: // TUNSETVNETHDRSZ
      case 0x400454D9U: // TUNSETQUEUE
      case SIOCGIFNAME:
      case SIOCGIFINDEX:
      case SIOCGIFFLAGS:
      case SIOCGIFMTU:
      case SIOCGIFMETRIC:
      case SIOCGIFTXQLEN:
      case SIOCGIFHWADDR:
      case SIOCGIFADDR:
      case SIOCGIFDSTADDR:
      case SIOCGIFBRDADDR:
      case SIOCGIFNETMASK:
      case SIOCSIFFLAGS:
      case SIOCSIFMTU:
      case SIOCSIFMETRIC:
      case SIOCSIFTXQLEN:
      case SIOCSIFHWADDR:
      case SIOCSIFADDR:
      case SIOCSIFDSTADDR:
      case SIOCSIFBRDADDR:
      case SIOCSIFNETMASK:
      case SIOCETHTOOL: return FEXWasmGuestNetworkIoctl64(Frame, FD, Command, GuestArgument);
      case 0x4020940dU: // x86-64 FICLONERANGE, checked by GuestFileClone.
      case 0xc0189436U: // x86-64 FIDEDUPERANGE, checked by GuestFileClone.
        return FEXWasmGuestFileCloneIoctl64(Frame, FD, Command, GuestArgument);
      case SIOCGIFCONF: return FEXWasmGuestInterfaceList64(Frame, FD, GuestArgument);
      default: return FEXWasmGuestUnhandledIoctl(Frame, FD, Command, GuestArgument);
      }
    });
#else
    REGISTER_SYSCALL_IMPL_X64(ioctl, SyscallPassthrough3<SYSCALL_DEF(ioctl)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(pread_64, FEXWasmGuestPread);
    REGISTER_SYSCALL_IMPL_X64(pwrite_64, FEXWasmGuestPwrite);
#else
    REGISTER_SYSCALL_IMPL_X64(pread_64, SyscallPassthrough4<SYSCALL_DEF(pread_64)>);
    REGISTER_SYSCALL_IMPL_X64(pwrite_64, SyscallPassthrough4<SYSCALL_DEF(pwrite_64)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(readv, [](FEXCore::Core::CpuStateFrame* Frame, uint64_t FD, uint64_t GuestIov, uint64_t Count) -> uint64_t {
      if (Count > 1024) {
        return static_cast<uint64_t>(-EINVAL);
      }
      return FEXWasmGuestReadv(Frame, FD, GuestIov, static_cast<uint32_t>(Count), 64);
    });
    REGISTER_SYSCALL_IMPL_X64(writev, [](FEXCore::Core::CpuStateFrame* Frame, uint64_t FD, uint64_t GuestIov, uint64_t Count) -> uint64_t {
      if (Count > 1024) {
        return static_cast<uint64_t>(-EINVAL);
      }
      return FEXWasmGuestWritev(Frame, FD, GuestIov, static_cast<uint32_t>(Count), 64);
    });
#else
    REGISTER_SYSCALL_IMPL_X64(readv, SyscallPassthrough3<SYSCALL_DEF(readv)>);
    REGISTER_SYSCALL_IMPL_X64(writev, SyscallPassthrough3<SYSCALL_DEF(writev)>);
#endif
    REGISTER_SYSCALL_IMPL_X64(dup, SyscallPassthrough1<SYSCALL_DEF(dup)>);
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(nanosleep, FEXWasmGuestNanosleep);
#else
    REGISTER_SYSCALL_IMPL_X64(nanosleep, SyscallPassthrough2<SYSCALL_DEF(nanosleep)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(getitimer, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Which, void* GuestCurrentValue) -> uint64_t {
      return FEXWasmGuestGetitimer(Frame, Which, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(GuestCurrentValue)));
    });
    REGISTER_SYSCALL_IMPL_X64(
      setitimer, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Which, const void* GuestNewValue, void* GuestOldValue) -> uint64_t {
        return FEXWasmGuestSetitimer(Frame, Which, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(GuestNewValue)),
                                     static_cast<uint64_t>(reinterpret_cast<uintptr_t>(GuestOldValue)));
      });
#else
    REGISTER_SYSCALL_IMPL_X64(getitimer, SyscallPassthrough2<SYSCALL_DEF(getitimer)>);
    REGISTER_SYSCALL_IMPL_X64(setitimer, SyscallPassthrough3<SYSCALL_DEF(setitimer)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(sendfile, FEXWasmGuestSendfile64);
#else
    REGISTER_SYSCALL_IMPL_X64(sendfile, SyscallPassthrough4<SYSCALL_DEF(sendfile)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(accept, [](FEXCore::Core::CpuStateFrame* Frame, int32_t FD, uint64_t Address, uint64_t Length) -> uint64_t {
      return FEXWasmGuestAccept4(Frame, FD, Address, Length, 0);
    });
#else
    REGISTER_SYSCALL_IMPL_X64(accept, SyscallPassthrough3<SYSCALL_DEF(accept)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(sendmsg, [](FEXCore::Core::CpuStateFrame* Frame, int32_t FD, void* GuestMessage, int32_t Flags) -> uint64_t {
      return FEXWasmGuestSendMsg(Frame, FD, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(GuestMessage)), Flags);
    });
#else
    REGISTER_SYSCALL_IMPL_X64(sendmsg, SyscallPassthrough3<SYSCALL_DEF(sendmsg)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(recvmsg, FEXWasmGuestRecvMsg);
#else
    REGISTER_SYSCALL_IMPL_X64(recvmsg, SyscallPassthrough3<SYSCALL_DEF(recvmsg)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(
      setsockopt,
      [](FEXCore::Core::CpuStateFrame* Frame, int32_t FD, int32_t Level, int32_t Option, const void* GuestOptval, uint32_t GuestOptlen) -> uint64_t {
        return FEXWasmGuestSetSockOpt(Frame, FD, Level, Option, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(GuestOptval)), GuestOptlen);
      });
    REGISTER_SYSCALL_IMPL_X64(
      getsockopt,
      [](FEXCore::Core::CpuStateFrame* Frame, int32_t FD, int32_t Level, int32_t Option, void* GuestOptval, uint32_t* GuestOptlen) -> uint64_t {
        return FEXWasmGuestGetSockOpt(Frame, FD, Level, Option, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(GuestOptval)),
                                      static_cast<uint64_t>(reinterpret_cast<uintptr_t>(GuestOptlen)));
      });
#else
    REGISTER_SYSCALL_IMPL_X64(setsockopt, SyscallPassthrough5<SYSCALL_DEF(setsockopt)>);
    REGISTER_SYSCALL_IMPL_X64(getsockopt, SyscallPassthrough5<SYSCALL_DEF(getsockopt)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(wait4, FEXWasmGuestWait4);
#else
    REGISTER_SYSCALL_IMPL_X64(wait4, SyscallPassthrough4<SYSCALL_DEF(wait4)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(semop, FEXWasmGuestSemop64);
#else
    REGISTER_SYSCALL_IMPL_X64(semop, SyscallPassthrough3<SYSCALL_DEF(semop)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(getrlimit, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Resource, void* GuestRlimit) -> uint64_t {
      return FEXWasmGuestGetrlimit(Frame, Resource, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(GuestRlimit)));
    });
    REGISTER_SYSCALL_IMPL_X64(getrusage, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Who, void* GuestOutput) -> uint64_t {
      return FEXWasmGuestGetrusage(Frame, Who, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(GuestOutput)));
    });
#else
    REGISTER_SYSCALL_IMPL_X64(getrlimit, SyscallPassthrough2<SYSCALL_DEF(getrlimit)>);
    REGISTER_SYSCALL_IMPL_X64(getrusage, SyscallPassthrough2<SYSCALL_DEF(getrusage)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(sysinfo, FEXWasmGuestSysinfo);
    REGISTER_SYSCALL_IMPL_X64(times, FEXWasmGuestTimes);
#else
    REGISTER_SYSCALL_IMPL_X64(sysinfo, SyscallPassthrough1<SYSCALL_DEF(sysinfo)>);
    REGISTER_SYSCALL_IMPL_X64(times, SyscallPassthrough1<SYSCALL_DEF(times)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(rt_sigqueueinfo, FEXWasmGuestSigqueueinfo64);
#else
    REGISTER_SYSCALL_IMPL_X64(rt_sigqueueinfo, SyscallPassthrough3<SYSCALL_DEF(rt_sigqueueinfo)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(fstatfs, FEXWasmGuestFstatFS);
#else
    REGISTER_SYSCALL_IMPL_X64(fstatfs, SyscallPassthrough2<SYSCALL_DEF(fstatfs)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(sched_rr_get_interval, FEXWasmGuestSchedRRGetInterval);
#else
    REGISTER_SYSCALL_IMPL_X64(sched_rr_get_interval, SyscallPassthrough2<SYSCALL_DEF(sched_rr_get_interval)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(mlockall, FEXWasmGuestMlockall64);
    REGISTER_SYSCALL_IMPL_X64(munlockall, FEXWasmGuestMunlockall64);
#else
    REGISTER_SYSCALL_IMPL_X64(mlockall, SyscallPassthrough1<SYSCALL_DEF(mlockall)>);
    REGISTER_SYSCALL_IMPL_X64(munlockall, SyscallPassthrough0<SYSCALL_DEF(munlockall)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(adjtimex, FEXWasmGuestAdjtimex64);
#else
    REGISTER_SYSCALL_IMPL_X64(adjtimex, SyscallPassthrough1<SYSCALL_DEF(adjtimex)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(setrlimit, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t Resource, const void* GuestRlimit) -> uint64_t {
      return FEXWasmGuestSetrlimit(Frame, Resource, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(GuestRlimit)));
    });
#else
    REGISTER_SYSCALL_IMPL_X64(setrlimit, SyscallPassthrough2<SYSCALL_DEF(setrlimit)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(settimeofday, FEXWasmGuestSettimeofday64);
#else
    REGISTER_SYSCALL_IMPL_X64(settimeofday, SyscallPassthrough2<SYSCALL_DEF(settimeofday)>);
#endif
    REGISTER_SYSCALL_IMPL_X64(readahead, SyscallPassthrough3<SYSCALL_DEF(readahead)>);
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(futex, FEXWasmGuestFutex);
#else
    REGISTER_SYSCALL_IMPL_X64(futex, SyscallPassthrough6<SYSCALL_DEF(futex)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(
      io_getevents, [](FEXCore::Core::CpuStateFrame* Frame, uint64_t ctx, int64_t min_nr, int64_t nr, uint64_t events, uint64_t timeout) -> uint64_t {
        return FEXWasmGuestIoGetevents(Frame, ctx, min_nr, nr, events, timeout, true);
      });
#else
    REGISTER_SYSCALL_IMPL_X64(io_getevents, SyscallPassthrough5<SYSCALL_DEF(io_getevents)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(semtimedop, FEXWasmGuestSemtimedop64);
#else
    REGISTER_SYSCALL_IMPL_X64(semtimedop, SyscallPassthrough4<SYSCALL_DEF(semtimedop)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(timer_create, FEXWasmGuestTimerCreate);
    REGISTER_SYSCALL_IMPL_X64(timer_settime, FEXWasmGuestTimerSettime);
    REGISTER_SYSCALL_IMPL_X64(timer_gettime, FEXWasmGuestTimerGettime);
#else
    REGISTER_SYSCALL_IMPL_X64(timer_create, SyscallPassthrough3<SYSCALL_DEF(timer_create)>);
    REGISTER_SYSCALL_IMPL_X64(timer_settime, SyscallPassthrough4<SYSCALL_DEF(timer_settime)>);
    REGISTER_SYSCALL_IMPL_X64(timer_gettime, SyscallPassthrough2<SYSCALL_DEF(timer_gettime)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(clock_settime, FEXWasmGuestClockSettime64);
#else
    REGISTER_SYSCALL_IMPL_X64(clock_settime, SyscallPassthrough2<SYSCALL_DEF(clock_settime)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(clock_gettime, FEXWasmGuestClockGettime);
    REGISTER_SYSCALL_IMPL_X64(clock_getres, FEXWasmGuestClockGetres);
#else
    REGISTER_SYSCALL_IMPL_X64(clock_gettime, SyscallPassthrough2<SYSCALL_DEF(clock_gettime)>);
    REGISTER_SYSCALL_IMPL_X64(clock_getres, SyscallPassthrough2<SYSCALL_DEF(clock_getres)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(clock_nanosleep, FEXWasmGuestClockNanosleep);
#else
    REGISTER_SYSCALL_IMPL_X64(clock_nanosleep, SyscallPassthrough4<SYSCALL_DEF(clock_nanosleep)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(mq_open, FEXWasmGuestMqOpen64);
    REGISTER_SYSCALL_IMPL_X64(mq_timedsend, FEXWasmGuestMqTimedsend64);
    REGISTER_SYSCALL_IMPL_X64(mq_timedreceive, FEXWasmGuestMqTimedreceive64);
#else
    REGISTER_SYSCALL_IMPL_X64(mq_open, SyscallPassthrough4<SYSCALL_DEF(mq_open)>);
    REGISTER_SYSCALL_IMPL_X64(mq_timedsend, SyscallPassthrough5<SYSCALL_DEF(mq_timedsend)>);
    REGISTER_SYSCALL_IMPL_X64(mq_timedreceive, SyscallPassthrough5<SYSCALL_DEF(mq_timedreceive)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(mq_notify, FEXWasmGuestMqNotify64);
#else
    REGISTER_SYSCALL_IMPL_X64(mq_notify, SyscallPassthrough2<SYSCALL_DEF(mq_notify)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(mq_getsetattr, FEXWasmGuestMqGetsetattr64);
#else
    REGISTER_SYSCALL_IMPL_X64(mq_getsetattr, SyscallPassthrough3<SYSCALL_DEF(mq_getsetattr)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(waitid, FEXWasmGuestWaitID64);
#else
    REGISTER_SYSCALL_IMPL_X64(waitid, SyscallPassthrough5<SYSCALL_DEF(waitid)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(pselect6, FEXWasmGuestPselect);
#else
    REGISTER_SYSCALL_IMPL_X64(pselect6, SyscallPassthrough6<SYSCALL_DEF(pselect6)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(ppoll, FEXWasmGuestPpoll64);
#else
    REGISTER_SYSCALL_IMPL_X64(ppoll, SyscallPassthrough5<SYSCALL_DEF(ppoll)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(set_robust_list, FEXWasmGuestSetRobustList64);
    REGISTER_SYSCALL_IMPL_X64(get_robust_list, FEXWasmGuestGetRobustList64);
#else
    REGISTER_SYSCALL_IMPL_X64(set_robust_list, SyscallPassthrough2<SYSCALL_DEF(set_robust_list)>);
    REGISTER_SYSCALL_IMPL_X64(get_robust_list, SyscallPassthrough3<SYSCALL_DEF(get_robust_list)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(sync_file_range, FEXWasmGuestSyncFileRange);
    REGISTER_SYSCALL_IMPL_X64(vmsplice, FEXWasmGuestVMSplice64);
#else
    REGISTER_SYSCALL_IMPL_X64(sync_file_range, SyscallPassthrough4<SYSCALL_DEF(sync_file_range)>);
    REGISTER_SYSCALL_IMPL_X64(vmsplice, SyscallPassthrough4<SYSCALL_DEF(vmsplice)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(utimensat, FEXWasmGuestUtimensat);
#else
    REGISTER_SYSCALL_IMPL_X64(utimensat, SyscallPassthrough4<SYSCALL_DEF(utimensat)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(fallocate, FEXWasmGuestFallocate64);
    REGISTER_SYSCALL_IMPL_X64(timerfd_settime, FEXWasmGuestTimerfdSettime);
    REGISTER_SYSCALL_IMPL_X64(timerfd_gettime, FEXWasmGuestTimerfdGettime);
#else
    REGISTER_SYSCALL_IMPL_X64(fallocate, SyscallPassthrough4<SYSCALL_DEF(fallocate)>);
    REGISTER_SYSCALL_IMPL_X64(timerfd_settime, SyscallPassthrough4<SYSCALL_DEF(timerfd_settime)>);
    REGISTER_SYSCALL_IMPL_X64(timerfd_gettime, SyscallPassthrough2<SYSCALL_DEF(timerfd_gettime)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(
      preadv, [](FEXCore::Core::CpuStateFrame* Frame, uint64_t FD, uint64_t IOV, uint64_t Count, uint64_t PositionLow, uint64_t PositionHigh) -> uint64_t {
        if (Count > 1024) {
          return static_cast<uint64_t>(-EINVAL);
        }
        int64_t Position {};
        FEXWasmGuestVectorOffsetFromRaw(PositionLow, PositionHigh, 64, &Position);
        return FEXWasmGuestPreadv(Frame, FD, IOV, static_cast<uint32_t>(Count), Position, 64);
      });
    REGISTER_SYSCALL_IMPL_X64(pwritev,
                              [](FEXCore::Core::CpuStateFrame* Frame, uint64_t FD, uint64_t IOV, uint64_t Count, uint64_t PositionLow,
                                 uint64_t PositionHigh) -> uint64_t {
                                if (Count > 1024) {
                                  return static_cast<uint64_t>(-EINVAL);
                                }
                                int64_t Position {};
                                FEXWasmGuestVectorOffsetFromRaw(PositionLow, PositionHigh, 64, &Position);
                                return FEXWasmGuestPwritev(Frame, FD, IOV, static_cast<uint32_t>(Count), Position, 64);
                              });
#else
    REGISTER_SYSCALL_IMPL_X64(preadv, SyscallPassthrough5<SYSCALL_DEF(preadv)>);
    REGISTER_SYSCALL_IMPL_X64(pwritev, SyscallPassthrough5<SYSCALL_DEF(pwritev)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(rt_tgsigqueueinfo, FEXWasmGuestTgsigqueueinfo64);
#else
    REGISTER_SYSCALL_IMPL_X64(rt_tgsigqueueinfo, SyscallPassthrough4<SYSCALL_DEF(rt_tgsigqueueinfo)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(recvmmsg, FEXWasmGuestRecvMMsg64);
    REGISTER_SYSCALL_IMPL_X64(clock_adjtime, FEXWasmGuestClockAdjtime64);
#else
    REGISTER_SYSCALL_IMPL_X64(recvmmsg, SyscallPassthrough5<SYSCALL_DEF(recvmmsg)>);
    REGISTER_SYSCALL_IMPL_X64(clock_adjtime, SyscallPassthrough2<SYSCALL_DEF(clock_adjtime)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(sendmmsg, FEXWasmGuestSendMMsg64);
#else
    REGISTER_SYSCALL_IMPL_X64(sendmmsg, SyscallPassthrough4<SYSCALL_DEF(sendmmsg)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(process_vm_readv, FEXWasmGuestProcessVMReadv);
    REGISTER_SYSCALL_IMPL_X64(process_vm_writev, FEXWasmGuestProcessVMWritev);
#else
    REGISTER_SYSCALL_IMPL_X64(process_vm_readv, SyscallPassthrough6<SYSCALL_DEF(process_vm_readv)>);
    REGISTER_SYSCALL_IMPL_X64(process_vm_writev, SyscallPassthrough6<SYSCALL_DEF(process_vm_writev)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(preadv2,
                              [](FEXCore::Core::CpuStateFrame* Frame, uint64_t FD, uint64_t GuestIOV, uint32_t Count, uint64_t PositionLow,
                                 uint64_t PositionHigh, uint32_t Flags) -> uint64_t {
                                int64_t Offset {};
                                const int OffsetError = FEXWasmGuestVectorOffsetFromRaw(PositionLow, PositionHigh, 64, &Offset);
                                if (OffsetError != 0) {
                                  return static_cast<uint64_t>(OffsetError);
                                }
                                return FEXWasmGuestPreadv2(Frame, FD, GuestIOV, Count, Offset, Flags, 64);
                              });
    REGISTER_SYSCALL_IMPL_X64(pwritev2,
                              [](FEXCore::Core::CpuStateFrame* Frame, uint64_t FD, uint64_t GuestIOV, uint32_t Count, uint64_t PositionLow,
                                 uint64_t PositionHigh, uint32_t Flags) -> uint64_t {
                                int64_t Offset {};
                                const int OffsetError = FEXWasmGuestVectorOffsetFromRaw(PositionLow, PositionHigh, 64, &Offset);
                                if (OffsetError != 0) {
                                  return static_cast<uint64_t>(OffsetError);
                                }
                                return FEXWasmGuestPwritev2(Frame, FD, GuestIOV, Count, Offset, Flags, 64);
                              });
#else
    REGISTER_SYSCALL_IMPL_X64(preadv2, SyscallPassthrough6<SYSCALL_DEF(preadv2)>);
    REGISTER_SYSCALL_IMPL_X64(pwritev2, SyscallPassthrough6<SYSCALL_DEF(pwritev2)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(
      io_pgetevents, [](FEXCore::Core::CpuStateFrame* Frame, uint64_t ctx, int64_t min_nr, int64_t nr, uint64_t events,
                        uint64_t timeout, uint64_t usig) -> uint64_t {
        return FEXWasmGuestIoPgetevents(Frame, ctx, min_nr, nr, events, timeout, usig, true, false);
      });
#else
    REGISTER_SYSCALL_IMPL_X64(io_pgetevents, SyscallPassthrough6<SYSCALL_DEF(io_pgetevents)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(pidfd_send_signal, FEXWasmGuestPidfdSendSignal64);
#else
    REGISTER_SYSCALL_IMPL_X64(pidfd_send_signal, SyscallPassthrough4<SYSCALL_DEF(pidfd_send_signal)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X64(process_madvise, FEXWasmGuestProcessMadvise64);
#else
    REGISTER_SYSCALL_IMPL_X64(process_madvise, SyscallPassthrough5<SYSCALL_DEF(process_madvise)>);
#endif
    REGISTER_SYSCALL_IMPL_X64(fadvise64, SyscallPassthrough4<SYSCALL_DEF(fadvise64)>);
    if (Handler->IsHostKernelVersionAtLeast(6, 5, 0)) {
#if ARCHITECTURE_wasm64
      REGISTER_SYSCALL_IMPL_X64(cachestat, FEXWasmGuestCachestat64);
#else
      REGISTER_SYSCALL_IMPL_X64(cachestat, SyscallPassthrough4<SYSCALL_DEF(cachestat)>);
#endif
    } else {
      REGISTER_SYSCALL_IMPL_X64(cachestat, UnimplementedSyscallSafe);
    }
    if (Handler->IsHostKernelVersionAtLeast(6, 6, 0)) {
#if ARCHITECTURE_wasm64
      REGISTER_SYSCALL_IMPL_X64(fchmodat2, FEXWasmGuestFchmodat2_64);
#else
      REGISTER_SYSCALL_IMPL_X64(fchmodat2, SyscallPassthrough4<SYSCALL_DEF(fchmodat2)>);
#endif
    } else {
      REGISTER_SYSCALL_IMPL_X64(fchmodat2, UnimplementedSyscallSafe);
    }
  }
} // namespace x64

namespace x32 {
  void RegisterPassthrough(FEX::HLE::SyscallHandler* Handler) {
    RegisterCommon(Handler);
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(
      pidfd_send_signal, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t PidFD, std::int32_t Signal,
                            std::uint32_t GuestInfo, std::uint32_t Flags) -> std::uint64_t {
        return FEXWasmGuestPidfdSendSignal32(Frame, PidFD, Signal, static_cast<std::uint64_t>(GuestInfo), Flags);
      });
    if (Handler->IsHostKernelVersionAtLeast(6, 5, 0)) {
      REGISTER_SYSCALL_IMPL_X32(
        cachestat, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t FD, std::uint32_t GuestRange,
                      std::uint32_t GuestStats, std::uint32_t Flags) -> std::uint64_t {
          return FEXWasmGuestCachestat32(Frame, FD, GuestRange, GuestStats, Flags);
        });
    } else {
      REGISTER_SYSCALL_IMPL_X32(cachestat, UnimplementedSyscallSafe);
    }
#endif
    REGISTER_SYSCALL_IMPL_X32(getuid32, SyscallPassthrough0<SYSCALL_DEF(getuid)>);
    REGISTER_SYSCALL_IMPL_X32(getgid32, SyscallPassthrough0<SYSCALL_DEF(getgid)>);
    REGISTER_SYSCALL_IMPL_X32(geteuid32, SyscallPassthrough0<SYSCALL_DEF(geteuid)>);
    REGISTER_SYSCALL_IMPL_X32(getegid32, SyscallPassthrough0<SYSCALL_DEF(getegid)>);
    REGISTER_SYSCALL_IMPL_X32(setreuid32, SyscallPassthrough2<SYSCALL_DEF(setreuid)>);
    REGISTER_SYSCALL_IMPL_X32(setregid32, SyscallPassthrough2<SYSCALL_DEF(setregid)>);
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(getgroups32, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Count, uint32_t GuestGroups) -> uint64_t {
      return FEXWasmGuestGetgroups64(Frame, Count, GuestGroups);
    });
    REGISTER_SYSCALL_IMPL_X32(setgroups32, [](FEXCore::Core::CpuStateFrame* Frame, int32_t Count, uint32_t GuestGroups) -> uint64_t {
      return FEXWasmGuestSetgroups64(Frame, static_cast<uint32_t>(Count), GuestGroups);
    });
#else
    REGISTER_SYSCALL_IMPL_X32(getgroups32, SyscallPassthrough2<SYSCALL_DEF(getgroups)>);
    REGISTER_SYSCALL_IMPL_X32(setgroups32, SyscallPassthrough2<SYSCALL_DEF(setgroups)>);
#endif
    REGISTER_SYSCALL_IMPL_X32(fchown32, SyscallPassthrough3<SYSCALL_DEF(fchown)>);
    REGISTER_SYSCALL_IMPL_X32(setresuid32, SyscallPassthrough3<SYSCALL_DEF(setresuid)>);
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(
      getresuid32, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t RealUID, uint32_t EffectiveUID, uint32_t SavedUID) -> uint64_t {
        return FEXWasmGuestGetresuid64(Frame, RealUID, EffectiveUID, SavedUID);
      });
#else
    REGISTER_SYSCALL_IMPL_X32(getresuid32, SyscallPassthrough3<SYSCALL_DEF(getresuid)>);
#endif
    REGISTER_SYSCALL_IMPL_X32(setresgid32, SyscallPassthrough3<SYSCALL_DEF(setresgid)>);
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(
      getresgid32, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t RealGID, uint32_t EffectiveGID, uint32_t SavedGID) -> uint64_t {
        return FEXWasmGuestGetresgid64(Frame, RealGID, EffectiveGID, SavedGID);
      });
#else
    REGISTER_SYSCALL_IMPL_X32(getresgid32, SyscallPassthrough3<SYSCALL_DEF(getresgid)>);
#endif
    REGISTER_SYSCALL_IMPL_X32(setuid32, SyscallPassthrough1<SYSCALL_DEF(setuid)>);
    REGISTER_SYSCALL_IMPL_X32(setgid32, SyscallPassthrough1<SYSCALL_DEF(setgid)>);
    REGISTER_SYSCALL_IMPL_X32(setfsuid32, SyscallPassthrough1<SYSCALL_DEF(setfsuid)>);
    REGISTER_SYSCALL_IMPL_X32(setfsgid32, SyscallPassthrough1<SYSCALL_DEF(setfsgid)>);
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(sendfile64, FEXWasmGuestSendfile64X32);
#else
    REGISTER_SYSCALL_IMPL_X32(sendfile64, SyscallPassthrough4<SYSCALL_DEF(sendfile)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(clock_gettime64, FEXWasmGuestClockGettime);
    REGISTER_SYSCALL_IMPL_X32(clock_getres_time64, FEXWasmGuestClockGetres);
#else
    REGISTER_SYSCALL_IMPL_X32(clock_gettime64, SyscallPassthrough2<SYSCALL_DEF(clock_gettime)>);
    REGISTER_SYSCALL_IMPL_X32(clock_getres_time64, SyscallPassthrough2<SYSCALL_DEF(clock_getres)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(clock_settime64, FEXWasmGuestClockSettime64);
#else
    REGISTER_SYSCALL_IMPL_X32(clock_settime64, SyscallPassthrough2<SYSCALL_DEF(clock_settime)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(clock_adjtime64, FEXWasmGuestClockAdjtime64);
#else
    REGISTER_SYSCALL_IMPL_X32(clock_adjtime64, SyscallPassthrough2<SYSCALL_DEF(clock_adjtime)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(clock_nanosleep_time64, FEXWasmGuestClockNanosleep);
#else
    REGISTER_SYSCALL_IMPL_X32(clock_nanosleep_time64, SyscallPassthrough4<SYSCALL_DEF(clock_nanosleep)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(timer_gettime64, [](FEXCore::Core::CpuStateFrame* Frame, int32_t TimerID, uint32_t GuestCurrentValue) -> uint64_t {
      return FEXWasmGuestTimerGettime(Frame, TimerID, GuestCurrentValue);
    });
    REGISTER_SYSCALL_IMPL_X32(
      timer_settime64,
      [](FEXCore::Core::CpuStateFrame* Frame, int32_t TimerID, int32_t Flags, uint32_t GuestNewValue, uint32_t GuestOldValue) -> uint64_t {
        return FEXWasmGuestTimerSettime(Frame, TimerID, Flags, GuestNewValue, GuestOldValue);
      });
    REGISTER_SYSCALL_IMPL_X32(timerfd_gettime64, [](FEXCore::Core::CpuStateFrame* Frame, int32_t FD, uint32_t GuestCurrentValue) -> uint64_t {
      return FEXWasmGuestTimerfdGettime(Frame, FD, GuestCurrentValue);
    });
    REGISTER_SYSCALL_IMPL_X32(
      timerfd_settime64, [](FEXCore::Core::CpuStateFrame* Frame, int32_t FD, int32_t Flags, uint32_t GuestNewValue, uint32_t GuestOldValue) -> uint64_t {
        return FEXWasmGuestTimerfdSettime(Frame, FD, Flags, GuestNewValue, GuestOldValue);
      });
#else
    REGISTER_SYSCALL_IMPL_X32(timer_gettime64, SyscallPassthrough2<SYSCALL_DEF(timer_gettime)>);
    REGISTER_SYSCALL_IMPL_X32(timer_settime64, SyscallPassthrough4<SYSCALL_DEF(timer_settime)>);
    REGISTER_SYSCALL_IMPL_X32(timerfd_gettime64, SyscallPassthrough2<SYSCALL_DEF(timerfd_gettime)>);
    REGISTER_SYSCALL_IMPL_X32(timerfd_settime64, SyscallPassthrough4<SYSCALL_DEF(timerfd_settime)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(
      utimensat_time64, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t DirFD, std::uint32_t GuestPath,
                           std::uint32_t GuestTimes, std::int32_t Flags) -> std::uint64_t {
        return FEXWasmGuestUtimensat(Frame, DirFD, GuestPath, GuestTimes, Flags);
      });
#else
    REGISTER_SYSCALL_IMPL_X32(utimensat_time64, SyscallPassthrough4<SYSCALL_DEF(utimensat)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(
      ppoll_time64, [](FEXCore::Core::CpuStateFrame* Frame, std::uint32_t Fds, std::uint32_t Nfds, std::uint32_t Timeout,
                       std::uint32_t SignalMask, std::uint32_t SignalSetSize) -> std::uint64_t {
        return FEXWasmGuestPpoll64(Frame, Fds, Nfds, Timeout, SignalMask, SignalSetSize);
      });
#else
    REGISTER_SYSCALL_IMPL_X32(ppoll_time64, SyscallPassthrough5<SYSCALL_DEF(ppoll)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(
      io_pgetevents_time64, [](FEXCore::Core::CpuStateFrame* Frame, uint32_t ctx, int32_t min_nr, int32_t nr, uint32_t events,
                               uint32_t timeout, uint32_t usig) -> uint64_t {
        return FEXWasmGuestIoPgetevents(Frame, ctx, min_nr, nr, events, timeout, usig, true, true);
      });
#else
    REGISTER_SYSCALL_IMPL_X32(io_pgetevents_time64, SyscallPassthrough6<SYSCALL_DEF(io_pgetevents)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(process_madvise,
                              [](FEXCore::Core::CpuStateFrame* Frame, int32_t PidFD, uint32_t GuestIOV, uint32_t VLen, int32_t Advice,
                                 uint32_t Flags) -> uint64_t {
                                return FEXWasmGuestProcessMadvise32(Frame, PidFD, GuestIOV, VLen, Advice, Flags);
                              });
#else
    REGISTER_SYSCALL_IMPL_X32(process_madvise, SyscallPassthrough5<SYSCALL_DEF(process_madvise)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(
      mq_timedsend_time64, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t FD, std::uint32_t GuestMessage,
                              std::uint32_t MessageLength, std::uint32_t Priority, std::uint32_t GuestTimeout) -> std::uint64_t {
        return FEXWasmGuestMqTimedsend64(Frame, FD, GuestMessage, MessageLength, Priority, GuestTimeout);
      });
    REGISTER_SYSCALL_IMPL_X32(
      mq_timedreceive_time64, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t FD, std::uint32_t GuestMessage,
                                 std::uint32_t MessageCapacity, std::uint32_t GuestPriority,
                                 std::uint32_t GuestTimeout) -> std::uint64_t {
        return FEXWasmGuestMqTimedreceive64(Frame, FD, GuestMessage, MessageCapacity, GuestPriority, GuestTimeout);
      });
#else
    REGISTER_SYSCALL_IMPL_X32(mq_timedsend_time64, SyscallPassthrough5<SYSCALL_DEF(mq_timedsend)>);
    REGISTER_SYSCALL_IMPL_X32(mq_timedreceive_time64, SyscallPassthrough5<SYSCALL_DEF(mq_timedreceive)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(semtimedop_time64, FEXWasmGuestSemtimedop64);
#else
    REGISTER_SYSCALL_IMPL_X32(semtimedop_time64, SyscallPassthrough4<SYSCALL_DEF(semtimedop)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(futex_time64, FEXWasmGuestFutex);
#else
    REGISTER_SYSCALL_IMPL_X32(futex_time64, SyscallPassthrough6<SYSCALL_DEF(futex)>);
#endif
#if ARCHITECTURE_wasm64
    REGISTER_SYSCALL_IMPL_X32(sched_rr_get_interval_time64, [](FEXCore::Core::CpuStateFrame* Frame, pid_t Pid,
                                                                std::uint32_t GuestInterval) -> std::uint64_t {
      return FEXWasmGuestSchedRRGetInterval(Frame, Pid, GuestInterval);
    });
#else
    REGISTER_SYSCALL_IMPL_X32(sched_rr_get_interval_time64, SyscallPassthrough2<SYSCALL_DEF(sched_rr_get_interval)>);
#endif
#if ARCHITECTURE_wasm64
    if (Handler->IsHostKernelVersionAtLeast(6, 6, 0)) {
      REGISTER_SYSCALL_IMPL_X32(
        fchmodat2, [](FEXCore::Core::CpuStateFrame* Frame, std::int32_t DirFD, std::uint32_t GuestPath,
                      std::uint32_t Mode, std::int32_t Flags) -> std::uint64_t {
          return FEXWasmGuestFchmodat2_64(Frame, DirFD, static_cast<std::uint64_t>(GuestPath), Mode, Flags);
        });
    } else {
      REGISTER_SYSCALL_IMPL_X32(fchmodat2, UnimplementedSyscallSafe);
    }
#endif
  }
} // namespace x32
} // namespace FEX::HLE
