// SPDX-License-Identifier: MIT
#pragma once

#if ARCHITECTURE_wasm64
#include <asm/unistd.h>

// musl's syscall names still follow its older wasm32 table. Fill only names
// used by FEX that the platform UAPI exports under __NR_* spellings.
#if !defined(SYS_truncate) && defined(__NR_truncate)
#define SYS_truncate __NR_truncate
#endif
#if !defined(SYS_ftruncate) && defined(__NR_ftruncate)
#define SYS_ftruncate __NR_ftruncate
#endif

#if !defined(SYS_prlimit64) && defined(__NR_prlimit64)
#define SYS_prlimit64 __NR_prlimit64
#endif
#if !defined(SYS_prlimit_64) && defined(SYS_prlimit64)
#define SYS_prlimit_64 SYS_prlimit64
#endif

#if !defined(SYS_futex_wait) && defined(__NR_futex_wait)
#define SYS_futex_wait __NR_futex_wait
#endif
#if !defined(SYS_futex_wake) && defined(__NR_futex_wake)
#define SYS_futex_wake __NR_futex_wake
#endif
#if !defined(SYS_futex_requeue) && defined(__NR_futex_requeue)
#define SYS_futex_requeue __NR_futex_requeue
#endif

#if !defined(SYS_setxattrat) && defined(__NR_setxattrat)
#define SYS_setxattrat __NR_setxattrat
#endif
#if !defined(SYS_getxattrat) && defined(__NR_getxattrat)
#define SYS_getxattrat __NR_getxattrat
#endif
#if !defined(SYS_listxattrat) && defined(__NR_listxattrat)
#define SYS_listxattrat __NR_listxattrat
#endif
#if !defined(SYS_removexattrat) && defined(__NR_removexattrat)
#define SYS_removexattrat __NR_removexattrat
#endif

#if !defined(SYS_memfd_secret) && defined(__NR_memfd_secret)
#define SYS_memfd_secret __NR_memfd_secret
#endif

#if !defined(SYS_statmount) && defined(__NR_statmount)
#define SYS_statmount __NR_statmount
#endif
#if !defined(SYS_listmount) && defined(__NR_listmount)
#define SYS_listmount __NR_listmount
#endif
#if !defined(SYS_lsm_get_self_attr) && defined(__NR_lsm_get_self_attr)
#define SYS_lsm_get_self_attr __NR_lsm_get_self_attr
#endif
#if !defined(SYS_lsm_set_self_attr) && defined(__NR_lsm_set_self_attr)
#define SYS_lsm_set_self_attr __NR_lsm_set_self_attr
#endif
#if !defined(SYS_lsm_list_modules) && defined(__NR_lsm_list_modules)
#define SYS_lsm_list_modules __NR_lsm_list_modules
#endif
#if !defined(SYS_mseal) && defined(__NR_mseal)
#define SYS_mseal __NR_mseal
#endif
#if !defined(SYS_cachestat) && defined(__NR_cachestat)
#define SYS_cachestat __NR_cachestat
#endif
#if !defined(SYS_sendfile) && defined(__NR_sendfile)
#define SYS_sendfile __NR_sendfile
#endif
#if !defined(SYS_fadvise64) && defined(__NR_fadvise64)
#define SYS_fadvise64 __NR_fadvise64
#endif

#if !defined(SYS_pread_64) && defined(__NR_pread64)
#define SYS_pread_64 __NR_pread64
#endif
#if !defined(SYS_pwrite_64) && defined(__NR_pwrite64)
#define SYS_pwrite_64 __NR_pwrite64
#endif
#endif // ARCHITECTURE_wasm64
