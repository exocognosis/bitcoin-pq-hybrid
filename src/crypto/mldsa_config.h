// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

/* mldsa-native build configuration: deterministic core APIs only (no
 * randombytes), ML-DSA-44 and ML-DSA-87 built as two multi-level objects with
 * the "mldsa" namespace prefix (symbols mldsa44_*, mldsa87_*; level-independent
 * code, including the assembly backends, as mldsa_*).
 * MLD_CONFIG_PARAMETER_SET and MLD_CONFIG_MULTILEVEL_{WITH,NO}_SHARED are
 * supplied per-object on the compiler command line.
 *
 * Native backends (CMake option WITH_MLDSA_NATIVE_BACKEND) are selected with
 * BITCOIN_MLDSA_NATIVE_BACKEND, also supplied by CMake for the mldsa objects
 * only:
 * - AArch64: NEON arithmetic + Keccak backends. NEON is baseline on AArch64,
 *   so the default compile-time capability check is used.
 * - x86-64: AVX2 arithmetic + Keccak-x4 backends (pure assembly, no
 *   intrinsics), enabled without -mavx2 so the portable C code is not
 *   auto-vectorised with AVX2, and dispatched at run time by the CPUID/XGETBV
 *   check below (like src/crypto/sha256.cpp). A CPU without AVX2 (or an OS
 *   that does not save YMM state) falls back to the portable C path. */
#ifndef BITCOIN_CRYPTO_MLDSA_CONFIG_H
#define BITCOIN_CRYPTO_MLDSA_CONFIG_H

#define MLD_CONFIG_NAMESPACE_PREFIX mldsa
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NO_RANDOMIZED_API

/* Put the large signing/keygen buffers on the heap. On the stack, ML-DSA-87
 * needs ~100 KiB in unoptimized builds, which overflows the 128 KiB default
 * thread stack on musl when an RPC/wallet thread signs. mldsa-native zeroizes
 * each buffer before MLD_CUSTOM_FREE and handles a NULL allocation. */
#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Defined in crypto/mldsa.cpp: 64-byte aligned, returns NULL on failure.
 * (The C sources build as C99, which has no aligned_alloc.) */
void* bitcoin_mldsa_alloc(size_t size);
void bitcoin_mldsa_free(void* ptr);
#ifdef __cplusplus
}
#endif
#define MLD_CUSTOM_ALLOC(v, T, N) T* (v) = (T*)bitcoin_mldsa_alloc(sizeof(T) * (N))
#define MLD_CUSTOM_FREE(v, T, N) bitcoin_mldsa_free(v)
#endif /* !__ASSEMBLER__ */

#if defined(BITCOIN_MLDSA_NATIVE_BACKEND)
#define MLD_CONFIG_USE_NATIVE_BACKEND_ARITH
#define MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202
/* Library defaults (resolved relative to mldsa-native's src/common.h). */
#define MLD_CONFIG_ARITH_BACKEND_FILE "native/meta.h"
#define MLD_CONFIG_FIPS202_BACKEND_FILE "fips202/native/auto.h"

#if defined(__x86_64__) || defined(__amd64__)
/* Same (empty) definition as mldsa-native's sys.h uses under __AVX2__, so a
 * -mavx2 / -march=native build does not trigger a redefinition. */
#define MLD_SYS_X86_64_AVX2
#define MLD_CONFIG_CUSTOM_CAPABILITY_FUNC
#if !defined(__ASSEMBLER__)
#include <cpuid.h>
#include <mldsa/mldsa/src/sys.h> /* mld_sys_cap; config-independent */

/* 0 = unknown, 1 = AVX2 usable, 2 = not usable. Racing first calls compute
 * the same value, and relaxed atomics keep that well-defined. */
static int bitcoin_mldsa_avx2_state;

static inline int bitcoin_mldsa_detect_avx2(void)
{
    unsigned int a, b, c, d;
    unsigned int xcr0_lo, xcr0_hi;
    if (!__get_cpuid(1, &a, &b, &c, &d)) return 0;
    /* OSXSAVE (bit 27) and AVX (bit 28) */
    if ((c & ((1u << 27) | (1u << 28))) != ((1u << 27) | (1u << 28))) return 0;
    /* XCR0: OS saves XMM (bit 1) and YMM (bit 2) state */
    __asm__ volatile("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0));
    (void)xcr0_hi;
    if ((xcr0_lo & 6u) != 6u) return 0;
    if (__get_cpuid_max(0, NULL) < 7) return 0;
    __cpuid_count(7, 0, a, b, c, d);
    return (b & (1u << 5)) != 0; /* AVX2 */
}

static inline int mld_sys_check_capability(mld_sys_cap cap)
{
    int state;
    if (cap != MLD_SYS_CAP_X86_64_AVX2) return 0;
    state = __atomic_load_n(&bitcoin_mldsa_avx2_state, __ATOMIC_RELAXED);
    if (state == 0) {
        state = bitcoin_mldsa_detect_avx2() ? 1 : 2;
        __atomic_store_n(&bitcoin_mldsa_avx2_state, state, __ATOMIC_RELAXED);
    }
    return state == 1;
}
#endif /* !__ASSEMBLER__ */
#endif /* x86-64 */
#endif /* BITCOIN_MLDSA_NATIVE_BACKEND */

#endif // BITCOIN_CRYPTO_MLDSA_CONFIG_H
