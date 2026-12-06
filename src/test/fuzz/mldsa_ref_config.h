// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

/* Configuration of the SECOND copy of mldsa-native that is linked into the fuzz binary only, as the reference side
 * of the mldsa_backend_diff target: always portable C (never a native backend, whatever WITH_MLDSA_NATIVE_BACKEND
 * says), deterministic core APIs only, ML-DSA-44 and ML-DSA-87 as two multi-level objects with the "mldsa_ref"
 * namespace prefix (symbols mldsa_ref44_*, mldsa_ref87_*, level-independent code as mldsa_ref_*), so it can never
 * collide with the production build (mldsa44_*, mldsa87_*, mldsa_*).
 * MLD_CONFIG_PARAMETER_SET and MLD_CONFIG_MULTILEVEL_{WITH,NO}_SHARED are supplied per object by
 * src/test/fuzz/CMakeLists.txt. */
#ifndef BITCOIN_TEST_FUZZ_MLDSA_REF_CONFIG_H
#define BITCOIN_TEST_FUZZ_MLDSA_REF_CONFIG_H

#define MLD_CONFIG_NAMESPACE_PREFIX mldsa_ref
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NO_RANDOMIZED_API

#if defined(MLD_CONFIG_USE_NATIVE_BACKEND_ARITH) || defined(MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202)
#error "the mldsa_ref fuzz build must stay portable C"
#endif

#endif // BITCOIN_TEST_FUZZ_MLDSA_REF_CONFIG_H
