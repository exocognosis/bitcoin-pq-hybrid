// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

/* mldsa-native build configuration: portable C only, deterministic core APIs
 * only (no randombytes), ML-DSA-44 and ML-DSA-87 built as two multi-level
 * objects with the "mldsa" namespace prefix (symbols mldsa44_*, mldsa87_*).
 * MLD_CONFIG_PARAMETER_SET and MLD_CONFIG_MULTILEVEL_{WITH,NO}_SHARED are
 * supplied per-object on the compiler command line. */
#ifndef BITCOIN_CRYPTO_MLDSA_CONFIG_H
#define BITCOIN_CRYPTO_MLDSA_CONFIG_H

#define MLD_CONFIG_NAMESPACE_PREFIX mldsa
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NO_RANDOMIZED_API

#endif // BITCOIN_CRYPTO_MLDSA_CONFIG_H
