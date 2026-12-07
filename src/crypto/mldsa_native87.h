// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_CRYPTO_MLDSA_NATIVE87_H
#define BITCOIN_CRYPTO_MLDSA_NATIVE87_H

// Second inclusion of the vendored mldsa-native header, for the ML-DSA-87 build. crypto/mldsa.cpp includes the
// header directly for ML-DSA-44 first; this wrapper lets it include the header again for ML-DSA-87 without a
// repeated #include line in one file (which include-what-you-use would remove).
#undef MLD_H
#undef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 87
#include <mldsa/mldsa/mldsa_native.h> // IWYU pragma: export

#endif // BITCOIN_CRYPTO_MLDSA_NATIVE87_H
