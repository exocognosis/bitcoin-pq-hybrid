// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_TEST_FUZZ_MLDSA_REF_H
#define BITCOIN_TEST_FUZZ_MLDSA_REF_H

#include <crypto/mldsa.h>

#include <array>
#include <span>
#include <vector>

/** Reference ML-DSA (second, portable-C copy of mldsa-native, fuzz binary only; see mldsa_ref_config.h). Same
 *  gates and message framing as the production wrappers in crypto/mldsa.cpp. */
namespace mldsa_ref {

bool VerifyWithContext(mldsa::ParamSet ps, std::span<const unsigned char> pubkey, std::span<const unsigned char> sig,
                       std::span<const unsigned char> msg, std::span<const unsigned char> ctx);

/** Deterministic keygen from seed + deterministic signing (rnd = 0) of msg under ctx (pure ML-DSA). */
bool SignForTest(mldsa::ParamSet ps, std::span<const unsigned char, 32> seed, std::span<const unsigned char> msg,
                 std::span<const unsigned char> ctx, std::vector<unsigned char>& sig_out, std::vector<unsigned char>& pk_out);

} // namespace mldsa_ref

#endif // BITCOIN_TEST_FUZZ_MLDSA_REF_H
