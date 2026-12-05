// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_CRYPTO_MLDSA_H
#define BITCOIN_CRYPTO_MLDSA_H

#include <support/allocators/secure.h>
#include <uint256.h>

#include <cstddef>
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

/** FIPS 204 ML-DSA verification (vendored mldsa-native, portable C). */
namespace mldsa {

static constexpr size_t MLDSA44_PUBKEY_SIZE{1312};
static constexpr size_t MLDSA44_SIG_SIZE{2420};
static constexpr size_t MLDSA87_PUBKEY_SIZE{2592};
static constexpr size_t MLDSA87_SIG_SIZE{4627};

/** FIPS 204 context string used for all consensus verification (pure ML-DSA). */
static constexpr char MLDSA_CONTEXT[]{"BTC/P2MR/MLDSA/v1"};

enum class ParamSet { MLDSA44, MLDSA87 };

/** Map a public key size to its parameter set; nullopt if not 1312 or 2592. */
std::optional<ParamSet> ParamSetFromPubKeySize(size_t size);

size_t PubKeySize(ParamSet ps);
size_t SigSize(ParamSet ps);

/** Pure ML-DSA verify of a 32-byte message with context MLDSA_CONTEXT.
 *  Returns false on any size mismatch or invalid signature. */
bool Verify(ParamSet ps, std::span<const unsigned char> pubkey, std::span<const unsigned char> sig, const uint256& msg);

/** Pure ML-DSA verify with caller-supplied message and context (known-answer tests only). */
bool VerifyWithContext(ParamSet ps, std::span<const unsigned char> pubkey, std::span<const unsigned char> sig,
                       std::span<const unsigned char> msg, std::span<const unsigned char> ctx);

/** Test only: deterministic keygen from seed and deterministic signing (rnd = 32 zero bytes,
 *  FIPS 204 ML-DSA.Sign_internal over M' = 0x00 || len(ctx) || ctx || msg with ctx = MLDSA_CONTEXT). */
bool SignForTest(ParamSet ps, std::span<const unsigned char, 32> seed, const uint256& msg,
                 std::vector<unsigned char>& sig_out, std::vector<unsigned char>& pk_out);

/** ML-DSA secret key bytes (FIPS 204 skEncode); locked, non-swappable memory, cleansed on free. */
using SecretKey = std::vector<unsigned char, secure_allocator<unsigned char>>;

/** FIPS 204 ML-DSA.KeyGen_internal(xi). Returns false on failure. */
bool KeyGenFromSeed(ParamSet ps, std::span<const unsigned char, 32> xi, std::vector<unsigned char>& pk_out, SecretKey& sk_out);

/** Pure ML-DSA signature of a 32-byte message with context MLDSA_CONTEXT. rnd == nullopt gives the hedged
 *  variant with 32 bytes from GetStrongRandBytes; a supplied rnd (all zero = FIPS deterministic variant) makes
 *  signing deterministic. Returns false on wrong secret key size or failure. */
bool Sign(ParamSet ps, const SecretKey& sk, const uint256& msg, std::vector<unsigned char>& sig_out,
          std::optional<std::array<unsigned char, 32>> rnd = std::nullopt);

} // namespace mldsa

#endif // BITCOIN_CRYPTO_MLDSA_H
