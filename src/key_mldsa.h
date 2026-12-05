// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_KEY_MLDSA_H
#define BITCOIN_KEY_MLDSA_H

#include <crypto/mldsa.h>
#include <support/allocators/secure.h>
#include <uint256.h>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

class CKey;

/** ML-DSA secret key bytes; locked, non-swappable memory, cleansed on free. */
using MLDSASecretKey = std::vector<unsigned char, secure_allocator<unsigned char>>;

/** Provisional BIP32 purpose for ML-DSA keys (spec 5.5): m/9360'/... Every step is hardened. */
static constexpr uint32_t MLDSA_BIP32_PURPOSE{9360};
/** Parameter-set domain separation bytes mixed into the seed derivation. */
static constexpr unsigned char MLDSA_PARAM_BYTE_44{0x2c};
static constexpr unsigned char MLDSA_PARAM_BYTE_87{0x57};

/** xi = TaggedHash("MLDSA/seed")(privkey32 || param_byte). Requires a valid key. */
uint256 DeriveMLDSASeed(const CKey& hardened_child, mldsa::ParamSet ps);

/** An ML-DSA key pair derived from a BIP32 child key. */
class CMLDSAKey
{
    mldsa::ParamSet m_ps{mldsa::ParamSet::MLDSA44};
    std::vector<unsigned char> m_pk;
    MLDSASecretKey m_sk;
    MLDSASecretKey m_seed; //!< The 32-byte KeyGen seed xi the pair was generated from

    CMLDSAKey() = default;

public:
    /** The caller (descriptor layer) guarantees hardened_child is the result of an all-hardened path.
     *  Returns nullopt if the key is invalid or keygen fails. */
    static std::optional<CMLDSAKey> FromBIP32(const CKey& hardened_child, mldsa::ParamSet ps);
    /** Rebuild a key pair from its 32-byte KeyGen seed xi (as returned by GetSeed()). nullopt if keygen fails. */
    static std::optional<CMLDSAKey> FromSeed(std::span<const unsigned char> xi, mldsa::ParamSet ps);

    CMLDSAKey(const CMLDSAKey&) = delete;
    CMLDSAKey& operator=(const CMLDSAKey&) = delete;
    CMLDSAKey(CMLDSAKey&& other) noexcept;
    CMLDSAKey& operator=(CMLDSAKey&& other) noexcept;
    ~CMLDSAKey();

    mldsa::ParamSet GetParamSet() const { return m_ps; }
    const std::vector<unsigned char>& GetPubKey() const { return m_pk; }
    bool IsEmptySecret() const { return m_sk.empty(); }
    /** The KeyGen seed xi: secret, equivalent to the secret key (wallets persist it instead of the secret key). */
    std::span<const unsigned char> GetSeed() const { return m_seed; }

    /** Hedged by default; deterministic only when rnd is supplied. False if the secret is gone. */
    bool Sign(const uint256& msg, std::vector<unsigned char>& sig,
              std::optional<std::array<unsigned char, 32>> rnd = std::nullopt) const;

private:
    void Wipe();
};

#endif // BITCOIN_KEY_MLDSA_H
