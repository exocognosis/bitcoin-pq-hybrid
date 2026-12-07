// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_TEST_FUZZ_UTIL_HYBRID_H
#define BITCOIN_TEST_FUZZ_UTIL_HYBRID_H

#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <key_mldsa.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <uint256.h>
#include <util/check.h>

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

/** Fixed key pool shared by the P2MR fuzz targets: EC keys and ML-DSA keys (both parameter sets) with known secrets,
 *  derived deterministically from their index. Fuzz inputs refer to keys by index (descriptor placeholders, PSBT and
 *  signing choices) so that no input has to carry a 1312/2592-byte key, and every key can actually sign. The
 *  ECC context must be up (call from the target's init function). */
struct HybridKeyPool {
    static constexpr size_t N_EC{6};
    static constexpr size_t N_PQ{4};
    std::vector<CKey> ec;
    std::vector<XOnlyPubKey> ec_x;
    std::array<std::vector<std::shared_ptr<const CMLDSAKey>>, 2> pq; //!< [0] ML-DSA-44, [1] ML-DSA-87

    const std::shared_ptr<const CMLDSAKey>& PQ(bool is87, size_t i) const { return pq[is87 ? 1 : 0].at(i % N_PQ); }
};

inline const HybridKeyPool& HybridKeys()
{
    static const HybridKeyPool pool{[] {
        HybridKeyPool p;
        for (size_t i = 0; i < HybridKeyPool::N_EC; ++i) {
            uint256 secret;
            CSHA256().Write(reinterpret_cast<const unsigned char*>("fuzz/hybrid/ec"), 14).Write(reinterpret_cast<const unsigned char*>(&i), sizeof(i)).Finalize(secret.begin());
            CKey key;
            key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
            Assert(key.IsValid());
            p.ec_x.emplace_back(key.GetPubKey());
            p.ec.push_back(std::move(key));
        }
        for (const bool is87 : {false, true}) {
            for (size_t i = 0; i < HybridKeyPool::N_PQ; ++i) {
                uint256 xi;
                CSHA256().Write(reinterpret_cast<const unsigned char*>("fuzz/hybrid/pq"), 14).Write(reinterpret_cast<const unsigned char*>(&i), sizeof(i)).Write(reinterpret_cast<const unsigned char*>(&is87), 1).Finalize(xi.begin());
                auto key{CMLDSAKey::FromSeed(xi, is87 ? mldsa::ParamSet::MLDSA87 : mldsa::ParamSet::MLDSA44)};
                Assert(key.has_value());
                p.pq[is87 ? 1 : 0].push_back(std::make_shared<const CMLDSAKey>(std::move(*key)));
            }
        }
        return p;
    }()};
    return pool;
}

inline uint256 HybridPQKeyHash(const std::vector<unsigned char>& pq_pk)
{
    uint256 h;
    CSHA256().Write(pq_pk.data(), pq_pk.size()).Finalize(h.begin());
    return h;
}

/** Add an EC pool key to a signing provider: its secret, or (origin_only) only a key origin. */
inline void AddHybridECKey(FlatSigningProvider& provider, size_t i, bool origin_only)
{
    const CKey& key{HybridKeys().ec.at(i)};
    const CPubKey pub{key.GetPubKey()};
    if (origin_only) {
        KeyOriginInfo info;
        info.fingerprint[0] = static_cast<unsigned char>(i);
        info.path = {0x80000000U | static_cast<uint32_t>(i)};
        provider.origins.emplace(pub.GetID(), std::make_pair(pub, info));
    } else {
        provider.keys.emplace(pub.GetID(), key);
        provider.pubkeys.emplace(pub.GetID(), pub);
    }
}

/** Add an ML-DSA pool key to a signing provider: the key pair, or (origin_only) only a key origin. */
inline void AddHybridPQKey(FlatSigningProvider& provider, bool is87, size_t i, bool origin_only)
{
    const auto& key{HybridKeys().PQ(is87, i)};
    if (origin_only) {
        KeyOriginInfo info;
        info.fingerprint[1] = static_cast<unsigned char>(i);
        info.path = {0x80000000U | 9360U, 0x80000000U | static_cast<uint32_t>(i)};
        provider.mldsa_origins.emplace(key->GetPubKey(), info);
    } else {
        provider.mldsa_keys.emplace(HybridPQKeyHash(key->GetPubKey()), key);
    }
}

/** Build a P2MR tree from (script, leaf version) leaves at the given depths, exactly as mr() does (TaprootBuilder
 *  hashing, BIP 360 control blocks without internal key). nullopt if the depths do not form a complete tree. A
 *  single leaf at depth 0 gives a depth-0 tree (control block of 1 byte). */
inline std::optional<P2MRSpendData> BuildFuzzP2MRTree(const std::vector<std::pair<CScript, int>>& leaves, const std::vector<int>& depths)
{
    if (leaves.empty() || leaves.size() != depths.size()) return std::nullopt;
    TaprootBuilder builder;
    for (size_t i = 0; i < leaves.size(); ++i) {
        if (depths[i] < 0 || depths[i] > static_cast<int>(P2MR_CONTROL_MAX_NODE_COUNT)) return std::nullopt;
        builder.Add(depths[i], leaves[i].first, leaves[i].second, /*track=*/true);
        if (!builder.IsValid()) return std::nullopt;
    }
    if (!builder.IsComplete()) return std::nullopt;
    builder.Finalize(XOnlyPubKey::NUMS_H);
    const TaprootSpendData tap{builder.GetSpendData()};
    P2MRSpendData spend;
    spend.merkle_root = tap.merkle_root;
    for (const auto& [leaf, control_blocks] : tap.scripts) {
        for (const auto& cb : control_blocks) {
            std::vector<unsigned char> p2mr_cb{static_cast<unsigned char>(cb.at(0) | 1)};
            p2mr_cb.insert(p2mr_cb.end(), cb.begin() + TAPROOT_CONTROL_BASE_SIZE, cb.end());
            Assert(VerifyP2MRCommitment(p2mr_cb, spend.merkle_root, ComputeTapleafHash(leaf.second, leaf.first)));
            spend.scripts[leaf].insert(std::move(p2mr_cb));
        }
    }
    return spend;
}

/** Witness size as counted by Descriptor::MaxSatisfactionWeight / MaxSatSize: every item with its length prefix,
 *  without the item-count prefix. */
inline int64_t WitnessItemsSize(const std::vector<std::vector<unsigned char>>& stack)
{
    int64_t size{0};
    for (const auto& item : stack) size += GetSizeOfCompactSize(item.size()) + item.size();
    return size;
}

#endif // BITCOIN_TEST_FUZZ_UTIL_HYBRID_H
