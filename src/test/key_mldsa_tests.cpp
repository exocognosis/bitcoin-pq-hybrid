// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <crypto/mldsa.h>
#include <key.h>
#include <key_mldsa.h>
#include <test/data/mldsa_seed_vectors.json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <vector>

using namespace mldsa;

BOOST_FIXTURE_TEST_SUITE(key_mldsa_tests, BasicTestingSetup)

static std::vector<unsigned char> Unhex(const UniValue& v) { return ParseHex(v.get_str()); }

BOOST_AUTO_TEST_CASE(constants)
{
    BOOST_CHECK_EQUAL(MLDSA_BIP32_PURPOSE, 9360U);
    BOOST_CHECK_EQUAL(MLDSA_PARAM_BYTE_44, 0x2c);
    BOOST_CHECK_EQUAL(MLDSA_PARAM_BYTE_87, 0x57);
}

BOOST_AUTO_TEST_CASE(seed_vectors)
{
    UniValue vectors;
    BOOST_REQUIRE(vectors.read(json_tests::mldsa_seed_vectors));
    const std::pair<const char*, ParamSet> sets[]{{"MLDSA44", ParamSet::MLDSA44}, {"MLDSA87", ParamSet::MLDSA87}};
    for (const auto& [name, ps] : sets) {
        const UniValue& vecs{vectors[name]};
        BOOST_REQUIRE(vecs.isArray());
        BOOST_CHECK_EQUAL(vecs.size(), 3U);
        for (size_t i{0}; i < vecs.size(); ++i) {
            const auto priv{Unhex(vecs[i]["privkey"])};
            CKey key;
            key.Set(priv.begin(), priv.end(), true);
            BOOST_REQUIRE(key.IsValid());
            const uint256 xi{DeriveMLDSASeed(key, ps)};
            BOOST_CHECK_MESSAGE(std::vector<unsigned char>(xi.begin(), xi.end()) == Unhex(vecs[i]["xi"]), name << " " << i << " xi");
            const auto ck{CMLDSAKey::FromBIP32(key, ps)};
            BOOST_REQUIRE(ck.has_value());
            BOOST_CHECK(ck->GetParamSet() == ps);
            BOOST_CHECK_MESSAGE(ck->GetPubKey() == Unhex(vecs[i]["pk"]), name << " " << i << " pk");
            // The seed the wallet persists is xi, and it rebuilds the same key pair.
            BOOST_CHECK(std::ranges::equal(ck->GetSeed(), xi));
            const auto from_seed{CMLDSAKey::FromSeed(ck->GetSeed(), ps)};
            BOOST_REQUIRE(from_seed.has_value());
            BOOST_CHECK(from_seed->GetPubKey() == ck->GetPubKey());
            const uint256 msg{uint256::ONE};
            std::vector<unsigned char> sig;
            BOOST_REQUIRE(ck->Sign(msg, sig));
            BOOST_CHECK(Verify(ps, ck->GetPubKey(), sig, msg));
            std::vector<unsigned char> sig_h2;
            BOOST_REQUIRE(ck->Sign(msg, sig_h2));
            BOOST_CHECK(sig != sig_h2); // hedged signatures differ
            BOOST_CHECK(Verify(ps, ck->GetPubKey(), sig_h2, msg));
            std::vector<unsigned char> sig0;
            BOOST_REQUIRE(ck->Sign(msg, sig0, std::array<unsigned char, 32>{}));
            std::vector<unsigned char> sig1;
            BOOST_REQUIRE(ck->Sign(msg, sig1, std::array<unsigned char, 32>{}));
            BOOST_CHECK(sig0 == sig1);
        }
    }
    // Param byte separates the two sets; invalid key yields nullopt.
    CKey k;
    BOOST_CHECK(!CMLDSAKey::FromBIP32(k, ParamSet::MLDSA44).has_value());
}

BOOST_AUTO_TEST_CASE(secret_cleansed)
{
    CKey key;
    key.MakeNewKey(true);
    auto a{CMLDSAKey::FromBIP32(key, ParamSet::MLDSA44)};
    BOOST_REQUIRE(a.has_value());
    CMLDSAKey b{std::move(*a)};
    BOOST_CHECK(a->IsEmptySecret());
    BOOST_CHECK(!b.IsEmptySecret());
    std::vector<unsigned char> sig;
    BOOST_CHECK(!a->Sign(uint256::ONE, sig)); // moved-from cannot sign
    BOOST_CHECK(b.Sign(uint256::ONE, sig));
}

BOOST_AUTO_TEST_SUITE_END()
