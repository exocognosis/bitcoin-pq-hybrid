// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <crypto/mldsa.h>
#include <test/data/mldsa_kat.json.h>
#include <test/data/mldsa_python_vectors.json.h>
#include <test/util/common.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstddef>
#include <vector>

#ifndef WIN32
#include <pthread.h>
#endif

using namespace mldsa;

BOOST_FIXTURE_TEST_SUITE(mldsa_tests, BasicTestingSetup)

static std::vector<unsigned char> Unhex(const UniValue& v) { return ParseHex(v.get_str()); }

BOOST_AUTO_TEST_CASE(kat_verify)
{
    // NIST ACVP ML-DSA-sigVer-FIPS204, signatureInterface=external, preHash=pure (with context).
    UniValue kat;
    BOOST_REQUIRE(kat.read(json_tests::mldsa_kat));
    const std::pair<const char*, ParamSet> sets[]{{"MLDSA44", ParamSet::MLDSA44}, {"MLDSA87", ParamSet::MLDSA87}};
    for (const auto& [name, ps] : sets) {
        const UniValue& vecs{kat[name]};
        BOOST_REQUIRE(vecs.isArray());
        BOOST_CHECK_EQUAL(vecs.size(), 15U);
        size_t n_valid{0}, n_invalid{0};
        for (size_t i{0}; i < vecs.size(); ++i) {
            const UniValue& t{vecs[i]};
            const bool expected{t["valid"].get_bool()};
            expected ? ++n_valid : ++n_invalid;
            BOOST_CHECK_MESSAGE(VerifyWithContext(ps, Unhex(t["pk"]), Unhex(t["sig"]), Unhex(t["msg"]), Unhex(t["ctx"])) == expected,
                                name << " vector " << i);
        }
        BOOST_CHECK(n_valid > 0 && n_invalid > 0);
    }
}

BOOST_AUTO_TEST_CASE(param_from_size)
{
    BOOST_CHECK(ParamSetFromPubKeySize(1312) == ParamSet::MLDSA44);
    BOOST_CHECK(ParamSetFromPubKeySize(2592) == ParamSet::MLDSA87);
    BOOST_CHECK(!ParamSetFromPubKeySize(1952).has_value());
    BOOST_CHECK(!ParamSetFromPubKeySize(0).has_value());
    BOOST_CHECK_EQUAL(SigSize(ParamSet::MLDSA44), 2420U);
    BOOST_CHECK_EQUAL(SigSize(ParamSet::MLDSA87), 4627U);
}

BOOST_AUTO_TEST_CASE(roundtrip)
{
    const uint256 msg{uint256::FromHex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20").value()};
    const uint256 other{uint256::FromHex("ff02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20").value()};
    std::array<unsigned char, 32> seed{};
    for (ParamSet ps : {ParamSet::MLDSA44, ParamSet::MLDSA87}) {
        std::vector<unsigned char> sig, pk, sig2, pk2;
        BOOST_REQUIRE(SignForTest(ps, seed, msg, sig, pk));
        BOOST_CHECK_EQUAL(sig.size(), SigSize(ps));
        BOOST_CHECK(ParamSetFromPubKeySize(pk.size()) == ps);
        BOOST_CHECK(Verify(ps, pk, sig, msg));
        // Deterministic
        BOOST_REQUIRE(SignForTest(ps, seed, msg, sig2, pk2));
        BOOST_CHECK(sig == sig2 && pk == pk2);
        // Wrong message
        BOOST_CHECK(!Verify(ps, pk, sig, other));
        // Any flipped bit invalidates
        for (size_t pos : {size_t{0}, sig.size() / 2, sig.size() - 1}) {
            auto bad{sig};
            bad[pos] ^= 1;
            BOOST_CHECK(!Verify(ps, pk, bad, msg));
        }
        auto badpk{pk};
        badpk[7] ^= 0x80;
        BOOST_CHECK(!Verify(ps, badpk, sig, msg));
        // Size mismatches
        auto trunc{sig};
        trunc.pop_back();
        BOOST_CHECK(!Verify(ps, pk, trunc, msg));
        BOOST_CHECK(!Verify(ps, std::span{pk}.first(pk.size() - 1), sig, msg));
        // Wrong parameter set for the key
        const ParamSet wrong{ps == ParamSet::MLDSA44 ? ParamSet::MLDSA87 : ParamSet::MLDSA44};
        BOOST_CHECK(!Verify(wrong, pk, sig, msg));
        // Context is fixed: a signature made under a different context must not verify via Verify().
        BOOST_CHECK(!VerifyWithContext(ps, pk, sig, std::span{msg.begin(), 32}, std::span<const unsigned char>{}));
    }
}

BOOST_AUTO_TEST_CASE(mldsa_python_crosscheck)
{
    // Vectors from the functional test framework's pure-Python ML-DSA
    // (contrib/hybrid-vectors/mldsa_python_vectors.py): deterministic keygen from seed and
    // deterministic signing (rnd = 0^32, ctx = MLDSA_CONTEXT) must match SignForTest byte for byte.
    UniValue vectors;
    BOOST_REQUIRE(vectors.read(json_tests::mldsa_python_vectors));
    const std::pair<const char*, ParamSet> sets[]{{"MLDSA44", ParamSet::MLDSA44}, {"MLDSA87", ParamSet::MLDSA87}};
    for (const auto& [name, ps] : sets) {
        const UniValue& vecs{vectors[name]};
        BOOST_REQUIRE(vecs.isArray());
        BOOST_CHECK_EQUAL(vecs.size(), 3U);
        for (size_t i{0}; i < vecs.size(); ++i) {
            const UniValue& t{vecs[i]};
            const auto seed{Unhex(t["seed"])};
            const auto msg_bytes{Unhex(t["msg"])};
            BOOST_REQUIRE_EQUAL(seed.size(), 32U);
            BOOST_REQUIRE_EQUAL(msg_bytes.size(), 32U);
            const uint256 msg{msg_bytes};
            std::vector<unsigned char> sig, pk;
            BOOST_REQUIRE(SignForTest(ps, std::span<const unsigned char, 32>{seed.data(), 32}, msg, sig, pk));
            BOOST_CHECK_MESSAGE(pk == Unhex(t["pk"]), name << " vector " << i << " pk");
            BOOST_CHECK_MESSAGE(sig == Unhex(t["sig"]), name << " vector " << i << " sig");
            BOOST_CHECK(Verify(ps, Unhex(t["pk"]), Unhex(t["sig"]), msg));
        }
    }
}

BOOST_AUTO_TEST_CASE(keygen_matches_signfortest)
{
    for (const auto ps : {ParamSet::MLDSA44, ParamSet::MLDSA87}) {
        const uint256 seed{uint256::FromHex("0102030405060708091011121314151617181920212223242526272829303132").value()};
        std::vector<unsigned char> sig, pk_ref, pk;
        std::vector<unsigned char> sk(SecretKeySize(ps));
        BOOST_REQUIRE(SignForTest(ps, std::span<const unsigned char, 32>{seed.begin(), 32}, uint256::ONE, sig, pk_ref));
        BOOST_REQUIRE(KeyGenFromSeed(ps, std::span<const unsigned char, 32>{seed.begin(), 32}, pk, sk));
        BOOST_CHECK(pk == pk_ref);
        BOOST_CHECK(!sk.empty());
    }
}

BOOST_AUTO_TEST_CASE(sign_verify_explicit_rnd)
{
    for (const auto ps : {ParamSet::MLDSA44, ParamSet::MLDSA87}) {
        const uint256 seed{uint256::FromHex("a1a2a3a4a5a6a7a8a9b0b1b2b3b4b5b6b7b8b9c0c1c2c3c4c5c6c7c8c9d0d1d2").value()};
        std::vector<unsigned char> pk, s1, s2;
        std::vector<unsigned char> sk(SecretKeySize(ps));
        BOOST_REQUIRE(KeyGenFromSeed(ps, std::span<const unsigned char, 32>{seed.begin(), 32}, pk, sk));
        const uint256 msg{uint256::FromHex("0000000000000000000000000000000000000000000000000000000000000042").value()};
        std::array<unsigned char, 32> rnd1{}, rnd2{};
        rnd2[0] = 1;
        BOOST_REQUIRE(Sign(ps, sk, msg, rnd1, s1));
        BOOST_REQUIRE(Sign(ps, sk, msg, rnd2, s2));
        BOOST_CHECK(s1 != s2);
        std::vector<unsigned char> s3;
        BOOST_REQUIRE(Sign(ps, sk, msg, rnd1, s3));
        BOOST_CHECK(s1 == s3);
        BOOST_CHECK(Verify(ps, pk, s1, msg));
        BOOST_CHECK(Verify(ps, pk, s2, msg));
        // Wrong-size secret key is rejected.
        std::vector<unsigned char> bad(sk.begin(), sk.end() - 1);
        BOOST_CHECK(!Sign(ps, bad, msg, rnd1, s1));
        BOOST_CHECK(!KeyGenFromSeed(ps, std::span<const unsigned char, 32>{seed.begin(), 32}, pk, bad));
    }
}

BOOST_AUTO_TEST_CASE(sign_deterministic_matches_python)
{
    UniValue vectors;
    BOOST_REQUIRE(vectors.read(json_tests::mldsa_python_vectors));
    const std::pair<const char*, ParamSet> sets[]{{"MLDSA44", ParamSet::MLDSA44}, {"MLDSA87", ParamSet::MLDSA87}};
    for (const auto& [name, ps] : sets) {
        const UniValue& vecs{vectors[name]};
        for (size_t i{0}; i < vecs.size(); ++i) {
            const UniValue& t{vecs[i]};
            const auto seed{Unhex(t["seed"])};
            const uint256 msg{Unhex(t["msg"])};
            std::vector<unsigned char> pk, sig;
            std::vector<unsigned char> sk(SecretKeySize(ps));
            BOOST_REQUIRE(KeyGenFromSeed(ps, std::span<const unsigned char, 32>{seed.data(), 32}, pk, sk));
            BOOST_REQUIRE(Sign(ps, sk, msg, std::array<unsigned char, 32>{}, sig));
            BOOST_CHECK(pk == Unhex(t["pk"]));
            BOOST_CHECK(sig == Unhex(t["sig"]));
        }
    }
}

#ifndef WIN32
namespace {
void* SignOnSmallStack(void* arg)
{
    bool& ok{*static_cast<bool*>(arg)};
    ok = true;
    for (const auto ps : {ParamSet::MLDSA44, ParamSet::MLDSA87}) {
        const uint256 seed{uint256::FromHex("a1a2a3a4a5a6a7a8a9b0b1b2b3b4b5b6b7b8b9c0c1c2c3c4c5c6c7c8c9d0d1d2").value()};
        std::vector<unsigned char> pk, sig;
        std::vector<unsigned char> sk(SecretKeySize(ps));
        const uint256 msg{uint256::ONE};
        ok = ok && KeyGenFromSeed(ps, std::span<const unsigned char, 32>{seed.begin(), 32}, pk, sk) &&
             Sign(ps, sk, msg, std::array<unsigned char, 32>{}, sig) && Verify(ps, pk, sig, msg);
    }
    return nullptr;
}
} // namespace

// musl gives new threads a 128 KiB stack by default, and RPC/wallet threads
// sign with ML-DSA-87. The large mldsa-native buffers must live on the heap.
BOOST_AUTO_TEST_CASE(sign_on_musl_sized_thread_stack)
{
    // Sanitizer instrumentation inflates stack frames, so give those builds more room.
#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(memory_sanitizer) || __has_feature(thread_sanitizer)
#define MLDSA_TEST_SANITIZED
#endif
#endif
#ifdef MLDSA_TEST_SANITIZED
    constexpr size_t STACK_SIZE{1024 * 1024};
#else
    constexpr size_t STACK_SIZE{128 * 1024};
#endif
    pthread_attr_t attr;
    BOOST_REQUIRE_EQUAL(pthread_attr_init(&attr), 0);
    BOOST_REQUIRE_EQUAL(pthread_attr_setstacksize(&attr, STACK_SIZE), 0);
    bool ok{false};
    pthread_t thread;
    BOOST_REQUIRE_EQUAL(pthread_create(&thread, &attr, SignOnSmallStack, &ok), 0);
    BOOST_REQUIRE_EQUAL(pthread_join(thread, nullptr), 0);
    pthread_attr_destroy(&attr);
    BOOST_CHECK(ok);
}
#endif // WIN32

BOOST_AUTO_TEST_SUITE_END()
