// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <common/bip322.h>
#include <key_io.h>
#include <script/descriptor.h>
#include <script/signingprovider.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(bip322_tests, BasicTestingSetup)

namespace {
const std::string MR_XPRV{"xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U"};
const std::string MR_XPRV2{"xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc"};

// BIP-322 published vectors (P2WPKH).
const std::string P2WPKH_ADDR{"bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l"};
const std::string P2WPKH_WIF{"L3VFeEujGtevx9w18HD1fhRbCH67Az2dpCymeRE1SoPK6XQtaN2k"};
const std::string SIG_EMPTY{"AkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI="};
const std::string SIG_HELLO{"AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI="};

CScript SpkOf(const std::string& addr)
{
    const CTxDestination dest{DecodeDestination(addr)};
    BOOST_REQUIRE(IsValidDestination(dest));
    return GetScriptForDestination(dest);
}

std::string AcctKey(const std::string& xprv)
{
    CExtKey k{DecodeExtKey(xprv)};
    const CKeyID id{k.key.GetPubKey().GetID()};
    for (uint32_t step : {0x80000056U, 0x80000000U, 0x80000000U, 0U, 0U}) BOOST_REQUIRE(k.Derive(k, step));
    return "[" + HexStr(std::span{id}.first(4)) + "/86h/0h/0h/0/0]" + EncodeExtKey(k);
}

//! Expand a private mr() descriptor into its spk and a signing provider with all private keys.
CScript MrKeys(const std::string& desc_str, FlatSigningProvider& provider)
{
    FlatSigningProvider keys;
    std::string error;
    auto descs{Parse(desc_str, keys, error)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    std::vector<CScript> spks;
    BOOST_REQUIRE(descs[0]->Expand(0, keys, spks, provider));
    descs[0]->ExpandPrivate(0, keys, provider);
    BOOST_REQUIRE_EQUAL(spks.size(), 1U);
    return spks[0];
}

std::string Encode(const std::vector<std::vector<unsigned char>>& stack)
{
    DataStream ss;
    ss << stack;
    return EncodeBase64(ss);
}

std::vector<std::vector<unsigned char>> DecodeStack(const std::string& b64)
{
    auto raw{DecodeBase64(b64.starts_with("smp") ? b64.substr(3) : b64)};
    BOOST_REQUIRE(raw);
    std::vector<std::vector<unsigned char>> stack;
    SpanReader{*raw} >> stack;
    return stack;
}
} // namespace

BOOST_AUTO_TEST_CASE(message_hash_vectors)
{
    BOOST_CHECK_EQUAL(HexStr(BIP322MessageHash("")), "c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1");
    BOOST_CHECK_EQUAL(HexStr(BIP322MessageHash("Hello World")), "f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a");
}

BOOST_AUTO_TEST_CASE(to_spend_to_sign_shape)
{
    const CScript spk{SpkOf(P2WPKH_ADDR)};
    const auto to_spend{BIP322ToSpend(BIP322MessageHash("Hello World"), spk)};
    BOOST_CHECK_EQUAL(to_spend.version, 0);
    BOOST_CHECK_EQUAL(to_spend.nLockTime, 0U);
    BOOST_REQUIRE_EQUAL(to_spend.vin.size(), 1U);
    BOOST_CHECK(to_spend.vin[0].prevout.hash.ToUint256().IsNull());
    BOOST_CHECK_EQUAL(to_spend.vin[0].prevout.n, 0xFFFFFFFFU);
    BOOST_CHECK_EQUAL(to_spend.vin[0].nSequence, 0U);
    BOOST_CHECK_EQUAL(HexStr(to_spend.vin[0].scriptSig), "0020f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a");
    BOOST_REQUIRE_EQUAL(to_spend.vout.size(), 1U);
    BOOST_CHECK_EQUAL(to_spend.vout[0].nValue, 0);
    BOOST_CHECK(to_spend.vout[0].scriptPubKey == spk);
    const auto to_sign{BIP322ToSign(to_spend, {})};
    BOOST_CHECK(to_sign.vin[0].prevout == COutPoint(to_spend.GetHash(), 0));
    BOOST_CHECK(to_sign.vout[0].scriptPubKey == CScript() << OP_RETURN);
}

BOOST_AUTO_TEST_CASE(p2wpkh_published_vectors)
{
    const CScript spk{SpkOf(P2WPKH_ADDR)};
    BOOST_CHECK(BIP322Verify(spk, "", SIG_EMPTY) == BIP322Result::VALID);
    BOOST_CHECK(BIP322Verify(spk, "Hello World", SIG_HELLO) == BIP322Result::VALID);
    // BIP-322 v2.1 published vectors carry the "smp" prefix; the legacy unprefixed form above also verifies.
    BOOST_CHECK(BIP322Verify(spk, "", "smp" + SIG_EMPTY) == BIP322Result::VALID);
    BOOST_CHECK(BIP322Verify(spk, "Hello World", "smp" + SIG_HELLO) == BIP322Result::VALID);
    BOOST_CHECK(BIP322Verify(spk, "Hello World", "smp" + SIG_EMPTY) == BIP322Result::INVALID);
    // A "ful" prefix on a simple payload (and vice versa) is a mismatch; "pof" needs a UTXO set.
    BOOST_CHECK(BIP322Verify(spk, "Hello World", "ful" + SIG_HELLO) == BIP322Result::INVALID);
    BOOST_CHECK(BIP322Verify(spk, "Hello World", "pof" + SIG_HELLO) == BIP322Result::INCONCLUSIVE);
    BOOST_CHECK(BIP322Verify(spk, "Hello World", "smp") == BIP322Result::INVALID);
    // Wrong message / swapped signatures / garbage.
    BOOST_CHECK(BIP322Verify(spk, "Hello World", SIG_EMPTY) == BIP322Result::INVALID);
    BOOST_CHECK(BIP322Verify(spk, "", SIG_HELLO) == BIP322Result::INVALID);
    BOOST_CHECK(BIP322Verify(spk, "", "!!notbase64!!") == BIP322Result::INVALID);
    BOOST_CHECK(BIP322Verify(spk, "", "") == BIP322Result::INVALID);

    // Our own signer round-trips (and, being deterministic, reproduces the published vectors).
    CKey key{DecodeSecret(P2WPKH_WIF)};
    BOOST_REQUIRE(key.IsValid());
    FlatSigningProvider provider;
    provider.pubkeys.emplace(key.GetPubKey().GetID(), key.GetPubKey());
    provider.keys.emplace(key.GetPubKey().GetID(), key);
    for (const std::string msg : {"", "Hello World"}) {
        std::string sig;
        BOOST_REQUIRE(BIP322Sign(provider, spk, msg, sig));
        BOOST_CHECK(BIP322Verify(spk, msg, sig) == BIP322Result::VALID);
        BOOST_CHECK_EQUAL(sig, "smp" + (msg.empty() ? SIG_EMPTY : SIG_HELLO));
    }
}

BOOST_AUTO_TEST_CASE(p2wpkh_full_format)
{
    const CScript spk{SpkOf(P2WPKH_ADDR)};
    // Build the full to_sign from the simple witness.
    CScriptWitness w;
    w.stack = DecodeStack(SIG_HELLO);
    const auto to_spend{BIP322ToSpend(BIP322MessageHash("Hello World"), spk)};
    auto to_sign{BIP322ToSign(to_spend, w)};
    BOOST_CHECK_EQUAL(BIP322EncodeSignature(to_sign), "smp" + SIG_HELLO);
    DataStream ss;
    ss << TX_WITH_WITNESS(to_sign);
    const std::string full{EncodeBase64(ss)};
    BOOST_CHECK(BIP322Verify(spk, "Hello World", full) == BIP322Result::VALID);
    BOOST_CHECK(BIP322Verify(spk, "Hello World", "ful" + full) == BIP322Result::VALID);
    BOOST_CHECK(BIP322Verify(spk, "Hello World", "smp" + full) == BIP322Result::INVALID);
    BOOST_CHECK(BIP322Verify(spk, "Hello", full) == BIP322Result::INVALID);
    // Extra input (proof of funds) or a timelock cannot be decided here.
    auto pof{to_sign};
    pof.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    DataStream s2;
    s2 << TX_WITH_WITNESS(pof);
    BOOST_CHECK(BIP322Verify(spk, "Hello World", EncodeBase64(s2)) == BIP322Result::INCONCLUSIVE);
    auto locked{to_sign};
    locked.nLockTime = 5;
    DataStream s3;
    s3 << TX_WITH_WITNESS(locked);
    BOOST_CHECK(BIP322Verify(spk, "Hello World", EncodeBase64(s3)) == BIP322Result::INCONCLUSIVE);
    // Wrong output.
    auto bad{to_sign};
    bad.vout[0].nValue = 1;
    DataStream s4;
    s4 << TX_WITH_WITNESS(bad);
    BOOST_CHECK(BIP322Verify(spk, "Hello World", EncodeBase64(s4)) == BIP322Result::INVALID);
}

BOOST_AUTO_TEST_CASE(unknown_witness_version_inconclusive)
{
    // Witness v3 program: upgradable, the verifier cannot tell.
    const CScript spk{CScript() << OP_3 << std::vector<unsigned char>(32, 0x11)};
    BOOST_CHECK(BIP322Verify(spk, "m", Encode({{0x01}})) == BIP322Result::INCONCLUSIVE);
}

BOOST_AUTO_TEST_CASE(p2mr_t1_roundtrip_and_malleation)
{
    FlatSigningProvider provider;
    const CScript spk{MrKeys("mr(hybrid(" + AcctKey(MR_XPRV) + ",mldsa44(" + MR_XPRV + "/9360h/1h/0h)))", provider)};
    BOOST_REQUIRE(spk.IsPayToMerkleRoot());
    std::string sig;
    BOOST_REQUIRE(BIP322Sign(provider, spk, "Hello World", sig));
    BOOST_CHECK(BIP322Verify(spk, "Hello World", sig) == BIP322Result::VALID);
    BOOST_CHECK(BIP322Verify(spk, "", sig) == BIP322Result::INVALID);
    BOOST_CHECK(BIP322Verify(spk, "Hello World ", sig) == BIP322Result::INVALID);
    // Hybrid proofs are simple (empty scriptSig): "smp" prefix, and the legacy unprefixed form still verifies.
    BOOST_REQUIRE(sig.starts_with("smp"));
    BOOST_CHECK(BIP322Verify(spk, "Hello World", sig.substr(3)) == BIP322Result::VALID);

    // Review focus: a witness with only one of the two signatures is never valid.
    const auto stack{DecodeStack(sig)};
    BOOST_REQUIRE_EQUAL(stack.size(), 4U); // schnorr sig, ML-DSA sig, leaf script, control block
    BOOST_CHECK(!stack[0].empty() && !stack[1].empty());
    for (size_t drop : {0U, 1U}) {
        auto s{stack};
        s[drop].clear();
        BOOST_CHECK_MESSAGE(BIP322Verify(spk, "Hello World", Encode(s)) == BIP322Result::INVALID, "dropped " << drop);
        // Removing the item entirely (stack too short) as well.
        auto t{stack};
        t.erase(t.begin() + drop);
        BOOST_CHECK(BIP322Verify(spk, "Hello World", Encode(t)) == BIP322Result::INVALID);
    }
    // Bit flip in either signature.
    for (size_t i : {0U, 1U}) {
        auto s{stack};
        s[i][s[i].size() / 2] ^= 1;
        BOOST_CHECK(BIP322Verify(spk, "Hello World", Encode(s)) == BIP322Result::INVALID);
    }
    // A signature for another key's output does not verify here.
    FlatSigningProvider other_provider;
    const CScript other{MrKeys("mr(hybrid(" + AcctKey(MR_XPRV2) + ",mldsa44(" + MR_XPRV2 + "/9360h/1h/0h)))", other_provider)};
    BOOST_CHECK(BIP322Verify(other, "Hello World", sig) == BIP322Result::INVALID);
    // A provider without the ML-DSA secret cannot sign.
    FlatSigningProvider no_pq{provider};
    no_pq.mldsa_keys.clear();
    std::string none;
    BOOST_CHECK(!BIP322Sign(no_pq, spk, "Hello World", none));
}

BOOST_AUTO_TEST_CASE(p2mr_t2_roundtrip)
{
    FlatSigningProvider provider;
    const CScript spk{MrKeys("mr(hybrid_multi(2,hk(" + AcctKey(MR_XPRV) + ",mldsa44(" + MR_XPRV + "/9360h/0h)),hk(" + AcctKey(MR_XPRV2) + ",mldsa87(" + MR_XPRV2 + "/9360h/1h))))", provider)};
    std::string sig;
    BOOST_REQUIRE(BIP322Sign(provider, spk, "Hello World", sig));
    BOOST_CHECK(BIP322Verify(spk, "Hello World", sig) == BIP322Result::VALID);
    BOOST_CHECK(BIP322Verify(spk, "Hello Worle", sig) == BIP322Result::INVALID);
    // Dropping any one signature item breaks it.
    const auto stack{DecodeStack(sig)};
    BOOST_REQUIRE_GE(stack.size(), 6U);
    for (size_t i = 0; i + 2 < stack.size(); ++i) {
        auto s{stack};
        s[i].clear();
        BOOST_CHECK_MESSAGE(BIP322Verify(spk, "Hello World", Encode(s)) == BIP322Result::INVALID, "cleared " << i);
    }
}

BOOST_AUTO_TEST_SUITE_END()
