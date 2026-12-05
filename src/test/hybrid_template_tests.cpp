// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <key.h>
#include <key_mldsa.h>
#include <script/hybrid_template.h>
#include <script/signingprovider.h>
#include <test/data/hybrid_template_vectors.json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <memory>

BOOST_FIXTURE_TEST_SUITE(hybrid_template_tests, BasicTestingSetup)

static XOnlyPubKey EC(unsigned char b) { return XOnlyPubKey{std::vector<unsigned char>(32, b)}; }
static std::vector<unsigned char> PQ(unsigned char b, size_t sz = 1312) { return std::vector<unsigned char>(sz, b); }

static HybridTemplate T2(int k, size_t n, size_t pq_sz = 1312)
{
    HybridTemplate t;
    t.k = k;
    for (size_t i = 0; i < n; ++i) {
        t.ec_keys.push_back(EC(2 + i));
        t.pq_keys.push_back(PQ(0x11 + i, pq_sz));
    }
    t.shape = HybridShape::MULTI;
    return t;
}

static HybridTemplate T1(size_t pq_sz)
{
    HybridTemplate t = T2(1, 1, pq_sz);
    t.shape = HybridShape::SINGLE;
    return t;
}

static void CheckRoundTrip(const HybridTemplate& t)
{
    const CScript s = BuildHybridLeaf(t);
    const auto m = MatchHybridLeaf(s);
    BOOST_REQUIRE(m.has_value());
    BOOST_CHECK_EQUAL(m->k, t.k);
    BOOST_CHECK(m->ec_keys == t.ec_keys);
    BOOST_CHECK(m->pq_keys == t.pq_keys);
    BOOST_CHECK(m->csv_delay == t.csv_delay);
    BOOST_CHECK(m->shape == t.shape);
    BOOST_CHECK(BuildHybridLeaf(*m) == s);
}

BOOST_AUTO_TEST_CASE(round_trip)
{
    CheckRoundTrip(T1(1312));
    CheckRoundTrip(T1(2592));
    CheckRoundTrip(T2(2, 3));
    CheckRoundTrip(T2(1, 1)); // n=1 multi stays MULTI
    CheckRoundTrip(T2(3, 3, 2592));
    for (uint32_t d : {1U, 16U, 17U, 144U, 65536U, 0x7fffffffU, 0xffffffffU}) {
        HybridTemplate a = T1(1312);
        a.csv_delay = d;
        CheckRoundTrip(a);
        HybridTemplate b = T2(2, 3);
        b.csv_delay = d;
        CheckRoundTrip(b);
    }
}

BOOST_AUTO_TEST_CASE(layout_and_shape)
{
    const CScript t1 = BuildHybridLeaf(T1(1312));
    BOOST_CHECK_EQUAL(t1.size(), 1U + 32 + 1 + 3 + 1312 + 1);
    BOOST_CHECK_EQUAL(t1[33], OP_CHECKSIGVERIFY);
    BOOST_CHECK_EQUAL(t1.back(), OP_CHECKSIG_MLDSA);
    BOOST_CHECK(MatchHybridLeaf(t1)->shape == HybridShape::SINGLE);
    BOOST_CHECK_EQUAL(MatchHybridLeaf(t1)->k, 1);
    const CScript t2 = BuildHybridLeaf(T2(1, 1));
    BOOST_CHECK(t2 != t1);
    BOOST_CHECK(MatchHybridLeaf(t2)->shape == HybridShape::MULTI);
    // delay prefix bytes: <144> CSV DROP = 02 9000 b2 75
    HybridTemplate d = T1(1312);
    d.csv_delay = 144;
    const CScript ds = BuildHybridLeaf(d);
    const unsigned char pre[] = {0x02, 0x90, 0x00, 0xb2, 0x75};
    BOOST_CHECK(std::equal(pre, pre + 5, ds.begin()));
}

BOOST_AUTO_TEST_CASE(rejects)
{
    const CScript good = BuildHybridLeaf(T2(2, 3));
    BOOST_REQUIRE(MatchHybridLeaf(good));

    // mismatched counts
    HybridTemplate t = T2(2, 3);
    t.pq_keys.pop_back();
    BOOST_CHECK(!MatchHybridLeaf(BuildHybridLeaf(t)));
    // k = 0, k > n
    BOOST_CHECK(!MatchHybridLeaf(BuildHybridLeaf(T2(0, 3))));
    BOOST_CHECK(!MatchHybridLeaf(BuildHybridLeaf(T2(4, 3))));
    // k mismatch between the two quorum checks
    {
        std::vector<unsigned char> v(good.begin(), good.end());
        BOOST_REQUIRE_EQUAL(v[v.size() - 2], OP_2);
        v[v.size() - 2] = OP_3; // final k differs from the EC quorum k
        BOOST_CHECK(!MatchHybridLeaf(CScript(v.begin(), v.end())));
    }
    // wrong opcode order: swap CHECKSIG and CHECKSIGVERIFY in T1
    {
        std::vector<unsigned char> v(BuildHybridLeaf(T1(1312)).begin(), BuildHybridLeaf(T1(1312)).end());
        v[33] = OP_CHECKSIG;
        BOOST_CHECK(!MatchHybridLeaf(CScript(v.begin(), v.end())));
    }
    {
        std::vector<unsigned char> v(good.begin(), good.end());
        v.back() = OP_NUMEQUALVERIFY;
        BOOST_CHECK(!MatchHybridLeaf(CScript(v.begin(), v.end())));
    }
    // Schnorr key not 32 bytes
    {
        CScript s;
        s << std::vector<unsigned char>(33, 2) << OP_CHECKSIGVERIFY << PQ(0x11) << OP_CHECKSIG_MLDSA;
        BOOST_CHECK(!MatchHybridLeaf(s));
    }
    // PQ key wrong size
    {
        CScript s;
        s << std::vector<unsigned char>(32, 2) << OP_CHECKSIGVERIFY << PQ(0x11, 1313) << OP_CHECKSIG_MLDSA;
        BOOST_CHECK(!MatchHybridLeaf(s));
        BOOST_CHECK(!MatchHybridLeaf(BuildHybridLeaf(T2(1, 1, 1311))));
    }
    // non-minimal / trailing / empty / prefix without body
    BOOST_CHECK(!MatchHybridLeaf(CScript{}));
    BOOST_CHECK(!MatchHybridLeaf(CScript() << OP_RETURN));
    {
        CScript s = good;
        s << OP_TRUE;
        BOOST_CHECK(!MatchHybridLeaf(s));
    }
    {
        CScript s;
        s << 144 << OP_CHECKSEQUENCEVERIFY << OP_DROP;
        BOOST_CHECK(!MatchHybridLeaf(s));
    }
    {
        // non-minimal delay push (PUSHDATA1 of a 1-byte number)
        std::vector<unsigned char> v{OP_PUSHDATA1, 1, 5, OP_CHECKSEQUENCEVERIFY, OP_DROP};
        const CScript body = BuildHybridLeaf(T1(1312));
        v.insert(v.end(), body.begin(), body.end());
        BOOST_CHECK(!MatchHybridLeaf(CScript(v.begin(), v.end())));
    }
}

BOOST_AUTO_TEST_CASE(unspendable_sibling)
{
    BOOST_CHECK(UnspendableSiblingScript() == CScript() << OP_RETURN);
}

BOOST_AUTO_TEST_CASE(python_byte_equality)
{
    UniValue cases;
    BOOST_REQUIRE(cases.read(json_tests::hybrid_template_vectors));
    BOOST_REQUIRE(cases.isArray() && cases.size() > 0);
    for (const UniValue& c : cases.getValues()) {
        HybridTemplate t;
        t.k = c["k"].getInt<int>();
        t.shape = c["shape"].get_str() == "single" ? HybridShape::SINGLE : HybridShape::MULTI;
        for (const UniValue& e : c["ec_keys"].getValues()) t.ec_keys.emplace_back(ParseHex(e.get_str()));
        for (const UniValue& p : c["pq_keys"].getValues()) t.pq_keys.push_back(ParseHex(p.get_str()));
        if (!c["delay"].isNull()) t.csv_delay = c["delay"].getInt<int64_t>();
        const auto expected = ParseHex(c["script"].get_str());
        const CScript built = BuildHybridLeaf(t);
        BOOST_CHECK_MESSAGE(std::vector<unsigned char>(built.begin(), built.end()) == expected, c["name"].get_str());
        const auto m = MatchHybridLeaf(CScript(expected.begin(), expected.end()));
        BOOST_CHECK_MESSAGE(m && BuildHybridLeaf(*m) == built, c["name"].get_str());
    }
}

static uint256 PkHash(const std::vector<unsigned char>& pk)
{
    uint256 h;
    CSHA256().Write(pk.data(), pk.size()).Finalize(h.begin());
    return h;
}

static std::shared_ptr<const CMLDSAKey> MakeKey(unsigned char seed)
{
    CKey k;
    const std::vector<unsigned char> raw(32, seed);
    k.Set(raw.begin(), raw.end(), true);
    auto mk = CMLDSAKey::FromBIP32(k, mldsa::ParamSet::MLDSA44);
    BOOST_REQUIRE(mk.has_value());
    return std::make_shared<const CMLDSAKey>(std::move(*mk));
}

BOOST_AUTO_TEST_CASE(flat_provider_merge)
{
    FlatSigningProvider a, b;
    const auto ka = MakeKey(1), kb = MakeKey(2);
    const uint256 ha = PkHash(ka->GetPubKey()), hb = PkHash(kb->GetPubKey());
    a.mldsa_keys[ha] = ka;
    b.mldsa_keys[hb] = kb;
    KeyOriginInfo oa, ob;
    oa.fingerprint[0] = 0xaa;
    ob.fingerprint[0] = 0xbb;
    a.mldsa_origins[ka->GetPubKey()] = oa;
    b.mldsa_origins[kb->GetPubKey()] = ob;
    P2MRSpendData sa, sb;
    sa.merkle_root = uint256::ONE;
    sb.merkle_root = uint256::ZERO;
    a.p2mr_spends[uint256::ONE] = sa;
    b.p2mr_spends[uint256::ZERO] = sb;
    a.Merge(std::move(b));

    std::shared_ptr<const CMLDSAKey> out;
    BOOST_CHECK(a.GetMLDSAKey(ha, out) && out == ka);
    BOOST_CHECK(a.GetMLDSAKey(hb, out) && out == kb);
    BOOST_CHECK(!a.GetMLDSAKey(uint256::ONE, out));
    KeyOriginInfo oi;
    BOOST_CHECK(a.GetMLDSAKeyOrigin(ka->GetPubKey(), oi) && oi.fingerprint[0] == 0xaa);
    BOOST_CHECK(a.GetMLDSAKeyOrigin(kb->GetPubKey(), oi) && oi.fingerprint[0] == 0xbb);
    P2MRSpendData sd;
    BOOST_CHECK(a.GetP2MRSpendData(uint256::ONE, sd) && sd.merkle_root == uint256::ONE);
    BOOST_CHECK(a.GetP2MRSpendData(uint256::ZERO, sd) && sd.merkle_root == uint256::ZERO);
    BOOST_CHECK(!a.GetP2MRSpendData(uint256{5}, sd));

    // Copying keeps keys (shared_ptr)
    FlatSigningProvider c = a;
    BOOST_CHECK(c.GetMLDSAKey(ha, out));
}

BOOST_AUTO_TEST_CASE(hiding_provider)
{
    FlatSigningProvider f;
    const auto k = MakeKey(3);
    const uint256 h = PkHash(k->GetPubKey());
    f.mldsa_keys[h] = k;
    f.mldsa_origins[k->GetPubKey()] = KeyOriginInfo{};
    P2MRSpendData sd;
    sd.merkle_root = uint256::ONE;
    f.p2mr_spends[uint256::ONE] = sd;

    std::shared_ptr<const CMLDSAKey> out;
    KeyOriginInfo oi;
    P2MRSpendData sdo;
    {
        HidingSigningProvider hp(&f, /*hide_secret=*/true, /*hide_origin=*/false);
        BOOST_CHECK(!hp.GetMLDSAKey(h, out));
        BOOST_CHECK(hp.GetMLDSAKeyOrigin(k->GetPubKey(), oi));
        BOOST_CHECK(hp.GetP2MRSpendData(uint256::ONE, sdo));
    }
    {
        HidingSigningProvider hp(&f, false, true);
        BOOST_CHECK(hp.GetMLDSAKey(h, out));
        BOOST_CHECK(!hp.GetMLDSAKeyOrigin(k->GetPubKey(), oi));
    }
    {
        HidingSigningProvider hp(&f, false, false);
        BOOST_CHECK(hp.GetMLDSAKey(h, out) && hp.GetMLDSAKeyOrigin(k->GetPubKey(), oi));
    }
}

BOOST_AUTO_TEST_SUITE_END()
