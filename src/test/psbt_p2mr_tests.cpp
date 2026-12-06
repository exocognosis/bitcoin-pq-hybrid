// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Proprietary "p2mr" PSBT fields (ML-DSA signatures, ML-DSA derivations, P2MR leaf scripts) and PSBT signing of
// P2MR hybrid leaves.

#include <common/types.h>
#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <key.h>
#include <key_mldsa.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <script/hybrid_template.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

using valtype = std::vector<unsigned char>;

constexpr CAmount AMOUNT{100'000};

uint256 PkHash(const valtype& pk)
{
    uint256 h;
    CSHA256().Write(pk.data(), pk.size()).Finalize(h.begin());
    return h;
}

struct HybridKeyPair {
    CKey ec;
    XOnlyPubKey ec_pub;
    std::shared_ptr<const CMLDSAKey> pq;

    HybridKeyPair(unsigned char seed, mldsa::ParamSet ps)
    {
        const valtype raw(32, seed);
        ec.Set(raw.begin(), raw.end(), true);
        ec_pub = XOnlyPubKey{ec.GetPubKey()};
        CKey pq_parent;
        const valtype raw2(32, static_cast<unsigned char>(seed + 0x80));
        pq_parent.Set(raw2.begin(), raw2.end(), true);
        auto k = CMLDSAKey::FromBIP32(pq_parent, ps);
        BOOST_REQUIRE(k.has_value());
        pq = std::make_shared<const CMLDSAKey>(std::move(*k));
    }
    const valtype& PqPub() const { return pq->GetPubKey(); }
};

valtype Bytes(const CScript& s) { return valtype(s.begin(), s.end()); }

CScript T1(const HybridKeyPair& k)
{
    HybridTemplate t;
    t.k = 1;
    t.shape = HybridShape::SINGLE;
    t.ec_keys.push_back(k.ec_pub);
    t.pq_keys.push_back(k.PqPub());
    auto s = BuildHybridLeaf(t);
    BOOST_REQUIRE(s.has_value());
    return *s;
}

valtype ControlBlock(uint8_t ver, const uint256& sibling)
{
    valtype c{static_cast<unsigned char>(ver | 1)};
    c.insert(c.end(), sibling.begin(), sibling.end());
    return c;
}

//! P2MR tree {leaf, unspendable sibling}.
struct Tree {
    P2MRSpendData spend;
    CScript spk;
    CScript leaf;
    valtype leaf_cb;
    uint256 leaf_hash;
};

Tree MakeTree(const CScript& leaf)
{
    const CScript& sib{UnspendableSiblingScript()};
    const uint256 h_sib{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, sib)};
    Tree t;
    t.leaf = leaf;
    t.leaf_hash = ComputeTapleafHash(LEAF_VERSION_HYBRID, Bytes(leaf));
    t.leaf_cb = ControlBlock(LEAF_VERSION_HYBRID, h_sib);
    t.spend.merkle_root = ComputeTapbranchHash(t.leaf_hash, h_sib);
    t.spend.scripts[{Bytes(leaf), LEAF_VERSION_HYBRID}].insert(t.leaf_cb);
    t.spend.scripts[{Bytes(sib), TAPROOT_LEAF_TAPSCRIPT}].insert(ControlBlock(TAPROOT_LEAF_TAPSCRIPT, t.leaf_hash));
    t.spk = CScript() << OP_2 << ToByteVector(t.spend.merkle_root);
    return t;
}

PartiallySignedTransaction MakePSBT(const CScript& prev_spk, uint32_t version = 0, const std::optional<CScript>& out_spk = std::nullopt)
{
    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    mtx.vout.emplace_back(AMOUNT - 1000, out_spk ? *out_spk : prev_spk); // pays back to the same script by default
    PartiallySignedTransaction psbt(mtx, version);
    psbt.inputs[0].witness_utxo = CTxOut{AMOUNT, prev_spk};
    return psbt;
}

valtype Encode(const PartiallySignedTransaction& psbt)
{
    DataStream ss{};
    ss << psbt;
    return valtype(UCharCast(ss.data()), UCharCast(ss.data()) + ss.size());
}

util::Result<PartiallySignedTransaction> Decode(const valtype& bytes)
{
    return DecodeRawPSBT(std::as_bytes(std::span{bytes}));
}

PartiallySignedTransaction RoundTrip(const PartiallySignedTransaction& psbt)
{
    const valtype bytes{Encode(psbt)};
    auto res{Decode(bytes)};
    BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
    BOOST_CHECK(Encode(*res) == bytes);
    return *res;
}

//! A raw proprietary record "p2mr"/subtype with the given keydata and value.
PSBTProprietary P2MRRecord(uint64_t subtype, const valtype& keydata, const valtype& value, const std::string& id = "p2mr")
{
    PSBTProprietary p;
    p.identifier = valtype(id.begin(), id.end());
    p.subtype = subtype;
    VectorWriter w{p.key, 0, CompactSizeWriter(PSBT_IN_PROPRIETARY), p.identifier, CompactSizeWriter(subtype)};
    p.key.insert(p.key.end(), keydata.begin(), keydata.end());
    p.value = value;
    return p;
}

//! Encode a PSBT whose input carries one raw (possibly malformed) proprietary record; check whether it decodes.
bool DecodesWithInputRecord(const PSBTProprietary& rec, const CScript& prev_spk)
{
    PartiallySignedTransaction psbt{MakePSBT(prev_spk)};
    psbt.inputs[0].m_proprietary.insert(rec);
    return bool{Decode(Encode(psbt))};
}

valtype Concat(const valtype& a, const valtype& b)
{
    valtype r{a};
    r.insert(r.end(), b.begin(), b.end());
    return r;
}

KeyOriginInfo Origin(unsigned char fp, std::vector<uint32_t> path)
{
    KeyOriginInfo info;
    std::fill(std::begin(info.fingerprint), std::end(info.fingerprint), fp);
    info.path = std::move(path);
    return info;
}

FlatSigningProvider Provider(const HybridKeyPair& k, const Tree& t, bool with_pq = true)
{
    FlatSigningProvider p;
    p.keys[k.ec.GetPubKey().GetID()] = k.ec;
    if (with_pq) p.mldsa_keys[PkHash(k.PqPub())] = k.pq;
    p.p2mr_spends[t.spend.merkle_root] = t.spend;
    return p;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(psbt_p2mr_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(roundtrip_typed_fields)
{
    const HybridKeyPair k44{0x11, mldsa::ParamSet::MLDSA44};
    const HybridKeyPair k87{0x22, mldsa::ParamSet::MLDSA87};
    const Tree t{MakeTree(T1(k44))};

    for (uint32_t version : {0U, 2U}) {
        PartiallySignedTransaction psbt{MakePSBT(t.spk, version)};
        PSBTInput& in{psbt.inputs[0]};
        in.m_mldsa_sigs[{t.leaf_hash, PkHash(k44.PqPub())}] = valtype(mldsa::MLDSA44_SIG_SIZE, 0xaa);
        in.m_mldsa_sigs[{t.leaf_hash, PkHash(k87.PqPub())}] = valtype(mldsa::MLDSA87_SIG_SIZE, 0xbb);
        in.m_mldsa_derivations[k44.PqPub()] = {0x2c, Origin(0x01, {0x80000057, 1, 2})};
        in.m_mldsa_derivations[k87.PqPub()] = {0x57, Origin(0x02, {})};
        in.m_p2mr_leaf_scripts[t.leaf_cb] = {Bytes(t.leaf), LEAF_VERSION_HYBRID};
        psbt.outputs[0].m_p2mr_leaf_scripts[t.leaf_cb] = {Bytes(t.leaf), LEAF_VERSION_HYBRID};

        const PartiallySignedTransaction rt{RoundTrip(psbt)};
        BOOST_CHECK(rt.inputs[0].m_mldsa_sigs == in.m_mldsa_sigs);
        BOOST_CHECK(rt.inputs[0].m_mldsa_derivations == in.m_mldsa_derivations);
        BOOST_CHECK(rt.inputs[0].m_p2mr_leaf_scripts == in.m_p2mr_leaf_scripts);
        BOOST_CHECK(rt.outputs[0].m_p2mr_leaf_scripts == psbt.outputs[0].m_p2mr_leaf_scripts);
        // Typed entries are not duplicated in the opaque proprietary set.
        BOOST_CHECK(rt.inputs[0].m_proprietary.empty());
        BOOST_CHECK(rt.outputs[0].m_proprietary.empty());
    }
}

BOOST_AUTO_TEST_CASE(record_layout)
{
    const HybridKeyPair k44{0x11, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree(T1(k44))};
    PartiallySignedTransaction psbt{MakePSBT(t.spk)};
    psbt.inputs[0].m_mldsa_derivations[k44.PqPub()] = {0x2c, Origin(0x01, {0x80000001, 7})};
    const valtype bytes{Encode(psbt)};
    // key: len ‖ 0xfc ‖ 0x04 "p2mr" ‖ 0x01 ‖ pq_pk ; value: len ‖ 0x2c ‖ fp ‖ path LE
    valtype expect_key{0xfc, 0x04, 'p', '2', 'm', 'r', 0x01};
    expect_key.insert(expect_key.end(), k44.PqPub().begin(), k44.PqPub().end());
    const valtype expect_val{0x2c, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x80, 0x07, 0x00, 0x00, 0x00};
    DataStream ss{};
    ss << expect_key << expect_val;
    const valtype rec(UCharCast(ss.data()), UCharCast(ss.data()) + ss.size());
    BOOST_CHECK(std::search(bytes.begin(), bytes.end(), rec.begin(), rec.end()) != bytes.end());
}

BOOST_AUTO_TEST_CASE(unknown_proprietary_preserved)
{
    const HybridKeyPair k44{0x11, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree(T1(k44))};
    PartiallySignedTransaction psbt{MakePSBT(t.spk)};
    const PSBTProprietary unknown_sub{P2MRRecord(0x09, {0x01, 0x02}, {0x03})};
    const PSBTProprietary other_id{P2MRRecord(0x00, {0x05}, {0x06}, "abc")};
    const PSBTProprietary out_sub0{P2MRRecord(0x00, {0x07}, {0x08})}; // subtype 0 is input-only: opaque in an output
    psbt.inputs[0].m_proprietary.insert(unknown_sub);
    psbt.inputs[0].m_proprietary.insert(other_id);
    psbt.outputs[0].m_proprietary.insert(out_sub0);
    // Mixed with typed records: still byte-exact (records written in key order).
    psbt.inputs[0].m_mldsa_sigs[{t.leaf_hash, PkHash(k44.PqPub())}] = valtype(mldsa::MLDSA44_SIG_SIZE, 0xaa);
    psbt.inputs[0].m_p2mr_leaf_scripts[t.leaf_cb] = {Bytes(t.leaf), LEAF_VERSION_HYBRID};

    const PartiallySignedTransaction rt{RoundTrip(psbt)};
    BOOST_CHECK_EQUAL(rt.inputs[0].m_proprietary.size(), 2U);
    BOOST_CHECK(rt.inputs[0].m_proprietary.contains(unknown_sub));
    BOOST_CHECK(rt.inputs[0].m_proprietary.contains(other_id));
    for (const auto& p : rt.inputs[0].m_proprietary) {
        const auto& orig{p == unknown_sub ? unknown_sub : other_id};
        BOOST_CHECK(p.value == orig.value);
        BOOST_CHECK(p.identifier == orig.identifier);
        BOOST_CHECK_EQUAL(p.subtype, orig.subtype);
    }
    BOOST_CHECK_EQUAL(rt.outputs[0].m_proprietary.size(), 1U);
    BOOST_CHECK_EQUAL(rt.inputs[0].m_mldsa_sigs.size(), 1U);
}

BOOST_AUTO_TEST_CASE(non_p2mr_regression)
{
    // Valid BIP 174/371 vectors (test/functional/data/rpc_psbt.json: plain, foreign proprietary, taproot key path,
    // taproot script path) re-encode exactly as before: the first two lose the witness of their non-witness UTXO
    // (upstream behaviour), the taproot ones are byte-identical.
    const std::vector<std::string> vectors{
        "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",
    };
    const std::vector<std::string> expected{
        "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQDMAQAAAAKJo8ceq00g4Dcbu6TMaY+ilclGOvouOX+FM8y2L5Vn5QEAAAAXFgAUvhjRUqmwEgOdrz2n3k9TNJ7suYX/////hviqQ6cd/xRIiTpTCnI372tGCLuy3S0BceY67GpIkLQBAAAAFxYAFP4+nvGnRel02QLENVlDq8s0vVNT/////wIAwusLAAAAABl2qRSFz/EJf9ngCLs0r3CcYhl7OJeKSIiscv74TiwAAAAXqRQzlyW6Ie/WKsdTqbzQZ9bHpqOdBYcAAAAAAAAA",
        "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAD/AAAAaoF/AKqqgABqgABAMwBAAAAAomjxx6rTSDgNxu7pMxpj6KVyUY6+i45f4UzzLYvlWflAQAAABcWABS+GNFSqbASA52vPafeT1M0nuy5hf////+G+KpDpx3/FEiJOlMKcjfva0YIu7LdLQFx5jrsakiQtAEAAAAXFgAU/j6e8adF6XTZAsQ1WUOryzS9U1P/////AgDC6wsAAAAAGXapFIXP8Ql/2eAIuzSvcJxiGXs4l4pIiKxy/vhOLAAAABepFDOXJboh79Yqx1OpvNBn1semo50FhwAAAAAF/AKqqgEBqwAABfwCqqoCAawA",
        vectors[2],
        vectors[3],
    };
    for (size_t i = 0; i < vectors.size(); ++i) {
        auto psbt{DecodeBase64PSBT(vectors[i])};
        BOOST_REQUIRE_MESSAGE(psbt, util::ErrorString(psbt).original);
        DataStream ss{};
        ss << *psbt;
        BOOST_CHECK_EQUAL(EncodeBase64(ss), expected[i]);
        // Idempotent from there on.
        auto again{DecodeBase64PSBT(expected[i])};
        BOOST_REQUIRE(again);
        DataStream ss2{};
        ss2 << *again;
        BOOST_CHECK_EQUAL(EncodeBase64(ss2), expected[i]);
        for (const auto& in : psbt->inputs) {
            BOOST_CHECK(in.m_mldsa_sigs.empty() && in.m_mldsa_derivations.empty() && in.m_p2mr_leaf_scripts.empty());
        }
    }
}

BOOST_AUTO_TEST_CASE(malformed_records_rejected)
{
    const HybridKeyPair k44{0x11, mldsa::ParamSet::MLDSA44};
    const HybridKeyPair k87{0x22, mldsa::ParamSet::MLDSA87};
    const Tree t{MakeTree(T1(k44))};
    const valtype key64{Concat(valtype(t.leaf_hash.begin(), t.leaf_hash.end()), valtype(32, 0x01))};
    const valtype origin_val{0x01, 0x01, 0x01, 0x01, 0x07, 0x00, 0x00, 0x00};
    const valtype leaf_val{Concat(Bytes(t.leaf), {LEAF_VERSION_HYBRID})};

    // Sanity: well-formed records decode.
    BOOST_CHECK(DecodesWithInputRecord(P2MRRecord(0x00, key64, valtype(mldsa::MLDSA44_SIG_SIZE)), t.spk));
    BOOST_CHECK(DecodesWithInputRecord(P2MRRecord(0x00, key64, valtype(mldsa::MLDSA87_SIG_SIZE)), t.spk));
    BOOST_CHECK(DecodesWithInputRecord(P2MRRecord(0x01, k44.PqPub(), Concat({0x2c}, origin_val)), t.spk));
    BOOST_CHECK(DecodesWithInputRecord(P2MRRecord(0x01, k87.PqPub(), Concat({0x57}, origin_val)), t.spk));
    BOOST_CHECK(DecodesWithInputRecord(P2MRRecord(0x02, t.leaf_cb, leaf_val), t.spk));

    // ML-DSA sig: bad length, bad keydata length.
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x00, key64, valtype(mldsa::MLDSA44_SIG_SIZE + 1)), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x00, key64, valtype(64)), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x00, valtype(63), valtype(mldsa::MLDSA44_SIG_SIZE)), t.spk));
    // Derivation: bad pk size, param mismatch (both ways), unknown param, bad path length, empty value.
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x01, valtype(1311, 0x01), Concat({0x2c}, origin_val)), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x01, k44.PqPub(), Concat({0x57}, origin_val)), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x01, k87.PqPub(), Concat({0x2c}, origin_val)), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x01, k44.PqPub(), Concat({0x00}, origin_val)), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x01, k44.PqPub(), {0x2c, 0x01, 0x01, 0x01, 0x01, 0x07}), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x01, k44.PqPub(), {0x2c, 0x01, 0x01}), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x01, k44.PqPub(), {}), t.spk));
    // Leaf script: control block length, parity bit, version mismatch, empty value, too deep.
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x02, valtype(t.leaf_cb.begin(), t.leaf_cb.end() - 1), leaf_val), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x02, {}, leaf_val), t.spk));
    valtype even_cb{t.leaf_cb};
    even_cb[0] &= 0xfe;
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x02, even_cb, leaf_val), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x02, t.leaf_cb, Concat(Bytes(t.leaf), {TAPROOT_LEAF_TAPSCRIPT})), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x02, t.leaf_cb, {}), t.spk));
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x02, Concat({LEAF_VERSION_HYBRID | 1}, valtype(32 * 129)), leaf_val), t.spk));
    // Leaf script that does not commit to the input's P2MR program (UTXO known) is rejected...
    const CScript other_spk{CScript() << OP_2 << ToByteVector(uint256::ONE)};
    BOOST_CHECK(!DecodesWithInputRecord(P2MRRecord(0x02, t.leaf_cb, leaf_val), other_spk));
    // ...but kept when the input is not P2MR (nothing to check against).
    BOOST_CHECK(DecodesWithInputRecord(P2MRRecord(0x02, t.leaf_cb, leaf_val), CScript() << OP_1 << ToByteVector(uint256::ONE)));
    // Output leaf script: same structural checks.
    {
        PartiallySignedTransaction psbt{MakePSBT(t.spk)};
        psbt.outputs[0].m_proprietary.insert(P2MRRecord(0x03, even_cb, leaf_val));
        BOOST_CHECK(!Decode(Encode(psbt)));
    }
}

BOOST_AUTO_TEST_CASE(merge_keeps_both_sigs)
{
    const HybridKeyPair a{0x11, mldsa::ParamSet::MLDSA44};
    const HybridKeyPair b{0x33, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree(T1(a))};
    PartiallySignedTransaction p1{MakePSBT(t.spk)}, p2{MakePSBT(t.spk)};
    p1.inputs[0].m_mldsa_sigs[{t.leaf_hash, PkHash(a.PqPub())}] = valtype(mldsa::MLDSA44_SIG_SIZE, 0x01);
    p2.inputs[0].m_mldsa_sigs[{t.leaf_hash, PkHash(b.PqPub())}] = valtype(mldsa::MLDSA44_SIG_SIZE, 0x02);
    p1.inputs[0].m_mldsa_derivations[a.PqPub()] = {0x2c, Origin(0x01, {1})};
    p2.inputs[0].m_mldsa_derivations[b.PqPub()] = {0x2c, Origin(0x02, {2})};
    p2.inputs[0].m_p2mr_leaf_scripts[t.leaf_cb] = {Bytes(t.leaf), LEAF_VERSION_HYBRID};
    p2.outputs[0].m_p2mr_leaf_scripts[t.leaf_cb] = {Bytes(t.leaf), LEAF_VERSION_HYBRID};
    BOOST_CHECK(p1.inputs[0].HasSignatures());

    auto combined{CombinePSBTs({RoundTrip(p1), RoundTrip(p2)})};
    BOOST_REQUIRE(combined);
    BOOST_CHECK_EQUAL(combined->inputs[0].m_mldsa_sigs.size(), 2U);
    BOOST_CHECK_EQUAL(combined->inputs[0].m_mldsa_derivations.size(), 2U);
    BOOST_CHECK_EQUAL(combined->inputs[0].m_p2mr_leaf_scripts.size(), 1U);
    BOOST_CHECK_EQUAL(combined->outputs[0].m_p2mr_leaf_scripts.size(), 1U);
}

BOOST_AUTO_TEST_CASE(sign_and_finalize_t1)
{
    const HybridKeyPair k{0x11, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree(T1(k))};
    FlatSigningProvider prov{Provider(k, t)};
    prov.mldsa_origins[k.PqPub()] = Origin(0x0a, {0x80000057, 0});

    PartiallySignedTransaction psbt{MakePSBT(t.spk)};
    auto txdata{PrecomputePSBTData(psbt)};
    BOOST_REQUIRE(txdata);
    // Sign without finalizing: the PSBT carries the signatures, the leaf script and the ML-DSA derivation.
    BOOST_CHECK(SignPSBTInput(prov, psbt, 0, &*txdata, {.finalize = false}).has_value());
    const PSBTInput& in{psbt.inputs[0]};
    BOOST_CHECK(in.final_script_witness.IsNull());
    BOOST_CHECK_EQUAL(in.m_mldsa_sigs.size(), 1U);
    BOOST_CHECK(in.m_mldsa_sigs.contains({t.leaf_hash, PkHash(k.PqPub())}));
    BOOST_CHECK(in.m_tap_script_sigs.contains({k.ec_pub, t.leaf_hash}));
    BOOST_CHECK(in.m_p2mr_leaf_scripts.contains(t.leaf_cb));
    BOOST_REQUIRE(in.m_mldsa_derivations.contains(k.PqPub()));
    BOOST_CHECK_EQUAL(in.m_mldsa_derivations.at(k.PqPub()).first, 0x2c);
    BOOST_CHECK(in.m_mldsa_derivations.at(k.PqPub()).second == prov.mldsa_origins.at(k.PqPub()));

    // Serialize, then finalize with no keys at all.
    PartiallySignedTransaction rt{RoundTrip(psbt)};
    BOOST_REQUIRE(FinalizePSBT(rt));
    CMutableTransaction mtx;
    BOOST_REQUIRE(FinalizeAndExtractPSBT(rt, mtx));
    PrecomputedTransactionData td;
    td.Init(mtx, {CTxOut{AMOUNT, t.spk}}, /*force=*/true);
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    BOOST_CHECK_MESSAGE(VerifyScript(mtx.vin[0].scriptSig, t.spk, &mtx.vin[0].scriptWitness, WALLET_SCRIPT_VERIFY_FLAGS,
                                     MutableTransactionSignatureChecker(&mtx, 0, AMOUNT, td, MissingDataBehavior::FAIL), &err),
                        ScriptErrorString(err));
    // The finalized input no longer carries the large partial ML-DSA data.
    BOOST_CHECK(rt.inputs[0].m_mldsa_sigs.empty());
    auto td2{PrecomputePSBTData(rt)};
    BOOST_CHECK(PSBTInputSignedAndVerified(rt, 0, &*td2));
}

BOOST_AUTO_TEST_CASE(schnorr_only_does_not_finalize)
{
    const HybridKeyPair k{0x11, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree(T1(k))};
    const FlatSigningProvider prov{Provider(k, t, /*with_pq=*/false)};
    PartiallySignedTransaction psbt{MakePSBT(t.spk)};
    auto txdata{PrecomputePSBTData(psbt)};
    BOOST_REQUIRE(txdata);
    auto res{SignPSBTInput(prov, psbt, 0, &*txdata, {.finalize = true})};
    BOOST_CHECK(!res && res.error() == common::PSBTError::INCOMPLETE);
    BOOST_CHECK(psbt.inputs[0].m_tap_script_sigs.contains({k.ec_pub, t.leaf_hash}));
    BOOST_CHECK(psbt.inputs[0].m_mldsa_sigs.empty());
    BOOST_CHECK(psbt.inputs[0].m_p2mr_leaf_scripts.contains(t.leaf_cb));
    PartiallySignedTransaction rt{RoundTrip(psbt)};
    BOOST_CHECK(!FinalizePSBT(rt));
    BOOST_CHECK(rt.inputs[0].final_script_witness.IsNull());
}

BOOST_AUTO_TEST_CASE(sign_with_psbt_leaf_scripts_only)
{
    // A signer that holds only keys (no tree) completes the spend from the PSBT's leaf scripts.
    const HybridKeyPair k{0x11, mldsa::ParamSet::MLDSA87};
    const Tree t{MakeTree(T1(k))};
    FlatSigningProvider keys_only{Provider(k, t)};
    keys_only.p2mr_spends.clear();
    PartiallySignedTransaction psbt{MakePSBT(t.spk)};
    psbt.inputs[0].m_p2mr_leaf_scripts[t.leaf_cb] = {Bytes(t.leaf), LEAF_VERSION_HYBRID};
    // A bogus leaf entry (does not commit to the program) is ignored, never trips the spend-data root check.
    const valtype bogus_cb{ControlBlock(LEAF_VERSION_HYBRID, uint256::ONE)};
    psbt.inputs[0].m_p2mr_leaf_scripts[bogus_cb] = {Bytes(t.leaf), LEAF_VERSION_HYBRID};
    auto txdata{PrecomputePSBTData(psbt)};
    BOOST_REQUIRE(txdata);
    BOOST_CHECK(SignPSBTInput(keys_only, psbt, 0, &*txdata, {.finalize = true}).has_value());
    BOOST_CHECK(!psbt.inputs[0].final_script_witness.IsNull());
}

BOOST_AUTO_TEST_CASE(p2mr_requires_sighash_default)
{
    const HybridKeyPair k{0x11, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree(T1(k))};
    const FlatSigningProvider prov{Provider(k, t)};
    for (int sighash : {int{SIGHASH_ALL}, int{SIGHASH_NONE}, SIGHASH_ALL | SIGHASH_ANYONECANPAY}) {
        PartiallySignedTransaction psbt{MakePSBT(t.spk)};
        auto txdata{PrecomputePSBTData(psbt)};
        auto res{SignPSBTInput(prov, psbt, 0, &*txdata, {.sighash_type = sighash})};
        BOOST_REQUIRE(!res);
        BOOST_CHECK(res.error() == common::PSBTError::P2MR_SIGHASH);
        BOOST_CHECK_EQUAL(common::PSBTErrorString(res.error()).original, "P2MR inputs require SIGHASH_DEFAULT");
        BOOST_CHECK(psbt.inputs[0].m_mldsa_sigs.empty());
    }
    // A stored non-default sighash field is refused the same way (FinalizePSBT passes it through).
    PartiallySignedTransaction psbt{MakePSBT(t.spk)};
    psbt.inputs[0].sighash_type = SIGHASH_ALL;
    BOOST_CHECK(!FinalizePSBT(psbt));
    // No sighash given: P2MR defaults to SIGHASH_DEFAULT.
    PartiallySignedTransaction ok{MakePSBT(t.spk)};
    auto txdata{PrecomputePSBTData(ok)};
    BOOST_CHECK(SignPSBTInput(prov, ok, 0, &*txdata, {}).has_value());
    BOOST_CHECK(!ok.inputs[0].sighash_type.has_value());
}

BOOST_AUTO_TEST_CASE(update_output_records_leaf_scripts)
{
    const HybridKeyPair k{0x11, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree(T1(k))};
    const FlatSigningProvider prov{Provider(k, t)};
    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    mtx.vout.emplace_back(AMOUNT, t.spk);
    PartiallySignedTransaction psbt(mtx, 0);
    UpdatePSBTOutput(prov, psbt, 0);
    BOOST_CHECK(psbt.outputs[0].m_p2mr_leaf_scripts.contains(t.leaf_cb));
    RoundTrip(psbt);
}

BOOST_AUTO_TEST_CASE(signaturedata_records_mldsa_origins)
{
    const HybridKeyPair k{0x11, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree(T1(k))};
    FlatSigningProvider prov{Provider(k, t, /*with_pq=*/false)};
    prov.mldsa_origins[k.PqPub()] = Origin(0x0b, {5});
    SignatureData sd;
    ProduceSignature(prov, DUMMY_SIGNATURE_CREATOR, t.spk, sd);
    BOOST_REQUIRE(sd.mldsa_misc_pubkeys.contains(k.PqPub()));
    BOOST_CHECK(sd.mldsa_misc_pubkeys.at(k.PqPub()) == prov.mldsa_origins.at(k.PqPub()));
    // Origins survive MergeSignatureData.
    SignatureData other;
    other.MergeSignatureData(sd);
    BOOST_CHECK(other.mldsa_misc_pubkeys.contains(k.PqPub()));
    // Hidden origins are not recorded.
    SignatureData hidden;
    ProduceSignature(HidingSigningProvider(&prov, /*hide_secret=*/true, /*hide_origin=*/true), DUMMY_SIGNATURE_CREATOR, t.spk, hidden);
    BOOST_CHECK(hidden.mldsa_misc_pubkeys.empty());
}

BOOST_AUTO_TEST_CASE(data_from_transaction_partial_p2mr)
{
    const HybridKeyPair k{0x11, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree(T1(k))};
    const CTxOut prevout{AMOUNT, t.spk};
    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    mtx.vout.emplace_back(AMOUNT - 1000, CScript() << OP_TRUE);
    PrecomputedTransactionData txdata;
    txdata.Init(mtx, std::vector<CTxOut>{prevout}, /*force=*/true);
    const MutableTransactionSignatureCreator creator(mtx, 0, AMOUNT, &txdata, {.sighash_type = SIGHASH_DEFAULT});

    SignatureData full;
    BOOST_REQUIRE(ProduceSignature(Provider(k, t), creator, t.spk, full));
    // Witness for T1: [pq_sig, ec_sig, script, control]. Drop the ML-DSA signature: a partial witness.
    BOOST_REQUIRE_EQUAL(full.scriptWitness.stack.size(), 4U);
    CMutableTransaction partial_tx{mtx};
    partial_tx.vin[0].scriptWitness = full.scriptWitness;
    partial_tx.vin[0].scriptWitness.stack[0].clear();

    // Without txdata only the spend data can be extracted; with it, the valid Schnorr signature too.
    SignatureData no_txdata{DataFromTransaction(partial_tx, 0, prevout)};
    BOOST_CHECK(!no_txdata.complete);
    BOOST_CHECK(no_txdata.p2mr_spenddata.merkle_root == t.spend.merkle_root);
    BOOST_CHECK(no_txdata.p2mr_spenddata.scripts.contains({Bytes(t.leaf), LEAF_VERSION_HYBRID}));
    BOOST_CHECK(no_txdata.taproot_script_sigs.empty());

    SignatureData sd{DataFromTransaction(partial_tx, 0, prevout, &txdata)};
    BOOST_CHECK(!sd.complete);
    BOOST_CHECK(sd.taproot_script_sigs.contains({k.ec_pub, t.leaf_hash}));
    BOOST_CHECK(sd.mldsa_script_sigs.empty());
    // A signer holding only the ML-DSA key (no tree, no EC key) completes it.
    FlatSigningProvider pq_only;
    pq_only.mldsa_keys[PkHash(k.PqPub())] = k.pq;
    BOOST_CHECK(ProduceSignature(pq_only, creator, t.spk, sd));
    BOOST_CHECK(sd.complete);

    // A corrupted Schnorr signature is not extracted.
    partial_tx.vin[0].scriptWitness.stack[1][0] ^= 1;
    BOOST_CHECK(DataFromTransaction(partial_tx, 0, prevout, &txdata).taproot_script_sigs.empty());

    // A complete witness is recognised as complete with txdata.
    CMutableTransaction full_tx{mtx};
    full_tx.vin[0].scriptWitness = full.scriptWitness;
    BOOST_CHECK(DataFromTransaction(full_tx, 0, prevout, &txdata).complete);
}

BOOST_AUTO_TEST_CASE(unchecked_leaf_scripts_never_break_decoding)
{
    const HybridKeyPair k{0x11, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree(T1(k))};
    FlatSigningProvider keys_only{Provider(k, t)};
    keys_only.p2mr_spends.clear();
    const std::pair<valtype, int> valid{Bytes(t.leaf), LEAF_VERSION_HYBRID};
    const std::pair<valtype, int> bogus{Bytes(CScript() << OP_TRUE), LEAF_VERSION_HYBRID}; // same control block, wrong leaf

    // A UTXO-less PSBT carries a bogus entry under the valid leaf's control block; it decodes (nothing to check).
    PartiallySignedTransaction no_utxo{MakePSBT(t.spk)};
    no_utxo.inputs[0].witness_utxo.SetNull();
    no_utxo.inputs[0].m_p2mr_leaf_scripts[t.leaf_cb] = bogus;
    const PartiallySignedTransaction bogus_psbt{RoundTrip(no_utxo)};
    BOOST_CHECK(bogus_psbt.inputs[0].m_p2mr_leaf_scripts.at(t.leaf_cb) == bogus);

    PartiallySignedTransaction with_utxo{MakePSBT(t.spk)};
    with_utxo.inputs[0].m_p2mr_leaf_scripts[t.leaf_cb] = valid;

    // Combined in either order with a UTXO-bearing PSBT that has the valid leaf: the valid leaf wins, the result
    // decodes, signs and finalizes.
    for (bool bogus_first : {true, false}) {
        auto combined{bogus_first ? CombinePSBTs({bogus_psbt, with_utxo}) : CombinePSBTs({with_utxo, bogus_psbt})};
        BOOST_REQUIRE(combined);
        BOOST_CHECK(combined->inputs[0].m_p2mr_leaf_scripts.at(t.leaf_cb) == valid);
        PartiallySignedTransaction rt{RoundTrip(*combined)};
        BOOST_CHECK(rt.inputs[0].m_p2mr_leaf_scripts.at(t.leaf_cb) == valid);
        auto txdata{PrecomputePSBTData(rt)};
        BOOST_REQUIRE(txdata);
        BOOST_CHECK(SignPSBTInput(keys_only, rt, 0, &*txdata, {.finalize = false}).has_value());
        BOOST_CHECK(FinalizePSBT(rt));
    }

    // Adding the UTXO afterwards (as utxoupdatepsbt / walletprocesspsbt do): the bogus entry is dropped on
    // serialization and by signing, and the PSBT still decodes.
    PartiallySignedTransaction later{bogus_psbt};
    later.inputs[0].m_p2mr_leaf_scripts[ControlBlock(LEAF_VERSION_HYBRID, uint256::ONE)] = valid; // a second bogus entry
    later.inputs[0].witness_utxo = CTxOut{AMOUNT, t.spk};
    auto decoded{Decode(Encode(later))};
    BOOST_REQUIRE_MESSAGE(decoded, util::ErrorString(decoded).original);
    BOOST_CHECK(decoded->inputs[0].m_p2mr_leaf_scripts.empty());
    later.inputs[0].PruneP2MRLeafScripts();
    BOOST_CHECK(later.inputs[0].m_p2mr_leaf_scripts.empty());
    // The signer re-adds the valid leaf from its own spend data.
    auto txdata{PrecomputePSBTData(later)};
    BOOST_CHECK(SignPSBTInput(Provider(k, t), later, 0, &*txdata, {.finalize = false}).has_value());
    BOOST_CHECK(later.inputs[0].m_p2mr_leaf_scripts.at(t.leaf_cb) == valid);
    BOOST_CHECK(Decode(Encode(later)));
}

BOOST_AUTO_TEST_CASE(leaf_scripts_on_non_p2mr_output_rejected)
{
    const HybridKeyPair k{0x11, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree(T1(k))};
    const valtype leaf_val{Concat(Bytes(t.leaf), {LEAF_VERSION_HYBRID})};
    PartiallySignedTransaction psbt{MakePSBT(t.spk, 0, CScript() << OP_TRUE)};
    psbt.outputs[0].m_proprietary.insert(P2MRRecord(0x03, t.leaf_cb, leaf_val));
    BOOST_CHECK(!Decode(Encode(psbt)));
    // A typed entry on a non-P2MR output is never written.
    PartiallySignedTransaction typed{MakePSBT(t.spk, 0, CScript() << OP_TRUE)};
    typed.outputs[0].m_p2mr_leaf_scripts[t.leaf_cb] = {Bytes(t.leaf), LEAF_VERSION_HYBRID};
    auto rt{Decode(Encode(typed))};
    BOOST_REQUIRE(rt);
    BOOST_CHECK(rt->outputs[0].m_p2mr_leaf_scripts.empty());
}

BOOST_AUTO_TEST_SUITE_END()
