// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Signing P2MR (BIP 360) hybrid Schnorr+ML-DSA leaves (leaf version 0xc4) with SignatureData/ProduceSignature.

#include <crypto/mldsa.h>
#include <crypto/sha256.h>
#include <key.h>
#include <key_mldsa.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <addresstype.h>
#include <script/hybrid_template.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <utility>
#include <vector>

namespace {

using valtype = std::vector<unsigned char>;

constexpr CAmount AMOUNT{100'000};
constexpr uint32_t DELAY{144};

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

void AddKeys(FlatSigningProvider& p, const HybridKeyPair& k)
{
    p.keys[k.ec.GetPubKey().GetID()] = k.ec;
    p.mldsa_keys[PkHash(k.PqPub())] = k.pq;
}

CScript Leaf(int k, const std::vector<const HybridKeyPair*>& keys, std::optional<uint32_t> delay = std::nullopt, bool single = false)
{
    HybridTemplate t;
    t.k = k;
    t.shape = single ? HybridShape::SINGLE : HybridShape::MULTI;
    t.csv_delay = delay;
    for (const auto* kp : keys) {
        t.ec_keys.push_back(kp->ec_pub);
        t.pq_keys.push_back(kp->PqPub());
    }
    auto s = BuildHybridLeaf(t);
    BOOST_REQUIRE(s.has_value());
    return *s;
}

CScript T1(const HybridKeyPair& k, std::optional<uint32_t> delay = std::nullopt) { return Leaf(1, {&k}, delay, /*single=*/true); }

valtype Bytes(const CScript& s) { return valtype(s.begin(), s.end()); }

//! A P2MR tree: {leaf} + unspendable sibling, or {{leaf_a, leaf_b}, unspendable sibling}.
struct Tree {
    P2MRSpendData spend;
    CScript spk;
};

Tree MakeTree(const std::vector<CScript>& hybrid_leaves)
{
    BOOST_REQUIRE(hybrid_leaves.size() == 1 || hybrid_leaves.size() == 2);
    const CScript& sib{UnspendableSiblingScript()};
    const uint256 h_sib{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, sib)};
    std::vector<uint256> h;
    h.reserve(hybrid_leaves.size());
    for (const auto& s : hybrid_leaves) h.push_back(ComputeTapleafHash(LEAF_VERSION_HYBRID, s));

    auto cb = [](uint8_t ver, const std::vector<uint256>& path) {
        valtype c{static_cast<unsigned char>(ver | 1)};
        for (const auto& n : path) c.insert(c.end(), n.begin(), n.end());
        return c;
    };
    Tree t;
    if (hybrid_leaves.size() == 1) {
        t.spend.merkle_root = ComputeTapbranchHash(h[0], h_sib);
        t.spend.scripts[{Bytes(hybrid_leaves[0]), LEAF_VERSION_HYBRID}].insert(cb(LEAF_VERSION_HYBRID, {h_sib}));
        t.spend.scripts[{Bytes(sib), TAPROOT_LEAF_TAPSCRIPT}].insert(cb(TAPROOT_LEAF_TAPSCRIPT, {h[0]}));
    } else {
        const uint256 ab{ComputeTapbranchHash(h[0], h[1])};
        t.spend.merkle_root = ComputeTapbranchHash(ab, h_sib);
        t.spend.scripts[{Bytes(hybrid_leaves[0]), LEAF_VERSION_HYBRID}].insert(cb(LEAF_VERSION_HYBRID, {h[1], h_sib}));
        t.spend.scripts[{Bytes(hybrid_leaves[1]), LEAF_VERSION_HYBRID}].insert(cb(LEAF_VERSION_HYBRID, {h[0], h_sib}));
        t.spend.scripts[{Bytes(sib), TAPROOT_LEAF_TAPSCRIPT}].insert(cb(TAPROOT_LEAF_TAPSCRIPT, {ab}));
    }
    t.spk = CScript() << OP_2 << ToByteVector(t.spend.merkle_root);
    return t;
}

void AddTree(FlatSigningProvider& p, const Tree& t) { p.p2mr_spends[t.spend.merkle_root] = t.spend; }

struct SpendTx {
    CMutableTransaction mtx;
    PrecomputedTransactionData txdata;
    CTxOut prevout;

    SpendTx(const Tree& t, uint32_t sequence = CTxIn::SEQUENCE_FINAL)
    {
        prevout = CTxOut{AMOUNT, t.spk};
        mtx.version = 2;
        mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        mtx.vin[0].nSequence = sequence;
        mtx.vout.emplace_back(AMOUNT - 1000, CScript() << OP_TRUE);
        txdata.Init(mtx, std::vector<CTxOut>{prevout}, /*force=*/true);
    }

    bool Sign(const SigningProvider& p, SignatureData& sd, int sighash_type = SIGHASH_DEFAULT) const
    {
        return ProduceSignature(p, MutableTransactionSignatureCreator(mtx, 0, AMOUNT, &txdata, SignOptions{sighash_type}), prevout.scriptPubKey, sd);
    }

    bool Verify(const SignatureData& sd) const
    {
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        const bool ok{VerifyScript(sd.scriptSig, prevout.scriptPubKey, &sd.scriptWitness, WALLET_SCRIPT_VERIFY_FLAGS,
                                   MutableTransactionSignatureChecker(&mtx, 0, AMOUNT, txdata, MissingDataBehavior::FAIL), &err)};
        BOOST_CHECK_MESSAGE(ok, ScriptErrorString(err));
        return ok;
    }
};

//! Sign and verify; returns the witness stack.
std::vector<valtype> SignAndVerify(const Tree& t, const FlatSigningProvider& p, uint32_t sequence = CTxIn::SEQUENCE_FINAL, SignatureData* out = nullptr)
{
    SpendTx tx{t, sequence};
    SignatureData local;
    SignatureData& sd{out ? *out : local};
    BOOST_REQUIRE(tx.Sign(p, sd));
    BOOST_CHECK(sd.complete);
    BOOST_CHECK(sd.witness);
    BOOST_CHECK(sd.scriptSig.empty());
    BOOST_CHECK(tx.Verify(sd));
    return sd.scriptWitness.stack;
}

std::vector<valtype> DummyWitness(const Tree& t, const FlatSigningProvider& p, const BaseSignatureCreator& creator)
{
    SignatureData sd;
    BOOST_REQUIRE(ProduceSignature(p, creator, t.spk, sd));
    return sd.scriptWitness.stack;
}
size_t DummySize(const Tree& t, const FlatSigningProvider& p, const BaseSignatureCreator& creator)
{
    return GetSerializeSize(DummyWitness(t, p, creator));
}

//! The dummy estimate equals the real witness size (SIGHASH_DEFAULT: no hashtype bytes); the maximum estimate is
//! never below it. For single-leaf trees the maximum is exact too.
void CheckDummySizes(const Tree& t, const FlatSigningProvider& p, const std::vector<valtype>& real, bool max_exact = true)
{
    const uint64_t real_size{GetSerializeSize(real)};
    const size_t d{DummySize(t, p, DUMMY_SIGNATURE_CREATOR)};
    const size_t m{DummySize(t, p, DUMMY_MAXIMUM_SIGNATURE_CREATOR)};
    BOOST_CHECK_EQUAL(d, real_size);
    BOOST_CHECK_GE(m, real_size);
    if (max_exact) BOOST_CHECK_EQUAL(m, real_size);
}

bool HasLeafSigs(const SignatureData& sd, const uint256& leaf_hash)
{
    for (const auto& [key, _] : sd.mldsa_script_sigs) if (key.first == leaf_hash) return true;
    for (const auto& [key, _] : sd.taproot_script_sigs) if (key.second == leaf_hash) return true;
    return false;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(script_p2mr_sign_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(wallet_flags)
{
    BOOST_CHECK(WALLET_SCRIPT_VERIFY_FLAGS == (STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_MLDSA_HYBRID | SCRIPT_VERIFY_HYBRID_STANDARD_SIGHASH));
}

BOOST_AUTO_TEST_CASE(t1_44_and_87)
{
    for (const auto ps : {mldsa::ParamSet::MLDSA44, mldsa::ParamSet::MLDSA87}) {
        const HybridKeyPair k{1, ps};
        const Tree t{MakeTree({T1(k)})};
        FlatSigningProvider p;
        AddKeys(p, k);
        AddTree(p, t);
        const auto w{SignAndVerify(t, p)};
        BOOST_REQUIRE_EQUAL(w.size(), 4U);
        BOOST_CHECK_EQUAL(w[0].size(), mldsa::SigSize(ps));
        BOOST_CHECK_EQUAL(w[1].size(), 64U);
        BOOST_CHECK(w[2] == Bytes(T1(k)));
        CheckDummySizes(t, p, w);
    }
}

BOOST_AUTO_TEST_CASE(t2_2of3)
{
    const HybridKeyPair a{1, mldsa::ParamSet::MLDSA44}, b{2, mldsa::ParamSet::MLDSA44}, c{3, mldsa::ParamSet::MLDSA44};
    const CScript leaf{Leaf(2, {&a, &b, &c})};
    const Tree t{MakeTree({leaf})};
    // Exactly two key pairs (first and last), so the witness has an empty item in the middle of each half.
    FlatSigningProvider p;
    AddKeys(p, a);
    AddKeys(p, c);
    AddTree(p, t);
    const auto w{SignAndVerify(t, p)};
    BOOST_REQUIRE_EQUAL(w.size(), 8U);
    // reversed(pq) + reversed(ec) + script + control block
    BOOST_CHECK_EQUAL(w[0].size(), mldsa::MLDSA44_SIG_SIZE); // pq c
    BOOST_CHECK(w[1].empty());                                // pq b
    BOOST_CHECK_EQUAL(w[2].size(), mldsa::MLDSA44_SIG_SIZE); // pq a
    BOOST_CHECK_EQUAL(w[3].size(), 64U);                      // ec c
    BOOST_CHECK(w[4].empty());                                // ec b
    BOOST_CHECK_EQUAL(w[5].size(), 64U);                      // ec a
    CheckDummySizes(t, p, w);

    // All three key pairs: still exactly k signatures of each kind in the witness.
    AddKeys(p, b);
    const auto w3{SignAndVerify(t, p)};
    BOOST_CHECK_EQUAL(GetSerializeSize(w3), GetSerializeSize(w));
}

BOOST_AUTO_TEST_CASE(t2_mixed_paramsets_dummy_size)
{
    // 2-of-3 with keys [44, 44, 87]. A real spend by a and c carries an ML-DSA-87 signature; size estimates made by a
    // wallet that knows all three keys (or by the maximum creator) must not assume the first two slots sign.
    // Found by the hybrid_sign_verify fuzz target.
    const HybridKeyPair a{1, mldsa::ParamSet::MLDSA44}, b{2, mldsa::ParamSet::MLDSA44}, c{3, mldsa::ParamSet::MLDSA87};
    const CScript leaf{Leaf(2, {&a, &b, &c})};
    const Tree t{MakeTree({leaf})};

    FlatSigningProvider signer;
    AddKeys(signer, a);
    AddKeys(signer, c);
    AddTree(signer, t);
    const auto real{SignAndVerify(t, signer)};
    BOOST_CHECK_EQUAL(real.at(0).size(), mldsa::MLDSA87_SIG_SIZE); // pq c

    FlatSigningProvider all;
    AddKeys(all, a);
    AddKeys(all, b);
    AddKeys(all, c);
    AddTree(all, t);
    const uint64_t real_size{GetSerializeSize(real)};
    BOOST_CHECK_GE(GetSerializeSize(DummyWitness(t, all, DUMMY_SIGNATURE_CREATOR)), real_size);
    BOOST_CHECK_GE(GetSerializeSize(DummyWitness(t, all, DUMMY_MAXIMUM_SIGNATURE_CREATOR)), real_size);
    // A wallet that only knows a and c estimates exactly what it will sign.
    CheckDummySizes(t, signer, real);
}

BOOST_AUTO_TEST_CASE(t3_primary_and_recovery)
{
    const HybridKeyPair prim{1, mldsa::ParamSet::MLDSA44}, rec{2, mldsa::ParamSet::MLDSA87};
    const CScript primary{T1(prim)}, recovery{T1(rec, DELAY)};
    const Tree t{MakeTree({primary, recovery})};

    const uint256 rec_hash{ComputeTapleafHash(LEAF_VERSION_HYBRID, recovery)};
    // Both keys: the undelayed leaf is preferred even though nSequence would allow the recovery leaf, and once it is
    // complete the recovery leaf is not signed at all.
    {
        FlatSigningProvider p;
        AddKeys(p, prim);
        AddKeys(p, rec);
        AddTree(p, t);
        SignatureData sd;
        const auto w{SignAndVerify(t, p, DELAY, &sd)};
        BOOST_CHECK(w.at(2) == Bytes(primary));
        BOOST_CHECK(!HasLeafSigs(sd, rec_hash));
        BOOST_CHECK(HasLeafSigs(sd, ComputeTapleafHash(LEAF_VERSION_HYBRID, primary)));
        // Maximum estimate takes the largest leaf (recovery: ML-DSA-87 plus the CSV prefix).
        CheckDummySizes(t, p, w, /*max_exact=*/false);
        BOOST_CHECK(DummyWitness(t, p, DUMMY_MAXIMUM_SIGNATURE_CREATOR).at(2) == Bytes(recovery));
    }
    // Recovery key only: spendable once nSequence satisfies the delay.
    FlatSigningProvider p;
    AddKeys(p, rec);
    AddTree(p, t);
    const auto w{SignAndVerify(t, p, DELAY)};
    BOOST_CHECK(w.at(2) == Bytes(recovery));
    BOOST_CHECK_EQUAL(w.at(0).size(), mldsa::MLDSA87_SIG_SIZE);
    // The dummy estimate follows the keys the wallet holds: the recovery leaf, not the smaller primary one.
    CheckDummySizes(t, p, w);
    BOOST_CHECK(DummyWitness(t, p, DUMMY_SIGNATURE_CREATOR).at(2) == Bytes(recovery));

    // ... and refused (no signatures made) when nSequence is lower.
    for (const uint32_t seq : {DELAY - 1, CTxIn::SEQUENCE_FINAL}) {
        SpendTx tx{t, seq};
        SignatureData sd;
        BOOST_CHECK(!tx.Sign(p, sd));
        BOOST_CHECK(!sd.complete);
        BOOST_CHECK(sd.scriptWitness.stack.empty());
        BOOST_CHECK(sd.mldsa_script_sigs.empty());
        BOOST_CHECK(sd.taproot_script_sigs.empty());
    }
}

BOOST_AUTO_TEST_CASE(dummy_watch_only)
{
    const HybridKeyPair prim{1, mldsa::ParamSet::MLDSA44}, rec{2, mldsa::ParamSet::MLDSA87};
    const CScript primary{T1(prim)}, recovery{T1(rec, DELAY)};
    const Tree t{MakeTree({primary, recovery})};

    // No private keys and no origins: the largest leaf.
    FlatSigningProvider p;
    AddTree(p, t);
    BOOST_CHECK(DummyWitness(t, p, DUMMY_SIGNATURE_CREATOR).at(2) == Bytes(recovery));
    BOOST_CHECK(DummyWitness(t, p, DUMMY_MAXIMUM_SIGNATURE_CREATOR).at(2) == Bytes(recovery));

    // Origins (no private keys) for the primary keys only: the primary leaf.
    KeyOriginInfo info;
    info.fingerprint[0] = 0xaa;
    p.origins[prim.ec.GetPubKey().GetID()] = {prim.ec.GetPubKey(), info};
    p.mldsa_origins[prim.PqPub()] = info;
    BOOST_CHECK(DummyWitness(t, p, DUMMY_SIGNATURE_CREATOR).at(2) == Bytes(primary));
    BOOST_CHECK(DummyWitness(t, p, DUMMY_MAXIMUM_SIGNATURE_CREATOR).at(2) == Bytes(recovery));

    // An EC origin alone is not enough to count the leaf as known.
    FlatSigningProvider q;
    AddTree(q, t);
    q.origins[prim.ec.GetPubKey().GetID()] = {prim.ec.GetPubKey(), info};
    BOOST_CHECK(DummyWitness(t, q, DUMMY_SIGNATURE_CREATOR).at(2) == Bytes(recovery));
}

BOOST_AUTO_TEST_CASE(non_default_sighash_refused)
{
    const HybridKeyPair k{1, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree({T1(k)})};
    FlatSigningProvider p;
    AddKeys(p, k);
    AddTree(p, t);
    SpendTx tx{t};
    for (const int ht : std::vector<int>{SIGHASH_ALL, SIGHASH_NONE, SIGHASH_ALL | SIGHASH_ANYONECANPAY}) {
        SignatureData sd;
        BOOST_CHECK(!tx.Sign(p, sd, ht));
        BOOST_CHECK(!sd.complete);
        BOOST_CHECK(sd.mldsa_script_sigs.empty());
        BOOST_CHECK(sd.taproot_script_sigs.empty());
        BOOST_CHECK(sd.scriptWitness.stack.empty());
    }
}

BOOST_AUTO_TEST_CASE(p2sh_wrapped_refused)
{
    const HybridKeyPair k{1, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree({T1(k)})};
    FlatSigningProvider p;
    AddKeys(p, k);
    AddTree(p, t);
    p.scripts[CScriptID{t.spk}] = t.spk;
    const CScript p2sh{GetScriptForDestination(ScriptHash{t.spk})};
    for (const BaseSignatureCreator* c : {&DUMMY_SIGNATURE_CREATOR, &DUMMY_MAXIMUM_SIGNATURE_CREATOR}) {
        SignatureData sd;
        BOOST_CHECK(!ProduceSignature(p, *c, p2sh, sd));
        BOOST_CHECK(sd.mldsa_script_sigs.empty());
        BOOST_CHECK(sd.taproot_script_sigs.empty());
    }
    Tree wrapped{t};
    wrapped.spk = p2sh;
    SpendTx tx{wrapped};
    SignatureData sd;
    BOOST_CHECK(!tx.Sign(p, sd));
    BOOST_CHECK(sd.mldsa_script_sigs.empty());
}

BOOST_AUTO_TEST_CASE(unsafe_delay_not_signed)
{
    const HybridKeyPair k{1, mldsa::ParamSet::MLDSA44};
    // Bit 16 set: ignored by BIP 68, so not a safe delay. The matcher accepts it, the builder would not.
    const uint32_t unsafe{(1U << 16) | 10};
    BOOST_REQUIRE(!IsSafeHybridCsvDelay(unsafe));
    const CScript leaf{CScript() << int64_t{unsafe} << OP_CHECKSEQUENCEVERIFY << OP_DROP
                                 << ToByteVector(k.ec_pub) << OP_CHECKSIGVERIFY << k.PqPub() << OP_CHECKSIG_MLDSA};
    const auto m{MatchHybridLeaf(leaf)};
    BOOST_REQUIRE(m.has_value() && m->csv_delay == unsafe);
    const Tree t{MakeTree({leaf})};
    FlatSigningProvider p;
    AddKeys(p, k);
    AddTree(p, t);
    SpendTx tx{t, unsafe};
    SignatureData sd;
    BOOST_CHECK(!tx.Sign(p, sd));
    BOOST_CHECK(sd.mldsa_script_sigs.empty());
    BOOST_CHECK(!ProduceSignature(p, DUMMY_SIGNATURE_CREATOR, t.spk, sd));
}

BOOST_AUTO_TEST_CASE(partial_and_merge)
{
    const HybridKeyPair a{1, mldsa::ParamSet::MLDSA44}, b{2, mldsa::ParamSet::MLDSA44}, c{3, mldsa::ParamSet::MLDSA44};
    const CScript leaf{Leaf(2, {&a, &b, &c})};
    const Tree t{MakeTree({leaf})};
    const uint256 leaf_hash{ComputeTapleafHash(LEAF_VERSION_HYBRID, leaf)};
    SpendTx tx{t};

    FlatSigningProvider pa, pb;
    AddKeys(pa, a);
    AddTree(pa, t);
    AddKeys(pb, b);
    AddTree(pb, t);

    SignatureData sa, sb;
    BOOST_CHECK(!tx.Sign(pa, sa));
    BOOST_CHECK(!sa.complete);
    BOOST_CHECK(sa.scriptWitness.stack.empty());
    BOOST_CHECK_EQUAL(sa.mldsa_script_sigs.size(), 1U);
    BOOST_CHECK(sa.mldsa_script_sigs.contains({leaf_hash, PkHash(a.PqPub())}));
    BOOST_CHECK_EQUAL(sa.taproot_script_sigs.size(), 1U);
    BOOST_CHECK(sa.taproot_script_sigs.contains({a.ec_pub, leaf_hash}));
    BOOST_CHECK(sa.p2mr_spenddata.merkle_root == t.spend.merkle_root);

    BOOST_CHECK(!tx.Sign(pb, sb));
    BOOST_CHECK_EQUAL(sb.mldsa_script_sigs.size(), 1U);

    // Re-running with the same data reuses the recorded (hedged, non-deterministic) signature.
    const auto sig_a{sa.mldsa_script_sigs.begin()->second};
    BOOST_CHECK(!tx.Sign(pa, sa));
    BOOST_CHECK(sa.mldsa_script_sigs.begin()->second == sig_a);

    sa.MergeSignatureData(sb);
    BOOST_CHECK_EQUAL(sa.mldsa_script_sigs.size(), 2U);
    BOOST_CHECK_EQUAL(sa.taproot_script_sigs.size(), 2U);
    // No keys and no tree in the provider: everything comes from the merged SignatureData.
    const FlatSigningProvider empty;
    BOOST_CHECK(tx.Sign(empty, sa));
    BOOST_CHECK(sa.complete);
    BOOST_CHECK(tx.Verify(sa));
}

BOOST_AUTO_TEST_CASE(sibling_never_selected)
{
    const HybridKeyPair k{1, mldsa::ParamSet::MLDSA44}, other{2, mldsa::ParamSet::MLDSA44};
    const Tree t{MakeTree({T1(k)})};
    BOOST_REQUIRE(t.spend.scripts.contains({Bytes(UnspendableSiblingScript()), TAPROOT_LEAF_TAPSCRIPT}));

    // No keys for the hybrid leaf: nothing is spendable, the OP_RETURN sibling is not tried.
    FlatSigningProvider p;
    AddKeys(p, other);
    AddTree(p, t);
    SpendTx tx{t};
    SignatureData sd;
    BOOST_CHECK(!tx.Sign(p, sd));
    BOOST_CHECK(sd.scriptWitness.stack.empty());

    // Dummy signing (which "signs" for any key) picks the hybrid leaf, never the sibling.
    SignatureData dd;
    BOOST_REQUIRE(ProduceSignature(p, DUMMY_SIGNATURE_CREATOR, t.spk, dd));
    BOOST_CHECK(dd.scriptWitness.stack.at(2) == Bytes(T1(k)));
    for (const auto& item : dd.scriptWitness.stack) BOOST_CHECK(item != Bytes(UnspendableSiblingScript()));
}

BOOST_AUTO_TEST_SUITE_END()
