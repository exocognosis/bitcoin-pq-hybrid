// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Relay standardness of P2MR spends and hybrid tapscript leaves (leaf version 0xc4).

#include <coins.h>
#include <consensus/validation.h>
#include <crypto/mldsa.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/signingprovider.h>
#include <script/sign.h>
#include <addresstype.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <vector>

namespace {

using valtype = std::vector<unsigned char>;

//! What the mempool uses once both deployments are active at the next block.
const script_verify_flags ACTIVE_STANDARD_FLAGS{STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_MLDSA_HYBRID};

//! Arbitrary sibling so that trees have depth 1.
const uint256 SIBLING{uint256::ONE};

valtype Bytes(size_t n) { return valtype(n, 0xab); }

struct Spend {
    CMutableTransaction tx;
    CTxOut prevout;
};

//! Spend of a P2MR output whose tree is {leaf(version, script), sibling}, or just the leaf if depth0.
Spend MakeSpend(uint8_t leaf_version, const CScript& script, const std::vector<valtype>& items, const uint256& sibling = SIBLING, bool depth0 = false)
{
    const uint256 leaf_hash{ComputeTapleafHash(leaf_version, script)};
    const uint256 root{depth0 ? leaf_hash : ComputeTapbranchHash(leaf_hash, sibling)};
    valtype control{static_cast<unsigned char>(leaf_version | 1)};
    if (!depth0) control.insert(control.end(), sibling.begin(), sibling.end());

    Spend s;
    s.prevout = CTxOut{1000, CScript() << OP_2 << ToByteVector(root)};
    s.tx.vin.resize(1);
    s.tx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256::ONE), 0};
    s.tx.vout.emplace_back(900, CScript() << OP_TRUE);
    s.tx.vin[0].scriptWitness.stack = items;
    s.tx.vin[0].scriptWitness.stack.emplace_back(script.begin(), script.end());
    s.tx.vin[0].scriptWitness.stack.push_back(control);
    return s;
}

//! Result of the relay policy checks on a spend.
struct Verdict {
    bool inputs_standard;
    bool witness_standard;
    ScriptError script_err{SCRIPT_ERR_UNKNOWN_ERROR};
    //! Everything the mempool checks before script execution passes, and the script passes under the standard flags.
    bool standard() const { return inputs_standard && witness_standard && script_err == SCRIPT_ERR_OK; }
};

Verdict Check(const Spend& s, script_verify_flags flags = ACTIVE_STANDARD_FLAGS)
{
    const CTransaction tx{s.tx};
    CCoinsViewCache coins{&CoinsViewEmpty::Get()};
    coins.AddCoin(tx.vin[0].prevout, Coin{s.prevout, 1, false}, false);
    Verdict v;
    v.inputs_standard = ValidateInputsStandardness(tx, coins).IsValid();
    v.witness_standard = IsWitnessStandard(tx, coins);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{s.prevout});
    const TransactionSignatureChecker checker{&tx, 0, s.prevout.nValue, txdata, MissingDataBehavior::FAIL};
    v.script_err = SCRIPT_ERR_UNKNOWN_ERROR;
    VerifyScript(tx.vin[0].scriptSig, s.prevout.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &v.script_err);
    return v;
}

//! BIP 342 signature message for input 0 of `s`, executing `script` as a 0xc4 leaf (no codeseparator, no annex).
uint256 HybridSighash(const Spend& s, const CScript& script, uint8_t hash_type, uint8_t key_version)
{
    const CTransaction tx{s.tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{s.prevout});
    ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_tapleaf_hash = ComputeTapleafHash(LEAF_VERSION_HYBRID, script);
    execdata.m_codeseparator_pos_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    uint256 sighash;
    BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, 0, hash_type, SigVersion::HYBRID_TAPSCRIPT, txdata, MissingDataBehavior::FAIL, key_version));
    return sighash;
}

struct MldsaKey {
    mldsa::ParamSet ps;
    std::array<unsigned char, 32> seed;
    valtype pk;

    MldsaKey(mldsa::ParamSet ps_in, unsigned char tag) : ps{ps_in}
    {
        seed.fill(tag);
        valtype unused_sig;
        BOOST_REQUIRE(mldsa::SignForTest(ps, seed, uint256::ZERO, unused_sig, pk));
    }

    valtype Sign(const uint256& msg, uint8_t hash_type = SIGHASH_DEFAULT) const
    {
        valtype sig, pk_out;
        BOOST_REQUIRE(mldsa::SignForTest(ps, seed, msg, sig, pk_out));
        if (hash_type != SIGHASH_DEFAULT) sig.push_back(hash_type);
        return sig;
    }
};

valtype SchnorrSign(const CKey& key, const uint256& msg, uint8_t hash_type = SIGHASH_DEFAULT)
{
    valtype sig(64);
    BOOST_REQUIRE(key.SignSchnorr(msg, sig, nullptr, uint256::ONE));
    if (hash_type != SIGHASH_DEFAULT) sig.push_back(hash_type);
    return sig;
}

//! Sign `script` (a hybrid leaf) for `s` with an EC and a PQ key.
struct Signer {
    const Spend& spend;
    const CScript& script;
    valtype Ec(const CKey& k, uint8_t ht = SIGHASH_DEFAULT) const { return SchnorrSign(k, HybridSighash(spend, script, ht, 0x00), ht); }
    valtype Pq(const MldsaKey& k, uint8_t ht = SIGHASH_DEFAULT) const { return k.Sign(HybridSighash(spend, script, ht, MLDSA_KEY_VERSION), ht); }
};

//! Template T1: <ec_xonly> OP_CHECKSIGVERIFY <mldsa_pk> OP_CHECKSIG_MLDSA.
struct T1 {
    CKey ec{GenerateRandomKey()};
    MldsaKey pq;
    CScript script;
    explicit T1(mldsa::ParamSet ps) : pq{ps, 0x11}
    {
        script = CScript() << ToByteVector(XOnlyPubKey{ec.GetPubKey()}) << OP_CHECKSIGVERIFY << pq.pk << OP_CHECKSIG_MLDSA;
    }
    //! Spend with the given hash types, signing against the final transaction.
    Spend Make(uint8_t ec_ht = SIGHASH_DEFAULT, uint8_t pq_ht = SIGHASH_DEFAULT, const uint256& sibling = SIBLING) const
    {
        Spend s{MakeSpend(LEAF_VERSION_HYBRID, script, {}, sibling)};
        const Signer sg{s, script};
        auto& stack{s.tx.vin[0].scriptWitness.stack};
        stack.insert(stack.begin(), {sg.Pq(pq, pq_ht), sg.Ec(ec, ec_ht)});
        return s;
    }
};

#define CHECK_STANDARD(v) BOOST_CHECK_MESSAGE((v).standard(), "inputs=" << (v).inputs_standard << " witness=" << (v).witness_standard << " script=" << ScriptErrorString((v).script_err))

} // namespace

BOOST_FIXTURE_TEST_SUITE(policy_hybrid_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(standard_flags)
{
    // The deployment flags are added by the mempool only while the deployments are active, so they are in neither set
    // (an inactive node keeps treating witness v2 spends as non-standard upgradable programs).
    BOOST_CHECK((STANDARD_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_P2MR) == 0);
    BOOST_CHECK((STANDARD_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_MLDSA_HYBRID) == 0);
    BOOST_CHECK((MANDATORY_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_P2MR) == 0);
    // The sighash rule is policy only (and inert without MLDSA_HYBRID).
    BOOST_CHECK((STANDARD_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_HYBRID_STANDARD_SIGHASH) != 0);
    BOOST_CHECK((MANDATORY_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_HYBRID_STANDARD_SIGHASH) == 0);
}

BOOST_AUTO_TEST_CASE(inactive_deployments_nonstandard)
{
    // With the deployments inactive the policy flags lack P2MR: a valid P2MR spend is a discouraged upgradable program.
    const T1 t1{mldsa::ParamSet::MLDSA44};
    const Spend s{t1.Make()};
    CHECK_STANDARD(Check(s));
    BOOST_CHECK_EQUAL(Check(s, STANDARD_SCRIPT_VERIFY_FLAGS).script_err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    // P2MR active but hybrid not: the 0xc4 leaf is an unknown leaf version.
    BOOST_CHECK_EQUAL(Check(s, STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR).script_err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
}

BOOST_AUTO_TEST_CASE(t1_standard)
{
    for (const auto ps : {mldsa::ParamSet::MLDSA44, mldsa::ParamSet::MLDSA87}) {
        const T1 t1{ps};
        CHECK_STANDARD(Check(t1.Make()));
        // Explicit SIGHASH_ALL is standard for both signatures.
        CHECK_STANDARD(Check(t1.Make(SIGHASH_ALL, SIGHASH_ALL)));
    }
}

BOOST_AUTO_TEST_CASE(t2_standard)
{
    // 2-of-2 hybrid: <ec1> CHECKSIG <ec2> CHECKSIGADD 2 NUMEQUALVERIFY <pq1> CHECKSIG_MLDSA <pq2> CHECKSIGADD_MLDSA 2 NUMEQUAL
    const CKey ec1{GenerateRandomKey()}, ec2{GenerateRandomKey()};
    const MldsaKey pq1{mldsa::ParamSet::MLDSA44, 0x21}, pq2{mldsa::ParamSet::MLDSA44, 0x22};
    const CScript script = CScript() << ToByteVector(XOnlyPubKey{ec1.GetPubKey()}) << OP_CHECKSIG
                                     << ToByteVector(XOnlyPubKey{ec2.GetPubKey()}) << OP_CHECKSIGADD << 2 << OP_NUMEQUALVERIFY
                                     << pq1.pk << OP_CHECKSIG_MLDSA << pq2.pk << OP_CHECKSIGADD_MLDSA << 2 << OP_NUMEQUAL;
    Spend s{MakeSpend(LEAF_VERSION_HYBRID, script, {})};
    const Signer sg{s, script};
    auto& stack{s.tx.vin[0].scriptWitness.stack};
    stack.insert(stack.begin(), {sg.Pq(pq2), sg.Pq(pq1), sg.Ec(ec2), sg.Ec(ec1)});
    CHECK_STANDARD(Check(s));
}

BOOST_AUTO_TEST_CASE(t3_standard)
{
    // Leaf A = T1, leaf B = <delay> CSV DROP + T1 over recovery keys.
    const T1 primary{mldsa::ParamSet::MLDSA44};
    const T1 recovery{mldsa::ParamSet::MLDSA87};
    CScript leaf_b = CScript() << 144 << OP_CHECKSEQUENCEVERIFY << OP_DROP;
    leaf_b.insert(leaf_b.end(), recovery.script.begin(), recovery.script.end());
    const uint256 b_hash{ComputeTapleafHash(LEAF_VERSION_HYBRID, leaf_b)};
    CHECK_STANDARD(Check(primary.Make(SIGHASH_DEFAULT, SIGHASH_DEFAULT, b_hash)));
    // Recovery leaf: spend leaf B (sibling is leaf A).
    const uint256 a_hash{ComputeTapleafHash(LEAF_VERSION_HYBRID, primary.script)};
    Spend s{MakeSpend(LEAF_VERSION_HYBRID, leaf_b, {}, a_hash)};
    s.tx.vin[0].nSequence = 144;
    const Signer sg{s, leaf_b};
    auto& stack{s.tx.vin[0].scriptWitness.stack};
    stack.insert(stack.begin(), {sg.Pq(recovery.pq), sg.Ec(recovery.ec)});
    CHECK_STANDARD(Check(s));
}

BOOST_AUTO_TEST_CASE(witness_item_sizes)
{
    const CScript script = CScript() << OP_DROP << OP_1;
    // Items over 80 bytes that are not ML-DSA signature lengths are non-standard...
    for (const size_t n : {81, 100, 520, 1312, 2419, 2422, 4626, 4629, 4700}) {
        const Verdict v{Check(MakeSpend(LEAF_VERSION_HYBRID, script, {Bytes(n)}))};
        BOOST_CHECK_MESSAGE(!v.witness_standard, "item of " << n);
    }
    // ... items up to 80 bytes and signature-sized ones are standard.
    for (const size_t n : {0, 1, 80, 2420, 2421, 4627, 4628}) {
        const Verdict v{Check(MakeSpend(LEAF_VERSION_HYBRID, script, {Bytes(n)}))};
        BOOST_CHECK_MESSAGE(v.witness_standard, "item of " << n);
        // Whether the script itself passes depends on the item; the witness rules do not depend on the script.
        CHECK_STANDARD(v);
    }
}

BOOST_AUTO_TEST_CASE(script_push_sizes)
{
    for (const size_t n : {81, 520, 1000, 1311, 1313, 1952, 2591, 2593, 4700}) {
        const Verdict v{Check(MakeSpend(LEAF_VERSION_HYBRID, CScript() << Bytes(n) << OP_DROP << OP_1, {}))};
        BOOST_CHECK_MESSAGE(!v.witness_standard, "push of " << n);
    }
    for (const size_t n : {1, 32, 80, 1312, 2592}) {
        const Verdict v{Check(MakeSpend(LEAF_VERSION_HYBRID, CScript() << Bytes(n) << OP_DROP << OP_1, {}))};
        BOOST_CHECK_MESSAGE(v.witness_standard, "push of " << n);
        CHECK_STANDARD(v);
    }
    // A 1952-byte public key is non-standard in the place a public key goes.
    BOOST_CHECK(!Check(MakeSpend(LEAF_VERSION_HYBRID, CScript() << Bytes(1952) << OP_CHECKSIG_MLDSA, {Bytes(2420)})).witness_standard);
}

BOOST_AUTO_TEST_CASE(unknown_mldsa_pubkey_length)
{
    // A short (<= 80 byte) pubkey of unknown type passes the size scan, but the script is discouraged under the
    // standard flags when a signature is supplied, and passes under consensus rules.
    const CScript script = CScript() << Bytes(33) << OP_CHECKSIG_MLDSA;
    const Spend s{MakeSpend(LEAF_VERSION_HYBRID, script, {Bytes(2420)})};
    BOOST_CHECK(Check(s).witness_standard);
    BOOST_CHECK_EQUAL(Check(s).script_err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
    BOOST_CHECK_EQUAL(Check(s, ACTIVE_STANDARD_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE).script_err, SCRIPT_ERR_OK);
    // A witness-supplied pubkey of unknown length (1952 B, not a signature size) is non-standard.
    BOOST_CHECK(!Check(MakeSpend(LEAF_VERSION_HYBRID, CScript() << OP_CHECKSIG_MLDSA, {Bytes(2420), Bytes(1952)})).witness_standard);
}

BOOST_AUTO_TEST_CASE(sighash_types)
{
    const T1 t1{mldsa::ParamSet::MLDSA44};
    // Other hash types are valid by consensus but non-standard.
    for (const uint8_t ht : {uint8_t{SIGHASH_NONE}, uint8_t{SIGHASH_SINGLE}, uint8_t{SIGHASH_ALL | SIGHASH_ANYONECANPAY}, uint8_t{SIGHASH_SINGLE | SIGHASH_ANYONECANPAY}}) {
        const Spend ml{t1.Make(SIGHASH_DEFAULT, ht)};
        BOOST_CHECK_EQUAL(Check(ml, ACTIVE_STANDARD_FLAGS & ~SCRIPT_VERIFY_HYBRID_STANDARD_SIGHASH).script_err, SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(Check(ml).script_err, SCRIPT_ERR_HYBRID_SIGHASH_TYPE);
        const Spend ec{t1.Make(ht, SIGHASH_DEFAULT)};
        BOOST_CHECK_EQUAL(Check(ec, ACTIVE_STANDARD_FLAGS & ~SCRIPT_VERIFY_HYBRID_STANDARD_SIGHASH).script_err, SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(Check(ec).script_err, SCRIPT_ERR_HYBRID_SIGHASH_TYPE);
    }
    // The policy flag does not change how a 0xc0 leaf treats Schnorr hash types.
    {
        const CKey key{GenerateRandomKey()};
        const CScript script = CScript() << ToByteVector(XOnlyPubKey{key.GetPubKey()}) << OP_CHECKSIG;
        Spend s{MakeSpend(TAPROOT_LEAF_TAPSCRIPT, script, {})};
        const CTransaction tx{s.tx};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{s.prevout});
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_tapleaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, script);
        execdata.m_codeseparator_pos_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
        uint256 sighash;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, 0, SIGHASH_SINGLE, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL, /*key_version=*/0x00));
        s.tx.vin[0].scriptWitness.stack.insert(s.tx.vin[0].scriptWitness.stack.begin(), SchnorrSign(key, sighash, SIGHASH_SINGLE));
        CHECK_STANDARD(Check(s));
    }
}

BOOST_AUTO_TEST_CASE(op_success)
{
    // Remaining OP_SUCCESSx are non-standard in hybrid leaves; the two ML-DSA opcodes are not OP_SUCCESS there.
    for (const int op : {0x50, 0x62, 0x89, 0x8a, 0xbe, 0xc1, 0xfe}) {
        const Verdict v{Check(MakeSpend(LEAF_VERSION_HYBRID, CScript() << static_cast<opcodetype>(op), {}))};
        BOOST_CHECK_MESSAGE(!v.witness_standard, "opcode " << op);
    }
    BOOST_CHECK(Check(MakeSpend(LEAF_VERSION_HYBRID, CScript() << OP_CHECKSIG_MLDSA << OP_CHECKSIGADD_MLDSA, {})).witness_standard);
    // Unparseable scripts are non-standard.
    BOOST_CHECK(!Check(MakeSpend(LEAF_VERSION_HYBRID, CScript() << OP_1 << static_cast<opcodetype>(OP_PUSHDATA1), {})).witness_standard);
}

BOOST_AUTO_TEST_CASE(p2mr_tapscript_leaf)
{
    // Leaf 0xc0 in P2MR follows the Taproot policy: 80-byte items.
    const CScript script = CScript() << OP_DROP << OP_1;
    CHECK_STANDARD(Check(MakeSpend(TAPROOT_LEAF_TAPSCRIPT, script, {Bytes(80)})));
    BOOST_CHECK(!Check(MakeSpend(TAPROOT_LEAF_TAPSCRIPT, script, {Bytes(81)})).witness_standard);
    BOOST_CHECK(!Check(MakeSpend(TAPROOT_LEAF_TAPSCRIPT, script, {Bytes(2420)})).witness_standard);
    // Large scripts are not restricted in 0xc0 leaves, as in Taproot.
    CHECK_STANDARD(Check(MakeSpend(TAPROOT_LEAF_TAPSCRIPT, CScript() << Bytes(500) << OP_DROP << OP_1, {})));
    // OP_SUCCESSx and unknown leaf versions stay discouraged by the existing flags.
    BOOST_CHECK_EQUAL(Check(MakeSpend(TAPROOT_LEAF_TAPSCRIPT, CScript() << OP_RESERVED, {})).script_err, SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);
    BOOST_CHECK_EQUAL(Check(MakeSpend(0xc6, script, {})).script_err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
    // No annexes.
    Spend with_annex{MakeSpend(TAPROOT_LEAF_TAPSCRIPT, script, {Bytes(1)})};
    with_annex.tx.vin[0].scriptWitness.stack.push_back({ANNEX_TAG, 0x01});
    BOOST_CHECK(!Check(with_annex).witness_standard);
    Spend hybrid_annex{MakeSpend(LEAF_VERSION_HYBRID, script, {Bytes(1)})};
    hybrid_annex.tx.vin[0].scriptWitness.stack.push_back({ANNEX_TAG, 0x01});
    BOOST_CHECK(!Check(hybrid_annex).witness_standard);
}

BOOST_AUTO_TEST_CASE(p2mr_inputs_and_flags)
{
    // P2MR inputs are standard inputs; undefined witness versions still are not.
    const Spend s{MakeSpend(TAPROOT_LEAF_TAPSCRIPT, CScript() << OP_1, {})};
    BOOST_CHECK(Check(s).inputs_standard);
    Spend v3{s};
    v3.prevout.scriptPubKey = CScript() << OP_3 << valtype(s.prevout.scriptPubKey.begin() + 2, s.prevout.scriptPubKey.end());
    BOOST_CHECK(!Check(v3).inputs_standard);
    // A hybrid leaf is not executed as hybrid without the flag: policy always has it.
    const T1 t1{mldsa::ParamSet::MLDSA44};
    BOOST_CHECK_EQUAL(Check(t1.Make(), ACTIVE_STANDARD_FLAGS & ~SCRIPT_VERIFY_MLDSA_HYBRID).script_err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
}

BOOST_AUTO_TEST_CASE(depth_zero_nonstandard)
{
    // Single-leaf (control block of 1 byte) spends are anyone-can-spend by consensus (BIP 360) but discouraged by policy.
    for (const uint8_t leaf_version : {TAPROOT_LEAF_TAPSCRIPT, LEAF_VERSION_HYBRID}) {
        const Spend s{MakeSpend(leaf_version, CScript() << OP_1, {}, SIBLING, /*depth0=*/true)};
        BOOST_CHECK_EQUAL(Check(s, ACTIVE_STANDARD_FLAGS & ~SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM).script_err, SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(Check(s).script_err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
        BOOST_CHECK(!Check(s).standard());
    }
    // A hybrid depth-zero spend that would be an invalid script is still consensus-valid, hence also only discouraged.
    BOOST_CHECK_EQUAL(Check(MakeSpend(LEAF_VERSION_HYBRID, CScript() << OP_RETURN, {}, SIBLING, true)).script_err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
}

BOOST_AUTO_TEST_CASE(sighash_checksigadd)
{
    const CKey ec{GenerateRandomKey()};
    const MldsaKey pq{mldsa::ParamSet::MLDSA44, 0x31};
    const CScript ec_script = CScript() << OP_0 << ToByteVector(XOnlyPubKey{ec.GetPubKey()}) << OP_CHECKSIGADD << OP_1 << OP_NUMEQUAL;
    const CScript pq_script = CScript() << OP_0 << pq.pk << OP_CHECKSIGADD_MLDSA << OP_1 << OP_NUMEQUAL;
    const script_verify_flags no_sighash_rule{ACTIVE_STANDARD_FLAGS & ~SCRIPT_VERIFY_HYBRID_STANDARD_SIGHASH};
    for (const uint8_t ht : {uint8_t{SIGHASH_DEFAULT}, uint8_t{SIGHASH_ALL}, uint8_t{SIGHASH_NONE}, uint8_t{SIGHASH_SINGLE}, uint8_t{SIGHASH_ALL | SIGHASH_ANYONECANPAY}}) {
        const bool standard_ht{ht == SIGHASH_DEFAULT || ht == SIGHASH_ALL};
        for (const bool use_pq : {false, true}) {
            const CScript& script{use_pq ? pq_script : ec_script};
            Spend s{MakeSpend(LEAF_VERSION_HYBRID, script, {})};
            const Signer sg{s, script};
            s.tx.vin[0].scriptWitness.stack.insert(s.tx.vin[0].scriptWitness.stack.begin(), use_pq ? sg.Pq(pq, ht) : sg.Ec(ec, ht));
            BOOST_CHECK_EQUAL(Check(s, no_sighash_rule).script_err, SCRIPT_ERR_OK);
            BOOST_CHECK_EQUAL(Check(s).script_err, standard_ht ? SCRIPT_ERR_OK : SCRIPT_ERR_HYBRID_SIGHASH_TYPE);
        }
    }
}

BOOST_AUTO_TEST_CASE(sighash_rule_not_in_taproot)
{
    // A Schnorr SIGHASH_SINGLE signature in a P2TR tapscript (0xc0) leaf is unaffected by the hybrid sighash rule.
    const CKey key{GenerateRandomKey()};
    const CScript script = CScript() << ToByteVector(XOnlyPubKey{key.GetPubKey()}) << OP_CHECKSIG;
    TaprootBuilder tree;
    tree.Add(1, std::vector<unsigned char>(script.begin(), script.end()), TAPROOT_LEAF_TAPSCRIPT, true);
    tree.Add(1, std::vector<unsigned char>{OP_RETURN}, TAPROOT_LEAF_TAPSCRIPT, false);
    tree.Finalize(XOnlyPubKey{GenerateRandomKey().GetPubKey()});
    BOOST_REQUIRE(tree.IsComplete());
    const TaprootSpendData data{tree.GetSpendData()};
    const auto& controls{data.scripts.at({std::vector<unsigned char>(script.begin(), script.end()), TAPROOT_LEAF_TAPSCRIPT})};
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256::ONE), 0};
    mtx.vout.emplace_back(900, CScript() << OP_TRUE);
    const CTxOut prevout{1000, GetScriptForDestination(WitnessV1Taproot{tree.GetOutput()})};
    const CTransaction tx{mtx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{prevout}, /*force=*/true);
    ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_tapleaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, script);
    execdata.m_codeseparator_pos_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFF;
    uint256 sighash;
    BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, 0, SIGHASH_SINGLE, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL, /*key_version=*/0x00));
    mtx.vin[0].scriptWitness.stack = {SchnorrSign(key, sighash, SIGHASH_SINGLE), valtype(script.begin(), script.end()), *controls.begin()};
    const CTransaction tx2{mtx};
    PrecomputedTransactionData txdata2;
    txdata2.Init(tx2, std::vector<CTxOut>{prevout});
    const TransactionSignatureChecker checker{&tx2, 0, prevout.nValue, txdata2, MissingDataBehavior::FAIL};
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    BOOST_CHECK(VerifyScript(tx2.vin[0].scriptSig, prevout.scriptPubKey, &tx2.vin[0].scriptWitness, ACTIVE_STANDARD_FLAGS, checker, &err));
}

BOOST_AUTO_TEST_SUITE_END()
