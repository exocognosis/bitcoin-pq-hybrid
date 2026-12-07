// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Hybrid tapscript (leaf version 0xc4, P2MR only): element-size limits, the large-element fence and the
// ML-DSA signature opcodes.

#include <addresstype.h>
#include <core_io.h>
#include <crypto/mldsa.h>
#include <key.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/signingprovider.h>
#include <serialize.h>
#include <test/data/hybrid_mldsa_vectors.json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <map>
#include <string>
#include <vector>

// Defined in transaction_tests.cpp.
script_verify_flags ParseScriptFlags(std::string strFlags);

namespace {

using valtype = std::vector<unsigned char>;

const script_verify_flags BASE_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};
const script_verify_flags P2MR_FLAGS{BASE_FLAGS | SCRIPT_VERIFY_P2MR};
const script_verify_flags HYBRID_FLAGS{P2MR_FLAGS | SCRIPT_VERIFY_MLDSA_HYBRID};

//! Arbitrary sibling so the tree has depth 1 (a depth-0 P2MR tree is anyone-can-spend without execution).
const uint256 SIBLING{uint256::ONE};

valtype Large(size_t n = MAX_SCRIPT_ELEMENT_SIZE + 1) { return valtype(n, 0xab); }
const valtype SMALL{0x01, 0x02};

struct Spend {
    CMutableTransaction tx;
    CTxOut prevout;
};

//! Build a transaction spending a P2MR output whose tree is {leaf(version, script), SIBLING}.
Spend MakeP2MRSpend(uint8_t leaf_version, const CScript& script, const std::vector<valtype>& items)
{
    const uint256 leaf_hash{ComputeTapleafHash(leaf_version, script)};
    const uint256 root{ComputeTapbranchHash(leaf_hash, SIBLING)};
    valtype control{static_cast<unsigned char>(leaf_version | 1)};
    control.insert(control.end(), SIBLING.begin(), SIBLING.end());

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

ScriptError VerifySpend(const Spend& s, script_verify_flags flags)
{
    const CTransaction tx{s.tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{s.prevout});
    const TransactionSignatureChecker checker{&tx, 0, s.prevout.nValue, txdata, MissingDataBehavior::FAIL};
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    const bool ok{VerifyScript(tx.vin[0].scriptSig, s.prevout.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err)};
    BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
    return err;
}

ScriptError RunHybrid(const CScript& script, const std::vector<valtype>& items, script_verify_flags flags = HYBRID_FLAGS)
{
    return VerifySpend(MakeP2MRSpend(LEAF_VERSION_HYBRID, script, items), flags);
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

//! Deterministic ML-DSA test key.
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

    //! Signature over msg, with the sighash byte appended unless hash_type is SIGHASH_DEFAULT.
    valtype Sign(const uint256& msg, uint8_t hash_type = SIGHASH_DEFAULT) const
    {
        valtype sig, pk_out;
        BOOST_REQUIRE(mldsa::SignForTest(ps, seed, msg, sig, pk_out));
        BOOST_REQUIRE(pk_out == pk);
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

//! Spend `s` with `items` (bottom first) placed below the script and control block.
ScriptError RunWith(Spend s, const std::vector<valtype>& items, script_verify_flags flags = HYBRID_FLAGS)
{
    auto& stack{s.tx.vin[0].scriptWitness.stack};
    stack.insert(stack.begin(), items.begin(), items.end());
    return VerifySpend(s, flags);
}

//! Template T1: <ec_xonly> OP_CHECKSIGVERIFY <mldsa_pk> OP_CHECKSIG_MLDSA.
struct T1 {
    CKey ec{GenerateRandomKey()};
    MldsaKey pq;
    CScript script;
    Spend spend;

    explicit T1(mldsa::ParamSet ps) : pq{ps, 0x11}
    {
        script = CScript() << ToByteVector(XOnlyPubKey{ec.GetPubKey()}) << OP_CHECKSIGVERIFY << pq.pk << OP_CHECKSIG_MLDSA;
        spend = MakeP2MRSpend(LEAF_VERSION_HYBRID, script, {});
    }

    valtype EcSig(uint8_t hash_type = SIGHASH_DEFAULT) const
    {
        return SchnorrSign(ec, HybridSighash(spend, script, hash_type, /*key_version=*/0x00), hash_type);
    }
    valtype PqSig(uint8_t hash_type = SIGHASH_DEFAULT, uint8_t key_version = MLDSA_KEY_VERSION) const
    {
        return pq.Sign(HybridSighash(spend, script, hash_type, key_version), hash_type);
    }
    ScriptError Run(const valtype& pq_sig, const valtype& ec_sig, script_verify_flags flags = HYBRID_FLAGS) const
    {
        return RunWith(spend, {pq_sig, ec_sig}, flags);
    }
};

#define CHECK_ERR(expr, expected) BOOST_CHECK_MESSAGE((expr) == (expected), #expr " -> " << ScriptErrorString(expr) << ", want " << ScriptErrorString(expected))

} // namespace

BOOST_FIXTURE_TEST_SUITE(script_hybrid_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(push_4700_ok)
{
    CHECK_ERR(RunHybrid(CScript() << Large(MAX_HYBRID_ELEMENT_SIZE) << OP_SIZE << 4700 << OP_EQUALVERIFY << OP_DROP << OP_1, {}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(push_4701_fails)
{
    CHECK_ERR(RunHybrid(CScript() << Large(MAX_HYBRID_ELEMENT_SIZE + 1) << OP_DROP << OP_1, {}), SCRIPT_ERR_HYBRID_ELEMENT_SIZE);
}

BOOST_AUTO_TEST_CASE(initial_stack_item_4700_ok)
{
    CHECK_ERR(RunHybrid(CScript() << OP_SIZE << 4700 << OP_EQUALVERIFY << OP_DROP << OP_1, {Large(MAX_HYBRID_ELEMENT_SIZE)}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(initial_stack_item_4701_fails)
{
    CHECK_ERR(RunHybrid(CScript() << OP_DROP << OP_1, {Large(MAX_HYBRID_ELEMENT_SIZE + 1)}), SCRIPT_ERR_HYBRID_ELEMENT_SIZE);
}

BOOST_AUTO_TEST_CASE(large_dup_fails)
{
    CHECK_ERR(RunHybrid(CScript() << OP_DUP << OP_2DROP << OP_1, {Large()}), SCRIPT_ERR_HYBRID_LARGE_ELEMENT);
    // The same script with a 520-byte element is plain tapscript and passes.
    CHECK_ERR(RunHybrid(CScript() << OP_DUP << OP_2DROP << OP_1, {Large(MAX_SCRIPT_ELEMENT_SIZE)}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(large_sha256_fails)
{
    CHECK_ERR(RunHybrid(CScript() << OP_SHA256 << OP_DROP << OP_1, {Large()}), SCRIPT_ERR_HYBRID_LARGE_ELEMENT);
}

BOOST_AUTO_TEST_CASE(large_equal_fails)
{
    CHECK_ERR(RunHybrid(CScript() << OP_EQUAL << OP_DROP << OP_1, {Large(), Large()}), SCRIPT_ERR_HYBRID_LARGE_ELEMENT);
    CHECK_ERR(RunHybrid(CScript() << OP_EQUAL << OP_DROP << OP_1, {Large(), SMALL}), SCRIPT_ERR_HYBRID_LARGE_ELEMENT);
}

BOOST_AUTO_TEST_CASE(large_pick_fails)
{
    // 0 PICK copies the large top element.
    CHECK_ERR(RunHybrid(CScript() << OP_0 << OP_PICK << OP_2DROP << OP_1, {Large()}), SCRIPT_ERR_HYBRID_LARGE_ELEMENT);
    // 1 PICK copies the large element below a small one.
    CHECK_ERR(RunHybrid(CScript() << OP_1 << OP_PICK << OP_2DROP << OP_DROP << OP_1, {Large(), SMALL}), SCRIPT_ERR_HYBRID_LARGE_ELEMENT);
    // Non-minimal index (accepted by OP_PICK without MINIMALDATA) must not slip past the fence.
    CHECK_ERR(RunHybrid(CScript() << valtype{0x00} << OP_PICK << OP_2DROP << OP_1, {Large()}), SCRIPT_ERR_HYBRID_LARGE_ELEMENT);
    // PICK of a small element is fine even with a large element elsewhere on the stack.
    CHECK_ERR(RunHybrid(CScript() << OP_0 << OP_PICK << OP_2DROP << OP_DROP << OP_1, {Large(), SMALL}), SCRIPT_ERR_OK);
    // An out-of-range index keeps its existing error.
    CHECK_ERR(RunHybrid(CScript() << OP_5 << OP_PICK, {Large()}), SCRIPT_ERR_INVALID_STACK_OPERATION);
}

BOOST_AUTO_TEST_CASE(large_over_fails)
{
    CHECK_ERR(RunHybrid(CScript() << OP_OVER << OP_2DROP << OP_DROP << OP_1, {Large(), SMALL}), SCRIPT_ERR_HYBRID_LARGE_ELEMENT);
}

BOOST_AUTO_TEST_CASE(large_other_readers_fail)
{
    const std::vector<CScript> scripts{
        CScript() << OP_2DUP << OP_1,
        CScript() << OP_TUCK << OP_1,
        CScript() << OP_IFDUP << OP_1,
        CScript() << OP_VERIFY << OP_1,
        CScript() << OP_1ADD << OP_1,
        CScript() << OP_HASH160 << OP_1,
        CScript() << OP_CHECKSIG << OP_1,
    };
    for (const auto& script : scripts) {
        CHECK_ERR(RunHybrid(script, {SMALL, Large()}), SCRIPT_ERR_HYBRID_LARGE_ELEMENT);
    }
    // A large element read by a non-allowlisted opcode inside a non-executed branch is fine.
    CHECK_ERR(RunHybrid(CScript() << OP_0 << OP_IF << OP_DUP << OP_ENDIF << OP_DROP << OP_1, {Large()}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(large_size_ok)
{
    CHECK_ERR(RunHybrid(CScript() << OP_SIZE << 521 << OP_EQUALVERIFY << OP_DROP << OP_1, {Large()}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(large_drop_ok)
{
    CHECK_ERR(RunHybrid(CScript() << OP_DROP << OP_1, {Large()}), SCRIPT_ERR_OK);
    CHECK_ERR(RunHybrid(CScript() << OP_2DROP << OP_1, {Large(), Large()}), SCRIPT_ERR_OK);
    CHECK_ERR(RunHybrid(CScript() << OP_NIP, {Large(), valtype{1}}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(large_swap_ok)
{
    CHECK_ERR(RunHybrid(CScript() << OP_SWAP << OP_DROP, {Large(), valtype{1}}), SCRIPT_ERR_OK);
    CHECK_ERR(RunHybrid(CScript() << OP_2SWAP << OP_2DROP << OP_2DROP << OP_1, {Large(), SMALL, SMALL, Large()}), SCRIPT_ERR_OK);
    CHECK_ERR(RunHybrid(CScript() << OP_ROT << OP_2DROP << OP_DROP << OP_1, {Large(), SMALL, SMALL}), SCRIPT_ERR_OK);
    CHECK_ERR(RunHybrid(CScript() << OP_2ROT << OP_2DROP << OP_2DROP << OP_2DROP << OP_1, {Large(), Large(), SMALL, SMALL, SMALL, SMALL}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(large_roll_ok)
{
    CHECK_ERR(RunHybrid(CScript() << OP_2 << OP_ROLL << OP_2DROP << OP_DROP << OP_1, {Large(), SMALL, SMALL}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(large_altstack_roundtrip_ok)
{
    CHECK_ERR(RunHybrid(CScript() << OP_TOALTSTACK << OP_FROMALTSTACK << OP_SIZE << 521 << OP_EQUALVERIFY << OP_DROP << OP_1, {Large()}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(fence_table)
{
    // For each fenced opcode: (a) a large element among its operands fails with HYBRID_LARGE_ELEMENT; (b) a large
    // element on the stack but outside the operand set does not trigger the fence, so normal rules decide.
    struct Case {
        const char* name;
        CScript script;
        std::vector<valtype> items; //!< bottom first
        ScriptError want;
    };
    const valtype L{Large()};
    const valtype S{SMALL};
    const valtype ONE{0x01}, TWO{0x02}, THREE{0x03};
    const valtype PK32(32, 0x01);
    const ScriptError FENCE{SCRIPT_ERR_HYBRID_LARGE_ELEMENT};
    const ScriptError OK{SCRIPT_ERR_OK};

    const std::vector<Case> cases{
        {"2OVER (a)", CScript() << OP_2OVER << OP_1, {L, S, S, S}, FENCE},
        {"2OVER (a) second", CScript() << OP_2OVER << OP_1, {S, L, S, S}, FENCE},
        {"2OVER (b)", CScript() << OP_2OVER << OP_2DROP << OP_2DROP << OP_2DROP << OP_1, {S, S, L, S}, OK},
        {"3DUP (a)", CScript() << OP_3DUP << OP_1, {S, S, L}, FENCE},
        {"3DUP (a) bottom", CScript() << OP_3DUP << OP_1, {L, S, S}, FENCE},
        {"3DUP (b)", CScript() << OP_3DUP << OP_2DROP << OP_2DROP << OP_2DROP << OP_DROP << OP_1, {L, S, S, S}, OK},
        {"2DUP (a)", CScript() << OP_2DUP << OP_1, {S, L}, FENCE},
        {"2DUP (b)", CScript() << OP_2DUP << OP_2DROP << OP_2DROP << OP_DROP << OP_1, {L, S, S}, OK},
        {"OVER (a)", CScript() << OP_OVER << OP_1, {L, S}, FENCE},
        {"OVER (b) large on top", CScript() << OP_OVER << OP_2DROP << OP_2DROP << OP_1, {S, S, L}, OK},
        {"OVER (b) large below", CScript() << OP_OVER << OP_2DROP << OP_2DROP << OP_1, {L, S, S}, OK},
        {"TUCK (a)", CScript() << OP_TUCK << OP_1, {S, L}, FENCE},
        {"TUCK (b)", CScript() << OP_TUCK << OP_2DROP << OP_2DROP << OP_1, {L, S, S}, OK},
        {"IFDUP (a)", CScript() << OP_IFDUP << OP_1, {L}, FENCE},
        {"IFDUP (b)", CScript() << OP_IFDUP << OP_2DROP << OP_DROP << OP_1, {L, S}, OK},
        {"WITHIN (a)", CScript() << OP_WITHIN << OP_1, {L, ONE, THREE}, FENCE},
        {"WITHIN (a) top", CScript() << OP_WITHIN << OP_1, {TWO, ONE, L}, FENCE},
        {"WITHIN (b)", CScript() << OP_WITHIN << OP_2DROP << OP_1, {L, TWO, ONE, THREE}, OK},
        {"CHECKSIGADD (a) pubkey", CScript() << OP_CHECKSIGADD << OP_1, {valtype{}, valtype{}, L}, FENCE},
        {"CHECKSIGADD (a) sig", CScript() << OP_CHECKSIGADD << OP_1, {L, valtype{}, PK32}, FENCE},
        {"CHECKSIGADD (b)", CScript() << OP_CHECKSIGADD << OP_2DROP << OP_1, {L, valtype{}, valtype{}, PK32}, OK},
        {"EQUALVERIFY (a)", CScript() << OP_EQUALVERIFY << OP_1, {S, L}, FENCE},
        {"EQUALVERIFY (b)", CScript() << OP_EQUALVERIFY << OP_DROP << OP_1, {L, S, S}, OK},
        {"NUMEQUAL (a)", CScript() << OP_NUMEQUAL << OP_1, {ONE, L}, FENCE},
        {"NUMEQUAL (b)", CScript() << OP_NUMEQUAL << OP_2DROP << OP_1, {L, ONE, ONE}, OK},
        {"CLTV (a)", CScript() << OP_CHECKLOCKTIMEVERIFY << OP_DROP << OP_1, {L}, FENCE},
        {"CLTV (b)", CScript() << OP_CHECKLOCKTIMEVERIFY << OP_2DROP << OP_1, {L, S}, OK},
        {"CSV (a)", CScript() << OP_CHECKSEQUENCEVERIFY << OP_DROP << OP_1, {L}, FENCE},
        {"CSV (b)", CScript() << OP_CHECKSEQUENCEVERIFY << OP_2DROP << OP_1, {L, S}, OK},
        {"IF (a)", CScript() << OP_IF << OP_1 << OP_ELSE << OP_1 << OP_ENDIF, {L}, FENCE},
        {"IF (b)", CScript() << OP_IF << OP_DROP << OP_1 << OP_ELSE << OP_DROP << OP_1 << OP_ENDIF, {L, ONE}, OK},
        {"NOTIF (a)", CScript() << OP_NOTIF << OP_1 << OP_ELSE << OP_1 << OP_ENDIF, {L}, FENCE},
        {"NOTIF (b)", CScript() << OP_NOTIF << OP_1 << OP_ELSE << OP_DROP << OP_1 << OP_ENDIF, {L, ONE}, OK},
        {"VERIFY (a)", CScript() << OP_VERIFY << OP_1, {L}, FENCE},
        {"VERIFY (b)", CScript() << OP_VERIFY << OP_DROP << OP_1, {L, S}, OK},
        {"SHA256 (a)", CScript() << OP_SHA256 << OP_DROP << OP_1, {L}, FENCE},
        {"SHA256 (b)", CScript() << OP_SHA256 << OP_2DROP << OP_1, {L, S}, OK},
        // Large element below a small top: DUP only touches the top.
        {"DUP small top, large below", CScript() << OP_DUP << OP_2DROP << OP_DROP << OP_1, {L, S}, OK},
        // A large ROLL index is not a number (fails as a script number, as it does outside the fence).
        {"ROLL large index", CScript() << OP_ROLL << OP_1, {S, L}, SCRIPT_ERR_SCRIPTNUM},
    };
    for (const auto& c : cases) {
        const ScriptError got{RunHybrid(c.script, c.items)};
        BOOST_CHECK_MESSAGE(got == c.want, c.name << " -> " << ScriptErrorString(got) << ", want " << ScriptErrorString(c.want));
    }
}

BOOST_AUTO_TEST_CASE(leaf_0xc0_unchanged)
{
    // 521-byte push and 521-byte initial item in a 0xc0 leaf of a P2MR output: still PUSH_SIZE, with the hybrid flag set.
    CHECK_ERR(VerifySpend(MakeP2MRSpend(TAPROOT_LEAF_TAPSCRIPT, CScript() << Large() << OP_DROP << OP_1, {}), HYBRID_FLAGS), SCRIPT_ERR_PUSH_SIZE);
    CHECK_ERR(VerifySpend(MakeP2MRSpend(TAPROOT_LEAF_TAPSCRIPT, CScript() << OP_DROP << OP_1, {Large()}), HYBRID_FLAGS), SCRIPT_ERR_PUSH_SIZE);
    // A 520-byte element may still be DUPed and hashed in 0xc0.
    CHECK_ERR(VerifySpend(MakeP2MRSpend(TAPROOT_LEAF_TAPSCRIPT, CScript() << OP_DUP << OP_SHA256 << OP_2DROP << OP_1, {Large(520)}), HYBRID_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(leaf_0xc4_in_p2tr_is_unknown)
{
    const CScript garbage{CScript() << OP_RETURN << Large(4000)};
    CKey key{GenerateRandomKey()};
    TaprootBuilder builder;
    builder.Add(/*depth=*/0, std::vector<unsigned char>(garbage.begin(), garbage.end()), LEAF_VERSION_HYBRID, /*track=*/true);
    builder.Finalize(XOnlyPubKey{key.GetPubKey()});
    const auto spend_data{builder.GetSpendData()};
    const auto& controls{spend_data.scripts.at({std::vector<unsigned char>(garbage.begin(), garbage.end()), LEAF_VERSION_HYBRID})};

    Spend s;
    s.prevout = CTxOut{1000, CScript() << OP_1 << ToByteVector(builder.GetOutput())};
    s.tx.vin.resize(1);
    s.tx.vout.emplace_back(900, CScript() << OP_TRUE);
    s.tx.vin[0].scriptWitness.stack = {valtype(garbage.begin(), garbage.end()), *controls.begin()};
    CHECK_ERR(VerifySpend(s, HYBRID_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(VerifySpend(s, HYBRID_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
}

BOOST_AUTO_TEST_CASE(leaf_0xc4_flag_off)
{
    const Spend s{MakeP2MRSpend(LEAF_VERSION_HYBRID, CScript() << OP_RETURN, {Large(MAX_HYBRID_ELEMENT_SIZE + 100)})};
    CHECK_ERR(VerifySpend(s, P2MR_FLAGS), SCRIPT_ERR_OK);
    CHECK_ERR(VerifySpend(s, P2MR_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
    CHECK_ERR(VerifySpend(s, HYBRID_FLAGS), SCRIPT_ERR_HYBRID_ELEMENT_SIZE);
}

BOOST_AUTO_TEST_CASE(hybrid_tapscript_rules_apply)
{
    // MINIMALIF is consensus, CHECKMULTISIG is disabled, exactly as in BIP 342.
    CHECK_ERR(RunHybrid(CScript() << OP_IF << OP_1 << OP_ENDIF, {valtype{2}}), SCRIPT_ERR_TAPSCRIPT_MINIMALIF);
    CHECK_ERR(RunHybrid(CScript() << OP_0 << OP_0 << OP_CHECKMULTISIG, {}), SCRIPT_ERR_TAPSCRIPT_CHECKMULTISIG);
    CHECK_ERR(RunHybrid(CScript() << OP_0 << OP_CHECKSIG, {SMALL}), SCRIPT_ERR_TAPSCRIPT_EMPTY_PUBKEY);
    // The remaining OP_SUCCESSx codepoints (here the neighbours of 0xbf/0xc0) are still OP_SUCCESS; OP_SUCCESS
    // overrides the element-size limit as in BIP 342.
    for (const auto op : {static_cast<opcodetype>(0xbe), static_cast<opcodetype>(0xc1)}) {
        CHECK_ERR(RunHybrid(CScript() << OP_RETURN << op, {Large(MAX_HYBRID_ELEMENT_SIZE + 1)}), SCRIPT_ERR_OK);
        CHECK_ERR(RunHybrid(CScript() << OP_RETURN << op, {}, HYBRID_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS), SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);
    }
    // 0xbf and 0xc0 are the ML-DSA opcodes in 0xc4: no longer OP_SUCCESS, so OP_RETURN executes and size limits apply.
    for (const auto op : {OP_CHECKSIG_MLDSA, OP_CHECKSIGADD_MLDSA}) {
        CHECK_ERR(RunHybrid(CScript() << OP_RETURN << op, {}), SCRIPT_ERR_OP_RETURN);
        CHECK_ERR(RunHybrid(CScript() << OP_RETURN << op, {}, HYBRID_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS), SCRIPT_ERR_OP_RETURN);
        CHECK_ERR(RunHybrid(CScript() << OP_RETURN << op, {Large(MAX_HYBRID_ELEMENT_SIZE + 1)}), SCRIPT_ERR_HYBRID_ELEMENT_SIZE);
    }
}

BOOST_AUTO_TEST_CASE(hybrid_schnorr_checksig)
{
    // A Schnorr signature over the BIP 342 message (ext_flag 1, key_version 0, tapleaf hash of the 0xc4 leaf).
    CKey key{GenerateRandomKey()};
    const XOnlyPubKey xonly{key.GetPubKey()};
    const CScript script{CScript() << ToByteVector(xonly) << OP_CHECKSIG};
    Spend s{MakeP2MRSpend(LEAF_VERSION_HYBRID, script, {})};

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
    BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL, /*key_version=*/0x00));
    valtype sig(64);
    BOOST_REQUIRE(key.SignSchnorr(sighash, sig, nullptr, uint256::ONE));

    s.tx.vin[0].scriptWitness.stack.insert(s.tx.vin[0].scriptWitness.stack.begin(), sig);
    CHECK_ERR(VerifySpend(s, HYBRID_FLAGS), SCRIPT_ERR_OK);
    // A corrupted signature fails the script (BIP 342: non-empty invalid signature).
    s.tx.vin[0].scriptWitness.stack[0][0] ^= 1;
    CHECK_ERR(VerifySpend(s, HYBRID_FLAGS), SCRIPT_ERR_SCHNORR_SIG);
}

// ---- ML-DSA opcodes (OP_CHECKSIG_MLDSA 0xbf, OP_CHECKSIGADD_MLDSA 0xc0) ----

BOOST_AUTO_TEST_CASE(mldsa_opcodes_are_op_success_outside_hybrid)
{
    for (const auto op : {OP_CHECKSIG_MLDSA, OP_CHECKSIGADD_MLDSA}) {
        // 0xc0 leaf in a P2MR output, with the hybrid flag set: still OP_SUCCESS.
        const Spend p2mr{MakeP2MRSpend(TAPROOT_LEAF_TAPSCRIPT, CScript() << OP_RETURN << op, {})};
        CHECK_ERR(VerifySpend(p2mr, HYBRID_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(VerifySpend(p2mr, HYBRID_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS), SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);

        // P2TR tapscript leaf: still OP_SUCCESS.
        const CScript script{CScript() << OP_RETURN << op};
        const valtype script_bytes(script.begin(), script.end());
        CKey key{GenerateRandomKey()};
        TaprootBuilder builder;
        builder.Add(/*depth=*/0, script_bytes, TAPROOT_LEAF_TAPSCRIPT, /*track=*/true);
        builder.Finalize(XOnlyPubKey{key.GetPubKey()});
        const auto spend_data{builder.GetSpendData()};
        Spend p2tr;
        p2tr.prevout = CTxOut{1000, CScript() << OP_1 << ToByteVector(builder.GetOutput())};
        p2tr.tx.vin.resize(1);
        p2tr.tx.vout.emplace_back(900, CScript() << OP_TRUE);
        p2tr.tx.vin[0].scriptWitness.stack = {script_bytes, *spend_data.scripts.at({script_bytes, TAPROOT_LEAF_TAPSCRIPT}).begin()};
        CHECK_ERR(VerifySpend(p2tr, HYBRID_FLAGS), SCRIPT_ERR_OK);
        CHECK_ERR(VerifySpend(p2tr, HYBRID_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS), SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);

        // Legacy script: an executed 0xbf/0xc0 is a bad opcode, as before.
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        BOOST_CHECK(!VerifyScript(CScript(), CScript() << OP_1 << OP_1 << OP_1 << op, nullptr, BASE_FLAGS, BaseSignatureChecker{}, &err));
        CHECK_ERR(err, SCRIPT_ERR_BAD_OPCODE);
    }
}

BOOST_AUTO_TEST_CASE(t1_valid_44)
{
    const T1 t{mldsa::ParamSet::MLDSA44};
    BOOST_CHECK_EQUAL(t.pq.pk.size(), mldsa::MLDSA44_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(t.PqSig().size(), mldsa::MLDSA44_SIG_SIZE);
    CHECK_ERR(t.Run(t.PqSig(), t.EcSig()), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(t1_valid_87)
{
    const T1 t{mldsa::ParamSet::MLDSA87};
    BOOST_CHECK_EQUAL(t.pq.pk.size(), mldsa::MLDSA87_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(t.PqSig().size(), mldsa::MLDSA87_SIG_SIZE);
    CHECK_ERR(t.Run(t.PqSig(), t.EcSig()), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(t1_missing_mldsa)
{
    // Empty ML-DSA signature pushes 0 (no script failure inside the opcode).
    const T1 t{mldsa::ParamSet::MLDSA44};
    CHECK_ERR(t.Run({}, t.EcSig()), SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_CASE(t1_missing_schnorr)
{
    const T1 t{mldsa::ParamSet::MLDSA44};
    CHECK_ERR(t.Run(t.PqSig(), {}), SCRIPT_ERR_CHECKSIGVERIFY);
}

BOOST_AUTO_TEST_CASE(bad_mldsa_sig)
{
    for (const auto ps : {mldsa::ParamSet::MLDSA44, mldsa::ParamSet::MLDSA87}) {
        const T1 t{ps};
        valtype sig{t.PqSig()};
        sig[100] ^= 0x01;
        CHECK_ERR(t.Run(sig, t.EcSig()), SCRIPT_ERR_MLDSA_SIG);
    }
}

BOOST_AUTO_TEST_CASE(sig_size_mismatch_87_pk_44_sig)
{
    // A valid-looking ML-DSA-44 signature (2420 B) against an ML-DSA-87 key.
    const T1 t87{mldsa::ParamSet::MLDSA87};
    const MldsaKey k44{mldsa::ParamSet::MLDSA44, 0x22};
    const valtype sig44{k44.Sign(HybridSighash(t87.spend, t87.script, SIGHASH_DEFAULT, MLDSA_KEY_VERSION))};
    CHECK_ERR(t87.Run(sig44, t87.EcSig()), SCRIPT_ERR_MLDSA_SIG_SIZE);
    // Sizes other than SigSize and SigSize + 1 are rejected for both parameter sets.
    const T1 t44{mldsa::ParamSet::MLDSA44};
    for (const size_t size : {size_t{1}, size_t{64}, mldsa::MLDSA44_SIG_SIZE - 1, mldsa::MLDSA44_SIG_SIZE + 2}) {
        CHECK_ERR(t44.Run(valtype(size, 0x01), t44.EcSig()), SCRIPT_ERR_MLDSA_SIG_SIZE);
    }
    CHECK_ERR(t87.Run(valtype(mldsa::MLDSA87_SIG_SIZE + 2, 0x01), t87.EcSig()), SCRIPT_ERR_MLDSA_SIG_SIZE);
}

BOOST_AUTO_TEST_CASE(explicit_sighash_0x00)
{
    // 2421 bytes ending in 0x00: an explicit SIGHASH_DEFAULT byte is invalid, as for BIP 342 Schnorr signatures.
    const T1 t{mldsa::ParamSet::MLDSA44};
    valtype sig{t.PqSig()};
    sig.push_back(0x00);
    BOOST_CHECK_EQUAL(sig.size(), mldsa::MLDSA44_SIG_SIZE + 1);
    CHECK_ERR(t.Run(sig, t.EcSig()), SCRIPT_ERR_MLDSA_SIG_HASHTYPE);
    // Undefined hash types are rejected too.
    for (const uint8_t hash_type : {uint8_t{0x04}, uint8_t{0x80}, uint8_t{0x84}}) {
        valtype bad{t.PqSig()};
        bad.push_back(hash_type);
        CHECK_ERR(t.Run(bad, t.EcSig()), SCRIPT_ERR_MLDSA_SIG_HASHTYPE);
    }
}

BOOST_AUTO_TEST_CASE(sighash_all_byte_ok)
{
    for (const auto ps : {mldsa::ParamSet::MLDSA44, mldsa::ParamSet::MLDSA87}) {
        const T1 t{ps};
        const valtype sig{t.PqSig(SIGHASH_ALL)};
        BOOST_CHECK_EQUAL(sig.size(), mldsa::SigSize(ps) + 1);
        BOOST_CHECK_EQUAL(sig.back(), SIGHASH_ALL);
        CHECK_ERR(t.Run(sig, t.EcSig()), SCRIPT_ERR_OK);
        // The sighash byte is committed to: a SIGHASH_ALL signature relabelled as SIGHASH_DEFAULT fails.
        CHECK_ERR(t.Run(valtype(sig.begin(), sig.end() - 1), t.EcSig()), SCRIPT_ERR_MLDSA_SIG);
    }
}

BOOST_AUTO_TEST_CASE(sighash_none_consensus_ok)
{
    // Consensus accepts every BIP 342 hash type; only policy restricts 0xc4 leaves to DEFAULT/ALL.
    const T1 t{mldsa::ParamSet::MLDSA44};
    for (const uint8_t hash_type : {uint8_t{SIGHASH_NONE}, uint8_t{SIGHASH_SINGLE}, uint8_t{SIGHASH_ALL | SIGHASH_ANYONECANPAY}}) {
        CHECK_ERR(t.Run(t.PqSig(hash_type), t.EcSig()), SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(sighash_single_no_matching_output)
{
    // SIGHASH_SINGLE on input 0 of a transaction without outputs has no sighash: MLDSA_SIG_HASHTYPE.
    T1 t{mldsa::ParamSet::MLDSA44};
    t.spend.tx.vout.clear();
    for (const uint8_t hash_type : {uint8_t{SIGHASH_SINGLE}, uint8_t{SIGHASH_SINGLE | SIGHASH_ANYONECANPAY}}) {
        valtype sig(mldsa::MLDSA44_SIG_SIZE, 0x01);
        sig.push_back(hash_type);
        CHECK_ERR(t.Run(sig, t.EcSig()), SCRIPT_ERR_MLDSA_SIG_HASHTYPE);
    }
}

BOOST_AUTO_TEST_CASE(checksigadd_mldsa_n_errors)
{
    const valtype pk{0x42}; // unknown (upgradable) key type: no signature work, the n handling is what is tested
    const CScript script{CScript() << OP_CHECKSIGADD_MLDSA};
    // n longer than 4 bytes.
    CHECK_ERR(RunHybrid(script, {valtype{}, valtype(5, 0x01), pk}), SCRIPT_ERR_SCRIPTNUM);
    // n larger than 520 bytes (the fence allows the ML-DSA opcodes to consume it, the script number decoding rejects it).
    CHECK_ERR(RunHybrid(script, {valtype{}, Large(), pk}), SCRIPT_ERR_SCRIPTNUM);
    // Non-minimal n (1 encoded in two bytes): accepted without MINIMALDATA, rejected with it.
    const valtype nonminimal{0x01, 0x00};
    CHECK_ERR(RunHybrid(script, {valtype{}, nonminimal, pk}), SCRIPT_ERR_OK);
    CHECK_ERR(RunHybrid(script, {valtype{}, nonminimal, pk}, HYBRID_FLAGS | SCRIPT_VERIFY_MINIMALDATA), SCRIPT_ERR_SCRIPTNUM);
    // Minimal n is accepted with MINIMALDATA.
    CHECK_ERR(RunHybrid(script, {valtype{}, valtype{0x01}, pk}, HYBRID_FLAGS | SCRIPT_VERIFY_MINIMALDATA), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(empty_pubkey)
{
    CHECK_ERR(RunHybrid(CScript() << OP_0 << OP_CHECKSIG_MLDSA, {SMALL}), SCRIPT_ERR_MLDSA_PUBKEY_EMPTY);
    CHECK_ERR(RunHybrid(CScript() << OP_0 << OP_CHECKSIG_MLDSA, {valtype{}}), SCRIPT_ERR_MLDSA_PUBKEY_EMPTY);
    CHECK_ERR(RunHybrid(CScript() << OP_0 << OP_0 << OP_CHECKSIGADD_MLDSA, {SMALL}), SCRIPT_ERR_MLDSA_PUBKEY_EMPTY);
}

BOOST_AUTO_TEST_CASE(unknown_pubkey_1952)
{
    // Unknown key type (e.g. a future ML-DSA-65 key): success with any non-empty signature (upgrade hook).
    const CScript script{CScript() << valtype(1952, 0x42) << OP_CHECKSIG_MLDSA};
    CHECK_ERR(RunHybrid(script, {SMALL}), SCRIPT_ERR_OK);
    CHECK_ERR(RunHybrid(script, {valtype{}}), SCRIPT_ERR_EVAL_FALSE);
    CHECK_ERR(RunHybrid(script, {SMALL}, HYBRID_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
    // A 32-byte key is not a Schnorr key here: it is an unknown ML-DSA key type too.
    CHECK_ERR(RunHybrid(CScript() << valtype(32, 0x42) << OP_CHECKSIG_MLDSA, {SMALL}), SCRIPT_ERR_OK);
    // CHECKSIGADD_MLDSA with an unknown key type counts the signature.
    CHECK_ERR(RunHybrid(CScript() << OP_5 << valtype(1952, 0x42) << OP_CHECKSIGADD_MLDSA << OP_6 << OP_NUMEQUAL, {SMALL}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(key_version_binding)
{
    // An ML-DSA signature over the Schnorr message (key_version 0x00) does not verify: key_version must be 0x02.
    for (const auto ps : {mldsa::ParamSet::MLDSA44, mldsa::ParamSet::MLDSA87}) {
        const T1 t{ps};
        CHECK_ERR(t.Run(t.PqSig(SIGHASH_DEFAULT, /*key_version=*/0x00), t.EcSig()), SCRIPT_ERR_MLDSA_SIG);
        CHECK_ERR(t.Run(t.PqSig(SIGHASH_ALL, /*key_version=*/0x00), t.EcSig()), SCRIPT_ERR_MLDSA_SIG);
    }
    BOOST_CHECK_EQUAL(MLDSA_KEY_VERSION, 0x02);
}

BOOST_AUTO_TEST_CASE(t2_2of3)
{
    std::vector<CKey> ec;
    std::vector<MldsaKey> pq;
    CScript script;
    for (int i = 0; i < 3; ++i) {
        ec.push_back(GenerateRandomKey());
        script << ToByteVector(XOnlyPubKey{ec.back().GetPubKey()}) << (i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD);
    }
    script << OP_2 << OP_NUMEQUALVERIFY;
    for (int i = 0; i < 3; ++i) {
        pq.emplace_back(mldsa::ParamSet::MLDSA44, static_cast<unsigned char>(0x30 + i));
        script << pq.back().pk << (i == 0 ? OP_CHECKSIG_MLDSA : OP_CHECKSIGADD_MLDSA);
    }
    script << OP_2 << OP_NUMEQUAL;

    const Spend s{MakeP2MRSpend(LEAF_VERSION_HYBRID, script, {})};
    const uint256 ec_msg{HybridSighash(s, script, SIGHASH_DEFAULT, 0x00)};
    const uint256 pq_msg{HybridSighash(s, script, SIGHASH_DEFAULT, MLDSA_KEY_VERSION)};
    const auto ec_sig{[&](int i) { return SchnorrSign(ec[i], ec_msg); }};
    const auto pq_sig{[&](int i) { return pq[i].Sign(pq_msg); }};

    // Stack, bottom first: pq3 pq2 pq1 ec3 ec2 ec1.
    CHECK_ERR(RunWith(s, {valtype{}, pq_sig(1), pq_sig(0), ec_sig(2), valtype{}, ec_sig(0)}), SCRIPT_ERR_OK);
    CHECK_ERR(RunWith(s, {pq_sig(2), valtype{}, pq_sig(0), valtype{}, ec_sig(1), ec_sig(0)}), SCRIPT_ERR_OK);
    // 2 EC + 1 PQ: the PQ quorum is not met.
    CHECK_ERR(RunWith(s, {valtype{}, valtype{}, pq_sig(0), ec_sig(2), valtype{}, ec_sig(0)}), SCRIPT_ERR_EVAL_FALSE);
    // 1 EC + 2 PQ: the EC quorum is not met.
    CHECK_ERR(RunWith(s, {valtype{}, pq_sig(1), pq_sig(0), valtype{}, valtype{}, ec_sig(0)}), SCRIPT_ERR_NUMEQUALVERIFY);
    // A PQ signature under the wrong key fails the script.
    CHECK_ERR(RunWith(s, {valtype{}, pq_sig(0), pq_sig(1), ec_sig(2), valtype{}, ec_sig(0)}), SCRIPT_ERR_MLDSA_SIG);
}

namespace {
//! <xonly> (OP_2DUP OP_CHECKSIGVERIFY)*k OP_CHECKSIGVERIFY <pq> OP_CHECKSIG_MLDSA: k + 1 Schnorr checks, then one ML-DSA check.
CScript BudgetScript(const CKey& ec, const MldsaKey& pq, int k)
{
    CScript script;
    script << ToByteVector(XOnlyPubKey{ec.GetPubKey()});
    for (int i = 0; i < k; ++i) script << OP_2DUP << OP_CHECKSIGVERIFY;
    script << OP_CHECKSIGVERIFY << pq.pk << OP_CHECKSIG_MLDSA;
    return script;
}

//! Budget left for the ML-DSA check after the k + 1 Schnorr checks: 50 + witness size - 50 * (k + 1).
int64_t BudgetLeftBeforeMldsa(const CKey& ec, const MldsaKey& pq, int k)
{
    const Spend s{MakeP2MRSpend(LEAF_VERSION_HYBRID, BudgetScript(ec, pq, k), {})};
    std::vector<valtype> stack{valtype(mldsa::SigSize(pq.ps)), valtype(64)};
    stack.insert(stack.end(), s.tx.vin[0].scriptWitness.stack.begin(), s.tx.vin[0].scriptWitness.stack.end());
    return int64_t(::GetSerializeSize(stack)) + VALIDATION_WEIGHT_OFFSET - VALIDATION_WEIGHT_PER_SIGOP_PASSED * (k + 1);
}

ScriptError RunBudget(const CKey& ec, const MldsaKey& pq, int k, bool corrupt_pq_sig)
{
    const CScript script{BudgetScript(ec, pq, k)};
    const Spend s{MakeP2MRSpend(LEAF_VERSION_HYBRID, script, {})};
    valtype pq_sig{pq.Sign(HybridSighash(s, script, SIGHASH_DEFAULT, MLDSA_KEY_VERSION))};
    if (corrupt_pq_sig) pq_sig[0] ^= 1;
    return RunWith(s, {pq_sig, SchnorrSign(ec, HybridSighash(s, script, SIGHASH_DEFAULT, 0x00))});
}
} // namespace

BOOST_AUTO_TEST_CASE(budget_exhausted)
{
    // Each ML-DSA check consumes its own (uncopyable) >= 1312-byte key and >= 2420-byte signature, which pay more
    // into the budget than the check costs. So the budget is drained with cheap, copyable Schnorr checks first and
    // the ML-DSA check is the one that tips it over. k is derived from the constants, not hard-coded.
    const CKey ec{GenerateRandomKey()};
    for (const auto& [ps, cost] : {std::pair{mldsa::ParamSet::MLDSA44, VALIDATION_WEIGHT_PER_MLDSA44_SIGOP},
                                   std::pair{mldsa::ParamSet::MLDSA87, VALIDATION_WEIGHT_PER_MLDSA87_SIGOP}}) {
        const MldsaKey pq{ps, 0x44};
        int k_fail{0};
        while (BudgetLeftBeforeMldsa(ec, pq, k_fail) >= cost) ++k_fail;
        BOOST_REQUIRE(k_fail > 0);
        // At k_fail the Schnorr checks still fit; only the ML-DSA deduction exhausts the budget.
        BOOST_REQUIRE(BudgetLeftBeforeMldsa(ec, pq, k_fail) >= 0);
        BOOST_TEST_MESSAGE("ML-DSA cost " << cost << ": k_fail = " << k_fail);
        CHECK_ERR(RunBudget(ec, pq, k_fail - 1, /*corrupt_pq_sig=*/false), SCRIPT_ERR_OK);
        CHECK_ERR(RunBudget(ec, pq, k_fail, /*corrupt_pq_sig=*/false), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
        // The weight is deducted before verification: an invalid signature fails on the budget, not on MLDSA_SIG.
        CHECK_ERR(RunBudget(ec, pq, k_fail, /*corrupt_pq_sig=*/true), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
        CHECK_ERR(RunBudget(ec, pq, k_fail - 1, /*corrupt_pq_sig=*/true), SCRIPT_ERR_MLDSA_SIG);
    }
}

BOOST_AUTO_TEST_CASE(budget_exhausted_unknown_key_type)
{
    // Many OP_CHECKSIG_MLDSA with a copyable 1-byte (unknown type) key and signature on a tiny witness. Like BIP 342
    // upgradable keys, each passing check costs VALIDATION_WEIGHT_PER_SIGOP_PASSED.
    const auto script{[](int n) {
        CScript script;
        for (int i = 0; i < n; ++i) script << OP_DUP << OP_DUP << OP_CHECKSIG_MLDSA << OP_VERIFY;
        return script;
    }};
    const auto budget{[&](int n) {
        const Spend s{MakeP2MRSpend(LEAF_VERSION_HYBRID, script(n), {SMALL})};
        return int64_t(::GetSerializeSize(s.tx.vin[0].scriptWitness.stack)) + VALIDATION_WEIGHT_OFFSET;
    }};
    int n_fail{1};
    while (budget(n_fail) - VALIDATION_WEIGHT_PER_SIGOP_PASSED * n_fail >= 0) ++n_fail;
    CHECK_ERR(RunHybrid(script(n_fail - 1), {SMALL}), SCRIPT_ERR_OK);
    CHECK_ERR(RunHybrid(script(n_fail), {SMALL}), SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
}

BOOST_AUTO_TEST_CASE(large_elements_consumed_by_mldsa_ops)
{
    // The fence lets the ML-DSA opcodes consume a large key and signature, and only them: OP_CHECKSIG on the same
    // elements is fenced.
    const T1 t{mldsa::ParamSet::MLDSA44};
    CHECK_ERR(RunHybrid(CScript() << t.pq.pk << OP_CHECKSIG, {t.PqSig()}), SCRIPT_ERR_HYBRID_LARGE_ELEMENT);
    // CHECKSIGADD_MLDSA with a large signature below n.
    CHECK_ERR(RunHybrid(CScript() << OP_0 << valtype(1952, 0x42) << OP_CHECKSIGADD_MLDSA, {Large(MAX_HYBRID_ELEMENT_SIZE)}), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(mldsa_sigcache_domain)
{
    // ML-DSA results are cached under their own salted domain: a Schnorr-domain entry over the same bytes never
    // satisfies an ML-DSA lookup.
    const T1 t{mldsa::ParamSet::MLDSA44};
    const valtype pq_sig{t.PqSig()};
    const uint256 msg{HybridSighash(t.spend, t.script, SIGHASH_DEFAULT, MLDSA_KEY_VERSION)};

    SignatureCache cache{1 << 20};
    uint256 entry_mldsa, entry_schnorr;
    cache.ComputeEntryMLDSA(entry_mldsa, msg, pq_sig, t.pq.pk);
    cache.ComputeEntrySchnorr(entry_schnorr, msg, pq_sig, XOnlyPubKey{std::span{t.pq.pk}.first<32>()});
    BOOST_CHECK(entry_mldsa != entry_schnorr);
    BOOST_CHECK(!cache.Get(entry_mldsa, /*erase=*/false));

    Spend s{t.spend};
    s.tx.vin[0].scriptWitness.stack.insert(s.tx.vin[0].scriptWitness.stack.begin(), {pq_sig, t.EcSig()});
    const CTransaction tx{s.tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{s.prevout});
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    const CachingTransactionSignatureChecker storing{&tx, 0, s.prevout.nValue, /*storeIn=*/true, cache, txdata};
    BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, s.prevout.scriptPubKey, &tx.vin[0].scriptWitness, HYBRID_FLAGS, storing, &err));
    BOOST_CHECK(cache.Get(entry_mldsa, /*erase=*/false));
    BOOST_CHECK(!cache.Get(entry_schnorr, /*erase=*/false));
    // A cached ML-DSA result validates again through a non-storing checker.
    const CachingTransactionSignatureChecker reading{&tx, 0, s.prevout.nValue, /*storeIn=*/false, cache, txdata};
    BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, s.prevout.scriptPubKey, &tx.vin[0].scriptWitness, HYBRID_FLAGS, reading, &err));
}

namespace {
//! Script errors named in src/test/data/hybrid_mldsa_vectors.json (SCRIPT_ERR_ prefix dropped).
ScriptError ParseVectorError(const std::string& name)
{
    static const std::map<std::string, ScriptError> errors{
        {"OK", SCRIPT_ERR_OK},
        {"EVAL_FALSE", SCRIPT_ERR_EVAL_FALSE},
        {"CHECKSIGVERIFY", SCRIPT_ERR_CHECKSIGVERIFY},
        {"UNSATISFIED_LOCKTIME", SCRIPT_ERR_UNSATISFIED_LOCKTIME},
        {"SCHNORR_SIG", SCRIPT_ERR_SCHNORR_SIG},
        {"TAPSCRIPT_VALIDATION_WEIGHT", SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT},
        {"DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM", SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM},
        {"DISCOURAGE_UPGRADABLE_PUBKEYTYPE", SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE},
        {"HYBRID_LARGE_ELEMENT", SCRIPT_ERR_HYBRID_LARGE_ELEMENT},
        {"HYBRID_ELEMENT_SIZE", SCRIPT_ERR_HYBRID_ELEMENT_SIZE},
        {"MLDSA_SIG_SIZE", SCRIPT_ERR_MLDSA_SIG_SIZE},
        {"MLDSA_SIG_HASHTYPE", SCRIPT_ERR_MLDSA_SIG_HASHTYPE},
        {"MLDSA_SIG", SCRIPT_ERR_MLDSA_SIG},
        {"MLDSA_PUBKEY_EMPTY", SCRIPT_ERR_MLDSA_PUBKEY_EMPTY},
        {"HYBRID_SIGHASH_TYPE", SCRIPT_ERR_HYBRID_SIGHASH_TYPE},
    };
    const auto it{errors.find(name)};
    BOOST_REQUIRE_MESSAGE(it != errors.end(), "unknown script error name " << name);
    return it->second;
}

CMutableTransaction ParseVectorTx(const UniValue& v)
{
    CMutableTransaction mtx;
    BOOST_REQUIRE(DecodeHexTx(mtx, v["tx"].get_str()));
    return mtx;
}

std::vector<CTxOut> ParseVectorPrevouts(const UniValue& v)
{
    std::vector<CTxOut> prevouts;
    for (const UniValue& p : v["prevouts"].getValues()) {
        const auto spk{ParseHex(p["scriptPubKey"].get_str())};
        prevouts.emplace_back(p["amount"].getInt<int64_t>(), CScript(spk.begin(), spk.end()));
    }
    return prevouts;
}

CScript HexScript(const std::string& hex)
{
    const auto bytes{ParseHex(hex)};
    return CScript(bytes.begin(), bytes.end());
}

struct RegTestBasicSetup : public BasicTestingSetup {
    RegTestBasicSetup() : BasicTestingSetup{ChainType::REGTEST} {}
};
} // namespace

BOOST_FIXTURE_TEST_CASE(hybrid_vectors, RegTestBasicSetup)
{
    // Deterministic vectors from contrib/hybrid-vectors/generate.py (Python reference: test_framework/{mldsa,hybrid,
    // hybrid_spend}.py), replayed against the C++ interpreter.
    UniValue vectors;
    BOOST_REQUIRE(vectors.read(json_tests::hybrid_mldsa_vectors));

    // Constants.
    const UniValue& c{vectors["constants"]};
    BOOST_CHECK_EQUAL(c["leaf_version_hybrid"].getInt<int>(), LEAF_VERSION_HYBRID);
    BOOST_CHECK_EQUAL(c["mldsa_key_version"].getInt<int>(), MLDSA_KEY_VERSION);
    BOOST_CHECK_EQUAL(c["op_checksig_mldsa"].getInt<int>(), OP_CHECKSIG_MLDSA);
    BOOST_CHECK_EQUAL(c["op_checksigadd_mldsa"].getInt<int>(), OP_CHECKSIGADD_MLDSA);
    BOOST_CHECK_EQUAL(c["max_hybrid_element_size"].getInt<unsigned>(), MAX_HYBRID_ELEMENT_SIZE);
    BOOST_CHECK_EQUAL(c["mldsa_context"].get_str(), std::string{mldsa::MLDSA_CONTEXT});
    BOOST_CHECK_EQUAL(c["mldsa44"]["pubkey_size"].getInt<size_t>(), mldsa::MLDSA44_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(c["mldsa44"]["sig_size"].getInt<size_t>(), mldsa::MLDSA44_SIG_SIZE);
    BOOST_CHECK_EQUAL(c["mldsa44"]["validation_weight"].getInt<int64_t>(), VALIDATION_WEIGHT_PER_MLDSA44_SIGOP);
    BOOST_CHECK_EQUAL(c["mldsa87"]["pubkey_size"].getInt<size_t>(), mldsa::MLDSA87_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(c["mldsa87"]["sig_size"].getInt<size_t>(), mldsa::MLDSA87_SIG_SIZE);
    BOOST_CHECK_EQUAL(c["mldsa87"]["validation_weight"].getInt<int64_t>(), VALIDATION_WEIGHT_PER_MLDSA87_SIGOP);
    const UniValue& sib{c["unspendable_sibling"]};
    BOOST_CHECK_EQUAL(sib["leaf_version"].getInt<int>(), TAPROOT_LEAF_TAPSCRIPT);
    BOOST_CHECK(HexScript(sib["script"].get_str()) == CScript() << OP_RETURN);
    const uint256 sibling_hash{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, CScript() << OP_RETURN)};
    BOOST_CHECK_EQUAL(HexStr(sibling_hash), sib["leaf_hash"].get_str());

    // Signature hashes (BIP 342 message with key_version 0x00 for Schnorr, 0x02 for ML-DSA).
    size_t n_sighash{0};
    for (const UniValue& v : vectors["sighash"].getValues()) {
        const CTransaction tx{ParseVectorTx(v)};
        const auto prevouts{ParseVectorPrevouts(v)};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{prevouts});
        ScriptExecutionData execdata;
        execdata.m_annex_init = true;
        execdata.m_annex_present = false;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_tapleaf_hash = ComputeTapleafHash(v["leaf_version"].getInt<int>(), HexScript(v["leaf_script"].get_str()));
        execdata.m_codeseparator_pos_init = true;
        execdata.m_codeseparator_pos = v["codeseparator_pos"].getInt<uint32_t>();
        uint256 sighash;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, v["input_index"].getInt<uint32_t>(), v["hash_type"].getInt<int>(),
                                           SigVersion::HYBRID_TAPSCRIPT, txdata, MissingDataBehavior::FAIL, v["key_version"].getInt<int>()));
        BOOST_CHECK_EQUAL(HexStr(sighash), v["sighash"].get_str());
        ++n_sighash;
    }
    BOOST_CHECK_GE(n_sighash, 2U);

    // Templates: leaf hashes, Merkle root, scriptPubKey, regtest address. Always depth 1 (two leaves).
    for (const UniValue& t : vectors["templates"].getValues()) {
        const auto& leaves{t["leaves"].getValues()};
        BOOST_REQUIRE_EQUAL(leaves.size(), 2U);
        std::vector<uint256> hashes;
        for (const UniValue& l : leaves) {
            const uint256 h{ComputeTapleafHash(l["leaf_version"].getInt<int>(), HexScript(l["script"].get_str()))};
            BOOST_CHECK_EQUAL(HexStr(h), l["leaf_hash"].get_str());
            hashes.push_back(h);
        }
        const uint256 root{ComputeTapbranchHash(hashes[0], hashes[1])};
        BOOST_CHECK_EQUAL(HexStr(root), t["merkle_root"].get_str());
        for (size_t i{0}; i < 2; ++i) {
            // Control block = (leaf version | 1) || sibling leaf hash; it must commit to the root.
            const auto control{ParseHex(leaves[i]["control_block"].get_str())};
            BOOST_REQUIRE_EQUAL(control.size(), P2MR_CONTROL_BASE_SIZE + P2MR_CONTROL_NODE_SIZE);
            BOOST_CHECK_EQUAL(control[0], leaves[i]["leaf_version"].getInt<int>() | 1);
            BOOST_CHECK(VerifyP2MRCommitment(control, std::span<const unsigned char>{root.begin(), root.end()}, hashes[i]));
        }
        const CScript spk{CScript() << OP_2 << ToByteVector(root)};
        BOOST_CHECK_EQUAL(HexStr(spk), t["scriptPubKey"].get_str());
        const std::string address{t["address_regtest"].get_str()};
        BOOST_CHECK_EQUAL(EncodeDestination(WitnessV2P2MR{root}), address);
        BOOST_CHECK(GetScriptForDestination(DecodeDestination(address)) == spk);
        BOOST_CHECK(address.starts_with("bcrt1z"));
    }

    // Spends: every (flags, expected error) check.
    size_t n_checks{0};
    for (const UniValue& v : vectors["spends"].getValues()) {
        const std::string id{v["id"].get_str()};
        const CTransaction tx{ParseVectorTx(v)};
        const auto prevouts{ParseVectorPrevouts(v)};
        const unsigned int in{v["input_index"].getInt<unsigned int>()};
        BOOST_REQUIRE_LT(in, tx.vin.size());
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{prevouts});
        const TransactionSignatureChecker checker{&tx, in, prevouts[in].nValue, txdata, MissingDataBehavior::FAIL};
        for (const UniValue& check : v["checks"].getValues()) {
            const script_verify_flags flags{ParseScriptFlags(check["flags"].get_str())};
            const ScriptError expected{ParseVectorError(check["expected"].get_str())};
            ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
            const bool ok{VerifyScript(tx.vin[in].scriptSig, prevouts[in].scriptPubKey, &tx.vin[in].scriptWitness, flags, checker, &err)};
            BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
            BOOST_CHECK_MESSAGE(err == expected, id << " [" << check["flags"].get_str() << "]: got " << ScriptErrorString(err)
                                                    << ", want " << ScriptErrorString(expected));
            ++n_checks;
        }
    }
    BOOST_CHECK_GE(n_checks, vectors["spends"].size());
}

BOOST_AUTO_TEST_SUITE_END()
