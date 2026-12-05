// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Hybrid tapscript (leaf version 0xc4, P2MR only): element-size limits and the large-element fence.

#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/signingprovider.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <vector>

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
    // 0xbf and 0xc0 are reserved for the ML-DSA opcodes and are still OP_SUCCESS here; OP_SUCCESS
    // overrides the element-size limit as in BIP 342.
    for (const auto op : {static_cast<opcodetype>(0xbf), static_cast<opcodetype>(0xc0)}) {
        CHECK_ERR(RunHybrid(CScript() << OP_RETURN << op, {Large(MAX_HYBRID_ELEMENT_SIZE + 1)}), SCRIPT_ERR_OK);
        CHECK_ERR(RunHybrid(CScript() << OP_RETURN << op, {}, HYBRID_FLAGS | SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS), SCRIPT_ERR_DISCOURAGE_OP_SUCCESS);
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
    BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, tx, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL));
    valtype sig(64);
    BOOST_REQUIRE(key.SignSchnorr(sighash, sig, nullptr, uint256::ONE));

    s.tx.vin[0].scriptWitness.stack.insert(s.tx.vin[0].scriptWitness.stack.begin(), sig);
    CHECK_ERR(VerifySpend(s, HYBRID_FLAGS), SCRIPT_ERR_OK);
    // A corrupted signature fails the script (BIP 342: non-empty invalid signature).
    s.tx.vin[0].scriptWitness.stack[0][0] ^= 1;
    CHECK_ERR(VerifySpend(s, HYBRID_FLAGS), SCRIPT_ERR_SCHNORR_SIG);
}

BOOST_AUTO_TEST_SUITE_END()
