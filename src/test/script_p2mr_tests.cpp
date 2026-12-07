// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// BIP-360 (P2MR) consensus tests, driven by the BIP's own test vectors
// (src/test/data/bip360_vectors.json, merged verbatim from bitcoin/bips).

#include <addresstype.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <deploymentinfo.h>
#include <hash.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/solver.h>
#include <serialize.h>
#include <streams.h>
#include <test/data/bip360_vectors.json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <map>
#include <string>
#include <vector>

namespace {

const script_verify_flags P2MR_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR};
const script_verify_flags PRE_P2MR_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT};

UniValue Vectors()
{
    UniValue v;
    BOOST_REQUIRE(v.read(json_tests::bip360_vectors));
    return v;
}

CScript ScriptFromHex(const std::string& hex)
{
    const auto bytes{ParseHex(hex)};
    return CScript(bytes.begin(), bytes.end());
}

struct Leaf {
    uint8_t version;
    std::vector<unsigned char> script;
    uint256 hash;
    std::vector<uint256> path; //!< sibling hashes, leaf upward
};

//! Walk a BIP-360 JSON script tree (leaf object or 2-element list), filling leaves in DFS order; return node hash.
// NOLINTNEXTLINE(misc-no-recursion)
uint256 WalkTree(const UniValue& node, std::vector<Leaf>& leaves)
{
    if (node.isObject()) {
        Leaf leaf;
        leaf.version = node["leafVersion"].getInt<int>();
        leaf.script = ParseHex(node["script"].get_str());
        leaf.hash = ComputeTapleafHash(leaf.version, leaf.script);
        leaves.push_back(leaf);
        return leaf.hash;
    }
    BOOST_REQUIRE(node.isArray() && node.size() == 2);
    const size_t left_begin{leaves.size()};
    const uint256 left{WalkTree(node[0], leaves)};
    const size_t right_begin{leaves.size()};
    const uint256 right{WalkTree(node[1], leaves)};
    for (size_t i = left_begin; i < right_begin; ++i) leaves[i].path.push_back(right);
    for (size_t i = right_begin; i < leaves.size(); ++i) leaves[i].path.push_back(left);
    return ComputeTapbranchHash(left, right);
}

std::vector<unsigned char> ControlBlock(const Leaf& leaf)
{
    std::vector<unsigned char> control{static_cast<unsigned char>(leaf.version | 1)};
    for (const auto& node : leaf.path) control.insert(control.end(), node.begin(), node.end());
    return control;
}

CMutableTransaction TxFromHex(const std::string& hex)
{
    const auto bytes{ParseHex(hex)};
    CMutableTransaction tx;
    SpanReader{bytes} >> TX_WITH_WITNESS(tx);
    return tx;
}

CTxOut TxOutFromJson(const UniValue& utxo)
{
    return CTxOut{utxo["amountSats"].getInt<int64_t>(), ScriptFromHex(utxo["scriptPubKey"].get_str())};
}

bool Verify(const CTransaction& tx, unsigned int in, const std::vector<CTxOut>& utxos, script_verify_flags flags, ScriptError& err)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{utxos});
    const TransactionSignatureChecker checker{&tx, in, utxos[in].nValue, txdata, MissingDataBehavior::FAIL};
    return VerifyScript(tx.vin[in].scriptSig, utxos[in].scriptPubKey, &tx.vin[in].scriptWitness, flags, checker, &err);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(script_p2mr_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(construction_vectors)
{
    const UniValue vectors{Vectors()};
    int checked{0};
    for (const char* file : {"construction", "pqc_construction"}) {
        for (const auto& vec : vectors[file]["test_vectors"].getValues()) {
            const UniValue& expected{vec["expected"]};
            // Error vectors are about wallet-side tree construction, not consensus.
            if (!expected.exists("bip350Address")) continue;
            BOOST_TEST_MESSAGE(vec["id"].get_str());

            std::vector<Leaf> leaves;
            const uint256 root{WalkTree(vec["given"]["scriptTree"], leaves)};
            BOOST_CHECK_EQUAL(root.GetHex(), uint256{ParseHex(vec["intermediary"]["merkleRoot"].get_str())}.GetHex());

            const auto& leaf_hashes{vec["intermediary"]["leafHashes"].getValues()};
            const auto& controls{expected["scriptPathControlBlocks"].getValues()};
            BOOST_REQUIRE_EQUAL(leaves.size(), leaf_hashes.size());
            BOOST_REQUIRE_EQUAL(leaves.size(), controls.size());
            const std::vector<unsigned char> program(root.begin(), root.end());
            for (size_t i = 0; i < leaves.size(); ++i) {
                BOOST_CHECK_EQUAL(HexStr(leaves[i].hash), leaf_hashes[i].get_str());
                const auto control{ControlBlock(leaves[i])};
                BOOST_CHECK_EQUAL(HexStr(control), controls[i].get_str());
                BOOST_CHECK(ComputeP2MRMerkleRoot(control, leaves[i].hash) == root);
                BOOST_CHECK(VerifyP2MRCommitment(control, program, leaves[i].hash));
            }

            // Output script, Solver and address round trip.
            const CTxDestination dest{WitnessV2P2MR{root}};
            const CScript spk{GetScriptForDestination(dest)};
            BOOST_CHECK_EQUAL(HexStr(spk), expected["scriptPubKey"].get_str());
            std::vector<std::vector<unsigned char>> sols;
            BOOST_CHECK(Solver(spk, sols) == TxoutType::WITNESS_V2_P2MR);
            BOOST_REQUIRE_EQUAL(sols.size(), 1U);
            BOOST_CHECK(sols[0] == program);
            CTxDestination extracted;
            BOOST_CHECK(ExtractDestination(spk, extracted));
            BOOST_CHECK(extracted == dest);
            BOOST_CHECK(std::holds_alternative<WitnessV2P2MR>(extracted));
            BOOST_CHECK_EQUAL(EncodeDestination(dest), expected["bip350Address"].get_str());
            const CTxDestination decoded{DecodeDestination(expected["bip350Address"].get_str())};
            BOOST_CHECK(std::holds_alternative<WitnessV2P2MR>(decoded));
            BOOST_CHECK(decoded == dest);
            ++checked;
        }
    }
    BOOST_CHECK_EQUAL(checked, 13);
    BOOST_CHECK_EQUAL(GetTxnOutputType(TxoutType::WITNESS_V2_P2MR), "witness_v2_p2mr");
}

BOOST_AUTO_TEST_CASE(valid_spending_vectors)
{
    const UniValue vectors{Vectors()};
    int checked{0};
    for (const auto& group : vectors["spending"]["scriptPathSpending"].getValues()) {
        const CTransaction tx{TxFromHex(group["auxiliary"]["fullySignedTx"].get_str())};
        std::vector<CTxOut> utxos;
        for (const auto& utxo : group["given"]["utxosSpent"].getValues()) utxos.push_back(TxOutFromJson(utxo));
        BOOST_REQUIRE_EQUAL(utxos.size(), tx.vin.size());

        // P2MR spends must get the BIP-341 precomputed hashes without forcing.
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{utxos});
        BOOST_CHECK(txdata.m_bip341_taproot_ready);
        BOOST_CHECK_EQUAL(HexStr(txdata.m_spent_amounts_single_hash), group["intermediary"]["hashAmounts"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_outputs_single_hash), group["intermediary"]["hashOutputs"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_prevouts_single_hash), group["intermediary"]["hashPrevouts"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_spent_scripts_single_hash), group["intermediary"]["hashScriptPubkeys"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_sequences_single_hash), group["intermediary"]["hashSequences"].get_str());

        for (const auto& input : group["inputSpending"].getValues()) {
            const int in{input["given"]["txinIndex"].getInt<int>()};
            BOOST_TEST_MESSAGE(input["comment"].get_str());

            // Witness in the signed tx is the expected one.
            const auto& wit{input["expected"]["witness"].getValues()};
            BOOST_REQUIRE_EQUAL(tx.vin[in].scriptWitness.stack.size(), wit.size());
            for (size_t i = 0; i < wit.size(); ++i) {
                BOOST_CHECK_EQUAL(HexStr(tx.vin[in].scriptWitness.stack[i]), wit[i].get_str());
            }

            // Tree, leaf hash, root and control block.
            std::vector<Leaf> leaves;
            const uint256 root{WalkTree(input["given"]["scriptTree"], leaves)};
            const Leaf& leaf{leaves.at(input["given"]["leafId"].getInt<int>())};
            BOOST_CHECK_EQUAL(HexStr(leaf.hash), input["intermediary"]["leafHash"].get_str());
            BOOST_CHECK_EQUAL(HexStr(root), input["intermediary"]["merkleRoot"].get_str());
            BOOST_CHECK_EQUAL(HexStr(ControlBlock(leaf)), input["intermediary"]["controlBlock"].get_str());

            // The common signature message is BIP-342's (SigVersion::TAPSCRIPT).
            if (!input["intermediary"]["sigHash"].isNull()) {
                ScriptExecutionData execdata;
                execdata.m_annex_init = true;
                execdata.m_annex_present = !input["given"]["annex"].isNull();
                if (execdata.m_annex_present) {
                    execdata.m_annex_hash = (HashWriter{} << ParseHex(input["given"]["annex"].get_str())).GetSHA256();
                }
                execdata.m_tapleaf_hash_init = true;
                execdata.m_tapleaf_hash = leaf.hash;
                execdata.m_codeseparator_pos_init = true;
                execdata.m_codeseparator_pos = 0xFFFFFFFF;
                uint256 sighash;
                BOOST_CHECK(SignatureHashSchnorr(sighash, execdata, tx, in, input["given"]["hashType"].getInt<int>(), SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::FAIL, /*key_version=*/0x00));
                BOOST_CHECK_EQUAL(HexStr(sighash), input["intermediary"]["sigHash"].get_str());
            }

            ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
            BOOST_CHECK_MESSAGE(Verify(tx, in, utxos, P2MR_FLAGS, err), ScriptErrorString(err));
            BOOST_CHECK_MESSAGE(Verify(tx, in, utxos, PRE_P2MR_FLAGS, err), ScriptErrorString(err));
            // Pre-activation, v2 stays an upgradable witness program for policy.
            BOOST_CHECK(!Verify(tx, in, utxos, PRE_P2MR_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, err));
            BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
            ++checked;
        }
    }
    BOOST_CHECK_EQUAL(checked, 12);
}

BOOST_AUTO_TEST_CASE(invalid_spending_vectors)
{
    const std::map<std::string, ScriptError> errors{
        {"invalid signature", SCRIPT_ERR_SCHNORR_SIG},
        {"witness program mismatch", SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH},
        {"invalid control byte", SCRIPT_ERR_P2MR_CONTROL_BYTE},
        {"fewer than two witness elements", SCRIPT_ERR_P2MR_STACK_SIZE},
        {"annex with fewer than two remaining witness elements", SCRIPT_ERR_P2MR_STACK_SIZE},
        {"invalid control block size", SCRIPT_ERR_P2MR_WRONG_CONTROL_SIZE},
        {"empty witness", SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY},
        {"invalid hash type", SCRIPT_ERR_SCHNORR_SIG_HASHTYPE},
    };
    const UniValue vectors{Vectors()};
    int checked{0};
    for (const auto& vec : vectors["spending"]["invalidSpending"].getValues()) {
        BOOST_TEST_MESSAGE(vec["id"].get_str());
        const CTransaction tx{TxFromHex(vec["given"]["rawTx"].get_str())};
        BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
        const std::vector<CTxOut> utxos{TxOutFromJson(vec["given"]["utxoSpent"])};
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        BOOST_CHECK(!Verify(tx, 0, utxos, P2MR_FLAGS, err));
        BOOST_CHECK_MESSAGE(err == errors.at(vec["expected"]["error"].get_str()), vec["id"].get_str() + ": " + ScriptErrorString(err));
        // Without SCRIPT_VERIFY_P2MR, v2 outputs are anyone-can-spend.
        BOOST_CHECK(Verify(tx, 0, utxos, PRE_P2MR_FLAGS, err));
        ++checked;
    }
    BOOST_CHECK_EQUAL(checked, 10);
}

BOOST_AUTO_TEST_CASE(p2mr_edge_cases)
{
    // A depth-1 tree with a 0xc0 leaf "OP_RETURN" and an unknown-version (0xc6) leaf "OP_RETURN".
    const std::vector<unsigned char> op_return{OP_RETURN};
    const uint256 tapscript_leaf{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, op_return)};
    const uint256 unknown_leaf{ComputeTapleafHash(0xc6, op_return)};
    const uint256 root{ComputeTapbranchHash(tapscript_leaf, unknown_leaf)};
    const CScript spk{GetScriptForDestination(WitnessV2P2MR{root})};

    auto spend = [&](std::vector<std::vector<unsigned char>> stack, script_verify_flags flags, ScriptError& err) {
        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vout.resize(1);
        mtx.vin[0].scriptWitness.stack = std::move(stack);
        const CTransaction tx{mtx};
        return Verify(tx, 0, {CTxOut{1000, spk}}, flags, err);
    };
    auto control = [](uint8_t c0, const uint256& sibling) {
        std::vector<unsigned char> c{c0};
        c.insert(c.end(), sibling.begin(), sibling.end());
        return c;
    };
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};

    // 0xc0 leaf is executed as tapscript: OP_RETURN fails.
    BOOST_CHECK(!spend({op_return, control(0xc1, unknown_leaf)}, P2MR_FLAGS, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OP_RETURN);
    // Unknown leaf version succeeds unexecuted, but is discouraged by policy flag.
    BOOST_CHECK(spend({op_return, control(0xc7, tapscript_leaf)}, P2MR_FLAGS, err));
    BOOST_CHECK(!spend({op_return, control(0xc7, tapscript_leaf)}, P2MR_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION);
    // A Taproot-style 33+32m control block has a valid P2MR length (1+32(m+1)); its internal key is
    // read as an extra Merkle path node, so the commitment check fails.
    std::vector<unsigned char> taproot_style{control(0xc1, unknown_leaf)};
    taproot_style.insert(taproot_style.begin() + 1, 32, 0x02);
    BOOST_CHECK(!spend({op_return, taproot_style}, P2MR_FLAGS, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    // Lengths that are not 1+32m are rejected before hashing.
    std::vector<unsigned char> bad_length{control(0xc1, unknown_leaf)};
    bad_length.push_back(0x00);
    BOOST_CHECK(!spend({op_return, bad_length}, P2MR_FLAGS, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WRONG_CONTROL_SIZE);
    // Annex is dropped when there are at least three elements.
    BOOST_CHECK(spend({op_return, control(0xc7, tapscript_leaf), {ANNEX_TAG, 0x01}}, P2MR_FLAGS, err));

    // Depth zero: anyone-can-spend once the root matches, without executing the leaf, for any leaf version.
    for (uint8_t leaf_version : {uint8_t{0xc0}, uint8_t{0xc6}}) {
        const uint256 leaf_root{ComputeTapleafHash(leaf_version, op_return)};
        const CScript leaf_spk{GetScriptForDestination(WitnessV2P2MR{leaf_root})};
        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vout.resize(1);
        mtx.vin[0].scriptWitness.stack = {op_return, {static_cast<unsigned char>(leaf_version | 1)}};
        const CTransaction tx{mtx};
        BOOST_CHECK(Verify(tx, 0, {CTxOut{1000, leaf_spk}}, P2MR_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION, err));
        // Depth zero is reserved for a future soft fork, so policy discourages spending it.
        BOOST_CHECK(!Verify(tx, 0, {CTxOut{1000, leaf_spk}}, P2MR_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }

    // P2SH-wrapped v2 programs are not P2MR: they stay upgradable witness programs.
    {
        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vout.resize(1);
        mtx.vin[0].scriptSig = CScript() << ToByteVector(spk);
        mtx.vin[0].scriptWitness.stack = {op_return, control(0xc1, unknown_leaf)}; // invalid as P2MR (OP_RETURN)
        const CTransaction tx{mtx};
        const CScript p2sh_spk{GetScriptForDestination(ScriptHash(spk))};
        BOOST_CHECK(Verify(tx, 0, {CTxOut{1000, p2sh_spk}}, P2MR_FLAGS, err));
        BOOST_CHECK(!Verify(tx, 0, {CTxOut{1000, p2sh_spk}}, P2MR_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_deployment)
{
    BOOST_CHECK_EQUAL(DeploymentName(Consensus::DEPLOYMENT_P2MR), "p2mr");
    BOOST_CHECK(GetBuriedDeployment("p2mr") == Consensus::DEPLOYMENT_P2MR);
    BOOST_CHECK(Consensus::ValidDeployment(Consensus::DEPLOYMENT_P2MR));

    constexpr int never{std::numeric_limits<int>::max()};
    BOOST_CHECK_EQUAL(CChainParams::Main()->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), never);
    BOOST_CHECK_EQUAL(CChainParams::TestNet()->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), never);
    BOOST_CHECK_EQUAL(CChainParams::TestNet4()->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), never);
    BOOST_CHECK_EQUAL(CChainParams::SigNet()->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), never);
    CChainParams::SigNetOptions custom_signet;
    custom_signet.challenge = ParseHex("51");
    BOOST_CHECK_EQUAL(CChainParams::SigNet(custom_signet)->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), 1);
    BOOST_CHECK_EQUAL(CChainParams::RegTest()->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), 1);
    CChainParams::RegTestOptions opts;
    opts.dep_opts.activation_heights[Consensus::DEPLOYMENT_P2MR] = 150;
    opts.dep_opts.activation_heights[Consensus::DEPLOYMENT_MLDSA_HYBRID] = 150; // must be >= p2mr
    BOOST_CHECK_EQUAL(CChainParams::RegTest(opts)->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), 150);
}

BOOST_AUTO_TEST_SUITE_END()
