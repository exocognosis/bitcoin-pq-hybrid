// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

// Worst-case block validation benchmarks: a full 4 MWU block of signature checks, validated single-threaded
// (no script check threads, no signature cache). Compare HybridWorstBlockMLDSA44 / HybridWorstBlockMLDSA87
// against TaprootWorstBlockSchnorr: the ML-DSA validation weight constants must keep the former from being slower.
//
// Set HYBRID_BLOCK_INFO=1 to print the block composition (checks, inputs, weight) once per benchmark.

#include <addresstype.h>
#include <bench/bench.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <crypto/mldsa.h>
#include <key.h>
#include <prevector.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/signingprovider.h>
#include <script/verify_flags.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>
#include <util/check.h>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <map>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace {

//! Headroom for the 80-byte header (320 WU), the coinbase, and the transaction count.
constexpr int64_t BLOCK_HEADROOM{4000};
//! Initial witness stack limit (MAX_STACK_SIZE) minus a margin.
constexpr size_t MAX_SIGS_PER_INPUT{990};

const script_verify_flags BLOCK_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_MLDSA_HYBRID};

/** Checker that records the sighash it is asked to verify against and accepts everything. Used once, while building
 *  the block, to learn each input's sighash so it can be signed. */
class RecordingChecker : public TransactionSignatureChecker
{
public:
    using TransactionSignatureChecker::TransactionSignatureChecker;
    mutable uint256 sighash;

protected:
    bool VerifySchnorrSignature(std::span<const unsigned char>, const XOnlyPubKey&, const uint256& h) const override { sighash = h; return true; }
    bool VerifyMLDSASignature(mldsa::ParamSet, std::span<const unsigned char>, std::span<const unsigned char>, const uint256& h) const override { sighash = h; return true; }
};

struct WorstBlock {
    CTransactionRef tx;
    std::vector<CTxOut> spent_outputs;
    int64_t checks{0};
};

void PrintInfo(const std::string& name, const WorstBlock& b)
{
    if (!std::getenv("HYBRID_BLOCK_INFO")) return;
    std::cerr << name << ": checks=" << b.checks << " inputs=" << b.tx->vin.size() << " weight=" << GetTransactionWeight(*b.tx) << std::endl;
}

uint64_t CS(uint64_t n) { return GetSizeOfCompactSize(n); }

/** Validate every input of the block. Includes PrecomputedTransactionData initialisation, as ConnectBlock does. */
void ValidateBlock(const WorstBlock& b)
{
    PrecomputedTransactionData txdata;
    txdata.Init(*b.tx, std::vector<CTxOut>{b.spent_outputs});
    for (unsigned int i = 0; i < b.tx->vin.size(); ++i) {
        const TransactionSignatureChecker checker{b.tx.get(), i, b.spent_outputs[i].nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        const bool ok{VerifyScript(b.tx->vin[i].scriptSig, b.spent_outputs[i].scriptPubKey, &b.tx->vin[i].scriptWitness, BLOCK_FLAGS, checker, &err)};
        Assert(ok && err == SCRIPT_ERR_OK);
    }
}

/** Largest k <= MAX_SIGS_PER_INPUT whose input (non-witness 164 WU + serialized witness) fits in `remaining` WU. */
size_t FitMldsaChecks(int64_t remaining, size_t sig_item, size_t pk_push)
{
    for (size_t k = MAX_SIGS_PER_INPUT; k > 0; --k) {
        const uint64_t script_size{1 + k * (pk_push + 1)}; // OP_0, then <pk> OP_CHECKSIGADD_MLDSA per check
        const uint64_t witness{CS(k + 2) + k * (CS(sig_item) + sig_item) + CS(script_size) + script_size + CS(33) + 33};
        if (164 + witness <= static_cast<uint64_t>(remaining)) return k;
    }
    return 0;
}

/** Block of hybrid P2MR inputs, each stacking k (signature, then <pubkey> OP_CHECKSIGADD_MLDSA) checks. Both the
 *  1,312-byte / 2,592-byte public key and the signature are fenced large elements, so they can be neither shared nor
 *  duplicated: every check pays for its own pubkey and signature bytes in witness weight. */
WorstBlock BuildMldsaBlock(mldsa::ParamSet ps)
{
    std::array<unsigned char, 32> seed{};
    std::vector<unsigned char> sig, pk;
    Assert(mldsa::SignForTest(ps, seed, uint256::ZERO, sig, pk));
    const size_t sig_size{sig.size()};
    const CScript pk_push{CScript() << pk};
    const size_t pk_push_size{pk_push.size()};

    const uint256 sibling{uint256::ONE};
    std::vector<unsigned char> control{static_cast<unsigned char>(LEAF_VERSION_HYBRID | 1)};
    control.insert(control.end(), sibling.begin(), sibling.end());

    WorstBlock b;
    CMutableTransaction mtx;
    mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
    int64_t remaining{MAX_BLOCK_WEIGHT - BLOCK_HEADROOM - 4 * 60 - 2};
    std::vector<size_t> ks;
    while (true) {
        const size_t k{FitMldsaChecks(remaining, sig_size, pk_push_size)};
        if (k == 0) break;
        CScript script;
        script << OP_0;
        for (size_t i = 0; i < k; ++i) {
            script.insert(script.end(), pk_push.begin(), pk_push.end());
            script << OP_CHECKSIGADD_MLDSA;
        }
        const uint256 root{ComputeTapbranchHash(ComputeTapleafHash(LEAF_VERSION_HYBRID, script), sibling)};
        b.spent_outputs.emplace_back(1000, CScript() << OP_2 << ToByteVector(root));
        CTxIn in;
        in.prevout = COutPoint{Txid::FromUint256(uint256{static_cast<unsigned char>(mtx.vin.size() + 1)}), 0};
        in.scriptWitness.stack.assign(k, std::vector<unsigned char>(sig_size, 0x5a)); // placeholder, replaced below
        in.scriptWitness.stack.emplace_back(script.begin(), script.end());
        in.scriptWitness.stack.push_back(control);
        mtx.vin.push_back(in);
        ks.push_back(k);
        b.checks += k;
        remaining -= 164 + static_cast<int64_t>(::GetSerializeSize(in.scriptWitness.stack));
    }
    Assert(!mtx.vin.empty());

    // Learn each input's sighash (identical for all checks within an input), then sign.
    const CTransaction placeholder_tx{mtx};
    PrecomputedTransactionData txdata;
    txdata.Init(placeholder_tx, std::vector<CTxOut>{b.spent_outputs});
    for (unsigned int i = 0; i < mtx.vin.size(); ++i) {
        const RecordingChecker checker{&placeholder_tx, i, b.spent_outputs[i].nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        Assert(VerifyScript(CScript{}, b.spent_outputs[i].scriptPubKey, &placeholder_tx.vin[i].scriptWitness, BLOCK_FLAGS, checker, &err));
        std::vector<unsigned char> real_sig, unused_pk;
        Assert(mldsa::SignForTest(ps, seed, checker.sighash, real_sig, unused_pk));
        for (size_t j = 0; j < ks[i]; ++j) mtx.vin[i].scriptWitness.stack[j] = real_sig;
    }
    b.tx = MakeTransactionRef(mtx);
    Assert(GetTransactionWeight(*b.tx) <= static_cast<int64_t>(MAX_BLOCK_WEIGHT) - BLOCK_HEADROOM + 400);
    return b;
}

/** Single-input P2TR script-path spend of a BIP 342 tapscript that repeats `OP_2DUP OP_CHECKSIGVERIFY` on one
 *  (signature, pubkey) pair: 2 script bytes per check, so the BIP 342 budget (50 + witness bytes, 50 per passing
 *  signature opcode) is what limits the count. The witness is padded with 520-byte pushes to exactly use the budget. */
WorstBlock BuildSchnorrBlock()
{
    CKey key;
    key.Set(uint256::ONE.begin(), uint256::ONE.end(), /*fCompressedIn=*/true);
    const XOnlyPubKey xonly{key.GetPubKey()};

    // Witness = [sig, script, control]; stack count + sig item + control item are fixed.
    const int64_t total_budget{MAX_BLOCK_WEIGHT - BLOCK_HEADROOM - 4 * 60 - 2};
    const uint64_t input_witness_max{static_cast<uint64_t>(total_budget) - 164};
    const uint64_t fixed{CS(3) + (CS(64) + 64) + (CS(33) + 33)};
    // Script size S satisfies CS(S) + S = input_witness_max - fixed.
    uint64_t S{input_witness_max - fixed - 5};
    const uint64_t witness_size{fixed + CS(S) + S};
    const uint64_t n_checks{(VALIDATION_WEIGHT_OFFSET + witness_size) / VALIDATION_WEIGHT_PER_SIGOP_PASSED};
    const uint64_t core{33 + 2 * n_checks + 1}; // <pk> {OP_2DUP OP_CHECKSIGVERIFY}*N OP_NIP
    Assert(S > core);
    const uint64_t pad{S - core};

    const std::vector<unsigned char> pad_item(MAX_SCRIPT_ELEMENT_SIZE, 0x01);
    CScript script;
    for (uint64_t i = 0; i < pad / 524; ++i) script << pad_item << OP_DROP;
    for (uint64_t i = 0; i < pad % 524; ++i) script << OP_NOP;
    script << ToByteVector(xonly);
    for (uint64_t i = 0; i < n_checks; ++i) script << OP_2DUP << OP_CHECKSIGVERIFY;
    script << OP_NIP;
    Assert(script.size() == S);

    TaprootBuilder builder;
    builder.Add(0, script, TAPROOT_LEAF_TAPSCRIPT);
    builder.Finalize(XOnlyPubKey::NUMS_H);
    const auto output{builder.GetOutput()};
    std::vector<unsigned char> control;
    for (const auto& [leaf, controls] : builder.GetSpendData().scripts) control = *controls.begin();
    Assert(control.size() == 33);

    WorstBlock b;
    b.checks = static_cast<int64_t>(n_checks);
    b.spent_outputs.emplace_back(1000, GetScriptForDestination(output));
    CMutableTransaction mtx;
    mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    mtx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(64, 0x5a), std::vector<unsigned char>(script.begin(), script.end()), control};

    const CTransaction placeholder_tx{mtx};
    PrecomputedTransactionData txdata;
    txdata.Init(placeholder_tx, std::vector<CTxOut>{b.spent_outputs});
    const RecordingChecker checker{&placeholder_tx, 0, b.spent_outputs[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL};
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    Assert(VerifyScript(CScript{}, b.spent_outputs[0].scriptPubKey, &placeholder_tx.vin[0].scriptWitness, BLOCK_FLAGS, checker, &err));
    std::vector<unsigned char> sig(64);
    Assert(key.SignSchnorr(checker.sighash, sig, nullptr, uint256{}));
    mtx.vin[0].scriptWitness.stack[0] = sig;
    b.tx = MakeTransactionRef(mtx);
    Assert(GetTransactionWeight(*b.tx) <= static_cast<int64_t>(MAX_BLOCK_WEIGHT) - BLOCK_HEADROOM + 400);
    return b;
}

void RunBlockBench(benchmark::Bench& bench, const std::string& name, const WorstBlock& b)
{
    PrintInfo(name, b);
    ValidateBlock(b); // sanity
    bench.unit("block").warmup(1).epochs(5).epochIterations(1).run([&] { ValidateBlock(b); });
}

} // namespace

static void HybridWorstBlockMLDSA44(benchmark::Bench& bench)
{
    ECC_Context ecc_context{};
    RunBlockBench(bench, "HybridWorstBlockMLDSA44", BuildMldsaBlock(mldsa::ParamSet::MLDSA44));
}

static void HybridWorstBlockMLDSA87(benchmark::Bench& bench)
{
    ECC_Context ecc_context{};
    RunBlockBench(bench, "HybridWorstBlockMLDSA87", BuildMldsaBlock(mldsa::ParamSet::MLDSA87));
}

static void TaprootWorstBlockSchnorr(benchmark::Bench& bench)
{
    ECC_Context ecc_context{};
    RunBlockBench(bench, "TaprootWorstBlockSchnorr", BuildSchnorrBlock());
}

BENCHMARK(HybridWorstBlockMLDSA44);
BENCHMARK(HybridWorstBlockMLDSA87);
BENCHMARK(TaprootWorstBlockSchnorr);
