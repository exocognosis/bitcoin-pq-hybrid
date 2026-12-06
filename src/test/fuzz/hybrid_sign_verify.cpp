// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <addresstype.h>
#include <consensus/amount.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/hybrid_template.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util/hybrid.h>
#include <util/check.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace {

/** Reach counters, printed at exit so a corpus replay shows how deep the inputs got. */
struct Stats {
    uint64_t runs{0}, trees{0}, sign_attempts{0}, complete{0}, complete_delayed{0}, dummy_checked{0}, dummy_smaller_unguarded{0};
    ~Stats()
    {
        if (runs) std::fprintf(stderr, "hybrid_sign_verify stats: runs=%llu trees=%llu sign_attempts=%llu complete=%llu complete_delayed=%llu dummy_checked=%llu dummy_smaller_unguarded=%llu\n",
                               (unsigned long long)runs, (unsigned long long)trees, (unsigned long long)sign_attempts, (unsigned long long)complete,
                               (unsigned long long)complete_delayed, (unsigned long long)dummy_checked, (unsigned long long)dummy_smaller_unguarded);
    }
} g_stats;

/** Set HYBRID_STRICT_DUMMY=1 to also assert dummy >= real where the dummy may legitimately pick a different leaf
 *  (origin-only keys, or a delayed leaf whose CSV the input's nSequence does not satisfy). */
const bool g_strict_dummy{std::getenv("HYBRID_STRICT_DUMMY") != nullptr};

void initialize_hybrid_sign_verify()
{
    static ECC_Context ecc_context{};
    (void)HybridKeys();
}

std::vector<unsigned char> ForeignPQKey(bool is87, uint8_t fill)
{
    return std::vector<unsigned char>(mldsa::PubKeySize(is87 ? mldsa::ParamSet::MLDSA87 : mldsa::ParamSet::MLDSA44), fill);
}

uint32_t ConsumeDelay(FuzzedDataProvider& provider)
{
    switch (provider.ConsumeIntegralInRange<int>(0, 3)) {
    case 0: return provider.ConsumeIntegralInRange<uint32_t>(1, 20);                    // blocks
    case 1: return CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG | provider.ConsumeIntegralInRange<uint32_t>(1, 20); // time
    case 2: return provider.ConsumeIntegralInRange<uint32_t>(0, 0xffff);
    default: return provider.ConsumeIntegral<uint32_t>(); // mostly unsafe: rejected by BuildHybridLeaf
    }
}

} // namespace

FUZZ_TARGET(hybrid_sign_verify, .init = initialize_hybrid_sign_verify)
{
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    ++g_stats.runs;
    const HybridKeyPool& pool{HybridKeys()};

    // Which pool keys the signing provider gets: 0 = secret, 1 = origin only, 2 = nothing.
    std::vector<int> ec_mode(HybridKeyPool::N_EC), pq_mode[2]{std::vector<int>(HybridKeyPool::N_PQ), std::vector<int>(HybridKeyPool::N_PQ)};
    const auto consume_mode{[&] { const int r{provider.ConsumeIntegralInRange<int>(0, 9)}; return r < 6 ? 0 : (r < 8 ? 2 : 1); }};
    for (auto& m : ec_mode) m = consume_mode();
    for (auto& v : pq_mode) for (auto& m : v) m = consume_mode();

    // Leaves: hybrid templates from fuzzed keys / shapes / delays, plus leaves SignP2MR must never select.
    const int n_leaves{provider.ConsumeIntegralInRange<int>(1, 3)};
    std::vector<std::pair<CScript, int>> leaves;
    std::vector<std::optional<uint32_t>> leaf_delay;
    std::set<std::pair<int, size_t>> used_ec, used_pq; // (0, idx) / (is87, idx)
    for (int l = 0; l < n_leaves; ++l) {
        const int kind{provider.ConsumeIntegralInRange<int>(0, 5)};
        if (kind <= 3) {
            HybridTemplate tmpl;
            const bool single{provider.ConsumeBool()};
            tmpl.shape = single ? HybridShape::SINGLE : HybridShape::MULTI;
            const size_t n{single ? 1U : provider.ConsumeIntegralInRange<size_t>(1, 3)};
            tmpl.k = single ? 1 : provider.ConsumeIntegralInRange<int>(1, static_cast<int>(n));
            for (size_t i = 0; i < n; ++i) {
                const size_t e{provider.ConsumeIntegralInRange<size_t>(0, HybridKeyPool::N_EC - 1)};
                tmpl.ec_keys.push_back(pool.ec_x[e]);
                used_ec.emplace(0, e);
                const bool is87{provider.ConsumeBool()};
                if (provider.ConsumeIntegralInRange<int>(0, 7) == 0) {
                    tmpl.pq_keys.push_back(ForeignPQKey(is87, provider.ConsumeIntegral<uint8_t>()));
                } else {
                    const size_t q{provider.ConsumeIntegralInRange<size_t>(0, HybridKeyPool::N_PQ - 1)};
                    tmpl.pq_keys.push_back(pool.PQ(is87, q)->GetPubKey());
                    used_pq.emplace(is87, q);
                }
            }
            if (provider.ConsumeIntegralInRange<int>(0, 2) == 0) tmpl.csv_delay = ConsumeDelay(provider);
            if (const auto script{BuildHybridLeaf(tmpl)}) {
                Assert(MatchHybridLeaf(*script).has_value());
                leaves.emplace_back(*script, LEAF_VERSION_HYBRID);
                leaf_delay.push_back(tmpl.csv_delay);
            } else {
                Assert(tmpl.csv_delay && !IsSafeHybridCsvDelay(*tmpl.csv_delay));
                leaves.emplace_back(CScript() << OP_TRUE, LEAF_VERSION_HYBRID); // not a template: never selected
                leaf_delay.emplace_back();
            }
        } else if (kind == 4) {
            leaves.emplace_back(CScript() << OP_TRUE, TAPROOT_LEAF_TAPSCRIPT); // anyone-can-spend, other leaf version
            leaf_delay.emplace_back();
        } else {
            const auto bytes{provider.ConsumeBytes<unsigned char>(provider.ConsumeIntegralInRange<size_t>(0, 80))};
            leaves.emplace_back(CScript(bytes.begin(), bytes.end()), LEAF_VERSION_HYBRID);
            leaf_delay.emplace_back();
        }
    }
    std::vector<int> depths;
    if (n_leaves == 1) {
        if (provider.ConsumeBool()) {
            depths = {0}; // depth-0 tree (allowed by consensus, never produced by mr())
        } else {
            leaves.emplace_back(UnspendableSiblingScript(), TAPROOT_LEAF_TAPSCRIPT);
            leaf_delay.emplace_back();
            depths = {1, 1};
        }
    } else if (n_leaves == 2) {
        depths = {1, 1};
    } else {
        depths = provider.ConsumeBool() ? std::vector<int>{1, 2, 2} : std::vector<int>{2, 2, 1};
    }
    const auto tree{BuildFuzzP2MRTree(leaves, depths)};
    Assert(tree.has_value());
    ++g_stats.trees;
    const uint256 program{tree->merkle_root};
    const CScript spk{GetScriptForDestination(WitnessV2P2MR{program})};

    FlatSigningProvider keys;
    bool any_origin_only{false};
    for (const auto& [_, e] : used_ec) {
        if (ec_mode[e] == 2) continue;
        AddHybridECKey(keys, e, ec_mode[e] == 1);
        any_origin_only |= ec_mode[e] == 1;
    }
    for (const auto& [is87, q] : used_pq) {
        const int m{pq_mode[is87][q]};
        if (m == 2) continue;
        AddHybridPQKey(keys, is87, q, m == 1);
        any_origin_only |= m == 1;
    }
    if (provider.ConsumeIntegralInRange<int>(0, 15) != 0) keys.p2mr_spends.emplace(program, *tree);

    CMutableTransaction mtx;
    mtx.version = provider.ConsumeIntegralInRange<int>(0, 7) == 0 ? 1 : 2;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    switch (provider.ConsumeIntegralInRange<int>(0, 3)) {
    case 0: mtx.vin[0].nSequence = CTxIn::SEQUENCE_FINAL; break;
    case 1: mtx.vin[0].nSequence = 0; break;
    case 2: {
        std::vector<uint32_t> delays;
        for (const auto& d : leaf_delay) if (d) delays.push_back(*d);
        mtx.vin[0].nSequence = delays.empty() ? 0 : delays[provider.ConsumeIntegralInRange<size_t>(0, delays.size() - 1)];
        break;
    }
    default: mtx.vin[0].nSequence = provider.ConsumeIntegral<uint32_t>(); break;
    }
    mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
    const CAmount amount{2000};
    const CTxOut prevout{amount, spk};
    PrecomputedTransactionData txdata;
    txdata.Init(mtx, std::vector<CTxOut>{prevout}, /*force=*/true);
    const MutableTransactionSignatureChecker checker{&mtx, 0, amount, txdata, MissingDataBehavior::FAIL};

    SignOptions options;
    options.sighash_type = provider.ConsumeIntegralInRange<int>(0, 7) == 0 ? SIGHASH_ALL : SIGHASH_DEFAULT;
    const MutableTransactionSignatureCreator creator{mtx, 0, amount, &txdata, options};
    SignatureData sigdata;
    ++g_stats.sign_attempts;
    const bool complete{ProduceSignature(keys, creator, spk, sigdata)};
    if (options.sighash_type != SIGHASH_DEFAULT) {
        // Hybrid leaves are signed with SIGHASH_DEFAULT only, and nothing is signed (or cached) otherwise.
        Assert(!complete);
        Assert(sigdata.mldsa_script_sigs.empty());
        return;
    }
    if (!complete) return;
    ++g_stats.complete;

    // 1. A complete signature passes the wallet's (consensus + standardness + hybrid) verification.
    const auto& stack{sigdata.scriptWitness.stack};
    ScriptError err{SCRIPT_ERR_OK};
    Assert(VerifyScript(CScript{}, spk, &sigdata.scriptWitness, WALLET_SCRIPT_VERIFY_FLAGS, checker, &err));
    Assert(sigdata.scriptSig.empty());
    Assert(stack.size() >= 2);
    const CScript spent_leaf{stack[stack.size() - 2].begin(), stack[stack.size() - 2].end()};
    const auto tmpl{MatchHybridLeaf(spent_leaf)};
    Assert(tmpl.has_value()); // only hybrid template leaves are ever selected
    Assert(!tmpl->csv_delay || IsSafeHybridCsvDelay(*tmpl->csv_delay));
    if (tmpl->csv_delay) ++g_stats.complete_delayed;

    // 2. Negative control: corrupting any one signature breaks it (so step 1 is not vacuous).
    {
        std::vector<size_t> sig_items;
        for (size_t i = 0; i + 2 < stack.size(); ++i) if (!stack[i].empty()) sig_items.push_back(i);
        Assert(!sig_items.empty());
        CScriptWitness bad{sigdata.scriptWitness};
        auto& item{bad.stack[sig_items[provider.ConsumeIntegralInRange<size_t>(0, sig_items.size() - 1)]]};
        item[provider.ConsumeIntegralInRange<size_t>(0, item.size() - 1)] ^= 1U << provider.ConsumeIntegralInRange<int>(0, 7);
        Assert(!VerifyScript(CScript{}, spk, &bad, WALLET_SCRIPT_VERIFY_FLAGS, checker, &err));
    }

    // 3. Size estimation: the maximum dummy is never smaller than the real witness; the regular dummy is not either,
    //    unless it may legitimately choose a different leaf (see g_strict_dummy).
    const int64_t real_size{WitnessItemsSize(stack)};
    {
        SignatureData max_data;
        Assert(ProduceSignature(keys, DUMMY_MAXIMUM_SIGNATURE_CREATOR, spk, max_data));
        Assert(WitnessItemsSize(max_data.scriptWitness.stack) >= real_size);
        Assert(max_data.scriptWitness.stack.size() >= stack.size() || WitnessItemsSize(max_data.scriptWitness.stack) > real_size);
    }
    {
        SignatureData dummy_data;
        Assert(ProduceSignature(keys, DUMMY_SIGNATURE_CREATOR, spk, dummy_data));
        const int64_t dummy_size{WitnessItemsSize(dummy_data.scriptWitness.stack)};
        bool all_delays_satisfied{true};
        for (const auto& d : leaf_delay) {
            if (d && IsSafeHybridCsvDelay(*d) && !checker.CheckSequence(CScriptNum{int64_t{*d}})) all_delays_satisfied = false;
        }
        if (!any_origin_only && all_delays_satisfied) {
            ++g_stats.dummy_checked;
            Assert(dummy_size >= real_size);
        } else if (dummy_size < real_size) {
            ++g_stats.dummy_smaller_unguarded;
            if (g_strict_dummy) Assert(dummy_size >= real_size);
        }
    }
}
