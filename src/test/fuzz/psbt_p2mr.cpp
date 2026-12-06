// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

// PSBTs with the proprietary "p2mr" records (ML-DSA signatures 0x00, ML-DSA derivations 0x01, input leaf scripts
// 0x02, output leaf scripts 0x03).
//  1. Raw: the input bytes as a PSBT. Accepted PSBTs re-serialize to a canonical form that decodes again and is a
//     fixed point (byte-exact round trip), leaf scripts commit to a known P2MR UTXO / output, and self-merge is a no-op.
//  2. Structured: the same bytes drive a FuzzedDataProvider that builds two PSBTs over one transaction through the
//     API (committing and non-committing leaf scripts, UTXO known or not, signatures, derivations, opaque records).
//     Whatever the API holds serializes to a decodable PSBT; Merge in both orders yields the same committing leaf
//     scripts (the union of both sides), and merged PSBTs round trip too.

#include <addresstype.h>
#include <consensus/amount.h>
#include <crypto/mldsa.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <script/hybrid_template.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util/hybrid.h>
#include <util/check.h>

#include <cstdint>
#include <cstdio>
#include <map>
#include <optional>
#include <set>
#include <utility>
#include <vector>

namespace {

struct Stats {
    uint64_t runs{0}, raw_accepted{0}, raw_with_p2mr{0}, built{0}, merged{0}, merged_committing{0};
    ~Stats()
    {
        if (runs) std::fprintf(stderr, "psbt_p2mr stats: runs=%llu raw_accepted=%llu raw_with_p2mr=%llu built=%llu merged=%llu merged_with_committing_leaves=%llu\n",
                               (unsigned long long)runs, (unsigned long long)raw_accepted, (unsigned long long)raw_with_p2mr, (unsigned long long)built,
                               (unsigned long long)merged, (unsigned long long)merged_committing);
    }
} g_stats;

void initialize_psbt_p2mr()
{
    static ECC_Context ecc_context{};
    (void)HybridKeys();
}

std::vector<unsigned char> Ser(const PartiallySignedTransaction& psbt)
{
    DataStream ss;
    ss << psbt;
    const auto bytes{MakeUCharSpan(ss)};
    return {bytes.begin(), bytes.end()};
}

/** Serialize, decode, serialize again: the canonical form must decode and be a fixed point. Returns it. */
std::vector<unsigned char> CheckCanonical(const PartiallySignedTransaction& psbt)
{
    const auto s1{Ser(psbt)};
    const auto decoded{DecodeRawPSBT(MakeByteSpan(s1))};
    Assert(decoded);
    Assert(Ser(*decoded) == s1);
    return s1;
}

/** Decoded (or canonicalized) PSBTs only hold leaf scripts that commit to a known P2MR UTXO / output script. */
bool CheckLeafScriptsCommit(const PartiallySignedTransaction& psbt)
{
    bool any{false};
    for (const auto& input : psbt.inputs) {
        any |= !input.m_p2mr_leaf_scripts.empty() || !input.m_mldsa_sigs.empty() || !input.m_mldsa_derivations.empty();
        CTxOut utxo;
        if (input.GetUTXO(utxo) && utxo.scriptPubKey.IsPayToMerkleRoot()) {
            Assert(CommittingP2MRLeafScripts(input.m_p2mr_leaf_scripts, utxo.scriptPubKey) == input.m_p2mr_leaf_scripts);
        }
        for (const auto& [key, sig] : input.m_mldsa_sigs) Assert(sig.size() == mldsa::MLDSA44_SIG_SIZE || sig.size() == mldsa::MLDSA87_SIG_SIZE);
        for (const auto& [pk, deriv] : input.m_mldsa_derivations) Assert(PSBTP2MRParamByte(pk.size()) == deriv.first);
    }
    for (const auto& output : psbt.outputs) {
        any |= !output.m_p2mr_leaf_scripts.empty();
        if (!output.m_p2mr_leaf_scripts.empty()) {
            Assert(output.script.IsPayToMerkleRoot());
            Assert(CommittingP2MRLeafScripts(output.m_p2mr_leaf_scripts, output.script) == output.m_p2mr_leaf_scripts);
        }
    }
    return any;
}

/** Two small hybrid trees from the key pool: T1 next to the OP_RETURN sibling, and a 2-leaf T1/T3 tree. */
struct Trees {
    std::vector<P2MRSpendData> trees;
    Trees()
    {
        const HybridKeyPool& pool{HybridKeys()};
        for (int t = 0; t < 3; ++t) {
            HybridTemplate a;
            a.shape = HybridShape::SINGLE;
            a.k = 1;
            a.ec_keys = {pool.ec_x[t]};
            a.pq_keys = {pool.PQ(t == 1, t)->GetPubKey()};
            std::vector<std::pair<CScript, int>> leaves{{*BuildHybridLeaf(a), LEAF_VERSION_HYBRID}};
            if (t == 2) {
                HybridTemplate b{a};
                b.ec_keys = {pool.ec_x[t + 1]};
                b.csv_delay = 144;
                leaves.emplace_back(*BuildHybridLeaf(b), LEAF_VERSION_HYBRID);
            } else {
                leaves.emplace_back(UnspendableSiblingScript(), TAPROOT_LEAF_TAPSCRIPT);
            }
            trees.push_back(*BuildFuzzP2MRTree(leaves, {1, 1}));
        }
    }
    CScript Spk(size_t i) const { return GetScriptForDestination(WitnessV2P2MR{trees.at(i).merkle_root}); }
};

const Trees& GetTrees()
{
    static const Trees trees;
    return trees;
}

PSBTP2MRLeafScripts ConsumeLeafScripts(FuzzedDataProvider& provider)
{
    const Trees& t{GetTrees()};
    PSBTP2MRLeafScripts out;
    const int n{provider.ConsumeIntegralInRange<int>(0, 4)};
    for (int i = 0; i < n; ++i) {
        if (provider.ConsumeIntegralInRange<int>(0, 3) != 0) {
            // A real leaf of one of the trees (commits to that tree's root only).
            const auto& scripts{t.trees[provider.ConsumeIntegralInRange<size_t>(0, t.trees.size() - 1)].scripts};
            auto it{scripts.begin()};
            std::advance(it, provider.ConsumeIntegralInRange<size_t>(0, scripts.size() - 1));
            out.emplace(*it->second.begin(), std::make_pair(it->first.first, it->first.second));
        } else {
            // A structurally valid but arbitrary entry (commits to nothing).
            const int leaf_ver{provider.ConsumeBool() ? LEAF_VERSION_HYBRID : TAPROOT_LEAF_TAPSCRIPT};
            std::vector<unsigned char> control{static_cast<unsigned char>(leaf_ver | 1)};
            const size_t depth{provider.ConsumeIntegralInRange<size_t>(0, 3)};
            for (size_t j = 0; j < 32 * depth; ++j) control.push_back(provider.ConsumeIntegral<uint8_t>());
            const auto script{provider.ConsumeBytes<unsigned char>(provider.ConsumeIntegralInRange<size_t>(0, 40))};
            out.emplace(control, std::make_pair(script, leaf_ver));
        }
    }
    return out;
}

PSBTProprietary OpaqueRecord(FuzzedDataProvider& provider, uint8_t type)
{
    PSBTProprietary p;
    p.identifier = provider.ConsumeBool() ? PSBT_P2MR_IDENTIFIER : std::vector<unsigned char>{'x', 'y'};
    // Unknown "p2mr" subtypes (and, on outputs, input subtypes) stay opaque.
    p.subtype = type == PSBT_IN_PROPRIETARY ? provider.ConsumeIntegralInRange<uint8_t>(0x04, 0x7f) : provider.ConsumeIntegralInRange<uint8_t>(0x00, 0x02);
    VectorWriter{p.key, 0, CompactSizeWriter(type), p.identifier, CompactSizeWriter(p.subtype)};
    const auto keydata{provider.ConsumeBytes<unsigned char>(provider.ConsumeIntegralInRange<size_t>(0, 8))};
    p.key.insert(p.key.end(), keydata.begin(), keydata.end());
    p.value = provider.ConsumeBytes<unsigned char>(provider.ConsumeIntegralInRange<size_t>(0, 8));
    return p;
}

/** Fill one side's view of an input/output from fuzz choices. */
void FillInput(FuzzedDataProvider& provider, PSBTInput& in)
{
    const Trees& t{GetTrees()};
    switch (provider.ConsumeIntegralInRange<int>(0, 4)) {
    case 0: case 1: in.witness_utxo = CTxOut{10000, t.Spk(provider.ConsumeIntegralInRange<size_t>(0, t.trees.size() - 1))}; break;
    case 2: in.witness_utxo = CTxOut{10000, CScript() << OP_1 << std::vector<unsigned char>(32, 0x42)}; break; // P2TR, not P2MR
    default: break; // UTXO unknown
    }
    in.m_p2mr_leaf_scripts = ConsumeLeafScripts(provider);
    const HybridKeyPool& pool{HybridKeys()};
    for (int i = provider.ConsumeIntegralInRange<int>(0, 2); i > 0; --i) {
        const bool is87{provider.ConsumeBool()};
        const auto& pk{pool.PQ(is87, provider.ConsumeIntegral<uint8_t>())->GetPubKey()};
        if (provider.ConsumeBool()) {
            const auto sig_size{mldsa::SigSize(is87 ? mldsa::ParamSet::MLDSA87 : mldsa::ParamSet::MLDSA44)};
            in.m_mldsa_sigs.emplace(std::make_pair(ConsumeUInt256(provider), HybridPQKeyHash(pk)), std::vector<unsigned char>(sig_size, provider.ConsumeIntegral<uint8_t>()));
        } else {
            KeyOriginInfo info;
            info.fingerprint[0] = provider.ConsumeIntegral<uint8_t>();
            info.path = {0x80000000U | 9360U, provider.ConsumeIntegral<uint32_t>()};
            in.m_mldsa_derivations.emplace(pk, std::make_pair(*PSBTP2MRParamByte(pk.size()), info));
        }
    }
    if (provider.ConsumeIntegralInRange<int>(0, 3) == 0) in.m_proprietary.insert(OpaqueRecord(provider, PSBT_IN_PROPRIETARY));
}

void FillOutput(FuzzedDataProvider& provider, PSBTOutput& out)
{
    out.m_p2mr_leaf_scripts = ConsumeLeafScripts(provider);
    if (provider.ConsumeIntegralInRange<int>(0, 3) == 0) out.m_proprietary.insert(OpaqueRecord(provider, PSBT_OUT_PROPRIETARY));
}

PSBTP2MRLeafScripts Union(const PSBTP2MRLeafScripts& a, const PSBTP2MRLeafScripts& b)
{
    PSBTP2MRLeafScripts out{a};
    out.insert(b.begin(), b.end());
    return out;
}

} // namespace

FUZZ_TARGET(psbt_p2mr, .init = initialize_psbt_p2mr)
{
    ++g_stats.runs;

    // 1. Raw bytes.
    if (const auto decoded{DecodeRawPSBT(MakeByteSpan(buffer))}) {
        ++g_stats.raw_accepted;
        if (CheckLeafScriptsCommit(*decoded)) ++g_stats.raw_with_p2mr;
        const auto canonical{CheckCanonical(*decoded)};
        PartiallySignedTransaction self{*decoded};
        Assert(self.Merge(*decoded));
        Assert(Ser(self) == canonical);
    }

    // 2. Structured: two PSBTs over one transaction.
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    const Trees& t{GetTrees()};
    CMutableTransaction mtx;
    mtx.version = 2;
    for (int i = provider.ConsumeIntegralInRange<int>(1, 2); i > 0; --i) {
        mtx.vin.emplace_back(COutPoint{Txid::FromUint256(ConsumeUInt256(provider)), provider.ConsumeIntegralInRange<uint32_t>(0, 3)});
    }
    for (int i = provider.ConsumeIntegralInRange<int>(1, 2); i > 0; --i) {
        mtx.vout.emplace_back(1000, provider.ConsumeBool() ? t.Spk(provider.ConsumeIntegralInRange<size_t>(0, t.trees.size() - 1)) : CScript() << OP_TRUE);
    }
    const uint32_t version{provider.ConsumeBool() ? 2U : 0U};
    std::optional<PartiallySignedTransaction> sides[2];
    for (auto& side : sides) {
        PartiallySignedTransaction psbt{mtx, version};
        for (auto& in : psbt.inputs) FillInput(provider, in);
        for (auto& out : psbt.outputs) FillOutput(provider, out);
        // Whatever the API holds serializes to a PSBT that decodes (non-committing leaf scripts are dropped).
        const auto bytes{Ser(psbt)};
        auto decoded{DecodeRawPSBT(MakeByteSpan(bytes))};
        Assert(decoded);
        CheckLeafScriptsCommit(*decoded);
        Assert(Ser(*decoded) == bytes);
        side = std::move(*decoded);
    }
    ++g_stats.built;
    const PartiallySignedTransaction& a{*sides[0]};
    const PartiallySignedTransaction& b{*sides[1]};
    PartiallySignedTransaction ab{a}, ba{b};
    Assert(ab.Merge(b));
    Assert(ba.Merge(a));
    ++g_stats.merged;
    CheckCanonical(ab);
    CheckCanonical(ba);
    CheckLeafScriptsCommit(ab);
    CheckLeafScriptsCommit(ba);

    // Commutativity w.r.t. the leaf scripts that commit to the (merged) UTXO / output script.
    bool any_committing{false};
    for (size_t i = 0; i < ab.inputs.size(); ++i) {
        CTxOut u_ab, u_ba;
        const bool k_ab{ab.inputs[i].GetUTXO(u_ab)}, k_ba{ba.inputs[i].GetUTXO(u_ba)};
        Assert(k_ab == k_ba);
        if (!k_ab) {
            // UTXO unknown on both sides: the same control blocks (values are first-wins, per BIP 174).
            std::set<std::vector<unsigned char>> c_ab, c_ba;
            for (const auto& [c, _] : ab.inputs[i].m_p2mr_leaf_scripts) c_ab.insert(c);
            for (const auto& [c, _] : ba.inputs[i].m_p2mr_leaf_scripts) c_ba.insert(c);
            Assert(c_ab == c_ba);
            continue;
        }
        if (!(u_ab == u_ba) || !u_ab.scriptPubKey.IsPayToMerkleRoot()) continue; // both sides had different UTXOs
        const auto& spk{u_ab.scriptPubKey};
        const auto expect{Union(CommittingP2MRLeafScripts(a.inputs[i].m_p2mr_leaf_scripts, spk), CommittingP2MRLeafScripts(b.inputs[i].m_p2mr_leaf_scripts, spk))};
        Assert(CommittingP2MRLeafScripts(ab.inputs[i].m_p2mr_leaf_scripts, spk) == expect);
        Assert(CommittingP2MRLeafScripts(ba.inputs[i].m_p2mr_leaf_scripts, spk) == expect);
        Assert(ab.inputs[i].m_p2mr_leaf_scripts == expect && ba.inputs[i].m_p2mr_leaf_scripts == expect);
        any_committing |= !expect.empty();
    }
    for (size_t i = 0; i < ab.outputs.size(); ++i) {
        const auto& spk{ab.outputs[i].script};
        const auto expect{Union(CommittingP2MRLeafScripts(a.outputs[i].m_p2mr_leaf_scripts, spk), CommittingP2MRLeafScripts(b.outputs[i].m_p2mr_leaf_scripts, spk))};
        Assert(ab.outputs[i].m_p2mr_leaf_scripts == expect && ba.outputs[i].m_p2mr_leaf_scripts == expect);
        any_committing |= !expect.empty();
    }
    if (any_committing) ++g_stats.merged_committing;
}
